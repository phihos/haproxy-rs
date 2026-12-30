use super::matcher::common_prefix;
use super::*;
use crate::hash;

const WORDS: [&[u8]; 15] = [
    b"the",
    b"of",
    b"<div class=\"item\">",
    b"</div>\n",
    b"return",
    b"static",
    b" ",
    b"{\"id\":",
    b"},",
    b"haproxy",
    b"compression",
    b"algo",
    b"\r\n",
    b"data: ",
    b"0123",
];

/// Appends the bytes of a segment, as `generate()` of testdata/record.py.
fn segment(kind: u64, seed: u64, len: usize, data: &mut Vec<u8>) {
    let mut state = seed.wrapping_mul(2_654_435_761).max(1);
    let mut rand = move |limit: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % limit as u64) as usize
    };
    let end = data.len() + len;
    while data.len() < end {
        match kind {
            0 => data.push(rand(256) as u8),
            1 => {
                data.extend_from_slice(WORDS[rand(WORDS.len())]);
                if rand(5) == 0 {
                    data.push(b'a' + rand(26) as u8);
                }
            }
            2 => data.push(32 + rand(95) as u8),
            3 => data.push(seed as u8),
            4 => data.push(144 + rand(112) as u8),
            _ => {
                let have = data.len();
                if have < 8 || rand(8) == 0 {
                    data.push(rand(256) as u8);
                    continue;
                }
                let back = 1 + rand(have.min(40000));
                for _ in 0..3 + rand(300) {
                    data.push(data[data.len() - back]);
                }
            }
        }
    }
    data.truncate(end);
}

fn content_type(value: u8) -> ContentType {
    [ContentType::Generic, ContentType::Text, ContentType::Event][usize::from(value)]
}

fn number<T: std::str::FromStr>(word: Option<&str>) -> T
where
    T::Err: std::fmt::Debug,
{
    word.expect("field").parse().expect("number")
}

/// Runs a recorded case and returns what testdata/record.py hashes.
fn run(case: &str) -> Vec<u8> {
    let mut words = case.split(' ');
    let format = [Format::Gzip, Format::Zlib, Format::Deflate][number::<usize>(words.next())];
    let mut stream = Stream::new(format, number(words.next()));
    let ct: u8 = number(words.next());
    if number::<u8>(words.next()) != 0 {
        stream.keep_history();
    }
    stream.set_content_type(content_type(ct));

    let mut data = Vec::new();
    let mut answer = Vec::new();
    for op in words {
        let mut fields = op.split(',');
        let kind: u8 = number(fields.next());
        let arg: u8 = number(fields.next());
        let start = data.len();
        for seg in fields.next().expect("segments").split_terminator('+') {
            let mut seg = seg.split(':');
            let kind = number(seg.next());
            let seed = number(seg.next());
            segment(kind, seed, number(seg.next()), &mut data);
        }
        let mut out = Vec::new();
        match kind {
            0 => {
                let input = &data[start..];
                stream.encode(input, &mut out, arg != 0);
                let bound = input.len() + max_overhead(input.len()) + GZIP_HEADER.len();
                assert!(out.len() <= bound, "{} > {bound}: {case}", out.len());
            }
            1 => stream.flush(&mut out),
            2 => stream.finish(&mut out),
            3 => stream.set_level(arg),
            _ => {
                let ok = u32::from(stream.set_content_type(content_type(arg)));
                answer.extend_from_slice(&ok.to_le_bytes());
            }
        }
        answer.extend_from_slice(&(out.len() as u32).to_le_bytes());
        answer.append(&mut out);
    }
    answer
}

#[test]
fn same_bytes_as_libslz() {
    for (i, line) in include_str!("testdata/recorded.txt").lines().enumerate() {
        let (case, expected) = line.split_once('\t').expect("expected");
        let answer = run(case);
        let got = format!("{} {:08x}", answer.len(), hash::crc32(&answer));
        assert_eq!(got, expected, "line {}: {case}", i + 1);
    }
}

#[test]
fn checksums() {
    let mut data = Vec::new();
    segment(0, 7, 100_000, &mut data);
    for split in [0, 1, 7, 8, 31, 32, 5551, 5553, 99_999] {
        let (a, b) = data.split_at(split);
        assert_eq!(
            checksum::crc32(checksum::crc32(0, a), b),
            hash::crc32(&data)
        );
        let (mut low, mut high) = (1u32, 0u32);
        for &byte in &data {
            low = (low + u32::from(byte)) % 65521;
            high = (high + low) % 65521;
        }
        assert_eq!(
            checksum::adler32(checksum::adler32(1, a), b),
            (high << 16) | low
        );
    }
}

#[test]
fn headers_and_trailers_of_nothing() {
    let finished = |format| {
        let mut out = Vec::new();
        Stream::new(format, 1).finish(&mut out);
        out
    };
    assert_eq!(finished(Format::Deflate), [3, 0]);
    assert_eq!(finished(Format::Zlib), [0x78, 1, 3, 0, 0, 0, 0, 1]);
    assert_eq!(
        finished(Format::Gzip),
        [
            0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 4, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0
        ]
    );
}

#[test]
fn content_type_is_fixed_once_a_block_is_open() {
    let mut stream = Stream::new(Format::Deflate, 1);
    assert!(stream.set_content_type(ContentType::Text));
    stream.encode(&b"some text ".repeat(20), &mut Vec::new(), true);
    assert!(!stream.set_content_type(ContentType::Generic));
}

/// Calls in an order no caller makes must not panic.
#[test]
fn any_order_of_calls() {
    for level in 0..=MAX_LEVEL {
        let mut stream = Stream::new(Format::Gzip, level);
        stream.keep_history();
        let mut data = Vec::new();
        segment(1, u64::from(level), 3000, &mut data);
        let mut out = Vec::new();
        for (i, chunk) in data.chunks(97).enumerate() {
            stream.set_content_type(content_type((i % 3) as u8));
            stream.set_level((i % 6) as u8);
            stream.encode(chunk, &mut out, i % 4 != 0);
            stream.encode(&[], &mut out, i % 5 != 0);
            if i % 3 == 0 {
                stream.finish(&mut out);
            }
            stream.flush(&mut out);
        }
    }
}

#[test]
fn common_prefix_ends_at_the_first_difference() {
    let a: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
    for len in [0, 1, 7, 8, 9, 39, 40, 41, 72, 254, 300] {
        for differs in 0..len {
            let mut b = a[..len].to_vec();
            b[differs] ^= 1;
            assert_eq!(common_prefix(&a[..len], &b), differs, "{len}");
        }
        assert_eq!(common_prefix(&a[..len], &a[..len]), len);
    }
}
