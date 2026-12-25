use super::*;
use crate::hash::crc32;

/// Feeds the chunks of a case as `decomp_uslz_add_data` does, as the recorded
/// answers of the reference were made (`testdata/record.py`).
fn run(case: &[u8]) -> Vec<String> {
    let format = [Format::Auto, Format::Raw, Format::Gzip, Format::Zlib][usize::from(case[0])];
    let word = |at: usize| u32::from_le_bytes(case[at..at + 4].try_into().unwrap()) as usize;
    let mut stream = Inflater::new(format);
    let mut pending = Vec::new();
    let mut said = Vec::new();
    let (mut at, mut total) = (5, 0);
    for _ in 0..word(1) {
        let len = word(at);
        pending.extend_from_slice(&case[at + 4..at + 4 + len]);
        at += 4 + len;
        loop {
            let Ok(decoded) = stream.decode(&pending) else {
                said.push("E".to_owned());
                return said;
            };
            let output = stream.output(decoded.output.clone());
            let sum = if output.is_empty() { 0 } else { crc32(output) };
            total += decoded.consumed;
            let code = match decoded.status {
                Status::Done => 0,
                Status::Full => 1,
                Status::NeedInput => 2,
            };
            let mut line = format!("{code}:{}:{sum:08x}", output.len());
            if decoded.status == Status::NeedInput {
                line.push_str(&format!(":{total}"));
            }
            said.push(line);
            pending.drain(..decoded.consumed);
            match decoded.status {
                Status::Full => {}
                Status::Done if decoded.consumed > 0 && !pending.is_empty() => {}
                _ => break,
            }
        }
    }
    said
}

/// How often an end without output is asked for depends on how far ahead a
/// side has read.
fn normal(words: &[String]) -> Vec<&str> {
    let repeats = |i: usize| i > 0 && words[i] == "0:0:00000000" && words[i - 1].starts_with("0:");
    (0..words.len())
        .filter(|&i| !repeats(i))
        .map(|i| words[i].as_str())
        .collect()
}

#[test]
fn does_what_the_reference_does() {
    for line in include_str!("testdata/cases.txt").lines() {
        let (case, answer) = line.split_once('\t').unwrap();
        let case: Vec<u8> = (0..case.len() / 2)
            .map(|i| u8::from_str_radix(&case[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let wanted: Vec<String> = answer.split_whitespace().map(str::to_owned).collect();
        assert_eq!(normal(&run(&case)), normal(&wanted), "{line}");
    }
}

#[test]
fn a_ratio_of_a_thousand_is_handed_out_a_window_at_a_time() {
    // One literal and matches of 258 bytes at distance 1 in a fixed block.
    let mut bits = Vec::new();
    let mut put = |value: u32, count: u32| {
        for i in 0..count {
            bits.push(value >> i & 1 != 0);
        }
    };
    put(0b011, 3);
    // 'a' and the codes 285 and 0, both written with their first bit first.
    put(0b1000_1001, 8);
    for _ in 0..1000 {
        put(0b1010_0011, 8);
        put(0, 5);
    }
    put(0, 7);
    let data: Vec<u8> = bits
        .chunks(8)
        .map(|byte| (0..byte.len()).fold(0, |b, i| b | u8::from(byte[i]) << i))
        .collect();
    let mut stream = Inflater::new(Format::Raw);
    let (mut at, mut total) = (0, 0);
    loop {
        let decoded = stream.decode(&data[at..]).unwrap();
        at += decoded.consumed;
        assert!(decoded.output.len() <= WINDOW);
        total += decoded.output.len();
        if decoded.status != Status::Full {
            assert_eq!(decoded.status, Status::Done);
            break;
        }
    }
    assert_eq!(total, 1 + 1000 * 258);
}
