use super::*;

fn request(uri: &[u8], headers: &[(&str, &str)]) -> Message {
    let mut msg = Message::new(1000);
    let mut flags = LineFlags::default();
    flags.set(LineFlags::HAS_SCHM | LineFlags::HAS_AUTHORITY);
    msg.push(Block::Request(RequestLine {
        flags,
        method: Method::Get,
        name: b"GET".into(),
        uri: uri.into(),
        version: b"HTTP/1.1".into(),
    }))
    .expect("fits");
    for (n, v) in headers {
        msg.add_header(n.as_bytes(), v.as_bytes(), false)
            .expect("fits");
    }
    msg.push(Block::EndOfHeaders).expect("fits");
    msg
}

fn values(msg: &Message, name: &str, full: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = None;
    while let Some(p) = msg.find_header(name.as_bytes(), pos.as_ref(), full) {
        out.push(String::from_utf8_lossy(msg.header_value(&p)).into_owned());
        pos = Some(p);
    }
    out
}

fn accounted(msg: &Message) -> usize {
    msg.blocks().map(Block::size).sum()
}

#[test]
fn size_is_eight_bytes_a_block_plus_payload() {
    let msg = request(b"/", &[("a", "bc")]);
    assert_eq!(msg.used(), (8 + 20 + 12) + (8 + 3) + 9);
}

#[test]
fn finds_values_split_on_commas_or_whole() {
    let msg = request(b"/", &[("A", " x, \"y,z\" ,w"), ("b", "1"), ("a", "v")]);
    assert_eq!(values(&msg, "a", false), ["x", "\"y,z\"", "w", "v"]);
    assert_eq!(values(&msg, "a", true), ["x, \"y,z\" ,w", "v"]);
    assert_eq!(values(&msg, "", true).len(), 3);
    assert!(values(&msg, "c", false).is_empty());
}

#[test]
fn removes_and_replaces_values() {
    for (remove, expected) in [("x", "y, z"), ("y", "x, z"), ("z", "x, y")] {
        let mut msg = request(b"/", &[("a", "x, y, z")]);
        let mut pos = None;
        while let Some(mut p) = msg.find_header(b"a", pos.as_ref(), false) {
            if msg.header_value(&p) == remove.as_bytes() {
                assert!(msg.remove_header_value(&mut p));
            }
            pos = Some(p);
        }
        let left = values(&msg, "a", true)[0].clone();
        assert_eq!(left.trim(), expected, "{remove}");
        assert_eq!(msg.used(), accounted(&msg));
    }
    let mut msg = request(b"/", &[("a", "x"), ("a", "y, z")]);
    let mut p = msg.find_header(b"a", None, false).expect("found");
    assert!(msg.remove_header_value(&mut p));
    let mut p = msg.find_header(b"a", Some(&p), false).expect("rescans");
    msg.replace_header_value(&mut p, b"long", false)
        .expect("fits");
    assert_eq!(values(&msg, "a", false), ["long", "z"]);
    // the removed field still holds its descriptor
    assert_eq!(msg.used(), accounted(&msg) + BLOCK_OVERHEAD);
}

#[test]
fn host_changes_rewrite_the_authority() {
    let mut msg = request(b"http://u@a:81/p", &[("host", "a:81")]);
    let mut p = msg.find_header(b"host", None, true).expect("found");
    msg.replace_header_value(&mut p, b"bbbb", true)
        .expect("fits");
    assert_eq!(msg.request_line().expect("line").uri, b"http://u@bbbb/p");
    msg.add_header(b"Host", b"c", true).expect("fits");
    assert_eq!(msg.request_line().expect("line").uri, b"http://u@c/p");
    assert_eq!(msg.used(), accounted(&msg));
}

#[test]
fn scheme_based_normalization() {
    for (uri, host, new_uri, new_host) in [
        ("http://a:80/x", "a:80", "http://a/x", "a"),
        ("https://a:443", "a", "https://a/", "a"),
        ("http://a:/x", "a:", "http://a/x", "a"),
        ("http://a:81/x", "a:81", "http://a:81/x", "a:81"),
        ("http://a/x", "A:80", "http://a/x", "a"),
        ("ftp://a:80/x", "a:80", "ftp://a:80/x", "a:80"),
    ] {
        let mut msg = request(uri.as_bytes(), &[("host", host)]);
        msg.normalize_scheme_based().expect("fits");
        assert_eq!(msg.request_line().expect("line").uri, new_uri.as_bytes());
        assert_eq!(values(&msg, "host", true), [new_host], "{uri}");
    }
}

#[test]
fn normalization_without_room_still_rewrites_host() {
    // no byte left for the added "/", but two are freed in the header
    let mut msg = request(b"http://a", &[("host", "a:")]);
    msg.store.set_capacity(msg.used());
    msg.normalize_scheme_based().expect("fits");
    assert_eq!(msg.request_line().expect("line").uri, b"http://a");
    assert_eq!(values(&msg, "host", true), ["a"]);
}

#[test]
fn room_is_enforced() {
    let mut msg = Message::new(20);
    assert_eq!(msg.push_data(&[0; 30], false), 12);
    assert_eq!(msg.push_data(b"x", false), 0);
    assert_eq!(msg.add_header(b"a", b"b", false), Err(Full));
    assert!(matches!(msg.pop_front(), Some(Block::Data(d)) if d.len() == 12));
    assert_eq!(msg.used(), 0);
}

#[test]
fn occurrences_count_from_either_end() {
    let msg = request(b"/", &[("a", "1, 2"), ("a", "3")]);
    let nth = |n| {
        msg.header_occurrence(b"a", n, None, false)
            .map(|p| msg.header_value(&p).to_vec())
    };
    assert_eq!(nth(0), Some(b"1".to_vec()));
    assert_eq!(nth(2), Some(b"2".to_vec()));
    assert_eq!(nth(-1), Some(b"3".to_vec()));
    assert_eq!(nth(-3), Some(b"1".to_vec()));
    assert_eq!(nth(-4), None);
    assert_eq!(nth(-11), None);
    assert_eq!(nth(4), None);
}

#[test]
fn names_can_be_matched_in_part() {
    let msg = request(b"/", &[("x-one", "1"), ("two-x", "2")]);
    let first = |m| {
        msg.find_header_matching(m, None, true)
            .map(|p| msg.header_value(&p).to_vec())
    };
    assert_eq!(first(NameMatch::Prefix(b"X-")), Some(b"1".to_vec()));
    assert_eq!(first(NameMatch::Suffix(b"-X")), Some(b"2".to_vec()));
    assert_eq!(first(NameMatch::Substring(b"o-")), Some(b"2".to_vec()));
    let regex = |name: &[u8]| name.starts_with(b"two");
    assert_eq!(first(NameMatch::Matching(&regex)), Some(b"2".to_vec()));
    assert_eq!(first(NameMatch::Prefix(b"one")), None);
}

#[test]
fn draining_leaves_what_popping_does() {
    let mut popped = Message::new(1000);
    for name in [b"a", b"b", b"c"] {
        popped.add_header(name, b"value", false).unwrap();
    }
    popped.push(Block::EndOfHeaders).unwrap();
    popped.push_data(b"data", false);
    // a removed block in the middle stays behind as a descriptor
    let at = popped.find_header(b"b", None, true).unwrap();
    popped.remove_header_value(&mut at.clone());
    popped.set_eom();
    let mut drained = popped.clone();

    let mut blocks = Vec::new();
    while let Some(block) = popped.pop_front() {
        blocks.push((block, popped.is_empty()));
    }
    assert_eq!(drained.drain().collect::<Vec<_>>(), blocks);
    assert_eq!(blocks.len(), 4);
    assert!(!drained.eom() && !popped.eom());
    assert_eq!(drained.positions(), popped.positions());
    assert_eq!(
        (drained.used(), drained.data_len()),
        (popped.used(), popped.data_len())
    );
    assert_eq!(
        drained.push_data(&[b'x'; 2000], false),
        popped.push_data(&[b'x'; 2000], false)
    );
}

#[test]
fn the_body_is_taken_from_behind_the_head() {
    let mut message = Message::new(1000);
    assert!(message.push(Block::EndOfHeaders).is_ok());
    message.push_data(b"abc", false);
    assert!(message.push(Block::EndOfTrailers).is_ok());
    message.set_eom();
    let taken = message.take_body();
    assert_eq!(
        &taken[..],
        [Block::Data(b"abc".to_vec()), Block::EndOfTrailers]
    );
    assert!(!message.eom());
    assert_eq!(message.blocks().count(), 1);
    assert!(message.take_body().is_empty());
}

#[test]
fn owned_data_is_a_block_as_pushed_data_is() {
    let mut owned = request(b"/", &[]);
    let mut copied = request(b"/", &[]);
    assert_eq!(owned.push_owned(vec![b'a'; 100], false), Ok(()));
    assert_eq!(copied.push_data(&[b'a'; 100], false), 100);
    assert_eq!(owned.used(), copied.used());
    // More of the same kind would extend the block: it stays with the caller.
    assert_eq!(owned.push_owned(vec![b'b'; 3], false), Err(vec![b'b'; 3]));
    // So does what does not fit whole, and nothing.
    let mut full = Message::new(100);
    assert_eq!(
        full.push_owned(vec![0; 93], false).map_err(|d| d.len()),
        Err(93)
    );
    assert_eq!(full.push_owned(Vec::new(), false), Err(Vec::new()));
    assert_eq!(full.push_owned(vec![0; 92], true), Ok(()));
    assert_eq!(full.free(), 0);
}

#[test]
fn headers_pushed_together_leave_what_one_by_one_does() {
    let fields: Vec<Field> = (0..6)
        .map(|i| Field {
            name: Text::from("x-name"),
            value: vec![b'v'; i * 7].into(),
        })
        .collect();
    for capacity in 0..400 {
        // behind a block, and behind one that was removed
        for removed in [false, true] {
            let mut start = Message::new(capacity);
            let _ = start.push(Block::Data(vec![0; 20]));
            let _ = start.push(Block::Data(vec![0; 9]));
            if removed {
                start.pop_front();
            }
            let (mut together, mut singly) = (start.clone(), start);
            let all = together.push_headers(&mut fields.clone());
            let one = fields
                .iter()
                .try_for_each(|f| singly.push(Block::Header(f.clone())));
            assert_eq!(all, one, "{capacity}");
            assert!(together.blocks().eq(singly.blocks()), "{capacity}");
            assert_eq!(together.used(), singly.used(), "{capacity}");
            // where the payloads lie decides what a later edit finds room for
            let grow = |m: &mut Message| m.push(Block::Data(vec![1; 30]));
            assert_eq!(grow(&mut together), grow(&mut singly), "{capacity}");
            assert_eq!(together.used(), singly.used(), "{capacity}");
        }
    }
}

/// Pieces make the same blocks as the bytes they give, at every room there is.
#[test]
fn pieces_go_in_as_one() {
    let data: Vec<u8> = (0..200).collect();
    for capacity in 0..260 {
        for (first, len) in [(1, 200), (7, 100), (100, 150), (200, 200)] {
            let mut whole = Message::new(capacity);
            let mut parts = Message::new(capacity);
            for message in [&mut whole, &mut parts] {
                let _ = message.push(Block::EndOfHeaders);
            }
            for _ in 0..2 {
                let took = whole.push_data(&data[..len], false);
                let pieces = std::iter::once(&data[..first]).chain(data[first..].chunks(13));
                assert_eq!(parts.push_pieces(len, pieces, false), took);
            }
            assert!(
                whole.blocks().eq(parts.blocks()),
                "{capacity} {first} {len}"
            );
            assert_eq!(whole.used(), parts.used());
        }
    }
}
