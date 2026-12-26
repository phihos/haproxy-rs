use super::*;

fn varint(value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint(&mut out, value);
    out
}

#[test]
fn varints_read_back_and_refuse_too_many_bits() {
    for value in [0, 1, 239, 240, 2287, 2288, 1 << 30, u64::MAX - 1, u64::MAX] {
        let bytes = varint(value);
        let mut reader = Reader(&bytes);
        assert_eq!(reader.varint(), Some(value));
        assert!(reader.0.is_empty());
        assert_eq!(Reader(&bytes[..bytes.len() - 1]).varint(), None);
    }
    assert_eq!(Reader(&[0xff; 12]).varint(), None);
}

#[test]
fn values_keep_their_types() {
    let limit = 1000;
    for value in [
        None,
        Some(Data::Bool(0)),
        Some(Data::Bool(1)),
        Some(Data::Sint(-1)),
        Some(Data::Ipv4([10, 0, 0, 1].into())),
        Some(Data::Ipv6(std::net::Ipv6Addr::LOCALHOST)),
        Some(Data::Str(b"a".to_vec())),
        Some(Data::Bin(Vec::new())),
    ] {
        let mut out = Vec::new();
        put_value(&mut out, value.as_ref(), limit).unwrap();
        let mut reader = Reader(&out);
        assert_eq!(reader.value(), Some(value));
        assert!(reader.0.is_empty());
        let mut reader = Reader(&out);
        assert_eq!(reader.skip(), Some(()));
        assert!(reader.0.is_empty());
    }
    // A string with flags in its type is bytes.
    assert_eq!(
        Reader(&[0x18, 1, b'x']).value(),
        Some(Some(Data::Bin(b"x".to_vec())))
    );
    // Types which are not known.
    assert_eq!(Reader(&[0x0f]).value(), Some(None));
}

#[test]
fn the_limit_counts_every_byte() {
    let mut out = Vec::new();
    assert!(put_string(&mut out, b"abc", 4).is_some());
    assert!(put_string(&mut Vec::new(), b"abc", 3).is_none());
    assert!(put_string(&mut Vec::new(), b"", 0).is_none());
    assert!(put_value(&mut Vec::new(), Some(&Data::Ipv4([1; 4].into())), 4).is_none());
}

#[test]
fn headers_come_with_the_rest_of_the_length() {
    let frame = close({
        let mut f = open(AGENT_ACK, 300, 2);
        f.extend_from_slice(b"abc");
        f
    });
    let (head, used) = header(&frame).unwrap();
    assert_eq!(
        head,
        Header {
            length: 3,
            kind: AGENT_ACK,
            flags: FIN,
            stream: 300,
            frame: 2
        }
    );
    assert_eq!(&frame[used..], b"abc");
    assert_eq!(header(&frame[..10]), None);
    // Shorter than the header it has.
    let mut short = frame.clone();
    short[..4].copy_from_slice(&3u32.to_be_bytes());
    assert!(header(&short).unwrap().0.length < 0);
    short[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(header(&short).unwrap().0.length < 0);
}

#[test]
fn versions() {
    assert_eq!(version(b" 2.0  "), Some(2000));
    assert_eq!(version(b"2.1"), Some(2001));
    assert_eq!(version(b"4294967298.0"), Some(2000));
    for bad in ["", "2", "2.", ".0", "0.1", "2.0x", "2.1000", "x"] {
        assert_eq!(version(bad.as_bytes()), None, "{bad}");
    }
}

#[test]
fn capabilities_are_a_list_of_words() {
    for yes in ["pipelining", " pipelining ", "async, pipelining,x"] {
        assert!(names_pipelining(yes.as_bytes()), "{yes}");
    }
    for no in ["", "pipeliningx", "async", "x pipelining"] {
        assert!(!names_pipelining(no.as_bytes()), "{no}");
    }
}

#[test]
fn an_agent_hello_is_checked_key_by_key() {
    let mut payload = Vec::new();
    assert_eq!(agent_hello(&payload, 16380), Err(error::NO_VSN));
    put_text(&mut payload, "version", b"2.0");
    let plain = AgentHello {
        max_frame: 16380,
        pipelining: false,
    };
    assert_eq!(agent_hello(&payload, 16380), Ok(plain));
    put_number(&mut payload, "max-frame-size", 255);
    assert_eq!(agent_hello(&payload, 16380), Err(error::BAD_FRAME_SIZE));
    assert_eq!(agent_hello(b"\0", 16380), Err(error::INVALID));
    assert_eq!(agent_hello(b"\x07version", 16380), Err(error::INVALID));
}

#[test]
fn actions_stop_at_the_first_which_cannot_be_read() {
    let mut payload = vec![1, 3, 1, 1, b'a', 0x11];
    payload.extend_from_slice(&[2, 2, 2, 1, b'b']);
    payload.extend_from_slice(&[1, 3, 9, 1, b'c', 0]);
    payload.extend_from_slice(&[1, 3, 1, 1, b'd', 0]);
    let read: Vec<_> = actions(&payload).collect();
    assert_eq!(
        read,
        [
            Action {
                scope: "sess",
                name: b"a",
                value: Some(Data::Bool(1))
            },
            Action {
                scope: "txn",
                name: b"b",
                value: None
            },
        ]
    );
    assert_eq!(actions(&[0]).count(), 0);
    assert_eq!(actions(&[1, 3, 1]).count(), 0);
}
