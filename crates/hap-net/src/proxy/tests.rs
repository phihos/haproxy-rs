use super::*;
use crate::proxy_build::{ProxyV2, SslSession, SslTlv, make_proxy_v1, make_proxy_v2};

fn socket(text: &str) -> SocketAddr {
    text.parse().expect("address")
}

#[test]
fn version_1() {
    let line =
        make_proxy_v1(Some((socket("1.2.3.4:5"), socket("6.7.8.9:10"))), 1024).expect("line");
    assert_eq!(line, b"PROXY TCP4 1.2.3.4 6.7.8.9 5 10\r\n");
    let header = parse_proxy(&[line.as_slice(), b"GET /"].concat()).expect("header");
    assert_eq!(header.len, line.len());
    assert_eq!(
        header.addresses,
        Some((socket("1.2.3.4:5"), socket("6.7.8.9:10")))
    );
    let line = make_proxy_v1(Some((socket("1.2.3.4:5"), socket("[::1]:10"))), 1024).expect("line");
    assert_eq!(line, b"PROXY TCP6 ::ffff:1.2.3.4 ::1 5 10\r\n");
    let header = parse_proxy(&line).expect("header");
    assert_eq!(header.len, line.len());
    assert_eq!(
        header.addresses,
        Some((socket("[::ffff:1.2.3.4]:5"), socket("[::1]:10")))
    );
    let unknown = make_proxy_v1(None, 16).expect("line");
    assert_eq!(parse_proxy(&unknown).expect("header").addresses, None);
    assert_eq!(make_proxy_v1(None, 15), None);
}

#[test]
fn version_1_errors() {
    use ProxyError::*;
    for (line, error) in [
        (&b""[..], Empty),
        (b"PROXY", Truncated),
        (b"PROXY TC", Truncated),
        (b"PROXY UDP4 x\r\n", BadProtocol),
        (b"PROXY TCP4 1.2.3.4 1.2.3.4 1 2\r", Truncated),
        (b"PROXY TCP4 1.2.3.4 1.2.3.4 1 2 \r\n", BadHeader),
        (b"PROXY TCP4 1.2.3.4x", BadHeader),
        (b"PROXY TCP6 ::1 ::1 1\r\n", BadHeader),
        (b"PROXY TCP6 ::1 ::1 1 2\n\r\n", BadHeader),
        (b"GET / HTTP/1.1\r\n\r\n", NotHeader),
        (b"GET /\r\n", Truncated),
    ] {
        assert_eq!(parse_proxy(line), Err(error), "{line:?}");
    }
}

#[test]
fn version_2() {
    let custom = [(0xe0, Some(&b"x"[..])), (0xe1, None)];
    let built = make_proxy_v2(
        &ProxyV2 {
            addresses: Some((socket("1.2.3.4:5"), socket("6.7.8.9:10"))),
            custom: &custom,
            crc32c: true,
            authority: Some(b"example"),
            ssl: Some(SslTlv {
                session: Some(SslSession {
                    version: Some(b"TLSv1.3"),
                    ..SslSession::default()
                }),
            }),
            ..ProxyV2::default()
        },
        1024,
    )
    .expect("header");
    let header = parse_proxy(&built).expect("header");
    assert_eq!(header.len, built.len());
    assert_eq!(
        header.addresses,
        Some((socket("1.2.3.4:5"), socket("6.7.8.9:10")))
    );
    let kinds: Vec<u8> = header.tlvs.iter().map(|t| t.kind).collect();
    assert_eq!(kinds, [0xe0, 0xe1, 0x03, 0x02, 0x20]);
    // The checksum is stored zeroed.
    assert_eq!(header.tlvs[2].value, [0; 4]);
    assert_eq!(header.tlvs[4].value, b"\x01\0\0\0\0\x21\0\x07TLSv1.3");
    let mut broken = built.clone();
    broken[17] ^= 1;
    assert_eq!(parse_proxy(&broken), Err(ProxyError::BadHeader));
}

#[test]
fn version_2_local() {
    let built = make_proxy_v2(&ProxyV2::default(), 16).expect("header");
    assert_eq!(&built[12..], [0x20, 0, 0, 0]);
    assert_eq!(parse_proxy(&built).expect("header").addresses, None);
    assert_eq!(make_proxy_v2(&ProxyV2::default(), 15), None);
}

/// C starts reading TLVs at the signature for a family it does not know.
#[test]
fn version_2_unknown_family() {
    let mut header = [SIGNATURE.as_slice(), &[0x21, 0x31, 0, 0]].concat();
    assert_eq!(parse_proxy(&header), Err(ProxyError::BadHeader));
    header[15] = 0;
    header[14] = 0x0b;
    header.resize(16 + 0x0b00, 0);
    assert_eq!(parse_proxy(&header), Err(ProxyError::Oversized));
}
