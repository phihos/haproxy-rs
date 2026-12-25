use super::*;

#[test]
fn which_headers_are_trusted() {
    for good in [
        "for=1.2.3.4",
        "proto=https;for=\"[::1]:80\";host=\"a.b:8\";by=_x",
        "for=unknown;by=\"1.2.3.4:_p\"",
    ] {
        assert!(parse(good.as_bytes()).is_some(), "{good}");
    }
    for bad in [
        "",
        "for=",
        "For=1.2.3.4",
        "for=1.2.3.4;",
        "for=1.2.3.4;for=1.2.3.4",
        "for=1.2.3.4:80",
        "for=\"1.2.3.4",
        "for=[::1]",
        "host=a-b",
        "proto=\"http\"",
        "for=\"1.2.3.4:65536\"",
        "secret=1",
    ] {
        assert!(parse(bad.as_bytes()).is_none(), "{bad}");
    }
}

#[test]
fn what_the_parameters_hold() {
    let found = parse(b"host=\"[::1]:8\";for=\"_a.b:0080\";proto=https").unwrap();
    assert_eq!(found.host, Some(&b"[::1]:8"[..]));
    assert_eq!(found.for_node, Some(&b"_a.b:0080"[..]));
    assert_eq!((found.by, found.proto), (None, Some("https")));
    let (name, port, rest) = node(b"127.0.0.1;", true).unwrap();
    assert_eq!((name, port), (Name::Ip4(Ipv4Addr::LOCALHOST), None));
    assert_eq!(rest, b";");
}
