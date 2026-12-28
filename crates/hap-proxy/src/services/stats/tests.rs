use hap_http::message::{Block, Message, RequestLine};
use hap_http::method::Method;

use super::*;

fn request(method: Method, target: &str, headers: &[(&str, &str)]) -> Message {
    let mut message = Message::new(16384);
    message
        .push(Block::Request(RequestLine {
            flags: LineFlags(LineFlags::VER_11),
            method,
            name: Vec::new().into(),
            uri: target.as_bytes().into(),
            version: b"HTTP/1.1".into(),
        }))
        .expect("room");
    for (name, value) in headers {
        message
            .add_header(name.as_bytes(), value.as_bytes(), false)
            .expect("room");
    }
    message
}

#[test]
fn the_page_is_asked_for_by_its_prefix() {
    let mut page = StatsPage::default();
    page.uri = b"/stats".to_vec();
    let wanted = |method, target| wants(&page, &request(method, target, &[]));
    assert!(wanted(Method::Get, "/stats"));
    assert!(wanted(Method::Head, "/statsfoo;csv"));
    assert!(wanted(Method::Post, "http://host/stats;up"));
    assert!(!wanted(Method::Put, "/stats"));
    assert!(!wanted(Method::Get, "/Stats"));
    assert!(!wanted(Method::Get, "/%73tats"));
    assert!(!wanted(Method::Get, "host:80"));
}

#[test]
fn a_form_of_another_site_is_refused() {
    let from = |headers: &[(&str, &str)]| same_origin(&request(Method::Post, "/", headers));
    assert!(from(&[]));
    assert!(from(&[("host", "a:80"), ("origin", "http://A:80")]));
    assert!(from(&[("host", "a"), ("referer", "http://u@a/x?y")]));
    assert!(from(&[("host", "a"), ("origin", "a")]));
    assert!(!from(&[("host", "a"), ("origin", "http://b")]));
    assert!(!from(&[("host", "a"), ("origin", "null")]));
    assert!(!from(&[("host", "a"), ("origin", "/a")]));
    assert!(!from(&[
        ("host", "a"),
        ("origin", "http://b"),
        ("referer", "http://a")
    ]));
}
