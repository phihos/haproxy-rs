use super::*;
use crate::message::{Block, Field, LineFlags, Message, RequestLine};
use crate::method::Method;

#[test]
fn headers_and_records() {
    let mut out = Vec::new();
    put_begin_request(&mut out, 1, true);
    assert_eq!(out, [1, 1, 0, 1, 0, 8, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0]);
    let header = Header::decode(&out).unwrap();
    assert_eq!((header.kind, header.id, header.len), (1, 1, 8));
    assert_eq!(Header::decode(&out[..7]), None);
    assert_eq!(end_request_status(&[0, 0, 0, 0, 2, 0, 0]), None);
    assert_eq!(end_request_status(&[0, 0, 0, 0, 2, 0, 0, 0]), Some(2));
}

#[test]
fn pairs_go_and_come_back() {
    let long = vec![b'v'; 300];
    let mut out = Vec::new();
    put_param(&mut out, b"http_x-a.b", &long);
    assert_eq!(out.len(), param_size(10, 300));
    assert_eq!(out[..5], [10, 0x80, 0, 1, 44]);
    let (taken, name, value) = decode_param(&out).unwrap();
    assert_eq!(
        (taken, name, value),
        (out.len(), &b"HTTP_X_A_B"[..], &long[..])
    );
    assert_eq!(decode_param(&out[..out.len() - 1]), None);
    assert_eq!(decode_param(&[0x80, 0, 0]), None);
}

fn message(uri: &[u8], headers: &[(&str, &str)]) -> Message {
    let mut message = Message::new(16384);
    let line = RequestLine {
        flags: LineFlags::default(),
        method: Method::Get,
        name: b"GET".to_vec(),
        uri: uri.to_vec(),
        version: b"HTTP/1.1".to_vec(),
    };
    message.push(Block::Request(line)).unwrap();
    for (name, value) in headers {
        let field = Field {
            name: name.as_bytes().to_vec(),
            value: value.as_bytes().to_vec(),
        };
        message.push(Block::Header(field)).unwrap();
    }
    message.push(Block::EndOfHeaders).unwrap();
    message
}

fn pairs(mut content: &[u8]) -> Vec<String> {
    let mut all = Vec::new();
    while let Some((taken, name, value)) = decode_param(content) {
        let text = |b| String::from_utf8_lossy(b).into_owned();
        all.push(format!("{}={}", text(name), text(value)));
        content = &content[taken..];
    }
    assert!(content.is_empty());
    all
}

fn request<'a>() -> Request<'a> {
    Request {
        docroot: b"/srv",
        index: b"index.php",
        path_info: None,
        server_name: None,
        source: Some((b"10.0.0.1".to_vec(), 40000)),
        destination: Some((b"10.0.0.2".to_vec(), 80)),
        https: false,
        software: b"HAProxy x",
        bufsize: 16384,
    }
}

#[test]
fn a_request_as_parameters() {
    let message = message(b"/a%20b/?q=%00", &[("te", "trailers, x"), ("te", "gzip")]);
    let params = request_params(&message, &request()).unwrap();
    assert_eq!(
        pairs(&params),
        [
            "HTTP_TE=trailers",
            "GATEWAY_INTERFACE=CGI/1.1",
            "DOCUMENT_ROOT=/srv",
            "SCRIPT_NAME=/a b/index.php",
            "REQUEST_URI=/a%20b/?q=%00",
            "REQUEST_METHOD=GET",
            "QUERY_STRING=q=%00",
            "SERVER_NAME=10.0.0.2",
            "SERVER_PORT=80",
            "SERVER_PROTOCOL=HTTP/1.1",
            "REMOTE_ADDR=10.0.0.1",
            "REMOTE_PORT=40000",
            "SCRIPT_FILENAME=/srv/a b/index.php",
            "CONTENT_LENGTH=0",
            "SERVER_SOFTWARE=HAProxy x",
        ]
    );
}

#[test]
fn a_given_script_name_leaves_the_software_out() {
    let message = message(b"/x", &[(":fcgi-script_name", "/y")]);
    let params = pairs(&request_params(&message, &request()).unwrap());
    assert!(
        params.contains(&"SCRIPT_FILENAME=/srv/y".into()),
        "{params:?}"
    );
    assert!(!params.iter().any(|p| p.starts_with("SERVER_SOFTWARE")));
}

#[test]
fn what_cannot_be_sent() {
    let with = request();
    let refused = |uri: &[u8]| request_params(&message(uri, &[]), &with).unwrap_err();
    assert_eq!(refused(b"*"), Unsendable::NoPath);
    assert_eq!(refused(b"/%zz"), Unsendable::BadPath);
    let mut small = request();
    small.bufsize = 100;
    let long = request_params(&message(b"/", &[("x", "y")]), &small).unwrap_err();
    assert_eq!(long, Unsendable::TooLarge);
}

#[test]
fn path_info_splits_the_script() {
    let split = |path: &[u8]| {
        let at = path.windows(4).position(|w| w == b".php")? + 4;
        Some(Captures {
            script_name: Some(0..at),
            path_info: Some(at..path.len()),
        })
    };
    let mut with = request();
    with.path_info = Some(&split);
    let params = pairs(&request_params(&message(b"/a.php/b", &[]), &with).unwrap());
    for want in [
        "SCRIPT_NAME=/a.php",
        "PATH_INFO=/b",
        "PATH_TRANSLATED=/srv/b",
    ] {
        assert!(params.contains(&want.into()), "{want} {params:?}");
    }
}
