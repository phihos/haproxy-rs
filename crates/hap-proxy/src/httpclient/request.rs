//! The head of a request, made from its method, URL and headers, and what the
//! URL says of where it goes.
//! C: http_client.c: httpclient_req_gen, httpclient_spliturl

use hap_core::number::atol;
use hap_http::message::Text;
use hap_http::message::{Block, Field, LineFlags, Message, RequestLine};
use hap_http::method::Method;
use hap_http::uri::{self, Form};

use super::{Body, Request};

/// What `User-Agent` says unless the caller does.
const USER_AGENT: &[u8] = b"HAProxy";

/// The methods a request may have, which are known by their exact spelling.
const METHODS: [(&[u8], Method); 8] = [
    (b"OPTIONS", Method::Options),
    (b"GET", Method::Get),
    (b"HEAD", Method::Head),
    (b"POST", Method::Post),
    (b"PUT", Method::Put),
    (b"DELETE", Method::Delete),
    (b"TRACE", Method::Trace),
    (b"CONNECT", Method::Connect),
];

/// The head of the request, of at most `capacity` bytes. `None` if the method
/// is not known or it does not fit.
pub(super) fn head(request: &Request, capacity: usize) -> Option<Message> {
    let (name, method) = METHODS.into_iter().find(|(n, _)| *n == request.method)?;
    let mut flags = LineFlags::VER_11 | LineFlags::HAS_SCHM | LineFlags::HAS_AUTHORITY;
    if !request.absolute {
        flags |= LineFlags::NORMALIZED_URI;
    }
    if matches!(request.body, Body::None) {
        flags |= LineFlags::BODYLESS;
    }
    let url = &request.url[..];
    let given = |wanted: &[u8]| {
        let mut names = request.headers.iter().map(|(name, _)| name);
        names.any(|name| name.eq_ignore_ascii_case(wanted))
    };
    let host = match given(b"host") {
        true => None,
        false => Some(host_of(url, method, &mut flags)?),
    };
    let mut fields: Vec<(&[u8], &[u8])> = request
        .headers
        .iter()
        .map(|(name, value)| (&name[..], &value[..]))
        .collect();
    if let Some(host) = &host {
        fields.push((b"host", host));
    }
    if !given(b"accept") {
        fields.push((b"accept", b"*/*"));
    }
    if !given(b"user-agent") {
        fields.push((b"user-agent", USER_AGENT));
    }
    let length = match &request.body {
        Body::Whole(body) if !body.is_empty() => body.len().to_string(),
        _ => String::new(),
    };
    if !length.is_empty() {
        fields.push((b"content-length", length.as_bytes()));
    }

    let mut message = Message::new(capacity);
    let line = RequestLine {
        flags: LineFlags(flags),
        method,
        name: name.into(),
        uri: url.into(),
        version: b"HTTP/1.1".into(),
    };
    message.push(Block::Request(line)).ok()?;
    for (name, value) in fields {
        let field = Field {
            name: Text::lowercased(name),
            value: value.into(),
        };
        message.push(Block::Header(field)).ok()?;
    }
    message.push(Block::EndOfHeaders).ok()?;
    Some(message)
}

/// The `Host` of a URL, which also says what the request line is of
/// (`http_update_host`). `None` for one which should name a host and does not.
fn host_of(url: &[u8], method: Method, flags: &mut u32) -> Option<Vec<u8>> {
    if matches!(
        Form::of(url),
        Form::Empty | Form::Asterisk | Form::AbsolutePath
    ) {
        *flags &= !LineFlags::HAS_AUTHORITY;
        return Some(b"h".to_vec());
    }
    if method == Method::Connect {
        return Some(url.to_vec());
    }
    if url.len() > 4 && url[0] | 0x20 == b'h' {
        *flags |= if url[4] == b':' {
            LineFlags::SCHM_HTTP
        } else {
            LineFlags::SCHM_HTTPS
        };
    }
    let authority = uri::split(url).authority;
    (!authority.is_empty()).then(|| authority.to_vec())
}

/// Where a URL says a request goes.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Origin<'a> {
    pub tls: bool,
    pub host: &'a [u8],
    pub port: u16,
}

/// `None` for a URL without a scheme. Any scheme but `https` goes without TLS,
/// and any but `http` and `https` to port 0.
pub(super) fn origin(url: &[u8]) -> Option<Origin<'_>> {
    let target = uri::split(url);
    let scheme = target.scheme?;
    let (tls, mut port) = if scheme.eq_ignore_ascii_case(b"http://") {
        (false, 80)
    } else if scheme.eq_ignore_ascii_case(b"https://") {
        (true, 443)
    } else {
        (false, 0)
    };
    let (host, given) = uri::split_host_port(target.authority);
    // C: atoi, of which the socket takes 16 bits.
    if let Some(given) = given {
        port = atol(given) as u16;
    }
    Some(Origin { tls, host, port })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &[u8], url: &[u8], headers: &[(&[u8], &[u8])], body: Body) -> Request {
        Request {
            headers: headers
                .iter()
                .map(|(n, v)| (n.to_vec(), v.to_vec()))
                .collect(),
            body,
            ..Request::new(method, url)
        }
    }

    fn fields(message: &Message) -> Vec<String> {
        let header = |block: &Block| match block {
            Block::Header(f) => Some(format!(
                "{}: {}",
                String::from_utf8_lossy(&f.name),
                String::from_utf8_lossy(&f.value)
            )),
            _ => None,
        };
        message.blocks().filter_map(header).collect()
    }

    #[test]
    fn adds_what_the_caller_does_not_give() {
        let asked = request(b"GET", b"http://u@h:81/p", &[], Body::None);
        let message = head(&asked, 16000).unwrap();
        assert_eq!(
            fields(&message),
            ["host: h:81", "accept: */*", "user-agent: HAProxy"]
        );
        let line = message.request_line().unwrap();
        assert!(line.flags.has(LineFlags::BODYLESS));
        assert!(line.flags.has(LineFlags::SCHM_HTTP));
        assert_eq!(line.uri, b"http://u@h:81/p");
    }

    #[test]
    fn keeps_what_the_caller_gives_and_counts_a_body() {
        let headers: [(&[u8], &[u8]); 3] =
            [(b"User-Agent", b"x"), (b"HOST", b"other"), (b"A", b"")];
        let asked = request(
            b"POST",
            b"https://h/",
            &headers,
            Body::Whole(b"abc".to_vec()),
        );
        let message = head(&asked, 16000).unwrap();
        assert_eq!(
            fields(&message),
            [
                "user-agent: x",
                "host: other",
                "a: ",
                "accept: */*",
                "content-length: 3"
            ]
        );
        assert!(
            !message
                .request_line()
                .unwrap()
                .flags
                .has(LineFlags::BODYLESS)
        );
    }

    #[test]
    fn refuses_what_cannot_be_asked() {
        let refused = |method: &[u8], url: &[u8]| {
            head(&request(method, url, &[], Body::None), 16000).is_none()
        };
        assert!(refused(b"get", b"http://h/"));
        assert!(refused(b"FOO", b"http://h/"));
        assert!(refused(b"GET", b"http:///p"));
        assert!(!refused(b"GET", b"/p"));
        let big = [(&b"a"[..], &[b'x'; 200][..])];
        assert!(head(&request(b"GET", b"http://h/", &big, Body::None), 100).is_none());
    }

    #[test]
    fn says_where_a_url_goes() {
        let at = |url: &'static [u8]| origin(url).map(|o| (o.tls, o.host, o.port));
        assert_eq!(at(b"http://h/p"), Some((false, &b"h"[..], 80)));
        assert_eq!(at(b"HTTPS://u:p@h:8443"), Some((true, &b"h"[..], 8443)));
        assert_eq!(at(b"http://[::1]:5/"), Some((false, &b"[::1]"[..], 5)));
        assert_eq!(at(b"http://h:/"), Some((false, &b"h"[..], 0)));
        assert_eq!(at(b"http://h:65617/"), Some((false, &b"h"[..], 81)));
        assert_eq!(at(b"http://1234/"), Some((false, &b"1234"[..], 80)));
        assert_eq!(at(b"ftp://h/"), Some((false, &b"h"[..], 0)));
        assert_eq!(at(b"h:80"), None);
        assert_eq!(at(b"/p"), None);
    }
}
