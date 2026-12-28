//! The HTTP request of `http-check send` and `option httpchk`, as the server
//! receives it.
//! C: tcpcheck.c: tcpcheck_eval_send() (`TCPCHK_SEND_HTTP`),
//! mux_h1.c: h1_make_headers()

use hap_config::proxy::checks::{HttpSend, Text};
use hap_http::h1::serialize::{self, CaseMap};
use hap_http::message::{Block, Field, LineFlags, Message, RequestLine};
use hap_http::method::Method;

use super::context::CheckContext;
use crate::cli::errors::stream_flags as flag;

/// A request as it is written.
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub bytes: Vec<u8>,
    /// Its method is `HEAD`, so the response has no body.
    pub head: bool,
    /// `H1S_F_*` of the stream which sends it, for `show errors`.
    pub stream: u32,
    /// The connection is closed after its answer.
    pub close: bool,
    /// What it says, for a protocol which writes it otherwise.
    pub parts: Option<Box<Parts>>,
}

/// What `send` says, with its formats rendered.
#[derive(Debug, PartialEq, Eq)]
pub struct Parts {
    pub method: Vec<u8>,
    pub uri: Vec<u8>,
    pub version: Vec<u8>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Vec<u8>,
}

fn render(text: &Text, ctx: &mut CheckContext<'_>) -> Vec<u8> {
    match text {
        Text::Plain(text) => text.clone(),
        Text::Format(format) => {
            let size = ctx.bufsize();
            format.render(ctx, size)
        }
    }
}

/// `state`: what `send-state` adds.
pub fn parts(send: &HttpSend, state: Option<Vec<u8>>, ctx: &mut CheckContext<'_>) -> Parts {
    let uri = send.uri.as_ref().map(|uri| render(uri, ctx));
    let uri = uri
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| b"/".to_vec());
    let size = ctx.bufsize();
    let mut headers = Vec::new();
    for (name, format) in &send.headers {
        let value = format.render(ctx, size);
        if !value.is_empty() {
            headers.push((name.clone(), value));
        }
    }
    if let Some(state) = state {
        headers.push((b"x-haproxy-server-state".to_vec(), state));
    }
    let body = send.body.as_ref().map(|body| render(body, ctx));
    Parts {
        method: send.method.clone().unwrap_or_else(|| b"OPTIONS".to_vec()),
        uri,
        version: send.version.clone().unwrap_or_else(|| b"HTTP/1.0".to_vec()),
        headers,
        body: body.unwrap_or_default(),
    }
}

/// Whether the version is 1.1 or later.
fn is_11(version: &[u8]) -> bool {
    match version {
        [_, _, _, _, _, major] => *major == b'2',
        [_, _, _, _, _, major, _, minor] => *major > b'1' || *major == b'1' && *minor >= b'1',
        _ => false,
    }
}

/// An absolute URI with `authority` as its authority
/// (`http_update_authority`).
fn with_authority(uri: &[u8], authority: &[u8]) -> Option<Vec<u8>> {
    let scheme = uri.windows(3).position(|w| w == b"://")?;
    let valid = |c: &u8| c.is_ascii_alphanumeric() || b"+-.".contains(c);
    if scheme == 0 || !uri[..scheme].iter().all(valid) {
        return None;
    }
    let start = scheme + 3;
    let end = uri[start..]
        .iter()
        .position(|c| b"/?#".contains(c))
        .map_or(uri.len(), |at| start + at);
    Some([&uri[..start], authority, &uri[end..]].concat())
}

/// The value of a `connection` field without its `close` and `keep-alive`,
/// and whether it had them. C: `h1_parse_connection_header` with
/// `H1_MF_CLEAN_CONN_HDR`.
fn clean_connection(value: &[u8]) -> (Vec<u8>, bool, bool) {
    let mut kept = Vec::new();
    let (mut close, mut keep_alive) = (false, false);
    // Whether what is kept still is the value as far as it has been read.
    let mut same = true;
    let mut at = 0;
    while at < value.len() {
        if value[at] == b' ' || value[at] == b'\t' {
            at += 1;
            continue;
        }
        let end = value[at..]
            .iter()
            .position(|&c| c == b',')
            .map_or(value.len(), |n| at + n);
        let word = value[at..end].trim_ascii_end();
        let is = |token: &[u8]| word.eq_ignore_ascii_case(token);
        if is(b"close") || is(b"keep-alive") {
            close |= is(b"close");
            keep_alive |= is(b"keep-alive");
            same = false;
        } else if same {
            kept = value[..end].to_vec();
        } else {
            if !kept.is_empty() {
                kept.push(b',');
            }
            kept.extend_from_slice(word);
        }
        at = end + 1;
    }
    (kept, close, keep_alive)
}

/// The bytes on the wire, header names spelled as `case` says.
pub fn write(parts: &Parts, case: Option<&CaseMap>, closing: bool) -> Request {
    let version_11 = is_11(&parts.version);
    let mut uri = parts.uri.clone();
    let mut connection = None;
    let mut head = Vec::new();
    for (name, value) in &parts.headers {
        let lower = name.to_ascii_lowercase();
        match &lower[..] {
            // The length is the body's.
            b"content-length" | b"transfer-encoding" => continue,
            b"host" => {
                if let Some(changed) = with_authority(&uri, value) {
                    uri = changed;
                }
            }
            b"connection" => {
                // What the multiplexer says itself is taken out of the value.
                let (kept, close, keep_alive) = clean_connection(value);
                let (was_close, was_keep_alive) = connection.unwrap_or_default();
                connection = Some((was_close || close, was_keep_alive || keep_alive));
                if !kept.is_empty() {
                    serialize::header(&lower, &kept, case, &mut head);
                }
                continue;
            }
            _ => {}
        }
        serialize::header(&lower, value, case, &mut head);
    }
    let bodyless = matches!(&parts.method[..], b"OPTIONS" | b"GET" | b"HEAD" | b"DELETE");
    let mut add = |name: &[u8], value: &[u8]| serialize::header(name, value, case, &mut head);
    if !bodyless || !parts.body.is_empty() {
        add(b"content-length", parts.body.len().to_string().as_bytes());
    }
    // Without a header of the rules the connection is to be closed, which
    // HTTP/1.0 does unsaid. With `closing` options it is, unless a header
    // asks to keep it (C: `h1_process_output_conn_mode`).
    let (close, keep_alive) = connection.unwrap_or((true, false));
    let close = close || (closing && !keep_alive);
    let head_method = parts.method == b"HEAD";
    let mut stream = flag::EOM_SENT | flag::HAVE_O_CONN | flag::HAVE_CLEN;
    stream |= if !close {
        flag::WANT_KAL
    } else {
        flag::WANT_CLO
    };
    if head_method {
        stream |= flag::BODYLESS_RESP;
    }
    if version_11 && close {
        add(b"connection", b"close");
    } else if !version_11 && !close {
        add(b"connection", b"keep-alive");
    }
    let version: &[u8] = if version_11 { b"HTTP/1.1" } else { b"HTTP/1.0" };
    let mut bytes = [&parts.method[..], b" ", &uri, b" ", version, b"\r\n"].concat();
    bytes.extend(head);
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(&parts.body);
    Request {
        bytes,
        head: head_method,
        stream,
        close,
        parts: None,
    }
}

impl Parts {
    /// The request as a message, with the header fields HTTP/1 would have.
    /// `None` if it does not fit in `capacity`.
    pub fn message(&self, capacity: usize) -> Option<Message> {
        let written = write(self, None, false).bytes;
        let mut uri = self.uri.clone();
        for (name, value) in &self.headers {
            if name.eq_ignore_ascii_case(b"host")
                && let Some(changed) = with_authority(&uri, value)
            {
                uri = changed;
            }
        }
        let version = if is_11(&self.version) {
            LineFlags::VER_11
        } else {
            0
        };
        let bodyless = if self.body.is_empty() {
            LineFlags::BODYLESS
        } else {
            0
        };
        let mut message = Message::new(capacity);
        let line = RequestLine {
            flags: LineFlags(version | bodyless | LineFlags::XFER_LEN),
            method: Method::from_bytes(&self.method),
            name: self.method.clone().into(),
            uri: uri.into(),
            version: self.version.clone().into(),
        };
        message.push(Block::Request(line)).ok()?;
        // The fields between the request line and the empty line.
        let head = &written[..written.len() - self.body.len()];
        for line in head.split(|&c| c == b'\n').skip(1) {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if let Some(colon) = line.iter().position(|&c| c == b':') {
                let field = Field {
                    name: hap_http::message::Text::lowercased(&line[..colon]),
                    value: line[colon + 1..].trim_ascii().into(),
                };
                message.push(Block::Header(field)).ok()?;
            }
        }
        message.push(Block::EndOfHeaders).ok()?;
        if !self.body.is_empty() && message.push_data(&self.body, false) != self.body.len() {
            return None;
        }
        message.set_eom();
        Some(message)
    }

    /// The request as C has it before a multiplexer makes something of it,
    /// which FastCGI passes on: the fields as they were given, then
    /// `connection: close` unless one of them is a `connection`, whatever the
    /// version.
    pub fn message_as_given(&self, capacity: usize) -> Option<Message> {
        let mut message = self.message(capacity)?;
        let line = message.request_line()?.clone();
        let mut given = Message::new(capacity);
        given.push(Block::Request(line)).ok()?;
        let mut named = false;
        let mut field = |name: &[u8], value: &[u8]| {
            let name = name.to_ascii_lowercase();
            let value = value.to_vec();
            given
                .push(Block::Header(Field {
                    name: name.into(),
                    value: value.into(),
                }))
                .ok()
        };
        for (name, value) in &self.headers {
            if name.eq_ignore_ascii_case(b"content-length")
                || name.eq_ignore_ascii_case(b"transfer-encoding")
            {
                continue;
            }
            named |= name.eq_ignore_ascii_case(b"connection");
            field(name, value)?;
        }
        if !named {
            field(b"connection", b"close")?;
        }
        while let Some(block) = message.pop_front() {
            if let Block::Header(header) = &block
                && header.name == b"content-length"
            {
                field(&header.name, &header.value)?;
            }
        }
        given.push(Block::EndOfHeaders).ok()?;
        if !self.body.is_empty() && given.push_data(&self.body, false) != self.body.len() {
            return None;
        }
        given.set_eom();
        Some(given)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn written(method: &str, version: &str, headers: &[(&str, &str)], body: &str) -> String {
        let parts = Parts {
            method: method.into(),
            uri: b"/p".to_vec(),
            version: version.into(),
            headers: headers.iter().map(|&(n, v)| (n.into(), v.into())).collect(),
            body: body.into(),
        };
        let request = write(&parts, None, false);
        String::from_utf8(request.bytes).expect("text")
    }

    #[test]
    fn a_connection_field_loses_what_the_mux_says() {
        let cleaned = |value: &[u8]| clean_connection(value).0;
        assert_eq!(cleaned(b"foo"), b"foo");
        assert_eq!(cleaned(b"foo, bar"), b"foo, bar");
        assert_eq!(cleaned(b"foo, close"), b"foo");
        assert_eq!(cleaned(b"close, foo,bar"), b"foo,bar");
        assert_eq!(clean_connection(b"Keep-Alive"), (Vec::new(), false, true));
    }

    #[test]
    fn the_framing_headers_are_the_proxys() {
        assert_eq!(
            written("OPTIONS", "HTTP/1.0", &[], ""),
            "OPTIONS /p HTTP/1.0\r\n\r\n"
        );
        assert_eq!(
            written(
                "PUT",
                "HTTP/1.1",
                &[("Content-Length", "7"), ("X-A", "1")],
                "abc"
            ),
            "PUT /p HTTP/1.1\r\nx-a: 1\r\ncontent-length: 3\r\nconnection: close\r\n\r\nabc"
        );
        assert_eq!(
            written(
                "POST",
                "HTTP/1.0",
                &[("connection", "keep-alive"), ("a", "b")],
                ""
            ),
            "POST /p HTTP/1.0\r\na: b\r\ncontent-length: 0\r\nconnection: keep-alive\r\n\r\n"
        );
        assert_eq!(
            written(
                "GET",
                "HTTP/2.0",
                &[("connection", "Upgrade"), ("a", "b")],
                ""
            ),
            "GET /p HTTP/1.1\r\nconnection: Upgrade\r\na: b\r\n\r\n"
        );
    }

    #[test]
    fn a_host_header_rewrites_an_absolute_uri() {
        let changed = with_authority(b"http://x:1/p?q", b"h.example").expect("absolute");
        assert_eq!(changed, b"http://h.example/p?q");
        assert_eq!(with_authority(b"/a://b", b"h"), None);
    }
}
