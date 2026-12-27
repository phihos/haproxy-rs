//! HTTP/0.9 over QUIC, "hq-interop", which the interoperability tests speak.
//! C: hq_interop.c

use hap_http::h3::{Code, LocalAction, LocalClose};
use hap_http::message::{Block, LineFlags, Message, RequestLine};
use hap_http::method::Method;

/// What the bytes of a request stream amount to.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Request<'a> {
    /// `GET` of this path.
    Path(&'a [u8]),
    /// There is more to come.
    Truncated,
    /// A blank where the path begins.
    Malformed,
}

/// Whether `alpn` names this protocol, as `quic_alpn_to_app_ops()` sees it.
pub(super) fn is_alpn(alpn: &[u8]) -> bool {
    alpn.starts_with(b"hq-interop")
}

fn is_token(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

fn is_blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

/// Reads the request line: whatever method, a blank, the path and the blank
/// which ends it.
pub(super) fn request(data: &[u8]) -> Request<'_> {
    let method = data.iter().take_while(|&&c| is_token(c)).count();
    let Some(rest) = data.get(method..) else {
        return Request::Truncated;
    };
    let Some((b' ' | b'\t', path)) = rest.split_first() else {
        return Request::Truncated;
    };
    match path.first() {
        None => Request::Truncated,
        Some(&c) if is_blank(c) => Request::Malformed,
        Some(_) => match path.iter().position(|&c| is_blank(c)) {
            Some(end) => Request::Path(path.get(..end).unwrap_or_default()),
            None => Request::Truncated,
        },
    }
}

/// Puts the request for `path` into `out`. False if there is no room.
pub(super) fn head(path: &[u8], fin: bool, out: &mut Message) -> bool {
    let line = Block::Request(RequestLine {
        flags: LineFlags(LineFlags::BODYLESS),
        method: Method::Get,
        name: b"GET".to_vec(),
        uri: path.to_vec(),
        version: b"HTTP/1.0".to_vec(),
    });
    let written = out.push(line).is_ok() && out.push(Block::EndOfHeaders).is_ok();
    if fin {
        out.set_eom();
    }
    written
}

/// How a stream is given up (`hq_interop_lclose()`): with no code of its own.
pub(super) fn local_close(why: LocalClose) -> LocalAction {
    match why {
        LocalClose::Normal { .. } => LocalAction::Finish,
        LocalClose::Abort => LocalAction::Reset(Code(0)),
        LocalClose::KillConnection => LocalAction::ResetAndClose(Code(0)),
        LocalClose::Read => LocalAction::StopReading(Code(0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_lines() {
        for (data, expected) in [
            (&b"GET /a\r\n"[..], Request::Path(b"/a")),
            (b"PUT\t/a b", Request::Path(b"/a")),
            (b" x ", Request::Path(b"x")),
            (b"", Request::Truncated),
            (b"GET", Request::Truncated),
            (b"GET ", Request::Truncated),
            (b"GET /a", Request::Truncated),
            (b"GET/ /a\n", Request::Truncated),
            (b"GET  /a\n", Request::Malformed),
        ] {
            assert_eq!(request(data), expected, "{data:?}");
        }
    }
}
