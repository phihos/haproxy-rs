//! The HTTP/1 form of a message.
//! C: h1_htx.c: h1_format_htx_reqline, h1_format_htx_stline, h1_format_htx_hdr,
//! h1_format_htx_data, h1_format_htx_msg
//!
//! Which `Connection` and `Transfer-Encoding` headers go out, and which headers
//! are held back, is decided by the runtime with [`super::parse_connection`],
//! [`super::parse_upgrade`] and [`crate::header::parse_content_length`].

use crate::message::{Block, LineFlags, Message, RequestLine, StatusLine};
use crate::status;
use std::collections::BTreeMap;
use std::io::Write;

/// The zero chunk, without the trailer section and its final CRLF.
pub const LAST_CHUNK: &[u8] = b"0\r\n";

/// Spellings to send header names with (`h1-case-adjust`). Keys are lower case.
#[derive(Debug, Clone, Default)]
pub struct CaseMap(BTreeMap<Vec<u8>, Vec<u8>>);

impl CaseMap {
    /// Returns false if `name` is already mapped. `name` must be lower case.
    pub fn insert(&mut self, name: &[u8], spelling: &[u8]) -> bool {
        if self.0.contains_key(name) {
            return false;
        }
        self.0.insert(name.to_vec(), spelling.to_vec());
        true
    }

    fn adjust<'a>(&'a self, name: &'a [u8]) -> &'a [u8] {
        self.0.get(name).map_or(name, Vec::as_slice)
    }
}

fn append(out: &mut Vec<u8>, parts: &[&[u8]]) {
    for part in parts {
        out.extend_from_slice(part);
    }
}

pub fn request_line(line: &RequestLine, out: &mut Vec<u8>) {
    let version: &[u8] = if line.flags.has(LineFlags::VER_11) {
        b"HTTP/1.1"
    } else {
        &line.version
    };
    append(
        out,
        &[&line.name, b" ", line.h1_target(), b" ", version, b"\r\n"],
    );
}

pub fn status_line(line: &StatusLine, out: &mut Vec<u8>) {
    let version: &[u8] = if line.flags.has(LineFlags::VER_11) {
        b"HTTP/1.1"
    } else {
        &line.version
    };
    let reason = if line.reason.is_empty() {
        status::reason(line.status).as_bytes()
    } else {
        &line.reason
    };
    append(out, &[version, b" ", &line.code, b" ", reason, b"\r\n"]);
}

pub fn header(name: &[u8], value: &[u8], map: Option<&CaseMap>, out: &mut Vec<u8>) {
    let name = map.map_or(name, |m| m.adjust(name));
    append(out, &[name, b": ", value, b"\r\n"]);
}

/// The size line that opens a chunk of `len` bytes. It is followed by the data
/// and a CRLF.
pub fn chunk_size(len: u64, out: &mut Vec<u8>) {
    // writing to a Vec cannot fail
    let _ = write!(out, "{len:X}\r\n");
}

/// A chunk size in the eight digits which are reserved ahead of data of a length not yet known
/// (`h1_prepend_chunk_size` into the room of `h1_nego_ff`).
pub fn padded_chunk_size(len: u64, out: &mut Vec<u8>) {
    // writing to a Vec cannot fail
    let _ = write!(out, "{len:08X}\r\n");
}

/// A block of data, as one chunk if `chunked`.
pub fn data(data: &[u8], chunked: bool, out: &mut Vec<u8>) {
    if chunked {
        chunk_size(data.len() as u64, out);
        append(out, &[data, b"\r\n"]);
    } else {
        out.extend_from_slice(data);
    }
}

/// A whole message, as error replies are sent: framing follows the start line
/// flags, trailers are dropped unless chunked.
pub fn message(msg: &Message, map: Option<&CaseMap>, out: &mut Vec<u8>) {
    let mut flags = LineFlags::default();
    let mut last_chunk_sent = false;
    for block in msg.blocks() {
        match block {
            Block::Request(line) => {
                flags = line.flags;
                request_line(line, out);
            }
            Block::Response(line) => {
                flags = line.flags;
                status_line(line, out);
            }
            Block::Header(f) => header(&f.name, &f.value, map, out),
            Block::EndOfHeaders => out.extend_from_slice(b"\r\n"),
            Block::Data(d) => data(d, flags.has(LineFlags::CHNK), out),
            Block::Trailer(f) => {
                if flags.has(LineFlags::CHNK) {
                    if !last_chunk_sent {
                        out.extend_from_slice(LAST_CHUNK);
                        last_chunk_sent = true;
                    }
                    header(&f.name, &f.value, map, out);
                }
            }
            Block::EndOfTrailers => break,
            Block::Tunnel(_) => {}
        }
    }
    if flags.has(LineFlags::CHNK) && !last_chunk_sent {
        out.extend_from_slice(b"0\r\n\r\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::method::Method;

    #[test]
    fn lines_and_headers() {
        let mut out = Vec::new();
        let mut flags = LineFlags(LineFlags::NORMALIZED_URI);
        request_line(
            &RequestLine {
                flags,
                method: Method::Options,
                name: b"OPTIONS".into(),
                uri: b"http://a".into(),
                version: b"HTTP/1.0".into(),
            },
            &mut out,
        );
        flags = LineFlags(LineFlags::VER_11);
        status_line(
            &StatusLine {
                flags,
                status: 503,
                version: b"HTTP/2.0".into(),
                code: b"503".into(),
                reason: Vec::new().into(),
            },
            &mut out,
        );
        let mut map = CaseMap::default();
        assert!(map.insert(b"x-a", b"X-A"));
        assert!(!map.insert(b"x-a", b"x-A"));
        header(b"x-a", b"v", Some(&map), &mut out);
        header(b"x-b", b"", Some(&map), &mut out);
        data(&[b'x'; 26], true, &mut out);
        assert_eq!(
            out,
            b"OPTIONS * HTTP/1.0\r\nHTTP/1.1 503 Service Unavailable\r\nX-A: v\r\nx-b: \r\n\
              1A\r\nxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n"
        );
    }

    #[test]
    fn a_chunk_size_not_told_takes_eight_digits() {
        let mut out = Vec::new();
        padded_chunk_size(0x1b48, &mut out);
        assert_eq!(out, b"00001B48\r\n");
    }
}
