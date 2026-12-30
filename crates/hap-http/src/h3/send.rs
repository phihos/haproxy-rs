//! A message's head or trailers become HEADERS frames, and body bytes get
//! their DATA frame headers. The caller then drops those blocks, and ends the
//! stream if they ended the message.
//! C: h3.c: h3_req_headers_send, h3_resp_headers_send, h3_resp_trailers_send,
//! h3_resp_data_send

use hap_core::varint;
use smallvec::SmallVec;

use super::connection::Stream;
use super::frame_type;
use super::qpack::Section;
use crate::chars::trim_lws;
use crate::message::{Block, LineFlags, Message, RequestLine};
use crate::method::Method;

/// Why nothing was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsendable {
    /// Not in this room. With an empty buffer of full size it never fits,
    /// which closes the connection with H3_INTERNAL_ERROR.
    NoRoom,
    /// The connection is closed with H3_INTERNAL_ERROR.
    Invalid,
}

/// The bytes kept free for the type and the length before a head.
const HEAD_RESERVE: usize = 5;
/// And before trailers.
const TRAILER_RESERVE: usize = 9;

/// Appends `value` in `length` bytes, 4 or 8, which hold it.
fn put_long(out: &mut Vec<u8>, value: u64, length: usize) {
    let tag: u64 = if length == 4 { 2 } else { 3 };
    let value = value | tag << (8 * length - 2);
    out.extend_from_slice(&value.to_be_bytes()[8 - length..]);
}

/// The frame header before `length` bytes of body. `long` takes the 8 byte
/// form of the length, which C writes when it does not copy the bytes.
pub fn data_header(out: &mut Vec<u8>, length: u64, long: bool) {
    varint::put(out, frame_type::DATA);
    if long {
        put_long(out, length, 8);
    } else {
        varint::put(out, length);
    }
}

fn frame(section: Section, length_size: Option<usize>) -> Vec<u8> {
    let mut block = section.into_bytes();
    let length = block.len();
    // The type and the length are written behind the block and turned to
    // its front.
    varint::put(&mut block, frame_type::HEADERS);
    match length_size {
        Some(size) => put_long(&mut block, length as u64, size),
        None => varint::put(&mut block, length as u64),
    }
    let head = block.len() - length;
    block.rotate_right(head);
    block
}

fn fit(fitted: bool) -> Result<(), Unsendable> {
    if fitted {
        Ok(())
    } else {
        Err(Unsendable::NoRoom)
    }
}

fn section(room: usize, reserve: usize) -> Result<Section, Unsendable> {
    let capacity = room.checked_sub(reserve).ok_or(Unsendable::NoRoom)?;
    let mut section = Section::new(capacity);
    fit(section.prefix())?;
    Ok(section)
}

type Fields<'a> = SmallVec<[(&'a [u8], &'a [u8]); 16]>;

/// The headers after the start line, at most `2 * max_headers - 1`.
fn headers(msg: &Message, max_headers: usize) -> Result<Fields<'_>, Unsendable> {
    let mut list = Fields::new();
    for block in msg.blocks().skip(1) {
        match block {
            Block::EndOfHeaders => break,
            Block::Header(f) if list.len() + 1 < 2 * max_headers => {
                list.push((&f.name[..], &f.value[..]));
            }
            _ => return Err(Unsendable::Invalid),
        }
    }
    Ok(list)
}

/// Encodes the fields of a head, but for those which HTTP/3 does not have.
fn fields(
    section: &mut Section,
    list: &[(&[u8], &[u8])],
    without_host: bool,
) -> Result<(), Unsendable> {
    for &(name, value) in list {
        if matches!(
            name,
            b"connection" | b"proxy-connection" | b"keep-alive" | b"upgrade" | b"transfer-encoding"
        ) || (without_host && name == b"host")
        {
            continue;
        }
        let mut value = value;
        if name == b"te" {
            // only "trailers" may be said
            let Some(at) = value.windows(8).position(|w| w == b"trailers") else {
                continue;
            };
            if value.get(at + 8).is_some_and(|&c| c != b',') {
                continue;
            }
            value = b"trailers";
        }
        fit(section.header(name, trim_lws(value)))?;
    }
    Ok(())
}

/// The HEADERS frame of the response head at the start of `msg`. `room` is
/// what the output can take in one piece; `pending` if it still holds an
/// earlier response, when the length takes 4 bytes.
pub fn response_head(
    msg: &Message,
    max_headers: usize,
    room: usize,
    pending: bool,
) -> Result<Vec<u8>, Unsendable> {
    let Some(Block::Response(line)) = msg.blocks().next() else {
        return Err(Unsendable::Invalid);
    };
    if !(100..=999).contains(&line.status) {
        return Err(Unsendable::Invalid);
    }
    let list = headers(msg, max_headers)?;
    let mut section = section(room, HEAD_RESERVE)?;
    fit(section.status(line.status))?;
    fields(&mut section, &list, false)?;
    Ok(frame(section, pending.then_some(4)))
}

/// What a request target is made of.
struct Target<'a> {
    scheme: Option<&'a [u8]>,
    authority: &'a [u8],
    path: &'a [u8],
}

/// C: the start of h3_req_headers_send
fn split_target(target: &[u8]) -> Target<'_> {
    let plain = Target {
        scheme: None,
        authority: b"",
        path: target,
    };
    if matches!(target.first(), Some(b'/' | b'*')) {
        return plain;
    }
    let colon = target
        .iter()
        .skip(1)
        .position(|&c| c == b':')
        .map_or(target.len(), |i| i + 1);
    if colon + 2 >= target.len() || target.get(colon + 1..colon + 3) != Some(b"//") {
        return plain;
    }
    let rest = &target[colon + 3..];
    let end = rest
        .iter()
        .position(|&c| matches!(c, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    Target {
        scheme: Some(&target[..colon]),
        // without the user information
        authority: match authority.iter().rposition(|&c| c == b'@') {
            Some(at) => &authority[at + 1..],
            None => authority,
        },
        path,
    }
}

/// `:scheme`, `:path` and `:authority` of the request `line`; the last one is
/// not sent if empty.
pub fn request_pseudo(line: &RequestLine) -> (&[u8], Vec<u8>, &[u8]) {
    let target = split_target(&line.uri);
    let path = match target.path.first() {
        None if line.method == Method::Options => b"*".to_vec(),
        None => b"/".to_vec(),
        Some(b'/' | b'*') => target.path.to_vec(),
        Some(_) => [b"/", target.path].concat(),
    };
    let scheme = match target.scheme {
        Some(scheme) if !scheme.is_empty() => scheme,
        _ if line.flags.0 & (LineFlags::HAS_SCHM | LineFlags::SCHM_HTTP)
            == LineFlags::HAS_SCHM | LineFlags::SCHM_HTTP =>
        {
            b"http"
        }
        _ => b"https",
    };
    (scheme, path, target.authority)
}

/// The HEADERS frame of the request head at the start of `msg`, sent on
/// `stream`.
pub fn request_head(
    msg: &Message,
    max_headers: usize,
    room: usize,
    stream: &mut Stream,
) -> Result<Vec<u8>, Unsendable> {
    let Some(Block::Request(line)) = msg.blocks().next() else {
        return Err(Unsendable::Invalid);
    };
    let list = headers(msg, max_headers)?;
    let mut section = section(room, HEAD_RESERVE)?;
    fit(section.method(line.method, &line.name))?;
    if line.method == Method::Head {
        stream.expect_no_content();
    }

    let (scheme, path, authority) = request_pseudo(line);
    fit(section.scheme(scheme))?;
    fit(section.path(&path))?;
    if !authority.is_empty() {
        fit(section.authority(authority))?;
    }
    fields(&mut section, &list, !authority.is_empty())?;
    Ok(frame(section, None))
}

/// The HEADERS frame of the trailers at the start of `msg`, or nothing if no
/// field is left or `drop_all` is set (`option http-drop-*-trailers`): the
/// stream just ends then.
pub fn trailers(
    msg: &Message,
    drop_all: bool,
    max_headers: usize,
    room: usize,
) -> Result<Option<Vec<u8>>, Unsendable> {
    let mut list = Vec::new();
    if !drop_all {
        for block in msg.blocks() {
            match block {
                Block::EndOfTrailers => break,
                Block::Trailer(f) if list.len() + 1 < max_headers => list.push(f),
                _ => return Err(Unsendable::Invalid),
            }
        }
    }
    if list.is_empty() {
        return Ok(None);
    }
    if room <= TRAILER_RESERVE {
        return Err(Unsendable::NoRoom);
    }
    let mut section = section(room, TRAILER_RESERVE)?;
    let prefix = section.bytes().len();
    for f in list {
        let name = &f.name[..];
        if !matches!(
            name,
            b"host"
                | b"content-length"
                | b"connection"
                | b"proxy-connection"
                | b"keep-alive"
                | b"upgrade"
                | b"te"
                | b"transfer-encoding"
        ) {
            fit(section.header(name, trim_lws(&f.value)))?;
        }
    }
    Ok((section.bytes().len() > prefix).then(|| frame(section, Some(8))))
}
