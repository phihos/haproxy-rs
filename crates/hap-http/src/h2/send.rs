//! A message's head or trailers become HEADERS frames. The caller then drops
//! those blocks, and decides about END_STREAM, which the blocks do not tell.
//! C: mux_h2.c: h2s_snd_fhdrs, h2s_snd_bhdrs, h2s_make_trailers,
//! h2_fragment_headers

use std::borrow::Cow;

use smallvec::SmallVec;

use super::{FRAME_HEADER_SIZE, FrameHeader, flag, frame_type};
use crate::chars::trim_lws;
use crate::hpack::encode::Block as HeaderBlock;
use crate::message::{Block, LineFlags, Message, RequestLine, StatusLine};
use crate::method::Method;

/// Why nothing was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsendable {
    /// The frames do not fit in the room given.
    NoRoom,
    /// The message cannot be sent over HTTP/2: the stream is reset with
    /// INTERNAL_ERROR.
    Invalid,
    /// An upgrade needs the peer's settings, which are not there yet.
    AwaitSettings,
}

/// What of the stream matters for a response.
#[derive(Debug, Clone, Copy, Default)]
pub struct ResponseState {
    /// The request was an extended CONNECT.
    pub extended_connect: bool,
    pub tunnel: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseStatus {
    pub status: u16,
    /// A body or an end of the stream is still to come.
    pub more_data: bool,
    pub bodyless: bool,
    /// The tunnel asked for is not established.
    pub tunnel_aborted: bool,
}

/// The status to send for a response line.
pub fn response_status(
    line: &StatusLine,
    state: ResponseState,
) -> Result<ResponseStatus, Unsendable> {
    let mut status = line.status;
    let more_data = line.flags.has(LineFlags::XFER_LEN) && (status == 101 || status >= 200);
    let bodyless = line.flags.has(LineFlags::BODYLESS_RESP) || status == 204 || status == 304;
    let mut tunnel_aborted = false;
    if !(100..=999).contains(&status) {
        return Err(Unsendable::Invalid);
    } else if status == 101 {
        if !state.extended_connect {
            return Err(Unsendable::Invalid);
        }
        status = 200;
    } else if state.extended_connect && (200..300).contains(&status) {
        return Err(Unsendable::Invalid);
    } else if state.tunnel && status >= 300 {
        tunnel_aborted = true;
    }
    Ok(ResponseStatus {
        status,
        more_data,
        bodyless,
        tunnel_aborted,
    })
}

/// Splits a HEADERS frame whose payload is over `max_frame_size` into it and
/// CONTINUATION frames. `false` if they exceed `capacity`.
pub fn fragment_headers(frame: &mut Vec<u8>, capacity: usize, max_frame_size: usize) -> bool {
    if frame.len() <= max_frame_size + FRAME_HEADER_SIZE || max_frame_size == 0 {
        return true;
    }
    let Some(first) = FrameHeader::parse(frame) else {
        return true;
    };
    let payload = frame.split_off(FRAME_HEADER_SIZE);
    let count = payload.len().div_ceil(max_frame_size);
    if FRAME_HEADER_SIZE + payload.len() + (count - 1) * FRAME_HEADER_SIZE > capacity {
        frame.extend_from_slice(&payload);
        return false;
    }
    frame.clear();
    for (i, part) in payload.chunks(max_frame_size).enumerate() {
        let mut header = FrameHeader {
            len: part.len() as u32,
            ..first
        };
        if i == 0 {
            header.flags &= !flag::END_HEADERS;
        } else {
            header.ft = frame_type::CONTINUATION;
            header.flags = if i + 1 == count { flag::END_HEADERS } else { 0 };
        }
        frame.extend_from_slice(&header.to_bytes());
        frame.extend_from_slice(part);
    }
    true
}

/// The room and limits for the frames of one header block.
#[derive(Debug, Clone, Copy)]
pub struct Room {
    pub stream: u32,
    pub end_stream: bool,
    /// The peer changed the header table size: say that ours is 0, which is
    /// done once.
    pub table_size_update: bool,
    /// Bytes the output can take in one piece.
    pub capacity: usize,
    pub max_frame_size: usize,
}

fn frame(sid: u32, ft: u8, flags: u8, block: Vec<u8>) -> Vec<u8> {
    let header = FrameHeader {
        len: (block.len() - FRAME_HEADER_SIZE) as u32,
        ft,
        flags,
        sid,
    };
    let mut out = block;
    out[..FRAME_HEADER_SIZE].copy_from_slice(&header.to_bytes());
    out
}

fn start_block(room: Room) -> Result<HeaderBlock, Unsendable> {
    start_block_in(Vec::new(), room)
}

/// [`start_block`] in `bytes`, which is empty.
fn start_block_in(mut bytes: Vec<u8>, room: Room) -> Result<HeaderBlock, Unsendable> {
    if room.capacity < FRAME_HEADER_SIZE {
        return Err(Unsendable::NoRoom);
    }
    // Room for a usual head at once, instead of growing with each string.
    bytes.reserve(256.min(room.capacity));
    bytes.resize(FRAME_HEADER_SIZE, 0);
    let mut block = HeaderBlock::new(bytes, room.capacity);
    if room.table_size_update && !block.byte(0x20) {
        return Err(Unsendable::NoRoom);
    }
    Ok(block)
}

fn finish(block: HeaderBlock, room: Room) -> Result<Vec<u8>, Unsendable> {
    let end = if room.end_stream { flag::END_STREAM } else { 0 };
    let mut out = frame(
        room.stream,
        frame_type::HEADERS,
        flag::END_HEADERS | end,
        block.into_bytes(),
    );
    if fragment_headers(&mut out, room.capacity, room.max_frame_size) {
        Ok(out)
    } else {
        Err(Unsendable::NoRoom)
    }
}

/// Encodes a field with its value trimmed. C: h2_encode_header
fn field(block: &mut HeaderBlock, name: &[u8], value: &[u8]) -> Result<(), Unsendable> {
    ok(block.header(name, trim_lws(value)))
}

fn ok(fitted: bool) -> Result<(), Unsendable> {
    if fitted {
        Ok(())
    } else {
        Err(Unsendable::NoRoom)
    }
}

/// Connection specific fields, which HTTP/2 does not have.
fn is_h1_only(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection" | b"proxy-connection" | b"keep-alive" | b"upgrade" | b"transfer-encoding"
    )
}

/// Whether the message ends with its head, so that the HEADERS frame ends the
/// stream (unless it opens a tunnel). A body, even an empty chunked one, ends
/// in blocks after the head.
pub fn head_ends_message(msg: &Message) -> bool {
    msg.eom() && matches!(msg.blocks().next_back(), Some(Block::EndOfHeaders))
}

/// The headers after the start line, at most `2 * max_headers - 1`.
fn headers(
    msg: &Message,
    max_headers: usize,
) -> impl Iterator<Item = Result<(&[u8], &[u8]), Unsendable>> {
    msg.blocks()
        .skip(1)
        .take_while(|b| !matches!(b, Block::EndOfHeaders))
        .enumerate()
        .map(move |(i, b)| match b {
            Block::Header(f) if i + 1 < 2 * max_headers => Ok((&f.name[..], &f.value[..])),
            _ => Err(Unsendable::Invalid),
        })
}

/// The HEADERS frames of the response head at the start of `msg`, with the
/// status from [`response_status`].
pub fn response_frames(
    msg: &Message,
    status: u16,
    max_headers: usize,
    room: Room,
) -> Result<Vec<u8>, Unsendable> {
    // All of them are looked at before any is encoded.
    let fields: SmallVec<[_; 16]> = headers(msg, max_headers).collect::<Result<_, _>>()?;
    let mut block = start_block(room)?;
    ok(block.status(status))?;
    for (name, value) in fields {
        if !is_h1_only(name) && !name.starts_with(b":") {
            field(&mut block, name, value)?;
        }
    }
    finish(block, room)
}

/// The header that tells the server's name, when the backend has one
/// configured. A field of that name in the message is left out.
#[derive(Debug, Clone, Copy)]
pub struct ServerName<'a> {
    pub header: &'a [u8],
    /// Unset when the target is not a server.
    pub server: Option<&'a [u8]>,
}

/// A request head ready to be encoded.
#[derive(Debug, Clone)]
pub struct RequestHead<'a> {
    line: &'a RequestLine,
    fields: SmallVec<[(&'a [u8], &'a [u8]); 16]>,
    host: Option<&'a [u8]>,
    /// An HTTP/1 upgrade turned into an extended CONNECT.
    pub extended_connect: bool,
    /// The first protocol of `upgrade`, at most 15 bytes.
    pub upgrade_protocol: &'a [u8],
}

impl RequestHead<'_> {
    pub fn tunnel(&self) -> bool {
        self.extended_connect || self.line.method == Method::Connect
    }

    pub fn more_data(&self) -> bool {
        self.line.flags.has(LineFlags::XFER_LEN)
    }

    pub fn bodyless_response(&self) -> bool {
        self.line.flags.has(LineFlags::BODYLESS_RESP) || self.line.method == Method::Head
    }
}

/// Looks through the request head at the start of `msg`. `peer_settings` is
/// whether the peer's first SETTINGS came, `peer_connect` whether it allowed
/// extended CONNECT.
pub fn request_head<'a>(
    msg: &'a Message,
    server_name: Option<ServerName<'a>>,
    peer_settings: bool,
    peer_connect: bool,
    max_headers: usize,
) -> Result<RequestHead<'a>, Unsendable> {
    let Some(Block::Request(line)) = msg.blocks().next() else {
        return Err(Unsendable::Invalid);
    };
    if line.uri.is_empty() {
        return Err(Unsendable::Invalid);
    }
    let upgrade = line.flags.has(LineFlags::CONN_UPG);
    let mut head = RequestHead {
        line,
        fields: SmallVec::new(),
        host: None,
        extended_connect: false,
        upgrade_protocol: b"",
    };
    for field in headers(msg, max_headers) {
        let (name, value) = field?;
        if server_name.is_some_and(|s| s.header == name) {
            continue;
        }
        if upgrade && name.eq_ignore_ascii_case(b"connection") {
            if !peer_settings {
                return Err(Unsendable::AwaitSettings);
            }
            // RFC 8441 only maps a GET without payload
            if !line.flags.has(LineFlags::BODYLESS)
                || line.method != Method::Get
                || head.extended_connect
            {
                return Err(Unsendable::Invalid);
            }
            if value
                .split(|&c| c == b',')
                .any(|token| token.eq_ignore_ascii_case(b"upgrade"))
            {
                if !peer_connect {
                    return Err(Unsendable::Invalid);
                }
                head.extended_connect = true;
            }
        }
        if upgrade && name == b"upgrade" {
            let first = value.split(|&c| c == b',').next().unwrap_or_default();
            head.upgrade_protocol = &first[..first.len().min(15)];
        }
        if name == b"host" {
            head.host = Some(value);
        }
        head.fields.push((name, value));
    }
    if let Some(ServerName {
        header,
        server: Some(server),
    }) = server_name
    {
        if head.fields.len() + 1 >= 2 * max_headers {
            return Err(Unsendable::Invalid);
        }
        head.fields.push((header, server));
    }
    Ok(head)
}

/// What an absolute target is made of. C: the loop of h2s_snd_bhdrs
struct Parts<'a> {
    scheme: &'a [u8],
    authority: &'a [u8],
    path: Cow<'a, [u8]>,
}

fn split_target(target: &[u8]) -> Parts<'_> {
    let mut parts = Parts {
        scheme: b"",
        authority: b"",
        path: Cow::Borrowed(target),
    };
    if matches!(target.first(), Some(b'/' | b'*')) {
        return parts;
    }
    let colon = target
        .iter()
        .skip(1)
        .position(|&c| c == b':')
        .map_or(target.len(), |i| i + 1);
    if colon + 2 >= target.len() || target.get(colon + 1..colon + 3) != Some(b"//") {
        return parts;
    }
    parts.scheme = &target[..colon];
    let rest = &target[colon + 3..];
    let end = rest
        .iter()
        .position(|&c| matches!(c, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let authority = &rest[..end];
    // without the user information
    parts.authority = match authority.iter().rposition(|&c| c == b'@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    let path = &rest[end..];
    parts.path = match path.first() {
        None | Some(b'/') => Cow::Borrowed(path),
        Some(_) => Cow::Owned([b"/", path].concat()),
    };
    parts
}

/// The HEADERS frames of a request.
pub fn request_frames(head: &RequestHead<'_>, room: Room) -> Result<Vec<u8>, Unsendable> {
    request_frames_in(Vec::new(), head, room)
}

/// [`request_frames`] in `buffer`, which is empty and is lost if they cannot
/// be made.
pub fn request_frames_in(
    buffer: Vec<u8>,
    head: &RequestHead<'_>,
    room: Room,
) -> Result<Vec<u8>, Unsendable> {
    let line = head.line;
    let (method, method_name): (Method, &[u8]) = if head.extended_connect {
        (Method::Connect, b"CONNECT")
    } else {
        (line.method, &line.name)
    };
    let mut block = start_block_in(buffer, room)?;
    ok(block.method(method, method_name))?;
    let parts = split_target(&line.uri);
    let authority: &[u8];
    if method == Method::Connect && !head.extended_connect {
        authority = &line.uri;
        field(&mut block, b":authority", authority)?;
    } else {
        authority = match head.host {
            Some(host) if head.extended_connect => host,
            _ => parts.authority,
        };
        let scheme: &[u8] = if !parts.scheme.is_empty() {
            parts.scheme
        } else if line.flags.0 & (LineFlags::HAS_SCHM | LineFlags::SCHM_HTTP)
            == LineFlags::HAS_SCHM | LineFlags::SCHM_HTTP
        {
            b"http"
        } else {
            b"https"
        };
        ok(block.scheme(scheme))?;
        if !authority.is_empty() {
            field(&mut block, b":authority", authority)?;
        }
        let path: &[u8] = if !parts.path.is_empty() {
            &parts.path
        } else if line.method == Method::Options {
            b"*"
        } else {
            b"/"
        };
        ok(block.path(path))?;
        if head.extended_connect {
            field(&mut block, b":protocol", head.upgrade_protocol)?;
        }
    }
    for &(name, value) in &head.fields {
        if is_h1_only(name) || (!authority.is_empty() && name == b"host") {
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
        if !name.starts_with(b":") {
            field(&mut block, name, value)?;
        }
    }
    finish(block, room)
}

/// The frame that ends a stream with the trailers at the start of `msg`: HEADERS,
/// or an empty DATA frame if no field is left or `drop_all` is set
/// (`option http-drop-*-trailers`). `room.end_stream` does not matter.
pub fn trailer_frames(
    msg: &Message,
    drop_all: bool,
    max_headers: usize,
    room: Room,
) -> Result<Vec<u8>, Unsendable> {
    let mut fields = Vec::new();
    for block in msg.blocks() {
        match block {
            Block::EndOfTrailers => break,
            Block::Trailer(_) if drop_all => {}
            Block::Trailer(f) if fields.len() + 1 < 2 * max_headers => fields.push(f),
            _ => return Err(Unsendable::Invalid),
        }
    }
    let room = Room {
        end_stream: true,
        ..room
    };
    let update = room.table_size_update;
    let mut block = start_block(Room {
        table_size_update: false,
        ..room
    })?;
    for f in fields {
        let name = &f.name[..];
        if !is_h1_only(name)
            && !matches!(name, b"host" | b"content-length" | b"te")
            && !name.starts_with(b":")
        {
            field(&mut block, name, &f.value)?;
        }
    }
    let mut bytes = block.into_bytes();
    if bytes.len() == FRAME_HEADER_SIZE {
        return Ok(frame(
            room.stream,
            frame_type::DATA,
            flag::END_STREAM,
            bytes,
        ));
    }
    if update {
        if bytes.len() >= room.capacity {
            return Err(Unsendable::NoRoom);
        }
        bytes.insert(FRAME_HEADER_SIZE, 0x20);
    }
    finish(HeaderBlock::new(bytes, room.capacity), room)
}
