//! The version-independent message model: a start line, header fields, an end of
//! headers mark, data, trailer fields and an end of trailers mark. It plays the
//! role of HTX, and counts its size the same way because that decides when a
//! message is refused.
//! C: htx-t.h, htx.c, http_htx.c

use crate::chars::{is_lws, trim_lws_end};
use crate::header::value_end;
use crate::method::Method;
use crate::uri;
use std::collections::VecDeque;
use std::ops::Range;

/// Metadata every block costs on top of its payload.
pub const BLOCK_OVERHEAD: usize = 8;
/// Fixed part of a start line, on top of its three strings.
const START_LINE_SIZE: usize = 20;
/// `sizeof(struct htx)`: what a buffer loses to the message header.
pub const BUFFER_HEADER_SIZE: usize = 40;

const MAX_NAME_LEN: usize = 255;
const MAX_VALUE_LEN: usize = 1_048_575;

/// Start line flags, with the values of `HTX_SL_F_*`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LineFlags(pub u32);

impl LineFlags {
    pub const IS_RESP: u32 = 0x0001;
    /// The transfer size can be determined.
    pub const XFER_LEN: u32 = 0x0002;
    pub const XFER_ENC: u32 = 0x0004;
    pub const CLEN: u32 = 0x0008;
    pub const CHNK: u32 = 0x0010;
    pub const VER_11: u32 = 0x0020;
    pub const BODYLESS: u32 = 0x0040;
    pub const HAS_SCHM: u32 = 0x0080;
    pub const SCHM_HTTP: u32 = 0x0100;
    pub const SCHM_HTTPS: u32 = 0x0200;
    pub const HAS_AUTHORITY: u32 = 0x0400;
    pub const NORMALIZED_URI: u32 = 0x0800;
    pub const CONN_UPG: u32 = 0x1000;
    /// Set on a request whose response has no body.
    pub const BODYLESS_RESP: u32 = 0x2000;
    pub const NOT_HTTP: u32 = 0x4000;
    pub const UPG_HDR: u32 = 0x8000;

    /// Whether any bit of `mask` is set.
    pub fn has(self, mask: u32) -> bool {
        self.0 & mask != 0
    }

    pub fn set(&mut self, mask: u32) {
        self.0 |= mask;
    }

    pub fn clear(&mut self, mask: u32) {
        self.0 &= !mask;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestLine {
    pub flags: LineFlags,
    pub method: Method,
    pub name: Vec<u8>,
    pub uri: Vec<u8>,
    pub version: Vec<u8>,
}

impl RequestLine {
    /// The target to send to an HTTP/1 server: only the path of a normalized URI.
    /// C: h1_get_uri
    pub fn h1_target(&self) -> &[u8] {
        if !self.flags.has(LineFlags::NORMALIZED_URI) {
            return &self.uri;
        }
        uri::path(&self.uri).unwrap_or(if self.method == Method::Options {
            b"*"
        } else {
            b"/"
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusLine {
    pub flags: LineFlags,
    pub status: u16,
    pub version: Vec<u8>,
    pub code: Vec<u8>,
    pub reason: Vec<u8>,
}

/// A header or trailer field. Names are lower case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    Request(RequestLine),
    Response(StatusLine),
    Header(Field),
    EndOfHeaders,
    Data(Vec<u8>),
    Trailer(Field),
    EndOfTrailers,
    /// Bytes of a tunnel, after the message.
    Tunnel(Vec<u8>),
}

impl Block {
    fn payload_len(&self) -> usize {
        match self {
            Block::Request(l) => START_LINE_SIZE + l.name.len() + l.uri.len() + l.version.len(),
            Block::Response(l) => START_LINE_SIZE + l.version.len() + l.code.len() + l.reason.len(),
            Block::Header(f) | Block::Trailer(f) => f.name.len() + f.value.len(),
            Block::EndOfHeaders | Block::EndOfTrailers => 1,
            Block::Data(d) | Block::Tunnel(d) => d.len(),
        }
    }

    /// What the block costs in the message.
    pub fn size(&self) -> usize {
        BLOCK_OVERHEAD + self.payload_len()
    }

    /// Order of the block types within a message.
    fn rank(&self) -> u8 {
        match self {
            Block::Request(_) => 0,
            Block::Response(_) => 1,
            Block::Header(_) => 2,
            Block::EndOfHeaders => 3,
            Block::Data(_) => 4,
            Block::Trailer(_) => 5,
            Block::EndOfTrailers => 6,
            Block::Tunnel(_) => 7,
        }
    }
}

/// The message does not have room, or a name or value is over its limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full;

/// Where a header value was found; see [`Message::find_header`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderPos {
    block: usize,
    value: Range<usize>,
    lws_before: usize,
    lws_after: usize,
    /// The block at `block` has not been looked at yet (after a removal).
    rescan: bool,
}

/// Blocks in order. Several messages may be queued: interim responses precede the
/// final one.
#[derive(Debug, Clone, Default)]
pub struct Message {
    blocks: VecDeque<Block>,
    used: usize,
    capacity: usize,
    eom: bool,
}

impl Message {
    /// An empty message that may hold `capacity` bytes, normally
    /// `tune.bufsize - BUFFER_HEADER_SIZE`.
    pub fn new(capacity: usize) -> Message {
        Message {
            capacity,
            ..Message::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Bytes used by blocks and their metadata.
    pub fn used(&self) -> usize {
        self.used
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn free(&self) -> usize {
        self.capacity.saturating_sub(self.used)
    }

    /// Whether the end of the message is in.
    pub fn eom(&self) -> bool {
        self.eom
    }

    pub fn set_eom(&mut self) {
        self.eom = true;
    }

    pub fn blocks(&self) -> impl ExactSizeIterator<Item = &Block> + DoubleEndedIterator {
        self.blocks.iter()
    }

    pub fn pop_front(&mut self) -> Option<Block> {
        let block = self.blocks.pop_front()?;
        self.used -= block.size();
        if self.blocks.is_empty() {
            self.eom = false;
        }
        Some(block)
    }

    pub fn push(&mut self, block: Block) -> Result<(), Full> {
        if let Block::Header(f) | Block::Trailer(f) = &block
            && (f.name.len() > MAX_NAME_LEN || f.value.len() > MAX_VALUE_LEN)
        {
            return Err(Full);
        }
        let size = block.size();
        if size > self.free() {
            return Err(Full);
        }
        self.used += size;
        self.blocks.push_back(block);
        Ok(())
    }

    /// Appends as much of `data` as fits, merging with a data block at the end.
    /// Returns the number of bytes taken. C: htx_add_data_type
    pub fn push_data(&mut self, data: &[u8], tunnel: bool) -> usize {
        let take = data.len().min(self.free().saturating_sub(BLOCK_OVERHEAD));
        if take == 0 {
            return 0;
        }
        let data = &data[..take];
        match self.blocks.back_mut() {
            Some(Block::Data(tail)) if !tunnel && !self.eom => tail.extend_from_slice(data),
            Some(Block::Tunnel(tail)) if tunnel && !self.eom => tail.extend_from_slice(data),
            _ => {
                self.used += BLOCK_OVERHEAD;
                self.blocks.push_back(if tunnel {
                    Block::Tunnel(data.to_vec())
                } else {
                    Block::Data(data.to_vec())
                });
            }
        }
        self.used += take;
        take
    }

    /// Whether appending data would extend the last block rather than add one.
    pub(crate) fn ends_with_data(&self) -> bool {
        !self.eom && matches!(self.blocks.back(), Some(Block::Data(_)))
    }

    /// The first start line.
    pub fn request_line(&self) -> Option<&RequestLine> {
        self.blocks.iter().find_map(|b| match b {
            Block::Request(l) => Some(l),
            _ => None,
        })
    }

    fn request_line_mut(&mut self) -> Option<&mut RequestLine> {
        self.blocks.iter_mut().find_map(|b| match b {
            Block::Request(l) => Some(l),
            _ => None,
        })
    }

    pub fn status_line(&self) -> Option<&StatusLine> {
        self.blocks.iter().find_map(|b| match b {
            Block::Response(l) => Some(l),
            _ => None,
        })
    }

    /// The field at a position returned by [`Message::find_header`].
    pub fn header(&self, pos: &HeaderPos) -> Option<&Field> {
        match self.blocks.get(pos.block) {
            Some(Block::Header(f)) => Some(f),
            _ => None,
        }
    }

    /// The value at a position, trimmed.
    pub fn header_value(&self, pos: &HeaderPos) -> &[u8] {
        self.header(pos)
            .and_then(|f| f.value.get(pos.value.clone()))
            .unwrap_or_default()
    }

    /// The next value of the header `name` (any header if empty), starting after
    /// `after`. With `full` the whole field value is one value, otherwise it is
    /// split on commas. C: http_find_header
    pub fn find_header(
        &self,
        name: &[u8],
        after: Option<&HeaderPos>,
        full: bool,
    ) -> Option<HeaderPos> {
        let mut next = 0;
        if let Some(pos) = after {
            next = pos.block;
            if !pos.rescan {
                next += 1;
                if !full {
                    let value = &self.header(pos)?.value;
                    let mut at = pos.value.end + pos.lws_after;
                    if at < value.len() {
                        if value[at] == b',' {
                            at += 1;
                        }
                        return Some(Self::value_at(pos.block, value, at, false));
                    }
                }
            }
        }
        for (i, block) in self.blocks.iter().enumerate().skip(next) {
            match block {
                Block::EndOfHeaders => break,
                Block::Header(f) if name.is_empty() || f.name.eq_ignore_ascii_case(name) => {
                    return Some(Self::value_at(i, &f.value, 0, full));
                }
                _ => {}
            }
        }
        None
    }

    fn value_at(block: usize, value: &[u8], from: usize, full: bool) -> HeaderPos {
        let start = from + value[from..].iter().take_while(|&&c| is_lws(c)).count();
        let end = if full {
            value.len()
        } else {
            start + value_end(&value[start..])
        };
        let len = trim_lws_end(&value[start..end]).len();
        HeaderPos {
            block,
            value: start..start + len,
            lws_before: start - from,
            lws_after: end - start - len,
            rescan: false,
        }
    }

    /// Adds a header after the existing ones. With `update_authority`, a `host`
    /// header also rewrites the authority of the request target.
    /// C: http_add_header
    pub fn add_header(
        &mut self,
        name: &[u8],
        value: &[u8],
        update_authority: bool,
    ) -> Result<(), Full> {
        let field = Field {
            name: name.to_ascii_lowercase(),
            value: value.to_vec(),
        };
        let block = Block::Header(field);
        if name.len() > MAX_NAME_LEN || value.len() > MAX_VALUE_LEN || block.size() > self.free() {
            return Err(Full);
        }
        let at = self
            .blocks
            .iter()
            .rposition(|b| b.rank() <= 2)
            .map_or(0, |i| i + 1);
        self.used += block.size();
        self.blocks.insert(at, block);
        if update_authority && name.eq_ignore_ascii_case(b"host") && self.has_authority() {
            self.update_authority(value)?;
        }
        Ok(())
    }

    fn has_authority(&self) -> bool {
        self.request_line()
            .is_some_and(|l| l.flags.has(LineFlags::HAS_AUTHORITY))
    }

    /// Replaces the value at `pos` (and the blanks around it), leaving `pos` on
    /// the new value. C: http_replace_header_value
    pub fn replace_header_value(
        &mut self,
        pos: &mut HeaderPos,
        new: &[u8],
        update_authority: bool,
    ) -> Result<(), Full> {
        let free = self.free();
        let Some(Block::Header(f)) = self.blocks.get_mut(pos.block) else {
            return Err(Full);
        };
        let start = pos.value.start - pos.lws_before;
        let old = start..pos.value.end + pos.lws_after;
        let len = f.value.len() - old.len() + new.len();
        // a field is never left without name and value
        if f.name.len() + len == 0
            || len > MAX_VALUE_LEN
            || new.len().saturating_sub(old.len()) > free
        {
            return Err(Full);
        }
        let removed = old.len();
        f.value.splice(old, new.iter().copied());
        let is_host = f.name == b"host";
        self.used = self.used - removed + new.len();
        pos.value = start..start + new.len();
        pos.lws_before = 0;
        pos.lws_after = 0;
        pos.rescan = false;
        if update_authority && is_host && self.has_authority() {
            self.update_authority(new)?;
        }
        Ok(())
    }

    /// Removes the value at `pos` with its comma, or the whole field if it was the
    /// only one. `pos` stays usable to continue a search. C: http_remove_header
    pub fn remove_header_value(&mut self, pos: &mut HeaderPos) -> bool {
        let Some(Block::Header(f)) = self.blocks.get_mut(pos.block) else {
            return false;
        };
        let mut start = pos.value.start - pos.lws_before;
        let mut len = pos.lws_before + pos.value.len() + pos.lws_after;
        pos.lws_before = 0;
        pos.lws_after = 0;
        if len == f.value.len() {
            if let Some(block) = self.blocks.remove(pos.block) {
                self.used -= block.size();
            }
            pos.value = 0..0;
            pos.rescan = true;
            return true;
        }
        start = start.saturating_sub(1);
        len += 1;
        f.value.drain(start..start + len);
        self.used -= len;
        pos.value = start..start;
        pos.rescan = false;
        true
    }

    /// Replaces the request target.
    pub fn set_request_uri(&mut self, new: Vec<u8>) -> Result<(), Full> {
        let free = self.free();
        let Some(line) = self.request_line_mut() else {
            return Err(Full);
        };
        let old = line.uri.len();
        if new.len().saturating_sub(old) > free {
            return Err(Full);
        }
        let len = new.len();
        line.uri = new;
        self.used = self.used - old + len;
        Ok(())
    }

    /// Puts `host` in place of the authority of the request target.
    /// C: http_update_authority
    fn update_authority(&mut self, host: &[u8]) -> Result<(), Full> {
        let line = self.request_line().ok_or(Full)?;
        if uri::Form::of(&line.uri) != uri::Form::AbsoluteOrAuthority {
            return Err(Full);
        }
        let target = uri::split(&line.uri);
        if target.authority.is_empty() {
            return Err(Full);
        }
        if target.authority == host {
            return Ok(());
        }
        let at = target.authority_at;
        let new = [&line.uri[..at], host, target.rest].concat();
        self.set_request_uri(new)
    }

    /// Removes a default port and adds a missing path to an absolute target, and
    /// does the same to matching `host` headers. C: http_scheme_based_normalize
    pub fn normalize_scheme_based(&mut self) -> Result<(), Full> {
        let Some(line) = self.request_line() else {
            return Ok(());
        };
        if !line
            .flags
            .has(LineFlags::HAS_SCHM | LineFlags::HAS_AUTHORITY)
        {
            return Ok(());
        }
        let target = uri::split(&line.uri);
        let Some(scheme) = target.scheme else {
            return Ok(());
        };
        let mut normalize = false;
        let (mut host, port) = uri::split_host_port(target.authority);
        if port.is_some_and(|p| uri::is_default_port(Some(scheme), p)) {
            normalize = true;
        } else {
            host = target.authority;
        }
        let mut path = target.rest;
        if path.is_empty() && line.method != Method::Options {
            path = b"/";
            normalize = true;
        }
        if !normalize {
            let mut pos = None;
            while let Some(p) = self.find_header(b"host", pos.as_ref(), true) {
                let (name, port) = uri::split_host_port(self.header_value(&p));
                if port.is_some_and(|p| uri::is_default_port(Some(scheme), p))
                    && name.eq_ignore_ascii_case(host)
                {
                    normalize = true;
                    break;
                }
                pos = Some(p);
            }
        }
        if !normalize {
            return Ok(());
        }
        let host = host.to_vec();
        let new = [&line.uri[..target.authority_at], &host, path].concat();
        // as C, the Host headers are rewritten even if the longer target does
        // not fit
        let _ = self.set_request_uri(new);
        let mut pos = None;
        while let Some(mut p) = self.find_header(b"host", pos.as_ref(), true) {
            self.replace_header_value(&mut p, &host, false)?;
            pos = Some(p);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(uri: &[u8], headers: &[(&str, &str)]) -> Message {
        let mut msg = Message::new(1000);
        let mut flags = LineFlags::default();
        flags.set(LineFlags::HAS_SCHM | LineFlags::HAS_AUTHORITY);
        msg.push(Block::Request(RequestLine {
            flags,
            method: Method::Get,
            name: b"GET".to_vec(),
            uri: uri.to_vec(),
            version: b"HTTP/1.1".to_vec(),
        }))
        .expect("fits");
        for (n, v) in headers {
            msg.add_header(n.as_bytes(), v.as_bytes(), false)
                .expect("fits");
        }
        msg.push(Block::EndOfHeaders).expect("fits");
        msg
    }

    fn values(msg: &Message, name: &str, full: bool) -> Vec<String> {
        let mut out = Vec::new();
        let mut pos = None;
        while let Some(p) = msg.find_header(name.as_bytes(), pos.as_ref(), full) {
            out.push(String::from_utf8_lossy(msg.header_value(&p)).into_owned());
            pos = Some(p);
        }
        out
    }

    fn accounted(msg: &Message) -> usize {
        msg.blocks().map(Block::size).sum()
    }

    #[test]
    fn size_is_eight_bytes_a_block_plus_payload() {
        let msg = request(b"/", &[("a", "bc")]);
        assert_eq!(msg.used(), (8 + 20 + 12) + (8 + 3) + 9);
    }

    #[test]
    fn finds_values_split_on_commas_or_whole() {
        let msg = request(b"/", &[("A", " x, \"y,z\" ,w"), ("b", "1"), ("a", "v")]);
        assert_eq!(values(&msg, "a", false), ["x", "\"y,z\"", "w", "v"]);
        assert_eq!(values(&msg, "a", true), ["x, \"y,z\" ,w", "v"]);
        assert_eq!(values(&msg, "", true).len(), 3);
        assert!(values(&msg, "c", false).is_empty());
    }

    #[test]
    fn removes_and_replaces_values() {
        for (remove, expected) in [("x", "y, z"), ("y", "x, z"), ("z", "x, y")] {
            let mut msg = request(b"/", &[("a", "x, y, z")]);
            let mut pos = None;
            while let Some(mut p) = msg.find_header(b"a", pos.as_ref(), false) {
                if msg.header_value(&p) == remove.as_bytes() {
                    assert!(msg.remove_header_value(&mut p));
                }
                pos = Some(p);
            }
            let left = values(&msg, "a", true)[0].clone();
            assert_eq!(left.trim(), expected, "{remove}");
            assert_eq!(msg.used(), accounted(&msg));
        }
        let mut msg = request(b"/", &[("a", "x"), ("a", "y, z")]);
        let mut p = msg.find_header(b"a", None, false).expect("found");
        assert!(msg.remove_header_value(&mut p));
        let mut p = msg.find_header(b"a", Some(&p), false).expect("rescans");
        msg.replace_header_value(&mut p, b"long", false)
            .expect("fits");
        assert_eq!(values(&msg, "a", false), ["long", "z"]);
        assert_eq!(msg.used(), accounted(&msg));
    }

    #[test]
    fn host_changes_rewrite_the_authority() {
        let mut msg = request(b"http://u@a:81/p", &[("host", "a:81")]);
        let mut p = msg.find_header(b"host", None, true).expect("found");
        msg.replace_header_value(&mut p, b"bbbb", true)
            .expect("fits");
        assert_eq!(msg.request_line().expect("line").uri, b"http://u@bbbb/p");
        msg.add_header(b"Host", b"c", true).expect("fits");
        assert_eq!(msg.request_line().expect("line").uri, b"http://u@c/p");
        assert_eq!(msg.used(), accounted(&msg));
    }

    #[test]
    fn scheme_based_normalization() {
        for (uri, host, new_uri, new_host) in [
            ("http://a:80/x", "a:80", "http://a/x", "a"),
            ("https://a:443", "a", "https://a/", "a"),
            ("http://a:/x", "a:", "http://a/x", "a"),
            ("http://a:81/x", "a:81", "http://a:81/x", "a:81"),
            ("http://a/x", "A:80", "http://a/x", "a"),
            ("ftp://a:80/x", "a:80", "ftp://a:80/x", "a:80"),
        ] {
            let mut msg = request(uri.as_bytes(), &[("host", host)]);
            msg.normalize_scheme_based().expect("fits");
            assert_eq!(msg.request_line().expect("line").uri, new_uri.as_bytes());
            assert_eq!(values(&msg, "host", true), [new_host], "{uri}");
        }
    }

    #[test]
    fn normalization_without_room_still_rewrites_host() {
        // no byte left for the added "/", but two are freed in the header
        let mut msg = request(b"http://a", &[("host", "a:")]);
        msg.capacity = msg.used();
        msg.normalize_scheme_based().expect("fits");
        assert_eq!(msg.request_line().expect("line").uri, b"http://a");
        assert_eq!(values(&msg, "host", true), ["a"]);
    }

    #[test]
    fn room_is_enforced() {
        let mut msg = Message::new(20);
        assert_eq!(msg.push_data(&[0; 30], false), 12);
        assert_eq!(msg.push_data(b"x", false), 0);
        assert_eq!(msg.add_header(b"a", b"b", false), Err(Full));
        assert!(matches!(msg.pop_front(), Some(Block::Data(d)) if d.len() == 12));
        assert_eq!(msg.used(), 0);
    }
}
