//! The version-independent message model: a start line, header fields, an end of
//! headers mark, data, trailer fields and an end of trailers mark. It plays the
//! role of HTX, and counts its size the same way because that decides when a
//! message is refused.
//! C: htx-t.h, htx.c, http_htx.c

mod headers;
mod start_line;
mod store;
mod text;

pub use headers::{HeaderPos, NameMatch};
pub use text::Text;

use crate::method::Method;
use crate::uri;
use smallvec::SmallVec;
use store::Store;

/// Metadata every block costs on top of its payload.
pub const BLOCK_OVERHEAD: usize = 8;
/// Fixed part of a start line, on top of its three strings.
const START_LINE_SIZE: usize = 20;
/// `sizeof(struct htx)`: what a buffer loses to the message header.
pub const BUFFER_HEADER_SIZE: usize = 40;

/// Occurrences that can be counted from the end. C: MAX_HDR_HISTORY
pub const MAX_HEADER_HISTORY: usize = 10;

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
    pub name: Text,
    pub uri: Text,
    pub version: Text,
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
    pub version: Text,
    pub code: Text,
    pub reason: Text,
}

/// A header or trailer field. Names are lower case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: Text,
    pub value: Text,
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

/// Blocks in order. Several messages may be queued: interim responses precede the
/// final one.
#[derive(Debug, Clone, Default)]
pub struct Message {
    store: Store,
    eom: bool,
    /// By how much [`Message::grow`] has enlarged it.
    grown: usize,
}

impl Message {
    /// An empty message that may hold `capacity` bytes, normally
    /// `tune.bufsize - BUFFER_HEADER_SIZE`.
    pub fn new(capacity: usize) -> Message {
        Message {
            store: Store::new(capacity),
            eom: false,
            grown: 0,
        }
    }

    /// Makes it what [`Message::new`] gives, without giving up what it has allocated.
    pub fn renew(&mut self, capacity: usize) {
        self.store.reset(capacity);
        self.eom = false;
        self.grown = 0;
    }

    pub fn is_empty(&self) -> bool {
        self.store.is_empty()
    }

    /// Bytes used by blocks and their metadata, including what removed blocks
    /// still hold. C: htx_used_space
    pub fn used(&self) -> usize {
        self.store.used()
    }

    pub fn capacity(&self) -> usize {
        self.store.capacity()
    }

    pub fn free(&self) -> usize {
        self.store.free()
    }

    /// Lets the message hold `capacity` bytes, as when it is moved into a
    /// buffer of `tune.bufsize.large`. It never shrinks.
    pub fn grow(&mut self, capacity: usize) {
        if let Some(more) = capacity.checked_sub(self.store.capacity()) {
            self.store.set_capacity(capacity);
            self.grown += more;
        }
    }

    /// Takes the data and the trailers behind the head out, in their order, and the end of the message with
    /// them. The head stays.
    pub fn take_body(&mut self) -> SmallVec<[Block; 2]> {
        self.eom = false;
        let mut taken = SmallVec::new();
        while matches!(
            self.store.last(),
            Some(Block::Data(_) | Block::Trailer(_) | Block::EndOfTrailers)
        ) {
            let at = self.store.count() - 1;
            taken.extend(self.store.remove(at).0);
        }
        taken.reverse();
        taken
    }

    /// Removes the limit of a message which a writer is to take.
    pub fn lift_limit(&mut self) {
        self.store.set_capacity(u32::MAX as usize);
        self.grown = 0;
    }

    /// What [`Message::grow`] has added to the room.
    pub fn grown(&self) -> usize {
        self.grown
    }

    /// The largest payload a new block can have. C: htx_free_data_space
    pub fn free_data(&self) -> usize {
        self.store.free_data()
    }

    /// Whether the end of the message is in.
    pub fn eom(&self) -> bool {
        self.eom
    }

    pub fn set_eom(&mut self) {
        self.eom = true;
    }

    pub fn blocks(&self) -> impl DoubleEndedIterator<Item = &Block> {
        self.store.blocks()
    }

    /// Bytes of payload in use (`htx->data`).
    pub fn data_len(&self) -> usize {
        self.store.data()
    }

    /// The positions of the descriptors, unused ones included, as HTX numbers
    /// them: from `htx->head` to `htx->tail`.
    pub fn positions(&self) -> std::ops::Range<usize> {
        self.store.head()..self.store.head() + self.store.count()
    }

    /// The block at one of [`Message::positions`], `None` for a removed one.
    pub fn block_at(&self, position: usize) -> Option<&Block> {
        self.store.get(position.checked_sub(self.store.head())?)
    }

    pub fn pop_front(&mut self) -> Option<Block> {
        let (block, _) = self.store.remove(0);
        if self.store.is_empty() {
            self.eom = false;
        }
        block
    }

    /// Takes all the blocks out in order, as [`Message::pop_front`] until the
    /// message is empty does, each with whether none follows. Blocks which are
    /// not asked for are dropped. The end of message goes with them.
    pub fn drain(&mut self) -> impl Iterator<Item = (Block, bool)> + '_ {
        self.eom = false;
        self.store.drain()
    }

    /// Makes room for `count` blocks to come.
    pub fn expect_blocks(&mut self, count: usize) {
        self.store.expect(count);
    }

    pub fn push(&mut self, block: Block) -> Result<(), Full> {
        if let Block::Header(f) | Block::Trailer(f) = &block
            && (f.name.len() > MAX_NAME_LEN || f.value.len() > MAX_VALUE_LEN)
        {
            return Err(Full);
        }
        self.store.append(block).map(drop)
    }

    /// [`Message::push`] of a header for each of `fields`, which are taken: up
    /// to the first one there is no room for.
    pub(crate) fn push_headers(&mut self, fields: &mut Vec<Field>) -> Result<(), Full> {
        let mut total = 0;
        let mut within = true;
        for f in fields.iter() {
            within &= f.name.len() <= MAX_NAME_LEN && f.value.len() <= MAX_VALUE_LEN;
            total += f.name.len() + f.value.len();
        }
        // Where all of them go behind one another, they are not asked one by one.
        if within && self.store.has_tailroom(fields.len(), total) {
            self.store
                .append_behind(fields.drain(..).map(Block::Header), total);
            return Ok(());
        }
        for field in fields.drain(..) {
            self.push(Block::Header(field))?;
        }
        Ok(())
    }

    /// Appends as much of `data` as fits, merging with a data block at the end.
    /// Returns the number of bytes taken.
    pub fn push_data(&mut self, data: &[u8], tunnel: bool) -> usize {
        self.push_pieces(data.len(), std::iter::once(data), tunnel)
    }

    /// [`Message::push_data`] of `len` bytes which `pieces` give one after the
    /// other, as if they lay together.
    pub fn push_pieces<'a>(
        &mut self,
        len: usize,
        pieces: impl Iterator<Item = &'a [u8]>,
        tunnel: bool,
    ) -> usize {
        self.store.push_pieces(len, pieces, tunnel, self.eom)
    }

    /// [`Message::push_data`] of all of `data` which hands the bytes on instead
    /// of copying them, where they make a block of their own.
    /// C: htx_xfer, b_xfer
    pub fn push_owned(&mut self, data: Vec<u8>, tunnel: bool) -> Result<(), Vec<u8>> {
        self.store.push_owned(data, tunnel, self.eom)
    }

    /// Whether appending data would extend the last block rather than add one.
    pub(crate) fn ends_with_data(&self) -> bool {
        !self.eom && matches!(self.store.last(), Some(Block::Data(_)))
    }

    /// The first start line.
    pub fn request_line(&self) -> Option<&RequestLine> {
        self.blocks().find_map(|b| match b {
            Block::Request(l) => Some(l),
            _ => None,
        })
    }

    pub fn status_line(&self) -> Option<&StatusLine> {
        self.blocks().find_map(|b| match b {
            Block::Response(l) => Some(l),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests;
