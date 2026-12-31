//! A stored response, its fields packed so that it takes little more than C
//! counts for it.

use hap_http::message::StatusLine;

use crate::hints::{Hints, link_hints};

/// The longest `Link` value a stored response gives a hint of.
const MAX_HINT_LINK: usize = 1024;

/// Names and values one after the other.
#[derive(Debug, Default, Clone)]
pub(super) struct Fields(Vec<u8>);

impl Fields {
    pub(super) fn push(&mut self, name: &[u8], value: &[u8]) {
        self.0.extend_from_slice(&(name.len() as u32).to_le_bytes());
        self.0
            .extend_from_slice(&(value.len() as u32).to_le_bytes());
        self.0.extend_from_slice(name);
        self.0.extend_from_slice(value);
    }

    fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        let mut rest = self.0.as_slice();
        std::iter::from_fn(move || {
            let (name, tail) = rest.split_first_chunk::<4>()?;
            let (value, tail) = tail.split_first_chunk::<4>()?;
            let (name, tail) = tail.split_at_checked(u32::from_le_bytes(*name) as usize)?;
            let (value, tail) = tail.split_at_checked(u32::from_le_bytes(*value) as usize)?;
            rest = tail;
            Some((name, value))
        })
    }
}

/// The most a piece of a body holds: a full cache then frees and takes mostly
/// chunks of one size, which the allocator can use again.
const PIECE: usize = 16 * 1024;

/// A body in pieces of [`PIECE`] bytes, the last one shorter.
#[derive(Debug, Default, Clone)]
pub struct Body {
    first: Vec<u8>,
    more: Vec<Vec<u8>>,
    len: usize,
}

impl Body {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bytes from `at` on, which is not past the end.
    pub fn from(&self, at: usize) -> impl Iterator<Item = &[u8]> {
        let (piece, offset) = (at / PIECE, at % PIECE);
        let first = (piece == 0).then_some(&self.first);
        let more = self.more.get(piece.saturating_sub(1)..).unwrap_or_default();
        let mut skip = offset;
        first.into_iter().chain(more).map(move |piece| {
            let from = std::mem::take(&mut skip).min(piece.len());
            &piece[from..]
        })
    }

    /// Room for `length` bytes to come, as far as the first piece goes.
    pub(crate) fn expect(&mut self, length: usize) {
        self.first.reserve_exact(length.min(PIECE));
        self.more
            .reserve_exact(length.div_ceil(PIECE).saturating_sub(1));
    }

    pub(crate) fn push(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let at = self.len / PIECE;
            // Behind the first one, all of a piece is taken at once, so that a
            // body whose length nobody has told does not grow one in steps.
            if at > self.more.len() {
                self.more.push(Vec::with_capacity(PIECE));
            }
            let piece = match at {
                0 => &mut self.first,
                _ => &mut self.more[at - 1],
            };
            let part = data.len().min(PIECE - piece.len());
            let needed = piece.len() + part;
            if needed > piece.capacity() {
                let room = (2 * piece.capacity()).clamp(needed, PIECE);
                piece.reserve_exact(room - piece.len());
            }
            piece.extend_from_slice(&data[..part]);
            data = &data[part..];
            self.len += part;
        }
    }

    pub(crate) fn shrink(&mut self) {
        match self.more.last_mut() {
            Some(last) => last.shrink_to_fit(),
            None => self.first.shrink_to_fit(),
        }
        self.more.shrink_to_fit();
    }
}

/// A stored response.
#[derive(Debug, Clone)]
pub struct Stored {
    pub status: StatusLine,
    headers: Fields,
    pub(super) body: Body,
    pub(super) trailers: Fields,
    pub end_of_trailers: bool,
}

impl Stored {
    pub fn new(status: StatusLine) -> Stored {
        Stored {
            status,
            headers: Fields::default(),
            body: Body::default(),
            trailers: Fields::default(),
            end_of_trailers: false,
        }
    }

    /// Room for `count` headers whose names and values have `bytes` together,
    /// so that the store holds no more than they take.
    pub fn expect_headers(&mut self, count: usize, bytes: usize) {
        self.headers.0.reserve_exact(8 * count + bytes);
    }

    pub fn add_header(&mut self, name: &[u8], value: &[u8]) {
        self.headers.push(name, value);
    }

    pub fn headers(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.headers.iter()
    }

    pub fn body(&self) -> &Body {
        &self.body
    }

    pub fn trailers(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.trailers.iter()
    }

    /// The `ETag` a conditional request is compared with, the last one.
    pub fn etag(&self) -> Option<&[u8]> {
        let etags = self.headers().filter(|(name, _)| *name == b"etag");
        etags.last().map(|(_, value)| value)
    }

    pub(super) fn hints(&self, room: usize) -> Hints {
        let links = self
            .headers()
            .filter(|(name, value)| *name == b"link" && value.len() <= MAX_HINT_LINK);
        link_hints(links.map(|(_, value)| value), room)
    }
}
