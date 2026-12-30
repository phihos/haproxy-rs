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

/// A stored response.
#[derive(Debug, Clone)]
pub struct Stored {
    pub status: StatusLine,
    headers: Fields,
    pub(super) body: Vec<u8>,
    pub(super) trailers: Fields,
    pub end_of_trailers: bool,
}

impl Stored {
    pub fn new(status: StatusLine) -> Stored {
        Stored {
            status,
            headers: Fields::default(),
            body: Vec::new(),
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

    pub fn body(&self) -> &[u8] {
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
