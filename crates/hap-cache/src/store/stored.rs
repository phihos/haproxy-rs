//! A stored response, its fields packed so that it takes little more than C
//! counts for it.

use std::sync::Arc;

use hap_http::message::StatusLine;
use parking_lot::Mutex;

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

/// The most a piece of a body holds. Long, so that a hit sends the body from where it lies: what a
/// buffer of the client's side takes seldom reaches over the end of one.
pub(crate) const PIECE: usize = 256 * 1024;

/// The whole pieces of the bodies of one cache which are gone, for the ones to
/// come. A full cache takes and frees on whichever thread a request is on, and
/// glibc keeps what a thread frees for those which shared its arena: handed on
/// here, the memory of one body serves the next, as C's blocks do.
#[derive(Debug)]
pub(crate) struct Pool {
    held: Mutex<Held>,
    /// What the cache may hold, which the spare pieces never add to.
    budget: usize,
}

#[derive(Debug, Default)]
struct Held {
    spare: Vec<Vec<u8>>,
    /// The bytes of the bodies there are.
    live: usize,
}

impl Held {
    /// Keeps a whole piece for the next body which takes one.
    fn keep(&mut self, mut piece: Vec<u8>) {
        piece.clear();
        self.spare.push(piece);
    }

    /// Gives back to the system what bodies of other sizes now take.
    fn trim(&mut self, budget: usize) {
        while !self.spare.is_empty() && self.live + self.spare.len() * PIECE > budget {
            self.spare.pop();
        }
    }
}

impl Pool {
    pub(crate) fn new(budget: usize) -> Arc<Pool> {
        Arc::new(Pool {
            held: Mutex::default(),
            budget,
        })
    }

    #[cfg(test)]
    pub(crate) fn spare(&self) -> usize {
        self.held.lock().spare.len()
    }
}

/// A body in pieces of [`PIECE`] bytes, the last one shorter.
#[derive(Debug, Default)]
pub struct Body {
    first: Vec<u8>,
    more: Vec<Vec<u8>>,
    len: usize,
    /// The length told beforehand, 0 without one: the last piece is taken as long as it will be.
    told: usize,
    pool: Option<Arc<Pool>>,
}

impl Body {
    pub(crate) fn of(pool: Arc<Pool>) -> Body {
        let mut body = Body::default();
        body.pool = Some(pool);
        body
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bytes from `at` on which lie together, `at` not past the end.
    pub fn piece(&self, at: usize) -> &[u8] {
        let piece = match at / PIECE {
            0 => Some(&self.first),
            n => self.more.get(n - 1),
        };
        piece.and_then(|p| p.get(at % PIECE..)).unwrap_or_default()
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
        self.told = length;
        // A whole one comes from the pool.
        if length < PIECE {
            self.first.reserve_exact(length);
        } else {
            self.first = Body::whole(self.pool.as_ref());
        }
        self.more
            .reserve_exact(length.div_ceil(PIECE).saturating_sub(1));
    }

    /// A whole piece, a spare one if there is one.
    fn whole(pool: Option<&Arc<Pool>>) -> Vec<u8> {
        let spare = pool.and_then(|pool| pool.held.lock().spare.pop());
        spare.unwrap_or_else(|| Vec::with_capacity(PIECE))
    }

    pub(crate) fn push(&mut self, mut data: &[u8]) {
        if let Some(pool) = &self.pool {
            let mut held = pool.held.lock();
            held.live += data.len();
            held.trim(pool.budget);
        }
        while !data.is_empty() {
            let at = self.len / PIECE;
            // Behind the first one, a piece is taken at once, whole where nobody has told how long
            // the body is, so that one does not grow in steps.
            if at > self.more.len() {
                let rest = self.told.saturating_sub(self.len);
                self.more.push(match rest {
                    1.. if rest < PIECE => Vec::with_capacity(rest),
                    _ => Body::whole(self.pool.as_ref()),
                });
            }
            let piece = match at {
                0 => &mut self.first,
                _ => &mut self.more[at - 1],
            };
            let part = data.len().min(PIECE - piece.len());
            let needed = piece.len() + part;
            if needed > piece.capacity() {
                if needed == PIECE {
                    let mut whole = Body::whole(self.pool.as_ref());
                    whole.extend_from_slice(piece);
                    *piece = whole;
                } else {
                    let room = (2 * piece.capacity()).clamp(needed, PIECE);
                    piece.reserve_exact(room - piece.len());
                }
            }
            piece.extend_from_slice(&data[..part]);
            data = &data[part..];
            self.len += part;
        }
    }

    /// Cuts the last piece to what it holds.
    pub(crate) fn shrink(&mut self) {
        let last = match self.more.last_mut() {
            Some(last) => last,
            None => &mut self.first,
        };
        if last.len() < last.capacity() {
            // A new one, so that the whole piece goes back to the pool.
            let kept = last.as_slice().to_vec();
            let whole = std::mem::replace(last, kept);
            if let Some(pool) = &self.pool
                && whole.capacity() == PIECE
            {
                let mut held = pool.held.lock();
                held.keep(whole);
                held.trim(pool.budget);
            }
        }
        self.more.shrink_to_fit();
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        let Some(pool) = &self.pool else { return };
        let mut held = pool.held.lock();
        held.live = held.live.saturating_sub(self.len);
        let pieces = std::iter::once(&mut self.first).chain(&mut self.more);
        for piece in pieces.filter(|piece| piece.capacity() == PIECE) {
            held.keep(std::mem::take(piece));
        }
        held.trim(pool.budget);
    }
}

/// A stored response.
#[derive(Debug)]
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
