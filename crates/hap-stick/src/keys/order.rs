//! Entries in the order of their keys: sorted chunks in a row, which hold no
//! more than a pointer for each.

use std::sync::Arc;

use crate::entry::Entry;

/// The most a chunk holds.
const CHUNK: usize = 128;
/// A chunk grows by this much, so that little of it lies empty.
const STEP: usize = 16;

/// No chunk is empty.
#[derive(Debug, Default)]
pub(super) struct Order {
    chunks: Vec<Vec<Arc<Entry>>>,
}

impl Order {
    /// Where `key` is, or else where it goes: the chunk and the place in it.
    fn find(&self, key: &[u8]) -> (usize, Result<usize, usize>) {
        let at = self
            .chunks
            .partition_point(|chunk| chunk.last().is_some_and(|last| *last.key < *key));
        // Behind all of them: at the end of the last one.
        let at = at.min(self.chunks.len().saturating_sub(1));
        let place = match self.chunks.get(at) {
            Some(chunk) => chunk.binary_search_by(|entry| (*entry.key).cmp(key)),
            None => Err(0),
        };
        (at, place)
    }

    /// Puts in an entry whose key is not there yet.
    pub(super) fn insert(&mut self, entry: Arc<Entry>) {
        let (at, Err(place)) = self.find(&entry.key) else {
            return;
        };
        let last = at + 1 == self.chunks.len();
        match self.chunks.get_mut(at) {
            Some(chunk) if chunk.len() < CHUNK => put(chunk, place, entry),
            // Keys which come in order leave full chunks behind.
            Some(_) if last && place == CHUNK => self.chunks.push(vec![entry]),
            Some(chunk) => {
                let mut rest = chunk.split_off(CHUNK / 2);
                chunk.shrink_to(CHUNK / 2);
                match place.checked_sub(CHUNK / 2) {
                    Some(place) => put(&mut rest, place, entry),
                    None => put(chunk, place, entry),
                }
                self.chunks.insert(at + 1, rest);
            }
            None => self.chunks.push(vec![entry]),
        }
    }

    pub(super) fn remove(&mut self, key: &[u8]) {
        let (at, Ok(place)) = self.find(key) else {
            return;
        };
        let chunk = &mut self.chunks[at];
        chunk.remove(place);
        let left = chunk.len();
        if left == 0 {
            self.chunks.remove(at);
        } else if left < CHUNK / 2 {
            // Two neighbours which fit one chunk become one, so that the
            // chunks stay half full.
            let fits = |other: usize| {
                let there = self.chunks.get(other).map(Vec::len);
                there.is_some_and(|there| there + left <= CHUNK)
            };
            let first = if fits(at + 1) {
                Some(at)
            } else {
                at.checked_sub(1).filter(|&before| fits(before))
            };
            if let Some(first) = first {
                let mut next = self.chunks.remove(first + 1);
                self.chunks[first].append(&mut next);
            }
        }
    }

    /// The entries behind `after`, all of them without it.
    pub(super) fn behind(&self, after: Option<&[u8]>) -> impl Iterator<Item = &Arc<Entry>> {
        let (at, place) = match after {
            Some(key) => match self.find(key) {
                (at, Ok(found)) => (at, found + 1),
                (at, Err(place)) => (at, place),
            },
            None => (0, 0),
        };
        let chunks = self.chunks.get(at..).unwrap_or_default();
        let first = chunks.first().and_then(|chunk| chunk.get(place..));
        let rest = chunks.get(1..).unwrap_or_default();
        first.into_iter().flatten().chain(rest.iter().flatten())
    }
}

fn put(chunk: &mut Vec<Arc<Entry>>, place: usize, entry: Arc<Entry>) {
    if chunk.len() == chunk.capacity() {
        chunk.reserve_exact(STEP);
    }
    chunk.insert(place, entry);
}
