//! Entries in the order of their keys: sorted chunks in a row, which hold no
//! more than a pointer for each.

use std::sync::Arc;

use crate::entry::Entry;

/// The most a chunk holds.
const CHUNK: usize = 128;

/// No chunk is empty.
#[derive(Debug, Default)]
pub(super) struct Order {
    chunks: Vec<Vec<Arc<Entry>>>,
    len: usize,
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

    /// Puts in entries which come in the order of their keys, none of which
    /// is there yet.
    pub(super) fn merge(&mut self, new: impl ExactSizeIterator<Item = Arc<Entry>>) {
        if new.len() <= self.len / 8 {
            new.for_each(|entry| self.insert(entry));
            return;
        }
        // Many at once: all of it is laid out again, in full chunks.
        self.len += new.len();
        let old = std::mem::take(&mut self.chunks).into_iter().flatten();
        let (mut old, mut new) = (old.peekable(), new.peekable());
        let mut chunk = Vec::new();
        loop {
            let first = match (old.peek(), new.peek()) {
                (Some(a), Some(b)) if *a.key < *b.key => old.next(),
                (_, Some(_)) => new.next(),
                (_, None) => old.next(),
            };
            let Some(entry) = first else {
                break;
            };
            if chunk.capacity() == 0 {
                chunk.reserve_exact(CHUNK);
            }
            chunk.push(entry);
            if chunk.len() == CHUNK {
                self.chunks.push(std::mem::take(&mut chunk));
            }
        }
        if !chunk.is_empty() {
            chunk.shrink_to_fit();
            self.chunks.push(chunk);
        }
    }

    fn insert(&mut self, entry: Arc<Entry>) {
        let (at, Err(place)) = self.find(&entry.key) else {
            return;
        };
        self.len += 1;
        let Some(chunk) = self.chunks.get_mut(at) else {
            self.chunks.push(vec![entry]);
            return;
        };
        if chunk.len() < CHUNK {
            chunk.insert(place, entry);
            return;
        }
        let mut rest = chunk.split_off(CHUNK / 2);
        chunk.shrink_to(CHUNK / 2);
        match place.checked_sub(CHUNK / 2) {
            Some(place) => rest.insert(place, entry),
            None => chunk.insert(place, entry),
        }
        self.chunks.insert(at + 1, rest);
    }

    pub(super) fn remove(&mut self, key: &[u8]) {
        let (at, Ok(place)) = self.find(key) else {
            return;
        };
        self.len -= 1;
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

    /// Drops those which `keep` says no to, asked in the order of the keys.
    pub(super) fn retain(&mut self, mut keep: impl FnMut(&Arc<Entry>) -> bool) {
        let mut len = 0;
        self.chunks.retain_mut(|chunk| {
            chunk.retain(&mut keep);
            len += chunk.len();
            !chunk.is_empty()
        });
        self.len = len;
        // What stays may lie one to a chunk: then all of it is laid out anew.
        if len < self.chunks.len() * CHUNK / 4 {
            let all: Vec<Arc<Entry>> = std::mem::take(&mut self.chunks)
                .into_iter()
                .flatten()
                .collect();
            self.len = 0;
            self.merge(all.into_iter());
        }
    }
}
