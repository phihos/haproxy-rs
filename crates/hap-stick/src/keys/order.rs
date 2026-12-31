//! Entries in the order of their keys: sorted chunks in a row, which hold no
//! more than a pointer for each.

use std::cmp::Ordering::{Equal, Less};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::entry::Entry;

/// The most a chunk holds.
const CHUNK: usize = 128;
/// A chunk grows by this much, so that little of it lies empty.
const STEP: usize = 16;

#[derive(Debug)]
struct Chunk {
    /// The start of its last key, here so that looking for a chunk seldom
    /// reads an entry.
    last: [u64; 2],
    entries: Vec<Arc<Entry>>,
}

impl Chunk {
    fn new(entries: Vec<Arc<Entry>>) -> Chunk {
        let mut chunk = Chunk {
            last: [0; 2],
            entries,
        };
        chunk.note_last();
        chunk
    }

    /// Called after what its last entry is may have changed.
    fn note_last(&mut self) {
        if let Some(last) = self.entries.last() {
            self.last = start_of(&last.key);
        }
    }

    /// Whether all of it comes before `key`, which starts with `start`.
    fn ends_before(&self, key: &[u8], start: [u64; 2]) -> bool {
        self.last.cmp(&start).then_with(|| {
            self.entries
                .last()
                .map_or(Equal, |last| (*last.key).cmp(key))
        }) == Less
    }
}

/// No chunk is empty.
#[derive(Debug, Default)]
pub(super) struct Order {
    chunks: Vec<Chunk>,
}

impl Order {
    /// Where `key` is, or else where it goes: the chunk and the place in it.
    fn find(&self, key: &[u8]) -> (usize, Result<usize, usize>) {
        let start = start_of(key);
        let at = self
            .chunks
            .partition_point(|chunk| chunk.ends_before(key, start));
        // Behind all of them: at the end of the last one.
        let at = at.min(self.chunks.len().saturating_sub(1));
        let place = match self.chunks.get(at) {
            Some(chunk) => chunk
                .entries
                .binary_search_by(|entry| (*entry.key).cmp(key)),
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
            Some(chunk) if chunk.entries.len() < CHUNK => {
                let appended = place == chunk.entries.len();
                put(&mut chunk.entries, place, entry);
                if appended {
                    chunk.note_last();
                }
            }
            // Keys which come in order leave full chunks behind.
            Some(_) if last && place == CHUNK => self.chunks.push(Chunk::new(vec![entry])),
            Some(chunk) => {
                let mut rest = chunk.entries.split_off(CHUNK / 2);
                chunk.entries.shrink_to(CHUNK / 2);
                match place.checked_sub(CHUNK / 2) {
                    Some(place) => put(&mut rest, place, entry),
                    None => put(&mut chunk.entries, place, entry),
                }
                chunk.note_last();
                self.chunks.insert(at + 1, Chunk::new(rest));
            }
            None => self.chunks.push(Chunk::new(vec![entry])),
        }
    }

    /// Takes out the entry of `key`.
    pub(super) fn remove(&mut self, key: &[u8]) {
        let (at, Ok(place)) = self.find(key) else {
            return;
        };
        let chunk = &mut self.chunks[at];
        chunk.entries.remove(place);
        if place == chunk.entries.len() {
            chunk.note_last();
        }
        self.shrunk(at);
    }

    /// Takes out those from `first` to `last` which have left the table, all
    /// of a chunk at once.
    pub(super) fn sweep(&mut self, first: &[u8], last: &[u8]) {
        let (mut at, _) = self.find(first);
        let start = at;
        while let Some(chunk) = self.chunks.get_mut(at) {
            let further = chunk.entries.last().is_some_and(|e| *e.key < *last);
            chunk
                .entries
                .retain(|entry| !entry.gone.load(Ordering::Relaxed));
            chunk.note_last();
            if !chunk.entries.is_empty() {
                at += 1;
            } else {
                self.chunks.remove(at);
            }
            if !further {
                break;
            }
        }
        // The last one looked at, then the first.
        self.shrunk(at.saturating_sub(1));
        self.shrunk(start);
    }

    /// Sees to the chunk `at` after some have left it.
    fn shrunk(&mut self, at: usize) {
        let Some(chunk) = self.chunks.get(at) else {
            return;
        };
        let left = chunk.entries.len();
        if left == 0 {
            self.chunks.remove(at);
        } else if left < CHUNK / 2 {
            // Two neighbours which fit one chunk become one, so that the
            // chunks stay half full.
            let fits = |other: usize| {
                let there = self.chunks.get(other).map(|c| c.entries.len());
                there.is_some_and(|there| there + left <= CHUNK)
            };
            let first = if fits(at + 1) {
                Some(at)
            } else {
                at.checked_sub(1).filter(|&before| fits(before))
            };
            if let Some(first) = first {
                let mut next = self.chunks.remove(first + 1);
                let chunk = &mut self.chunks[first];
                chunk.entries.append(&mut next.entries);
                chunk.last = next.last;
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
        let first = chunks.first().and_then(|chunk| chunk.entries.get(place..));
        let rest = chunks.get(1..).unwrap_or_default();
        let rest = rest.iter().flat_map(|chunk| &chunk.entries);
        first.into_iter().flatten().chain(rest)
    }
}

/// The first 16 bytes of `key`, filled up with zeros, which order two keys as
/// the keys do wherever they differ.
fn start_of(key: &[u8]) -> [u64; 2] {
    let mut bytes = [0; 16];
    let len = key.len().min(bytes.len());
    bytes[..len].copy_from_slice(&key[..len]);
    let whole = u128::from_be_bytes(bytes);
    [(whole >> 64) as u64, whole as u64]
}

fn put(chunk: &mut Vec<Arc<Entry>>, place: usize, entry: Arc<Entry>) {
    if chunk.len() == chunk.capacity() {
        chunk.reserve_exact(STEP);
    }
    chunk.insert(place, entry);
}
