//! A sorted map for keys which mostly come in rising order: sorted chunks in a
//! row, so that a key behind all others is one push, and one anywhere shifts
//! no more than a chunk. A `BTreeMap` walks down its nodes for each.

use std::collections::VecDeque;

/// The most a chunk holds.
const CHUNK: usize = 128;

/// No chunk is empty.
#[derive(Debug)]
pub(crate) struct Sorted<K, V> {
    chunks: VecDeque<Chunk<K, V>>,
}

#[derive(Debug)]
struct Chunk<K, V> {
    /// Its last key, here so that looking for a chunk reads no other memory.
    last: K,
    entries: VecDeque<(K, V)>,
}

impl<K, V> Default for Sorted<K, V> {
    fn default() -> Self {
        Sorted {
            chunks: VecDeque::new(),
        }
    }
}

impl<K: Ord + Copy, V> Sorted<K, V> {
    /// The first chunk which ends at `key` or later.
    fn chunk_of(&self, key: K) -> usize {
        self.chunks.partition_point(|chunk| chunk.last < key)
    }

    /// Puts `value` at `key`, and gives back what was there.
    pub(crate) fn insert(&mut self, key: K, value: V) -> Option<V> {
        let at = if self.chunks.back().is_some_and(|chunk| chunk.last >= key) {
            self.chunk_of(key)
        } else {
            match self.chunks.back_mut() {
                Some(chunk) if chunk.entries.len() < CHUNK => {
                    chunk.last = key;
                    chunk.entries.push_back((key, value));
                }
                _ => self.chunks.push_back(Chunk {
                    last: key,
                    entries: VecDeque::from([(key, value)]),
                }),
            }
            return None;
        };
        let chunk = &mut self.chunks[at];
        let place = match chunk.entries.binary_search_by_key(&key, |e| e.0) {
            Ok(found) => return Some(std::mem::replace(&mut chunk.entries[found].1, value)),
            Err(place) => place,
        };
        if chunk.entries.len() < CHUNK {
            chunk.entries.insert(place, (key, value));
            return None;
        }
        let mut rest = Chunk {
            last: chunk.last,
            entries: chunk.entries.split_off(CHUNK / 2),
        };
        match place.checked_sub(CHUNK / 2) {
            Some(place) => rest.entries.insert(place, (key, value)),
            None => chunk.entries.insert(place, (key, value)),
        }
        chunk.last = chunk.entries.back().map_or(key, |e| e.0);
        self.chunks.insert(at + 1, rest);
        None
    }

    pub(crate) fn remove(&mut self, key: K) -> Option<V> {
        let at = self.chunk_of(key);
        let chunk = self.chunks.get_mut(at)?;
        let found = chunk.entries.binary_search_by_key(&key, |e| e.0).ok()?;
        let (_, value) = chunk.entries.remove(found)?;
        let left = chunk.entries.len();
        match chunk.entries.back() {
            Some(last) => chunk.last = last.0,
            None => {
                self.chunks.remove(at);
                return Some(value);
            }
        }
        if left < CHUNK / 2 {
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
            if let Some(first) = first
                && let Some(mut next) = self.chunks.remove(first + 1)
            {
                let chunk = &mut self.chunks[first];
                chunk.last = next.last;
                chunk.entries.append(&mut next.entries);
            }
        }
        Some(value)
    }

    /// The first entry of `key` or later.
    pub(crate) fn first_from(&self, key: K) -> Option<(K, &V)> {
        let chunk = self.chunks.get(self.chunk_of(key))?;
        let at = chunk.entries.partition_point(|e| e.0 < key);
        chunk.entries.get(at).map(|e| (e.0, &e.1))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn does_as_a_btree_map_does() {
        let mut sorted = Sorted::default();
        let mut map = BTreeMap::new();
        let mut x = 1u32;
        let mut random = move |below: u32| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x % below
        };
        let mut next = 0;
        for step in 0..200_000u32 {
            // Rising keys mostly, some anywhere, and rounds of removing.
            let key = match random(8) {
                0 => random(5000),
                _ => {
                    next += 1 + random(3);
                    next % 5000
                }
            };
            let removing = (step / 3000) % 2 == 1;
            if random(10) < if removing { 8 } else { 3 } {
                let key = map.range(key..).next().map_or(key, |(&k, _)| k);
                assert_eq!(sorted.remove(key), map.remove(&key));
            } else {
                assert_eq!(sorted.insert(key, step), map.insert(key, step));
            }
            let from = random(5200);
            let want = map.range(from..).next().map(|(&k, v)| (k, v));
            assert_eq!(sorted.first_from(from), want);
        }
        let chunks = &sorted.chunks;
        for chunk in chunks {
            assert!(chunk.entries.len() <= CHUNK);
            assert_eq!(chunk.entries.back().map(|e| e.0), Some(chunk.last));
        }
        let held = chunks.iter().map(|c| c.entries.len()).sum::<usize>();
        assert_eq!(held, map.len());
    }
}
