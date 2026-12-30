//! A sorted map for keys which mostly come in rising order: sorted chunks in a
//! row, so that a key behind all others is one push, and one anywhere shifts
//! no more than a chunk. A `BTreeMap` walks down its nodes for each.

use std::collections::VecDeque;

/// The most a chunk holds.
const CHUNK: usize = 128;

/// No chunk is empty.
#[derive(Debug)]
pub(crate) struct Sorted<K, V> {
    chunks: VecDeque<VecDeque<(K, V)>>,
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
        self.chunks
            .partition_point(|chunk| chunk.back().is_some_and(|last| last.0 < key))
    }

    /// Puts `value` at `key`, and gives back what was there.
    pub(crate) fn insert(&mut self, key: K, value: V) -> Option<V> {
        let last = self.chunks.back().and_then(VecDeque::back);
        let at = if last.is_some_and(|last| last.0 >= key) {
            self.chunk_of(key)
        } else {
            match self.chunks.back_mut() {
                Some(chunk) if chunk.len() < CHUNK => chunk.push_back((key, value)),
                _ => self.chunks.push_back(VecDeque::from([(key, value)])),
            }
            return None;
        };
        let chunk = &mut self.chunks[at];
        match chunk.binary_search_by_key(&key, |e| e.0) {
            Ok(found) => Some(std::mem::replace(&mut chunk[found].1, value)),
            Err(place) if chunk.len() < CHUNK => {
                chunk.insert(place, (key, value));
                None
            }
            Err(place) => {
                let mut rest = chunk.split_off(CHUNK / 2);
                match place.checked_sub(CHUNK / 2) {
                    Some(place) => rest.insert(place, (key, value)),
                    None => chunk.insert(place, (key, value)),
                }
                self.chunks.insert(at + 1, rest);
                None
            }
        }
    }

    pub(crate) fn remove(&mut self, key: K) -> Option<V> {
        let at = self.chunk_of(key);
        let chunk = self.chunks.get_mut(at)?;
        let found = chunk.binary_search_by_key(&key, |e| e.0).ok()?;
        let (_, value) = chunk.remove(found)?;
        let left = chunk.len();
        if left == 0 {
            self.chunks.remove(at);
        } else if left < CHUNK / 2 {
            // Two neighbours which fit one chunk become one, so that the
            // chunks stay half full.
            let fits = |other: usize| {
                let there = self.chunks.get(other).map(VecDeque::len);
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
                self.chunks[first].append(&mut next);
            }
        }
        Some(value)
    }

    /// The first entry of `key` or later.
    pub(crate) fn first_from(&self, key: K) -> Option<(K, &V)> {
        let chunk = self.chunks.get(self.chunk_of(key))?;
        let at = chunk.partition_point(|e| e.0 < key);
        chunk.get(at).map(|e| (e.0, &e.1))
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
        assert!(chunks.iter().all(|c| !c.is_empty() && c.len() <= CHUNK));
        assert_eq!(chunks.iter().map(VecDeque::len).sum::<usize>(), map.len());
    }
}
