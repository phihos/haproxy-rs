//! A map of what is numbered mostly one after another: the streams of a
//! connection (QUIC and HTTP/2), and their places in the lists which order
//! them.
//!
//! Such a map is asked several times for each frame, and holds no more than
//! the streams which are open: a sorted ring, which is looked at where the key
//! lies if no number is missing above it, and searched else.

use std::collections::VecDeque;

/// A key of an [`IdMap`].
pub trait Key: Copy + Ord {
    /// How far `self` lies below `last`, which is not smaller.
    fn below(self, last: Self) -> u64;
}

impl Key for u32 {
    fn below(self, last: u32) -> u64 {
        u64::from(last.wrapping_sub(self))
    }
}

impl Key for u64 {
    fn below(self, last: u64) -> u64 {
        last.wrapping_sub(self)
    }
}

impl Key for i64 {
    fn below(self, last: i64) -> u64 {
        last.wrapping_sub(self).cast_unsigned()
    }
}

/// What a ring may keep of room which nothing uses.
const SPARE: usize = 64;

/// A map in the order of its keys, whose neighbours are mostly `STEP` apart:
/// 4 for the streams of one type in QUIC, 2 for those of one side in HTTP/2.
#[derive(Debug, Clone)]
pub struct IdMap<K, V, const STEP: u64 = 4> {
    entries: VecDeque<(K, V)>,
}

impl<K, V, const STEP: u64> Default for IdMap<K, V, STEP> {
    fn default() -> Self {
        IdMap {
            entries: VecDeque::new(),
        }
    }
}

impl<K: Key, V, const STEP: u64> IdMap<K, V, STEP> {
    /// Where `key` is, or where it belongs.
    #[inline]
    fn find(&self, key: K) -> Result<usize, usize> {
        let Some(&(last, _)) = self.entries.back() else {
            return Err(0);
        };
        let len = self.entries.len();
        if key > last {
            return Err(len);
        }
        let steps = usize::try_from(key.below(last) / STEP).unwrap_or(len);
        if let Some(at) = (len - 1).checked_sub(steps)
            && self.entries.get(at).is_some_and(|e| e.0 == key)
        {
            return Ok(at);
        }
        self.entries.binary_search_by_key(&key, |e| e.0)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn contains_key(&self, key: &K) -> bool {
        self.find(*key).is_ok()
    }

    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        let at = self.find(*key).ok()?;
        self.entries.get(at).map(|e| &e.1)
    }

    #[inline]
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let at = self.find(*key).ok()?;
        self.entries.get_mut(at).map(|e| &mut e.1)
    }

    /// The entry of `key` with the key as it is held.
    pub fn get_key_value(&self, key: &K) -> Option<(&K, &V)> {
        let at = self.find(*key).ok()?;
        self.entries.get(at).map(|(key, value)| (key, value))
    }

    /// The values at and behind `from`, in the order of their keys.
    pub fn values_mut_from(&mut self, from: K) -> impl Iterator<Item = &mut V> {
        let at = self.find(from).unwrap_or_else(|at| at);
        self.entries.range_mut(at..).map(|e| &mut e.1)
    }

    /// Puts `value` at `key`, and gives what was there.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.find(key) {
            Ok(at) => self
                .entries
                .get_mut(at)
                .map(|e| std::mem::replace(&mut e.1, value)),
            Err(at) => {
                self.entries.insert(at, (key, value));
                None
            }
        }
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let at = self.find(*key).ok()?;
        let removed = self.entries.remove(at).map(|e| e.1);
        self.give_back();
        removed
    }

    pub fn pop_first(&mut self) -> Option<(K, V)> {
        let first = self.entries.pop_front();
        self.give_back();
        first
    }

    /// An empty map holds no memory, and one which has had many entries does
    /// not keep their room.
    fn give_back(&mut self) {
        if self.entries.is_empty() {
            self.entries = VecDeque::new();
        } else if self.entries.capacity() > SPARE
            && self.entries.len() < self.entries.capacity() / 4
        {
            self.entries.shrink_to(self.entries.len() * 2);
        }
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        self.entries.retain_mut(|(key, value)| keep(key, value));
        self.give_back();
    }

    /// The first entry at or behind `from`.
    pub fn first_from(&self, from: K) -> Option<(K, &V)> {
        let at = self.find(from).unwrap_or_else(|at| at);
        self.entries.get(at).map(|(key, value)| (*key, value))
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&K, &V)> {
        self.entries.iter().map(|(key, value)| (key, value))
    }

    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.entries.iter().map(|e| &e.0)
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.iter().map(|e| &e.1)
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.entries.iter_mut().map(|e| &mut e.1)
    }
}

impl<K: Key, V, const STEP: u64> std::ops::Index<&K> for IdMap<K, V, STEP> {
    type Output = V;

    /// As the maps of the standard library: `key` has to be there.
    #[allow(clippy::expect_used)]
    fn index(&self, key: &K) -> &V {
        self.get(key).expect("no entry for the key")
    }
}

impl<'a, K: Key, V, const STEP: u64> IntoIterator for &'a IdMap<K, V, STEP> {
    type Item = (&'a K, &'a V);
    type IntoIter = std::iter::Map<std::collections::vec_deque::Iter<'a, (K, V)>, Pair<'a, K, V>>;

    fn into_iter(self) -> Self::IntoIter {
        let pair: Pair<'a, K, V> = |(key, value)| (key, value);
        self.entries.iter().map(pair)
    }
}

/// An entry as [`IdMap::iter`] gives it.
type Pair<'a, K, V> = fn(&'a (K, V)) -> (&'a K, &'a V);

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// A map whose keys are dense, sparse and out of order does what the
    /// tree of the standard library does, and holds no room for nothing.
    #[test]
    fn as_a_tree() {
        let mut map: IdMap<u64, u64> = IdMap::default();
        let mut tree = BTreeMap::new();
        let mut x = 0x2545_f491_4f6c_dd1du64;
        for step in 0..200_000u64 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            // Numbers which move on, of several types, and now and then any.
            let key = match x % 16 {
                0 => x >> 32,
                1 => [2, 6, 10][(x >> 8) as usize % 3],
                _ => step / 40 * 4 + (x >> 8) % 128 * 4,
            };
            match (x >> 40) % 10 {
                0..=3 => assert_eq!(map.insert(key, step), tree.insert(key, step)),
                4..=6 => assert_eq!(map.remove(&key), tree.remove(&key)),
                7 if map.len() > 200 => assert_eq!(map.pop_first(), tree.pop_first()),
                8 if x.is_multiple_of(1000) => {
                    map.retain(|k, _| k % 3 != 0);
                    tree.retain(|k, _| k % 3 != 0);
                }
                _ => {
                    assert_eq!(map.get(&key), tree.get(&key));
                    assert_eq!(map.contains_key(&key), tree.contains_key(&key));
                    assert_eq!(map.get_key_value(&key), tree.get_key_value(&key));
                    assert!(
                        map.values_mut_from(key)
                            .eq(tree.range_mut(key..).map(|(_, v)| v))
                    );
                    assert_eq!(
                        map.first_from(key),
                        tree.range(key..).next().map(|(&k, v)| (k, v))
                    );
                }
            }
            assert_eq!(map.len(), tree.len());
        }
        assert!(map.iter().eq(tree.iter()));
        while let Some(&key) = tree.keys().next() {
            assert_eq!(map.remove(&key), tree.remove(&key));
        }
        assert_eq!(map.entries.capacity(), 0);
    }

    /// The streams of an HTTP/2 connection: every second number, up to the
    /// last one there is, and ending in any order.
    #[test]
    fn numbers_two_apart() {
        let mut map: IdMap<u32, u32, 2> = IdMap::default();
        let last = (1u32 << 31) - 1;
        let sids: Vec<u32> = (0..100).map(|n| last - 198 + 2 * n).collect();
        for &sid in &sids {
            map.insert(sid, sid);
        }
        for &sid in sids.iter().step_by(3) {
            assert_eq!(map.remove(&sid), Some(sid));
        }
        for (n, sid) in sids.iter().enumerate() {
            assert_eq!(map.get(sid), (n % 3 != 0).then_some(sid));
            assert_eq!(map.get(&(sid - 1)), None);
        }
        // The highest one left: the last of all was among those removed.
        let highest = last - 2;
        assert_eq!(map.iter().next_back(), Some((&highest, &highest)));
        assert_eq!(map.get(&u32::MAX), None);
    }

    #[test]
    fn places_which_count_down() {
        let mut map: IdMap<i64, u8, 1> = IdMap::default();
        for at in [1, 2, 0, -1, 5] {
            map.insert(at, 0);
        }
        assert_eq!(map.keys().copied().collect::<Vec<_>>(), [-1, 0, 1, 2, 5]);
        assert_eq!(map.first_from(i64::MIN).map(|e| e.0), Some(-1));
        assert_eq!(map.first_from(3).map(|e| e.0), Some(5));
        assert_eq!(map.first_from(6), None);
    }
}
