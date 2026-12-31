//! Entries found by the hash of their key, in sets of a bounded size. One set
//! for all of a large bucket would now and then move every entry into a
//! larger one, reading each, while others wait for the bucket's lock. So a
//! set is added for every [`PART`] entries, and takes its share from one of
//! those there are (linear hashing).

use std::borrow::Borrow;
use std::collections::HashSet;
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::sync::Arc;

use crate::entry::Entry;

/// How many entries there are to a set before another one is added: a set then
/// holds up to about twice as many.
const PART: usize = 512;
/// Below this, what has been taken is not given back.
pub(super) const SPARE: usize = 64;

/// An entry, found by its key.
#[derive(Debug)]
struct ByKey(Arc<Entry>);

impl Borrow<[u8]> for ByKey {
    fn borrow(&self) -> &[u8] {
        &self.0.key
    }
}

impl PartialEq for ByKey {
    fn eq(&self, other: &ByKey) -> bool {
        *self.0.key == *other.0.key
    }
}

impl Eq for ByKey {}

impl Hash for ByKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (*self.0.key).hash(state);
    }
}

#[derive(Debug, Default)]
pub(super) struct Parts {
    sets: Vec<HashSet<ByKey>>,
    len: usize,
    /// Says which set a key is in: not the hash the sets themselves use.
    which: RandomState,
}

impl Parts {
    fn at(&self, key: &[u8]) -> usize {
        let sets = self.sets.len();
        if sets < 2 {
            return 0;
        }
        // Those before `split` have given a share to one at the end.
        let level = 1 << sets.ilog2();
        let split = sets - level;
        let hash = self.which.hash_one(key) as usize;
        match hash & (level - 1) {
            low if low < split => hash & (2 * level - 1),
            low => low,
        }
    }

    pub(super) fn get(&self, key: &[u8]) -> Option<&Arc<Entry>> {
        let found = self.sets.get(self.at(key))?.get(key)?;
        Some(&found.0)
    }

    /// Puts in an entry whose key has none.
    pub(super) fn insert(&mut self, entry: Arc<Entry>) {
        if self.sets.is_empty() {
            self.sets.push(HashSet::new());
        }
        let at = self.at(&entry.key);
        self.sets[at].insert(ByKey(entry));
        self.len += 1;
        if self.len > self.sets.len() * PART {
            self.split();
        }
    }

    /// Adds a set and gives it its share of the next one which has not shared.
    fn split(&mut self) {
        let level = 1 << self.sets.len().ilog2();
        let from = self.sets.len() - level;
        let all = std::mem::take(&mut self.sets[from]);
        let mut kept = HashSet::with_capacity(all.len() / 2 + PART / 8);
        let mut given = HashSet::with_capacity(all.len() / 2 + PART / 8);
        for found in all {
            if self.which.hash_one(&found.0.key[..]) as usize & level == 0 {
                kept.insert(found);
            } else {
                given.insert(found);
            }
        }
        self.sets[from] = kept;
        self.sets.push(given);
    }

    /// Takes out the entry of `key`.
    pub(super) fn remove(&mut self, key: &[u8]) {
        let at = self.at(key);
        let Some(set) = self.sets.get_mut(at) else {
            return;
        };
        if !set.remove(key) {
            return;
        }
        self.len -= 1;
        // Room is given back late: making a set smaller reads the key of
        // every entry left in it, which `clear table` would pay for.
        if set.is_empty() {
            *set = HashSet::new();
        } else if set.capacity() > SPARE && set.len() < set.capacity() / 16 {
            set.shrink_to(2 * set.len());
        }
        if self.len == 0 {
            self.sets = Vec::new();
        }
    }

    /// All entries, in no order.
    pub(super) fn iter(&self) -> impl Iterator<Item = &Arc<Entry>> {
        self.sets.iter().flatten().map(|found| &found.0)
    }
}
