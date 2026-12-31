//! The keys of a bucket. Looking one up, which a busy proxy does far more often
//! than anything else, is by hash. Their order, which `show table` and dumps
//! walk them in, is only made when something asks for it: finding the place of
//! a new key among many costs a miss of the cache at each step, and a table
//! which is never walked never pays it.

// The key of an entry, which hashes and orders it, never changes.
#![allow(clippy::mutable_key_type)]

use std::borrow::Borrow;
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::entry::Entry;

/// Below this, what has been taken is not given back.
const SPARE: usize = 64;

/// An entry, found and ordered by its key.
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

impl PartialOrd for ByKey {
    fn partial_cmp(&self, other: &ByKey) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ByKey {
    fn cmp(&self, other: &ByKey) -> std::cmp::Ordering {
        self.0.key.cmp(&*other.0.key)
    }
}

#[derive(Debug, Default)]
pub(crate) struct Keys {
    all: HashSet<ByKey>,
    /// Those of `all` which have their place in the order.
    ordered: BTreeSet<ByKey>,
    /// Those which have none yet, mostly in the order they came, which is
    /// the one they expire in. Each is at its [`Entry::fresh_at`] less `base`,
    /// both of which go round.
    fresh: VecDeque<Arc<Entry>>,
    base: u32,
}

impl Keys {
    pub(crate) fn get(&self, key: &[u8]) -> Option<&Arc<Entry>> {
        self.all.get(key).map(|found| &found.0)
    }

    /// Puts in an entry whose key has none.
    pub(crate) fn insert(&mut self, entry: Arc<Entry>) {
        // A bucket never has as many entries as that: they would not fit
        // in the memory there is.
        let at = self.base.wrapping_add(self.fresh.len() as u32);
        entry.fresh_at.store(at, Ordering::Relaxed);
        self.all.insert(ByKey(entry.clone()));
        self.fresh.push_back(entry);
    }

    /// Takes out `entry`, which is the one of its key.
    pub(crate) fn remove(&mut self, entry: &Entry) {
        self.all.remove(&entry.key[..]);
        if entry.ordered.load(Ordering::Relaxed) {
            self.ordered.remove(&entry.key[..]);
        } else {
            // The oldest takes its place, so that nothing else is touched
            // when it is the oldest which goes.
            let at = entry.fresh_at.load(Ordering::Relaxed);
            let index = at.wrapping_sub(self.base) as usize;
            if let Some(oldest) = self.fresh.pop_front() {
                self.base = self.base.wrapping_add(1);
                if let Some(back) = index.checked_sub(1) {
                    oldest.fresh_at.store(at, Ordering::Relaxed);
                    self.fresh[back] = oldest;
                }
            }
        }
        self.give_back();
    }

    /// Gives back the room of a table which has been much fuller.
    fn give_back(&mut self) {
        let len = self.all.len();
        if self.all.capacity() > SPARE && len < self.all.capacity() / 8 {
            self.all.shrink_to(2 * len);
        }
        if self.fresh.capacity() > SPARE && self.fresh.len() < self.fresh.capacity() / 8 {
            self.fresh.shrink_to(2 * self.fresh.len());
        }
    }

    /// All entries, in no order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Arc<Entry>> {
        self.all.iter().map(|found| &found.0)
    }

    /// Whether all have their place in the order.
    pub(crate) fn is_ordered(&self) -> bool {
        self.fresh.is_empty()
    }

    /// Gives the new ones their place.
    pub(crate) fn order(&mut self) {
        let mut new: Vec<([u64; 2], Arc<Entry>)> = std::mem::take(&mut self.fresh)
            .into_iter()
            .map(|entry| (start_of(&entry.key), entry))
            .collect();
        // In order they go in with far fewer misses, and the start of most
        // keys sorts them without reading the entry again.
        new.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.key.cmp(&*b.1.key)));
        // Many at once are built into a set of their own and merged, which
        // fills its nodes: put in one by one in order they stay half empty.
        let many = new.len() > self.ordered.len() / 8;
        let new = new.into_iter().map(|(_, entry)| {
            entry.ordered.store(true, Ordering::Relaxed);
            ByKey(entry)
        });
        if many {
            self.ordered.append(&mut new.collect());
        } else {
            self.ordered.extend(new);
        }
    }

    /// The entries behind `after`, all of them without it, in the order of
    /// their keys. [`Keys::order`] comes first.
    pub(crate) fn behind(&self, after: Option<&[u8]>) -> impl Iterator<Item = &Arc<Entry>> {
        debug_assert!(self.is_ordered());
        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
        let range = self.ordered.range::<[u8], _>((from, Bound::Unbounded));
        range.map(|found| &found.0)
    }

    /// Drops those which `keep` says no to, asked in the order of the keys.
    /// [`Keys::order`] comes first.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&Arc<Entry>) -> bool) {
        debug_assert!(self.is_ordered());
        let all = &mut self.all;
        self.ordered.retain(|found| {
            let kept = keep(&found.0);
            if !kept {
                all.remove(&found.0.key[..]);
            }
            kept
        });
        self.give_back();
    }
}

/// The first 16 bytes of `key`, to be compared as the key is.
fn start_of(key: &[u8]) -> [u64; 2] {
    let mut bytes = [0; 16];
    let len = key.len().min(bytes.len());
    bytes[..len].copy_from_slice(&key[..len]);
    let whole = u128::from_be_bytes(bytes);
    [(whole >> 64) as u64, whole as u64]
}

#[cfg(test)]
mod tests;
