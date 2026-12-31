//! The keys of a bucket. Looking one up, which a busy proxy does far more often
//! than anything else, is by hash. Their order, which `show table` and dumps
//! walk them in, is only made when something asks for it: finding the place of
//! a new key among many costs a miss of the cache at each step, and a table
//! which is never walked never pays it.
//!
//! All of it is done under the bucket's lock, so no step grows with the bucket:
//! the sets which find keys are small ones, and the new keys are put in order a
//! few at a time.

// The key of an entry, which hashes it, never changes.
#![allow(clippy::mutable_key_type)]

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::entry::Entry;
use crate::keys::order::Order;
use crate::keys::parts::{Parts, SPARE};

mod order;
mod parts;

#[derive(Debug, Default)]
pub(crate) struct Keys {
    all: Parts,
    /// Those of `all` which have their place in the order.
    ordered: Order,
    /// Those which have none yet, mostly in the order they came, which is
    /// the one they expire in. Each is at its [`Entry::fresh_at`] less `base`,
    /// both of which go round.
    fresh: VecDeque<Arc<Entry>>,
    base: u32,
}

impl Keys {
    pub(crate) fn get(&self, key: &[u8]) -> Option<&Arc<Entry>> {
        self.all.get(key)
    }

    /// Puts in an entry whose key has none.
    pub(crate) fn insert(&mut self, entry: Arc<Entry>) {
        // A bucket never has as many entries as that: they would not fit
        // in the memory there is.
        let at = self.base.wrapping_add(self.fresh.len() as u32);
        entry.fresh_at.store(at, Ordering::Relaxed);
        self.all.insert(entry.clone());
        self.fresh.push_back(entry);
    }

    /// Takes out `entry`, which is the one of its key.
    pub(crate) fn remove(&mut self, entry: &Entry) {
        self.all.remove(&entry.key);
        if entry.ordered.load(Ordering::Relaxed) {
            self.ordered.remove(&entry.key);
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
            self.give_back();
        }
    }

    /// Takes out `entry`, which has its place in the order, but for that
    /// place: [`Keys::sweep`] follows before the bucket is let go.
    pub(crate) fn remove_but_place(&mut self, entry: &Entry) {
        self.all.remove(&entry.key);
    }

    /// Takes out of the order those from `first` to `last` which have left.
    pub(crate) fn sweep(&mut self, first: &[u8], last: &[u8]) {
        self.ordered.sweep(first, last);
    }

    /// Gives back the room of a table which has been much fuller.
    fn give_back(&mut self) {
        if self.fresh.capacity() > SPARE && self.fresh.len() < self.fresh.capacity() / 8 {
            self.fresh.shrink_to(2 * self.fresh.len());
        }
    }

    /// All entries, in no order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Arc<Entry>> {
        self.all.iter()
    }

    /// Whether all have their place in the order.
    pub(crate) fn is_ordered(&self) -> bool {
        self.fresh.is_empty()
    }

    /// Gives up to `most` of the new ones their place.
    pub(crate) fn order_some(&mut self, most: usize) {
        for _ in 0..most {
            let Some(entry) = self.fresh.pop_front() else {
                break;
            };
            self.base = self.base.wrapping_add(1);
            entry.ordered.store(true, Ordering::Relaxed);
            self.ordered.insert(entry);
        }
        self.give_back();
    }

    /// The entries behind `after`, all of them without it, in the order of
    /// their keys, as far as they have their place in it.
    pub(crate) fn behind(&self, after: Option<&[u8]>) -> impl Iterator<Item = &Arc<Entry>> {
        debug_assert!(self.is_ordered());
        self.ordered.behind(after)
    }
}

#[cfg(test)]
mod tests;
