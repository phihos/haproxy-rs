//! The order in which the entries of a table were last updated, which is what
//! peers are taught from.
//! C: stick_table.c: stktable_touch_with_exp(), stktable_add_pend_updates(),
//! `struct stktable`: updates, update, localupdate
//!
//! An update number is 32 bits which go round. An entry changed here takes the
//! next number; one learnt from a peer takes it shifted by half the range, so
//! that it is only sent to a peer which asks for all there is.
//!
//! An entry leaves the order when it leaves the table. A walker holds what it
//! is given, so that neither happens under its hands.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use parking_lot::Mutex;

use crate::entry::{Entry, EntryRef};
use crate::table::Table;

/// It has a place.
const PLACED: u8 = 1;
/// A peer has been shown it since it took its place (`seen`).
const SEEN: u8 = 2;
/// It was changed here (`updt_is_local`).
const LOCAL: u8 = 4;

/// What the peers of a table are.
const HALF: u32 = 1 << 31;

#[derive(Default)]
struct Updates {
    order: BTreeMap<u32, Arc<Entry>>,
    /// The last number given.
    last: u32,
    /// The last number given to a change made here.
    last_local: u32,
}

/// The updates of a table which is shared with peers.
pub(crate) struct Sync {
    updates: Mutex<Updates>,
    /// Told after an entry has taken a place.
    wake: Box<dyn Fn() + Send + std::marker::Sync>,
}

impl fmt::Debug for Sync {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sync")
    }
}

impl Updates {
    fn place(&mut self, entry: &Arc<Entry>, number: u32, state: u8) {
        if entry.update_state.load(Ordering::Relaxed) & PLACED != 0 {
            self.order.remove(&entry.update.load(Ordering::Relaxed));
        }
        entry.update.store(number, Ordering::Relaxed);
        entry.update_state.store(state | PLACED, Ordering::Release);
        if let Some(other) = self.order.insert(number, entry.clone()) {
            // The numbers have gone round: the other one gives way.
            other.update_state.store(0, Ordering::Release);
        }
    }
}

impl Table {
    /// Has the table keep the order of its updates from now on and call `wake`
    /// whenever a change made here is added. Who applies what a peer sent tells of
    /// it once for a batch. A second call does nothing.
    pub fn share(&self, wake: Box<dyn Fn() + Send + std::marker::Sync>) {
        let _ = self.sync.set(Sync {
            updates: Mutex::default(),
            wake,
        });
    }

    pub(crate) fn updated_here(&self, entry: &Arc<Entry>) {
        let Some(sync) = self.sync.get() else {
            return;
        };
        let state = entry.update_state.load(Ordering::Acquire);
        // It has a place which no peer has been shown yet.
        if state & (PLACED | SEEN | LOCAL) == PLACED | LOCAL {
            return;
        }
        {
            let mut updates = sync.updates.lock();
            let state = entry.update_state.load(Ordering::Acquire);
            if state & (PLACED | SEEN | LOCAL) == PLACED | LOCAL {
                return;
            }
            updates.last = updates.last.wrapping_add(1);
            updates.last_local = updates.last;
            let number = updates.last;
            updates.place(entry, number, LOCAL);
        }
        (sync.wake)();
    }

    pub(crate) fn updated_there(&self, entry: &Arc<Entry>) {
        let Some(sync) = self.sync.get() else {
            return;
        };
        {
            let mut updates = sync.updates.lock();
            if entry.update_state.load(Ordering::Acquire) & PLACED != 0 {
                // At least the peer which sent it has it.
                entry.update_state.fetch_or(SEEN, Ordering::Release);
                return;
            }
            updates.last = updates.last.wrapping_add(1);
            let number = updates.last.wrapping_add(HALF);
            updates.place(entry, number, 0);
        }
    }

    /// Takes `entry`, which its bucket is about to drop, out of the order.
    /// False if a walker has taken hold of it meanwhile.
    pub(crate) fn forget(&self, entry: &Entry) -> bool {
        let Some(sync) = self.sync.get() else {
            return true;
        };
        if entry.update_state.load(Ordering::Acquire) & PLACED == 0 {
            return true;
        }
        let mut updates = sync.updates.lock();
        if entry.refs.load(Ordering::Acquire) != 0 {
            return false;
        }
        if entry.update_state.load(Ordering::Acquire) & PLACED != 0 {
            updates.order.remove(&entry.update.load(Ordering::Relaxed));
            entry.update_state.store(0, Ordering::Release);
        }
        true
    }

    /// The number of the last change made here (`localupdate`).
    pub fn local_update(&self) -> u32 {
        self.sync.get().map_or(0, |s| s.updates.lock().last_local)
    }

    /// The last number given (`update`).
    pub fn last_update(&self) -> u32 {
        self.sync.get().map_or(0, |s| s.updates.lock().last)
    }

    /// The first update of number `from` or later, with its number.
    pub fn update_from(self: &Arc<Self>, from: u32) -> Option<(u32, EntryRef)> {
        let updates = self.sync.get()?.updates.lock();
        let (&number, entry) = updates.order.range(from..).next()?;
        Some((number, EntryRef::hold(self, entry)))
    }

    /// The update of the smallest number.
    pub fn first_update(self: &Arc<Self>) -> Option<(u32, EntryRef)> {
        self.update_from(0)
    }
}

/// An entry an update from a peer has changed, which has yet to take its place
/// among the updates. It does not hold the entry: a full table may drop it, and
/// then it takes none.
pub struct Later {
    table: Arc<Table>,
    entry: Arc<Entry>,
}

impl Later {
    /// `stktable_add_pend_updates`
    pub fn place(self) {
        let bucket = self.table.buckets[usize::from(self.entry.bucket)].read();
        // The lock keeps it in the table while it is placed.
        let found = bucket.keys.get(&self.entry.key[..]);
        if found.is_some_and(|found| Arc::ptr_eq(&found.0, &self.entry)) {
            self.table.updated_there(&self.entry);
        }
    }
}

impl EntryRef {
    /// Like [`EntryRef::touch_remote`], but an entry which has no place yet is
    /// given back, to be placed later: a lesson written meanwhile does not have
    /// it.
    pub fn touch_remote_later(&self) -> Option<Later> {
        self.table.sync.get()?;
        if self.entry.update_state.load(Ordering::Acquire) & PLACED != 0 {
            self.table.updated_there(&self.entry);
            return None;
        }
        Some(Later {
            table: self.table.clone(),
            entry: self.entry.clone(),
        })
    }

    /// A peer is being sent the entry (`seen`): its next change takes a new
    /// place.
    pub fn shown_to_peer(&self) {
        if self.entry.update_state.load(Ordering::Relaxed) & SEEN == 0 {
            self.entry.update_state.fetch_or(SEEN, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KeyType, KeyValue, Settings};
    use std::sync::atomic::AtomicU32;

    fn table(woken: &Arc<AtomicU32>) -> Arc<Table> {
        let mut settings = Settings::new(b"t".to_vec(), KeyType::Str, 4);
        settings.expire = 1000;
        let table = Table::new(settings);
        let woken = woken.clone();
        table.share(Box::new(move || {
            woken.fetch_add(1, Ordering::Relaxed);
        }));
        table
    }

    fn entry(table: &Arc<Table>, key: &[u8]) -> EntryRef {
        let key = table.key(KeyValue::Str(key)).expect("a string");
        table.entry(&key, 1).expect("room")
    }

    #[test]
    fn an_entry_which_goes_early_is_told_of() {
        let woken = Arc::new(AtomicU32::new(0));
        let table = table(&woken);
        let sooner = Arc::new(AtomicU32::new(0));
        let told = sooner.clone();
        table.when_sooner(move || {
            told.fetch_add(1, Ordering::Relaxed);
        });
        assert_eq!(table.expire(1), Some(1001));
        for (key, expire) in [(b"a", 1001), (b"b", 2)] {
            let made = table.entry_from_peer::<()>(1, expire, || Ok(&key[..]));
            assert!(matches!(made, Ok(Some(_))));
        }
        assert_eq!(sooner.load(Ordering::Relaxed), 1);
    }

    fn order(table: &Arc<Table>) -> Vec<(u32, Vec<u8>)> {
        let mut at = 0;
        let mut all = Vec::new();
        while let Some((number, entry)) = table.update_from(at) {
            all.push((number, entry.key().to_vec()));
            let Some(next) = number.checked_add(1) else {
                break;
            };
            at = next;
        }
        all
    }

    #[test]
    fn a_change_moves_an_entry_only_after_a_peer_saw_it() {
        let woken = Arc::new(AtomicU32::new(0));
        let table = table(&woken);
        let (a, b) = (entry(&table, b"a"), entry(&table, b"b"));
        assert!(order(&table).is_empty());
        a.touch(1);
        b.touch(1);
        a.touch(1);
        assert_eq!(order(&table), [(1, b"a".to_vec()), (2, b"b".to_vec())]);
        assert_eq!(woken.load(Ordering::Relaxed), 2);
        a.shown_to_peer();
        a.touch(1);
        assert_eq!(order(&table), [(2, b"b".to_vec()), (3, b"a".to_vec())]);
        assert_eq!(table.local_update(), 3);
    }

    #[test]
    fn what_a_peer_sent_is_half_the_range_away() {
        let table = table(&Arc::new(AtomicU32::new(0)));
        let a = entry(&table, b"a");
        a.touch_remote();
        a.touch_remote();
        assert_eq!(order(&table), [(HALF + 1, b"a".to_vec())]);
        assert_eq!((table.local_update(), table.last_update()), (0, 1));
        // A change made here brings it back.
        a.touch(1);
        assert_eq!(order(&table), [(2, b"a".to_vec())]);
    }

    #[test]
    fn placed_later_unless_it_has_left() {
        let table = table(&Arc::new(AtomicU32::new(0)));
        let first = entry(&table, b"a").touch_remote_later().expect("new");
        let gone = entry(&table, b"b").touch_remote_later().expect("new");
        assert!(order(&table).is_empty());
        assert!(entry(&table, b"b").kill());
        first.place();
        gone.place();
        assert_eq!(order(&table), [(HALF + 1, b"a".to_vec())]);
        assert!(entry(&table, b"a").touch_remote_later().is_none());
    }

    #[test]
    fn what_leaves_the_table_leaves_the_order() {
        let table = table(&Arc::new(AtomicU32::new(0)));
        for key in [b"a", b"b", b"c"] {
            entry(&table, key).touch(1);
        }
        assert!(entry(&table, b"a").kill());
        assert_eq!(order(&table).len(), 2);
        table.expire(5000);
        assert!(order(&table).is_empty());
        for n in 0..50u32 {
            entry(&table, n.to_string().as_bytes()).touch(1);
        }
        assert_eq!(order(&table).len(), table.used() as usize);
        assert!(table.used() <= 4);
    }
}
