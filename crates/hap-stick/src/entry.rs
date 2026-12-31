//! One entry and the handle that holds it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

use hap_core::freq::tick;
use parking_lot::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::key::Stored;
use crate::table::Table;
use crate::values::{Data, Values};

#[derive(Debug)]
pub(crate) struct Entry {
    pub(crate) key: Stored,
    /// That of the key it was asked for with.
    pub(crate) bucket: u8,
    /// The holders (`ref_cnt`). It only grows under the lock of the bucket or
    /// from another holder, so none are there when the writer of the bucket
    /// sees none.
    pub(crate) refs: AtomicU32,
    /// The tick it expires at.
    pub(crate) expire: AtomicU32,
    /// Its place among the bucket's expirations, changed under its write lock.
    pub(crate) queued_at: AtomicU32,
    pub(crate) queued_seq: AtomicU32,
    /// Its place among the bucket's keys which are not ordered yet, changed
    /// under the bucket's write lock.
    pub(crate) fresh_at: AtomicU32,
    /// Its key has its place in the order, and `fresh_at` says nothing.
    pub(crate) ordered: AtomicBool,
    pub(crate) data: RwLock<Data>,
    /// Its place in the order of updates and what is known of it, see
    /// [`crate::sync`]. Changed under the lock of the updates.
    pub(crate) update: AtomicU32,
    pub(crate) update_state: AtomicU8,
    /// It is in its table no more.
    pub(crate) gone: AtomicBool,
    /// Its shard among the peers, from 1; 0 until it has been asked for.
    pub(crate) shard: AtomicU32,
}

/// Holds an entry of a table: it is neither evicted nor expired while this
/// exists. Cloning it is one more holder, which `trackers` counts.
#[derive(Debug)]
pub struct EntryRef {
    pub(crate) table: Arc<Table>,
    pub(crate) entry: Arc<Entry>,
}

impl EntryRef {
    /// Holds `entry`, found under the lock of its bucket.
    pub(crate) fn hold(table: &Arc<Table>, entry: &Arc<Entry>) -> EntryRef {
        entry.refs.fetch_add(1, Ordering::Relaxed);
        EntryRef {
            table: table.clone(),
            entry: entry.clone(),
        }
    }

    pub fn table(&self) -> &Arc<Table> {
        &self.table
    }

    /// The bytes of the key; see [`Table::key`].
    pub fn key(&self) -> &[u8] {
        &self.entry.key
    }

    /// Its shard among the peers (`stksess->shard`): what `of` gives for the
    /// key, asked once. The table's peers section, and with it the answer,
    /// never changes.
    pub fn shard(&self, of: impl FnOnce(&[u8]) -> u32) -> u32 {
        match self.entry.shard.load(Ordering::Relaxed) {
            0 => {
                let shard = of(&self.entry.key);
                self.entry.shard.store(shard, Ordering::Relaxed);
                shard
            }
            shard => shard,
        }
    }

    /// The tick it expires at.
    pub fn expires(&self) -> u32 {
        self.entry.expire.load(Ordering::Relaxed)
    }

    /// The milliseconds it has left (`show table`, `table_expire`).
    pub fn remaining(&self, now: u32) -> i32 {
        tick::remain(now, self.expires())
    }

    /// What names the entry to `ptr` on the command line (`%p` of its
    /// `struct stksess`).
    pub fn address(&self) -> usize {
        Arc::as_ptr(&self.entry) as usize
    }

    /// Whether both entries are kept in one bucket of one table.
    pub fn shares_bucket(&self, other: &EntryRef) -> bool {
        Arc::ptr_eq(&self.table, &other.table) && self.entry.bucket == other.entry.bucket
    }

    /// The holders, this one included.
    pub fn holders(&self) -> u32 {
        self.entry.refs.load(Ordering::Relaxed)
    }

    /// The values, locked for reading. The lock of an entry is not reentrant:
    /// drop what this gives before calling a method which counts or reads.
    pub fn values(&self) -> Values<'_, RwLockReadGuard<'_, Data>> {
        Values {
            layout: self.table.layout(),
            data: self.entry.data.read(),
        }
    }

    /// The values, locked for writing. Call [`EntryRef::touch`] after a change.
    pub fn values_mut(&self) -> Values<'_, RwLockWriteGuard<'_, Data>> {
        Values {
            layout: self.table.layout(),
            data: self.entry.data.write(),
        }
    }

    /// The entry has been used here: it lives another `expire`
    /// (`stktable_touch_local`). Everything which changes an entry ends here.
    pub fn touch(&self, now: u32) {
        let expire = tick::add(now, self.table.settings().expire);
        self.expire_at(expire);
        self.table.updated_here(&self.entry);
    }

    /// An update from a peer has changed it (`stktable_touch_remote`): it
    /// takes its place among the updates, if it has none.
    pub fn touch_remote(&self) {
        self.table.updated_there(&self.entry);
    }

    /// Sets the tick it expires at, as an update from a peer does
    /// (`stktable_touch_with_exp`). The entry moves in the queue when the
    /// expiry gets to its old place, so an earlier tick than it had takes
    /// effect only then.
    pub fn expire_at(&self, expire: u32) {
        self.entry.expire.store(expire, Ordering::Relaxed);
    }

    /// Stops holding it, and removes it if it has expired meanwhile and this
    /// was the last holder (`stksess_kill_if_expired`), as when a stream stops
    /// tracking.
    pub fn release(self, now: u32) {
        if self.table.settings().expire != 0 && tick::is_expired(self.expires(), now) {
            self.remove(|entry| tick::is_expired(entry.expire.load(Ordering::Relaxed), now));
        }
    }

    /// Stops holding it and removes it if nobody else holds it
    /// (`stksess_kill`). False if it stays.
    pub fn kill(self) -> bool {
        self.remove(|_| true)
    }

    fn remove(self, wanted: impl FnOnce(&Entry) -> bool) -> bool {
        let (table, entry) = (self.table.clone(), self.entry.clone());
        table.remove_after(&entry, || drop(self), wanted)
    }
}

impl Clone for EntryRef {
    fn clone(&self) -> EntryRef {
        EntryRef::hold(&self.table, &self.entry)
    }
}

impl Drop for EntryRef {
    fn drop(&mut self) {
        self.entry.refs.fetch_sub(1, Ordering::Release);
    }
}
