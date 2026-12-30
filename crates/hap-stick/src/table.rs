//! The entries of a table, in buckets with one lock each.
//! C: stick_table.c: stktable_get_entry(), stktable_lookup_key(),
//! stksess_new(), stktable_trash_oldest(), process_tables_expire()

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, RandomState};
use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};

use hap_core::freq::tick;
use parking_lot::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use xxhash_rust::xxh32::xxh32;
use xxhash_rust::xxh64::xxh64;

use crate::entry::{Entry, EntryRef};
use crate::key::Key;
use crate::settings::{DataType, Settings};
use crate::sync::Sync;
use crate::values::{Data, Layout, Values};

/// `CONFIG_HAP_TBL_BUCKETS` of the reference. `show table` lists bucket by
/// bucket, so the number and the hash are part of its output.
const BUCKETS: usize = 64;
/// `STKTABLE_MAX_UPDATES_AT_ONCE`
const AT_ONCE: usize = 100;

/// What the entries of a bucket are ordered by: the key, its first bytes held
/// apart so that most comparisons need not look at the entry itself.
pub(crate) trait Ordered {
    fn order(&self) -> (u128, &[u8]);
}

/// The first sixteen bytes of `key` as a number, which orders as they do.
fn head(key: &[u8]) -> u128 {
    let mut head = [0; 16];
    let taken = key.len().min(head.len());
    head[..taken].copy_from_slice(&key[..taken]);
    u128::from_be_bytes(head)
}

/// A key which is looked for.
struct Sought<'a>(u128, &'a [u8]);

impl<'a> Sought<'a> {
    fn new(key: &'a [u8]) -> Sought<'a> {
        Sought(head(key), key)
    }
}

impl Ordered for Sought<'_> {
    fn order(&self) -> (u128, &[u8]) {
        (self.0, self.1)
    }
}

impl PartialEq for dyn Ordered + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.order() == other.order()
    }
}

impl Eq for dyn Ordered + '_ {}

impl PartialOrd for dyn Ordered + '_ {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for dyn Ordered + '_ {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.order().cmp(&other.order())
    }
}

/// An entry in the set of a bucket.
#[derive(Debug)]
pub(crate) struct ByKey(u128, pub(crate) Arc<Entry>);

impl ByKey {
    fn new(entry: Arc<Entry>) -> ByKey {
        ByKey(head(&entry.key), entry)
    }
}

impl Ordered for ByKey {
    fn order(&self) -> (u128, &[u8]) {
        (self.0, &self.1.key)
    }
}

impl<'a> Borrow<dyn Ordered + 'a> for ByKey {
    fn borrow(&self) -> &(dyn Ordered + 'a) {
        self
    }
}

impl PartialEq for ByKey {
    fn eq(&self, other: &ByKey) -> bool {
        self.order() == other.order()
    }
}

impl Eq for ByKey {}

impl PartialOrd for ByKey {
    fn partial_cmp(&self, other: &ByKey) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ByKey {
    fn cmp(&self, other: &ByKey) -> std::cmp::Ordering {
        self.order().cmp(&other.order())
    }
}

/// A place in the queue of expirations: the tick, then the order of queuing.
type Place = (u32, u64);

#[derive(Debug, Default)]
pub(crate) struct Bucket {
    pub(crate) keys: BTreeSet<ByKey>,
    queue: BTreeMap<Place, Arc<Entry>>,
}

impl Bucket {
    /// The entry of `key`.
    pub(crate) fn get(&self, key: &[u8]) -> Option<&Arc<Entry>> {
        let sought = Sought::new(key);
        let found = self.keys.get(&sought as &dyn Ordered);
        found.map(|found| &found.1)
    }

    /// Takes the entry of `key` out of the set.
    fn drop_key(&mut self, entry: &Entry) {
        let sought = Sought::new(&entry.key);
        self.keys.remove(&sought as &dyn Ordered);
        entry.gone.store(true, Ordering::Relaxed);
    }

    /// The first place at `from` or later.
    fn place_from(&self, from: Place) -> Option<Place> {
        self.queue.range(from..).next().map(|(&place, _)| place)
    }

    /// The oldest place as seen at `now`: the ticks wrap, so what is up to
    /// half their range behind comes first.
    fn oldest(&self, now: u32) -> Option<Place> {
        let from = (now.wrapping_sub(tick::LOOK_BACK), 0);
        self.place_from(from).or_else(|| self.place_from((0, 0)))
    }

    fn remove(&mut self, entry: &Entry) {
        let place = (
            entry.queued_at.load(Ordering::Relaxed),
            entry.queued_seq.load(Ordering::Relaxed),
        );
        self.queue.remove(&place);
        self.drop_key(entry);
    }
}

/// What [`Table::when_sooner`] was given.
struct Sooner(Box<dyn Fn() + Send + std::marker::Sync>);

impl std::fmt::Debug for Sooner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sooner")
    }
}

/// A stick table.
#[derive(Debug)]
pub struct Table {
    settings: Settings,
    layout: Layout,
    seed: u32,
    pub(crate) buckets: Box<[RwLock<Bucket>]>,
    /// Entries, those being made included (`current`).
    used: AtomicU32,
    /// Numbers the places in the queues.
    queued: AtomicU64,
    random: AtomicU32,
    /// The order of the updates, of a table which peers are told of.
    pub(crate) sync: std::sync::OnceLock<Sync>,
    /// The tick [`Table::expire`] has asked to be called at again, and what
    /// tells its caller of an entry made to go before that.
    planned: AtomicU32,
    sooner: std::sync::OnceLock<Sooner>,
}

impl Table {
    pub fn new(settings: Settings) -> Arc<Table> {
        let layout = Layout::new(&settings.stores);
        let seed = xxh64(&settings.name, 0) as u32;
        Arc::new(Table {
            layout,
            seed,
            buckets: (0..BUCKETS).map(|_| RwLock::default()).collect(),
            used: AtomicU32::new(0),
            queued: AtomicU64::new(0),
            // As the reference, another walk in every process.
            random: AtomicU32::new(RandomState::new().hash_one(seed) as u32 | 1),
            settings,
            sync: std::sync::OnceLock::new(),
            planned: AtomicU32::new(0),
            sooner: std::sync::OnceLock::new(),
        })
    }

    /// Has `wake` called whenever an entry is made which goes before the tick
    /// [`Table::expire`] last asked to be called at.
    pub fn when_sooner(&self, wake: impl Fn() + Send + std::marker::Sync + 'static) {
        let _ = self.sooner.set(Sooner(Box::new(wake)));
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub(crate) fn layout(&self) -> &Layout {
        &self.layout
    }

    /// Whether entries hold `data`.
    pub fn stores(&self, data: DataType) -> bool {
        self.layout.has(data)
    }

    /// The number of elements of `data`, 0 if it is not stored.
    pub fn elements(&self, data: DataType) -> u32 {
        self.layout.elements(data)
    }

    /// The period of a rate in milliseconds.
    pub fn period(&self, data: DataType) -> u32 {
        self.layout.period(data)
    }

    /// The number of entries (`used`).
    pub fn used(&self) -> u32 {
        self.used.load(Ordering::Relaxed)
    }

    fn bucket_of(&self, key: &[u8]) -> usize {
        xxh32(key, self.seed) as usize % BUCKETS
    }

    /// The entry of `key`, if there is one. Looking does not keep it alive.
    pub fn lookup(self: &Arc<Self>, key: &Key) -> Option<EntryRef> {
        self.find(key.bytes())
    }

    /// The entry with the key of `other`, an entry of a table with the same
    /// type and size of keys (`stktable_lookup`).
    pub fn lookup_same(self: &Arc<Self>, other: &EntryRef) -> Option<EntryRef> {
        self.find(other.key())
    }

    fn find(self: &Arc<Self>, key: &[u8]) -> Option<EntryRef> {
        let bucket = self.buckets[self.bucket_of(key)].read();
        let found = bucket.get(key)?;
        Some(EntryRef::hold(self, found))
    }

    /// The entry of `key`, made if there is none (`stktable_get_entry`). A
    /// full table drops its oldest entries for a new one; `None` if it cannot:
    /// with `nopurge`, or if it finds only entries which are held.
    pub fn entry(self: &Arc<Self>, key: &Key, now: u32) -> Option<EntryRef> {
        if let Some(found) = self.find(key.bytes()) {
            return Some(found);
        }
        // Room first, then the entry: the count bounds the table.
        if !self.reserve(now) {
            return None;
        }
        let stored = self.stored(key.bytes());
        // C: the bucket is that of the key asked for, even where the stored
        // one is shorter.
        let at = self.bucket_of(key.bytes());
        Some(self.insert(at, stored, tick::add(now, self.settings.expire)))
    }

    /// Takes the room of an entry which is to be stored later (`stksess_new`).
    /// It counts in [`Table::used`] from now on, also if there is an entry of
    /// the key already, and a full table makes room for it now; `None` if it
    /// cannot.
    pub fn new_entry(self: &Arc<Self>, key: &Key, now: u32) -> Option<NewEntry> {
        if !self.reserve(now) {
            return None;
        }
        Some(NewEntry {
            table: self.clone(),
            bucket: self.bucket_of(key.bytes()),
            key: self.stored(key.bytes()).into(),
            expire: tick::add(now, self.settings.expire),
            stored: false,
        })
    }

    /// What an update from a peer does (`stksess_new`, then
    /// `stktable_set_entry`): a full table makes room before the key is even
    /// read, and takes no update if it cannot. A new entry expires at
    /// `expire`. `key` gives the key as the table keeps it.
    pub fn entry_from_peer<'k, E>(
        self: &Arc<Self>,
        now: u32,
        expire: u32,
        key: impl FnOnce() -> Result<&'k [u8], E>,
    ) -> Result<Option<EntryRef>, E> {
        if !self.reserve(now) {
            return Ok(None);
        }
        match key() {
            Ok(key) => Ok(Some(self.insert(self.bucket_of(key), key, expire))),
            Err(error) => {
                self.used.fetch_sub(1, Ordering::Relaxed);
                Err(error)
            }
        }
    }

    /// Takes the room of one entry.
    fn reserve(&self, now: u32) -> bool {
        let before = self.used.fetch_add(1, Ordering::Relaxed);
        if before >= self.settings.size && (self.settings.no_purge || self.trash_oldest(now) == 0) {
            self.used.fetch_sub(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// The entry of `key` in bucket `at`, made to expire at `expire` if there
    /// is none. Room has been reserved for it.
    fn insert(self: &Arc<Self>, at: usize, key: &[u8], expire: u32) -> EntryRef {
        let mut bucket = self.buckets[at].write();
        if let Some(found) = bucket.get(key) {
            // there already, or made by another thread meanwhile
            self.used.fetch_sub(1, Ordering::Relaxed);
            return EntryRef::hold(self, found);
        }
        let entry = Arc::new(Entry {
            key: key.into(),
            bucket: at as u8,
            refs: AtomicU32::new(0),
            expire: AtomicU32::new(expire),
            queued_at: AtomicU32::new(0),
            queued_seq: AtomicU64::new(0),
            data: RwLock::new(self.layout.empty()),
            update: AtomicU32::new(0),
            update_state: AtomicU8::new(0),
            gone: AtomicBool::new(false),
        });
        self.queue(&mut bucket, &entry, expire);
        bucket.keys.insert(ByKey::new(entry.clone()));
        let made = EntryRef::hold(self, &entry);
        drop(bucket);
        // Only a peer makes an entry which goes before those there are.
        if let Some(sooner) = self.sooner.get()
            && tick::is_before(expire, self.planned.load(Ordering::Acquire))
        {
            (sooner.0)();
        }
        made
    }

    /// Puts `entry` in the queue of its bucket, behind those of the same tick.
    fn queue(&self, bucket: &mut Bucket, entry: &Arc<Entry>, at: u32) -> Place {
        let place = (at, self.queued.fetch_add(1, Ordering::Relaxed));
        entry.queued_at.store(place.0, Ordering::Relaxed);
        entry.queued_seq.store(place.1, Ordering::Relaxed);
        bucket.queue.insert(place, entry.clone());
        place
    }

    /// Removes `entry` once `release` has given up the caller's hold, unless
    /// somebody else holds it.
    pub(crate) fn remove_after(
        &self,
        entry: &Arc<Entry>,
        release: impl FnOnce(),
        wanted: impl FnOnce(&Entry) -> bool,
    ) -> bool {
        let mut bucket = self.buckets[usize::from(entry.bucket)].write();
        release();
        // Only the entry which is still the key's: it may have been removed
        // and the key used again.
        let there = bucket
            .get(&entry.key)
            .is_some_and(|found| Arc::ptr_eq(found, entry));
        if !there
            || entry.refs.load(Ordering::Acquire) != 0
            || !wanted(entry)
            || !self.forget(entry)
        {
            return false;
        }
        bucket.remove(entry);
        self.used.fetch_sub(1, Ordering::Relaxed);
        true
    }

    fn random(&self, below: u32) -> u32 {
        let mut x = self.random.load(Ordering::Relaxed);
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.random.store(x, Ordering::Relaxed);
        ((u64::from(x) * u64::from(below)) >> 32) as u32
    }

    /// Drops some of the oldest entries that nobody holds, also with
    /// `nopurge` (`stktable_trash_oldest`): from a random bucket on, the first
    /// which has something to drop gives at most two of them, and at most 200
    /// entries are looked at. Returns how many it removed, which makes room in
    /// a full table.
    pub fn trash_oldest(&self, now: u32) -> usize {
        let per_bucket = AT_ONCE.div_ceil(BUCKETS);
        let mut search = 2 * AT_ONCE;
        let first = self.random(BUCKETS as u32 - 1) as usize;
        let mut removed = 0;
        let mut waited = false;
        for turn in 0..BUCKETS {
            let at = (first + turn) % BUCKETS;
            let mut bucket = match self.buckets[at].try_write() {
                Some(bucket) => bucket,
                None if waited => break,
                None => {
                    waited = true;
                    self.buckets[at].write()
                }
            };
            let mut next = bucket.oldest(now);
            let mut wrapped = false;
            while removed < per_bucket {
                let Some(place) = next.or_else(|| {
                    let again = !std::mem::replace(&mut wrapped, true);
                    again.then(|| bucket.place_from((0, 0))).flatten()
                }) else {
                    break;
                };
                if search == 0 {
                    break;
                }
                search -= 1;
                let Some(entry) = bucket.queue.remove(&place) else {
                    break;
                };
                next = bucket.place_from((place.0, place.1.wrapping_add(1)));
                let expire = entry.expire.load(Ordering::Relaxed);
                let held = entry.refs.load(Ordering::Acquire) != 0;
                if expire != place.0 || held || !self.forget(&entry) {
                    // used since it was queued, or in use: queue it again
                    let again = self.queue(&mut bucket, &entry, expire);
                    // It may still be the oldest, and is then the next one
                    // again. C: stktable_trash_oldest, after `requeue`
                    next = next
                        .or_else(|| bucket.place_from((0, 0)))
                        .filter(|n| !tick::is_before(again.0, n.0))
                        .or(Some(again));
                } else {
                    bucket.drop_key(&entry);
                    self.used.fetch_sub(1, Ordering::Relaxed);
                    removed += 1;
                }
                if waited {
                    break;
                }
            }
            if removed > 0 || search == 0 {
                break;
            }
        }
        removed
    }

    /// Removes what has expired, about a hundred entries per bucket at most
    /// (`process_tables_expire`). Returns when to call it again: a tick not
    /// after `now` if there is more to do, and never one later than `expire`
    /// from now, so that entries made meanwhile need no wake-up. `None` for a
    /// table without `expire`.
    pub fn expire(&self, now: u32) -> Option<u32> {
        let mut run = self.expiry(now)?;
        loop {
            if let Some(next) = run.step() {
                return Some(next);
            }
        }
    }

    /// [`Table::expire`] a few buckets at a time, so that the caller can give
    /// others their turn between.
    pub fn expiry(&self, now: u32) -> Option<Expiry<'_>> {
        let lifetime = self.settings.expire;
        if lifetime == 0 {
            return None;
        }
        let next = tick::add(now, lifetime);
        // What is made while the buckets are gone through is told of too.
        self.planned.store(next, Ordering::Release);
        Some(Expiry {
            table: self,
            now,
            at: 0,
            next,
        })
    }

    /// Returns when the bucket's oldest entry is due.
    fn expire_bucket(&self, mut bucket: RwLockWriteGuard<'_, Bucket>, now: u32) -> Option<u32> {
        for _ in 0..=AT_ONCE {
            let place = bucket.oldest(now)?;
            if tick::is_before(now, place.0) {
                return Some(place.0);
            }
            let entry = bucket.queue.remove(&place)?;
            let held = entry.refs.load(Ordering::Acquire) != 0;
            let mut expire = entry.expire.load(Ordering::Relaxed);
            if held && tick::is_expired(expire, now) {
                expire = tick::add(now, self.settings.expire);
                entry.expire.store(expire, Ordering::Relaxed);
            }
            if tick::is_expired(expire, now) && self.forget(&entry) {
                bucket.drop_key(&entry);
                self.used.fetch_sub(1, Ordering::Relaxed);
            } else {
                self.queue(&mut bucket, &entry, expire);
            }
        }
        bucket.oldest(now).map(|place| place.0)
    }

    /// The entry whose [`EntryRef::address`] is `address`, found by looking
    /// at all of them (`stktable_lookup_ptr`).
    pub fn entry_at(self: &Arc<Self>, address: usize) -> Option<EntryRef> {
        self.buckets.iter().find_map(|bucket| {
            let bucket = bucket.read();
            let mut entries = bucket.keys.iter();
            let found = entries.find(|e| Arc::as_ptr(&e.1) as usize == address)?;
            Some(EntryRef::hold(self, &found.1))
        })
    }

    /// The next entry after `after` which `wanted` picks by its values, or
    /// which has expired, so that releasing it removes it as a walk past it
    /// does. As [`Table::walk`], but those passed over are only looked at,
    /// all of a bucket under one lock.
    pub fn walk_where(
        self: &Arc<Self>,
        after: Option<&EntryRef>,
        now: u32,
        mut wanted: impl FnMut(&Values<'_, RwLockReadGuard<'_, Data>>) -> bool,
    ) -> Option<EntryRef> {
        let (first, mut key) = match after {
            Some(entry) => (usize::from(entry.entry.bucket), Some(entry.key())),
            None => (0, None),
        };
        let expires = self.settings.expire != 0;
        for at in first..BUCKETS {
            let bucket = self.buckets[at].read();
            let sought = key.take().map(Sought::new);
            let from = sought.as_ref().map_or(Bound::Unbounded, |sought| {
                Bound::Excluded(sought as &dyn Ordered)
            });
            let found = bucket
                .keys
                .range::<dyn Ordered, _>((from, Bound::Unbounded))
                .find(|found| {
                    let expire = found.1.expire.load(Ordering::Relaxed);
                    expires && tick::is_expired(expire, now) || wanted(&self.values_of(&found.1))
                });
            if let Some(found) = found {
                return Some(EntryRef::hold(self, &found.1));
            }
        }
        None
    }

    fn values_of<'a>(&'a self, entry: &'a Entry) -> Values<'a, RwLockReadGuard<'a, Data>> {
        Values {
            layout: &self.layout,
            data: entry.data.read(),
        }
    }

    /// `clear table`: removes each entry which `wanted` picks and nobody
    /// holds, in one go, bucket by bucket. C looks for a holder of the entry
    /// after it in its bucket too, and leaves it if that one has one.
    pub fn clear_where(
        &self,
        mut wanted: impl FnMut(&Values<'_, RwLockReadGuard<'_, Data>>) -> bool,
    ) {
        let held = |entry: &Entry| entry.refs.load(Ordering::Acquire) != 0;
        let mut doomed = Vec::new();
        for bucket in &self.buckets {
            let mut bucket = bucket.write();
            let Bucket { keys, queue } = &mut *bucket;
            doomed.clear();
            let mut entries = keys.iter().peekable();
            while let Some(entry) = entries.next() {
                let entry = &entry.1;
                let free = !held(entry) && !entries.peek().is_some_and(|next| held(&next.1));
                doomed.push(free && wanted(&self.values_of(entry)) && self.forget(entry));
            }
            let mut doomed = doomed.iter();
            let mut removed = 0;
            keys.retain(|entry| {
                let go = doomed.next() == Some(&true);
                if go {
                    entry.1.gone.store(true, Ordering::Relaxed);
                    let place = (
                        entry.1.queued_at.load(Ordering::Relaxed),
                        entry.1.queued_seq.load(Ordering::Relaxed),
                    );
                    queue.remove(&place);
                    removed += 1;
                }
                !go
            });
            self.used.fetch_sub(removed, Ordering::Relaxed);
        }
    }

    /// The entry after `after`, the first one without it: bucket by bucket,
    /// in the order of the keys in each, which is the order of `show table`.
    /// The table may change between the calls; hold the last entry to keep the
    /// place.
    pub fn walk(self: &Arc<Self>, after: Option<&EntryRef>) -> Option<EntryRef> {
        let (first, mut key) = match after {
            Some(entry) => (usize::from(entry.entry.bucket), Some(entry.key())),
            None => (0, None),
        };
        for at in first..BUCKETS {
            let bucket = self.buckets[at].read();
            let found = match key.take() {
                Some(key) => {
                    let sought = Sought::new(key);
                    let after = Bound::Excluded(&sought as &dyn Ordered);
                    bucket
                        .keys
                        .range::<dyn Ordered, _>((after, Bound::Unbounded))
                        .next()
                }
                None => bucket.keys.first(),
            };
            if let Some(found) = found {
                return Some(EntryRef::hold(self, &found.1));
            }
        }
        None
    }
}

/// How many buckets one [`Expiry::step`] goes through: at most some 800
/// entries, about a millisecond.
const EXPIRY_STEP: usize = 8;

/// A pass of [`Table::expire`] over the buckets.
#[derive(Debug)]
pub struct Expiry<'a> {
    table: &'a Table,
    now: u32,
    at: usize,
    next: u32,
}

impl Expiry<'_> {
    /// Goes through the next buckets; once all are done, what
    /// [`Table::expire`] returns.
    pub fn step(&mut self) -> Option<u32> {
        let table = self.table;
        let end = (self.at + EXPIRY_STEP).min(BUCKETS);
        for bucket in &table.buckets[self.at..end] {
            if let Some(at) = table.expire_bucket(bucket.write(), self.now)
                && tick::is_before(at, self.next)
            {
                self.next = at;
            }
        }
        self.at = end;
        (end == BUCKETS).then(|| {
            table.planned.store(self.next, Ordering::Release);
            self.next
        })
    }
}

/// An entry which is not in its table yet, see [`Table::new_entry`]. Dropping
/// it gives its room back (`stksess_free`).
#[derive(Debug)]
pub struct NewEntry {
    table: Arc<Table>,
    bucket: usize,
    key: Box<[u8]>,
    expire: u32,
    stored: bool,
}

impl NewEntry {
    pub fn table(&self) -> &Arc<Table> {
        &self.table
    }

    /// Puts it into the table, unless the key has an entry by now, and holds
    /// the one there is (`stktable_set_entry`).
    pub fn store(mut self) -> EntryRef {
        self.stored = true;
        self.table.insert(self.bucket, &self.key, self.expire)
    }
}

impl Drop for NewEntry {
    fn drop(&mut self) {
        if !self.stored {
            self.table.used.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests;
