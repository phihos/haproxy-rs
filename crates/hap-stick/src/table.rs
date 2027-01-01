//! The entries of a table, in buckets with one lock each.
//! C: stick_table.c: stktable_get_entry(), stktable_lookup_key(),
//! stksess_new(), stktable_trash_oldest(), process_tables_expire()

use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

use hap_core::freq::tick;
use parking_lot::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use xxhash_rust::xxh32::xxh32;
use xxhash_rust::xxh64::xxh64;

use crate::entry::{Entry, EntryRef};
use crate::key::{Key, Stored};
use crate::keys::Keys;
use crate::settings::{DataType, Settings};
use crate::sorted::Sorted;
use crate::sync::Sync;
use crate::values::{Data, Layout, Values};

/// `CONFIG_HAP_TBL_BUCKETS` of the reference. `show table` lists bucket by
/// bucket, so the number and the hash are part of its output.
const BUCKETS: usize = 64;
/// `STKTABLE_MAX_UPDATES_AT_ONCE`
const AT_ONCE: usize = 100;
/// The most entries of a bucket which are looked at or cleared while its lock
/// is held: some tenth of a millisecond.
const HOLD: usize = 100;
/// The same for those put in order, each of which takes longer.
const ORDER_HOLD: usize = 64;

/// A place in the queue of expirations: the tick in the upper half, then the
/// order of queuing.
type Place = u64;

fn place(tick: u32, seq: u32) -> Place {
    u64::from(tick) << 32 | u64::from(seq)
}

fn tick_of(place: Place) -> u32 {
    (place >> 32) as u32
}

#[derive(Debug, Default)]
pub(crate) struct Bucket {
    pub(crate) keys: Keys,
    queue: Sorted<Place, Arc<Entry>>,
}

impl Bucket {
    /// The first place at `from` or later.
    fn place_from(&self, from: Place) -> Option<Place> {
        self.queue.first_from(from).map(|(place, _)| place)
    }

    /// The oldest place as seen at `now`: the ticks wrap, so what is up to
    /// half their range behind comes first.
    fn oldest(&self, now: u32) -> Option<Place> {
        let from = place(now.wrapping_sub(tick::LOOK_BACK), 0);
        self.place_from(from).or_else(|| self.place_from(0))
    }

    fn remove(&mut self, entry: &Entry) {
        self.queue.remove(queued_place(entry));
        self.drop_key(entry);
    }

    /// Takes the entry of `key` out of the set.
    fn drop_key(&mut self, entry: &Entry) {
        self.keys.remove(entry);
        entry.gone.store(true, Ordering::Relaxed);
    }
}

/// The place `entry` has in the queue of its bucket.
fn queued_place(entry: &Entry) -> Place {
    place(
        entry.queued_at.load(Ordering::Relaxed),
        entry.queued_seq.load(Ordering::Relaxed),
    )
}

/// What [`Table::when_sooner`] was given.
struct Sooner(Box<dyn Fn() + Send + std::marker::Sync>);

impl std::fmt::Debug for Sooner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sooner")
    }
}

/// Where a walk or a clear which is done a run at a time has come to.  It
/// holds nothing in the table: the next run goes on behind the key it keeps,
/// whether that key is still there or not.
#[derive(Debug, Default)]
pub struct Cursor {
    bucket: usize,
    passed: Option<Arc<Entry>>,
}

impl Cursor {
    /// Behind `entry`.
    pub fn after(entry: &EntryRef) -> Cursor {
        Cursor {
            bucket: usize::from(entry.entry.bucket),
            passed: Some(entry.entry.clone()),
        }
    }
}

/// What [`Table::walk_some`] came to.
#[derive(Debug)]
pub enum Walked {
    Found(EntryRef),
    /// Nothing yet: ask again, with the same cursor.
    NotYet,
    End,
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
    /// Numbers the places in the queues. It goes round, which only tells on
    /// the order of those queued in the millisecond it does.
    queued: AtomicU32,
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
            queued: AtomicU32::new(0),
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
        let found = bucket.keys.get(key)?;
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
        let expire = tick::add(now, self.settings.expire);
        Some(self.insert(at, stored, expire))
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
        if let Some(found) = bucket.keys.get(key) {
            // there already, or made by another thread meanwhile
            self.used.fetch_sub(1, Ordering::Relaxed);
            return EntryRef::hold(self, found);
        }
        let entry = Arc::new(Entry {
            shard: AtomicU32::new(0),
            key: key.into(),
            bucket: at as u8,
            refs: AtomicU32::new(0),
            expire: AtomicU32::new(expire),
            queued_at: AtomicU32::new(0),
            queued_seq: AtomicU32::new(0),
            fresh_at: AtomicU32::new(0),
            ordered: AtomicBool::new(false),
            data: RwLock::new(self.layout.empty()),
            update: AtomicU32::new(0),
            update_state: AtomicU8::new(0),
            gone: AtomicBool::new(false),
        });
        bucket.keys.insert(entry.clone());
        self.queue(&mut bucket, &entry, expire);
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
        let seq = self.queued.fetch_add(1, Ordering::Relaxed);
        entry.queued_at.store(at, Ordering::Relaxed);
        entry.queued_seq.store(seq, Ordering::Relaxed);
        bucket.queue.insert(place(at, seq), entry.clone());
        place(at, seq)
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
            .keys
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
                    again.then(|| bucket.place_from(0)).flatten()
                }) else {
                    break;
                };
                if search == 0 {
                    break;
                }
                search -= 1;
                let Some(entry) = bucket.queue.remove(place) else {
                    break;
                };
                next = place
                    .checked_add(1)
                    .and_then(|from| bucket.place_from(from));
                let expire = entry.expire.load(Ordering::Relaxed);
                let held = entry.refs.load(Ordering::Acquire) != 0;
                if expire != tick_of(place) || held || !self.forget(&entry) {
                    // used since it was queued, or in use: queue it again
                    let again = self.queue(&mut bucket, &entry, expire);
                    // It may still be the oldest, and is then the next one
                    // again. C: stktable_trash_oldest, after `requeue`
                    next = next
                        .or_else(|| bucket.place_from(0))
                        .filter(|&n| !tick::is_before(tick_of(again), tick_of(n)))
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
            if tick::is_before(now, tick_of(place)) {
                return Some(tick_of(place));
            }
            let entry = bucket.queue.remove(place)?;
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
        bucket.oldest(now).map(tick_of)
    }

    /// The entry whose [`EntryRef::address`] is `address`, found by looking
    /// at all of them (`stktable_lookup_ptr`).
    pub fn entry_at(self: &Arc<Self>, address: usize) -> Option<EntryRef> {
        self.buckets.iter().find_map(|bucket| {
            let bucket = bucket.read();
            let mut entries = bucket.keys.iter();
            let found = entries.find(|&e| Arc::as_ptr(e) as usize == address)?;
            Some(EntryRef::hold(self, found))
        })
    }

    /// Looks on from `at` for the next entry which `wanted` picks by its
    /// values, or which has expired, so that releasing it removes it as a
    /// walk past it does.  As [`Table::walk`], but those passed over are only
    /// looked at, and no more of them than one lock is held for: a caller
    /// which gives others their turn does so before it asks again.
    pub fn walk_some(
        self: &Arc<Self>,
        at: &mut Cursor,
        now: u32,
        mut wanted: impl FnMut(&Values<'_, RwLockReadGuard<'_, Data>>) -> bool,
    ) -> Walked {
        let expires = self.settings.expire != 0;
        let mut left = HOLD;
        while at.bucket < BUCKETS {
            let bucket = self.ordered(at.bucket);
            let from = at.passed.as_ref().map(|e| &e.key[..]);
            let mut seen = 0;
            let mut last = None;
            for found in bucket.keys.behind(from).take(left) {
                let expire = found.expire.load(Ordering::Relaxed);
                if expires && tick::is_expired(expire, now) || wanted(&self.values_of(found)) {
                    return Walked::Found(EntryRef::hold(self, found));
                }
                seen += 1;
                last = Some(found);
            }
            if seen == left {
                at.passed = last.cloned();
                return Walked::NotYet;
            }
            left -= seen;
            at.bucket += 1;
            at.passed = None;
        }
        Walked::End
    }

    /// Bucket `at`, locked for reading, with the keys in it in their order.
    fn ordered(&self, at: usize) -> RwLockReadGuard<'_, Bucket> {
        loop {
            let bucket = self.buckets[at].read();
            if bucket.keys.is_ordered() {
                return bucket;
            }
            drop(bucket);
            self.buckets[at].write().keys.order_some(ORDER_HOLD);
        }
    }

    /// Does a small part of the ordering which a walk of the whole table has
    /// ahead of it, from the bucket `from` on, which it moves; true once none
    /// is left. A caller which gives others their turn between calls this
    /// first: a walk does the rest as it comes to it.
    pub fn order_some(&self, from: &mut usize) -> bool {
        while let Some(bucket) = self.buckets.get(*from) {
            if !bucket.read().keys.is_ordered() {
                bucket.write().keys.order_some(ORDER_HOLD);
                return false;
            }
            *from += 1;
        }
        true
    }

    fn values_of<'a>(&'a self, entry: &'a Entry) -> Values<'a, RwLockReadGuard<'a, Data>> {
        Values {
            layout: &self.layout,
            data: entry.data.read(),
        }
    }

    /// `clear table`: removes each entry which `wanted` picks and nobody
    /// holds, bucket by bucket, in the order of the keys. C looks for a holder
    /// of the entry after it in its bucket too, and leaves it if that one has
    /// one.
    ///
    /// Each call does the next run of one bucket from `at` on, which it moves;
    /// true once the whole table has been gone through.
    pub fn clear_some(
        &self,
        at: &mut Cursor,
        mut wanted: impl FnMut(&Values<'_, RwLockReadGuard<'_, Data>>) -> bool,
    ) -> bool {
        if at.bucket >= BUCKETS {
            return true;
        }
        let held = |entry: &Entry| entry.refs.load(Ordering::Acquire) != 0;
        // Those of this run and the one behind them, with room for many more:
        // a request of this size has glibc merge what the run before has
        // freed.  It would else do that for millions of them at once, in the
        // middle of some later request, which takes a tenth of a second.
        let mut some: Vec<Arc<Entry>> = Vec::with_capacity(4 * HOLD);
        drop(self.ordered(at.bucket));
        let mut bucket = self.buckets[at.bucket].write();
        // What came in between, which is little.
        while !bucket.keys.is_ordered() {
            bucket.keys.order_some(ORDER_HOLD);
        }
        let from = at.passed.as_ref().map(|e| &e.key[..]);
        some.extend(bucket.keys.behind(from).take(HOLD + 1).cloned());
        let mut removed = false;
        for (i, entry) in some.iter().take(HOLD).enumerate() {
            let free = !held(entry) && !some.get(i + 1).is_some_and(|next| held(next));
            if free && wanted(&self.values_of(entry)) && self.forget(entry) {
                bucket.queue.remove(queued_place(entry));
                bucket.keys.remove_but_place(entry);
                entry.gone.store(true, Ordering::Relaxed);
                self.used.fetch_sub(1, Ordering::Relaxed);
                removed = true;
            }
        }
        if let (true, Some(first)) = (removed, some.first()) {
            let last = &some[some.len().min(HOLD) - 1];
            bucket.keys.sweep(&first.key, &last.key);
        }
        drop(bucket);
        if some.len() > HOLD {
            at.passed = Some(some[HOLD - 1].clone());
        } else {
            at.bucket += 1;
            at.passed = None;
        }
        // `some` is freed with no lock held.
        at.bucket >= BUCKETS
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
            let bucket = self.ordered(at);
            if let Some(found) = bucket.keys.behind(key.take()).next() {
                return Some(EntryRef::hold(self, found));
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
    key: Stored,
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
