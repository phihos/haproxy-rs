//! The responses of the process, one for each certificate identifier, shared
//! by all certificate stores and `bind` lines, and the order in which they
//! are to be fetched anew.
//! C: ssl_ocsp.c: cert_ocsp_tree, ocsp_update_tree and `certificate_ocsp`
//!
//! An entry stays while a certificate store ([`StoreRef`], `data->ocsp_cid`)
//! or something that serves it ([`ServeRef`], an `SSL_CTX` or a command under
//! way) holds it. It leaves the order of updates as soon as either of the two
//! counts is empty.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::{CertId, Refused, Status, late, read};
use crate::x509::Certificate;

/// `OCSP_MAX_CERTID_ASN1_LENGTH`
pub const KEY_LENGTH: usize = 128;

/// The DER of an `OCSP_CERTID`, filled up with zeros.
pub type Key = [u8; KEY_LENGTH];

/// `SSL_OCSP_UPDATE_MARGIN`
const MARGIN: i64 = 60;
/// `SSL_OCSP_HTTP_ERR_REPLAY`
const REPLAY: i64 = 60;

/// The key of an encoded identifier, `None` if it is longer than one is.
pub fn key(id: &[u8]) -> Option<Key> {
    let mut key = [0; KEY_LENGTH];
    key.get_mut(..id.len())?.copy_from_slice(id);
    Some(key)
}

/// What the first certificate of an identifier gives its entry.
#[derive(Clone, Debug, Default)]
pub struct Source {
    /// The path of the certificate.
    pub path: Vec<u8>,
    /// Where it says a responder is.
    pub uri: Vec<u8>,
    /// The issuer, where it is not in the chain.
    pub issuer: Option<Certificate>,
    pub chain: Vec<Certificate>,
}

/// What an update is made with.
#[derive(Debug)]
pub struct Job {
    pub source: Arc<Source>,
    /// The identifier, DER.
    pub id: Vec<u8>,
    /// Keeps the entry while the update runs.
    pub held: ServeRef,
}

/// What the order of updates has next.
#[derive(Debug)]
pub enum Due {
    /// Nothing is in it.
    Nothing,
    /// The first is due in so many seconds.
    Wait(i64),
    Update(Job),
}

/// The identifier, the path and the response of an entry.
pub type Shown = (Vec<u8>, Vec<u8>, Arc<[u8]>);

/// What `show ssl ocsp-updates` says of an entry.
#[derive(Clone, Debug)]
pub struct UpdateInfo {
    pub id: Vec<u8>,
    pub path: Vec<u8>,
    /// Seconds since 1970; 0 for now.
    pub next_update: i64,
    /// 0 before the first successful one.
    pub last_update: i64,
    pub successes: u32,
    pub failures: u32,
    /// An `OCSP_UPDT_*`.
    pub status: u8,
    pub error: Option<String>,
}

#[derive(Debug)]
struct Entry {
    id: Vec<u8>,
    source: Arc<Source>,
    /// Empty until one has been kept.
    response: Arc<[u8]>,
    /// Changes with each response that is kept.
    version: u64,
    /// When the response is stapled no more.
    expires: i64,
    stores: u32,
    serves: u32,
    next_update: i64,
    /// Its place among those with the same time, when it is in the order.
    queued: Option<u64>,
    updating: bool,
    update_once: bool,
    successes: u32,
    failures: u32,
    /// Failures in a row.
    failed_in_row: u32,
    last_update: i64,
    status: u8,
    error: Option<String>,
}

impl Entry {
    fn info(&self) -> UpdateInfo {
        UpdateInfo {
            id: self.id.clone(),
            path: self.source.path.clone(),
            next_update: self.next_update,
            last_update: self.last_update,
            successes: self.successes,
            failures: self.failures,
            status: self.status,
            error: self.error.clone(),
        }
    }
}

/// Wakes the task which makes the updates.
pub type Waker = Arc<dyn Fn() + Send + Sync>;

struct Inner {
    entries: BTreeMap<Key, Entry>,
    /// By the time of the next update, then by who came first.
    order: BTreeMap<(i64, u64), Key>,
    /// Counts the places of the order and the versions.
    sequence: u64,
    /// Tells the task which makes the updates that the order has changed.
    waker: Option<Waker>,
    /// Something asked for updates to be made (`ocsp_update_task`).
    enabled: bool,
    /// The entry an update is under way for.
    updating: Option<Key>,
    /// `tune.ssl.ocsp-update.mindelay` and `maxdelay`, in seconds.
    delays: (i64, i64),
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
            sequence: 0,
            waker: None,
            enabled: false,
            updating: None,
            delays: (300, 3600),
        }
    }
}

impl Inner {
    fn next(&mut self) -> u64 {
        self.sequence += 1;
        self.sequence
    }

    fn unqueue(&mut self, key: &Key) {
        if let Some(entry) = self.entries.get_mut(key)
            && let Some(place) = entry.queued.take()
        {
            self.order.remove(&(entry.next_update, place));
        }
    }

    /// Puts the entry at its `next_update`.
    fn queue(&mut self, key: &Key) {
        self.unqueue(key);
        let place = self.next();
        if let Some(entry) = self.entries.get_mut(key) {
            entry.queued = Some(place);
            self.order.insert((entry.next_update, place), *key);
        }
    }

    /// `ssl_ocsp_set_next_update()`
    fn set_next_update(&mut self, key: &Key, now: i64) {
        self.unqueue(key);
        let (least, most) = self.delays;
        let Some(entry) = self.entries.get_mut(key) else {
            return;
        };
        let margin = if entry.expires >= MARGIN { MARGIN } else { 0 };
        let mut next = (now + most).min(entry.expires - margin);
        if !entry.response.is_empty() {
            next = next.max(now + least);
        }
        entry.next_update = next;
    }

    /// `__ssl_ocsp_update_insert_unlocked()`
    fn insert(&mut self, key: &Key, now: i64) {
        self.set_next_update(key, now);
        let Some(entry) = self.entries.get_mut(key) else {
            return;
        };
        entry.failed_in_row = 0;
        entry.updating = false;
        if !entry.update_once {
            self.queue(key);
        }
    }

    /// `ssl_ocsp_update_insert_after_error()`
    fn insert_after_error(&mut self, key: &Key, now: i64) {
        self.set_next_update(key, now);
        let most = self.delays.1;
        let Some(entry) = self.entries.get_mut(key) else {
            return;
        };
        entry.failed_in_row = entry.failed_in_row.saturating_add(1);
        let replay = REPLAY
            .saturating_mul(1 << entry.failed_in_row.min(40))
            .min(most);
        entry.next_update = entry.next_update.max(now + replay);
        entry.updating = false;
        if !entry.update_once {
            self.queue(key);
        }
    }

    /// Keeps `response` and when it ends.
    fn store(&mut self, key: &Key, response: &[u8], expires: i64) {
        let version = self.next();
        if let Some(entry) = self.entries.get_mut(key) {
            entry.response = response.into();
            entry.expires = expires;
            entry.version = version;
        }
    }

    /// Drops what nobody holds any more.
    fn release(&mut self, key: &Key) {
        let Some(entry) = self.entries.get(key) else {
            return;
        };
        let (stores, serves) = (entry.stores, entry.serves);
        if stores == 0 || serves == 0 {
            self.unqueue(key);
        }
        if stores == 0 && serves == 0 {
            self.entries.remove(key);
        }
    }
}

/// The table, of which there is one; clones are of the same.
#[derive(Clone, Default)]
pub struct Table(Arc<Mutex<Inner>>);

impl std::fmt::Debug for Table {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Table").finish_non_exhaustive()
    }
}

/// A certificate store's hold on an entry.
#[derive(Debug)]
pub struct StoreRef {
    table: Table,
    key: Key,
}

/// The hold of what serves the response of an entry.
#[derive(Debug)]
pub struct ServeRef {
    table: Table,
    key: Key,
}

impl ServeRef {
    /// Whether there is a response at all, out of date or not.
    pub fn has_response(&self) -> bool {
        let inner = self.table.lock();
        let entry = inner.entries.get(&self.key);
        entry.is_some_and(|e| !e.response.is_empty())
    }
}

impl Clone for StoreRef {
    fn clone(&self) -> Self {
        if let Some(entry) = self.table.lock().entries.get_mut(&self.key) {
            entry.stores += 1;
        }
        Self {
            table: self.table.clone(),
            key: self.key,
        }
    }
}

impl Drop for StoreRef {
    fn drop(&mut self) {
        let mut inner = self.table.lock();
        if let Some(entry) = inner.entries.get_mut(&self.key) {
            entry.stores = entry.stores.saturating_sub(1);
        }
        inner.release(&self.key);
    }
}

impl Clone for ServeRef {
    fn clone(&self) -> Self {
        if let Some(entry) = self.table.lock().entries.get_mut(&self.key) {
            entry.serves += 1;
        }
        Self {
            table: self.table.clone(),
            key: self.key,
        }
    }
}

impl Drop for ServeRef {
    fn drop(&mut self) {
        let mut inner = self.table.lock();
        if let Some(entry) = inner.entries.get_mut(&self.key) {
            entry.serves = entry.serves.saturating_sub(1);
        }
        inner.release(&self.key);
    }
}

impl StoreRef {
    pub fn key(&self) -> &Key {
        &self.key
    }

    pub fn table(&self) -> &Table {
        &self.table
    }

    /// A hold for something that serves the response.
    pub fn serve(&self) -> Option<ServeRef> {
        self.table.serve(&self.key)
    }
}

impl ServeRef {
    pub fn key(&self) -> &Key {
        &self.key
    }

    /// The response to staple at `now` and its version; `None` without one
    /// or past its time.
    pub fn stapled(&self, now: i64) -> Option<(u64, Arc<[u8]>)> {
        let inner = self.table.lock();
        let entry = inner.entries.get(&self.key)?;
        (!entry.response.is_empty() && entry.expires >= now)
            .then(|| (entry.version, entry.response.clone()))
    }
}

impl Table {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `tune.ssl.ocsp-update.mindelay` and `maxdelay`.
    pub fn set_delays(&self, least: i32, most: i32) {
        self.lock().delays = (least.into(), most.into());
    }

    /// `ssl_create_ocsp_update_task()`: from here on the order is worked off.
    pub fn enable(&self) {
        self.lock().enabled = true;
        self.wake();
    }

    pub fn set_waker(&self, waker: Waker) {
        self.lock().waker = Some(waker);
    }

    fn wake(&self) {
        // Not under the lock.
        let waker = self.lock().waker.clone();
        if let Some(waker) = waker {
            waker();
        }
    }

    pub fn enabled(&self) -> bool {
        self.lock().enabled
    }

    /// The hold of a store which has just computed the identifier `id`, and
    /// whether the entry is new: only then does it take `source`.
    pub(super) fn attach(&self, id: &[u8], source: Source) -> Option<(StoreRef, bool)> {
        let key = key(id)?;
        let mut inner = self.lock();
        let new = !inner.entries.contains_key(&key);
        let entry = inner.entries.entry(key).or_insert_with(|| Entry {
            id: id.to_vec(),
            source: Arc::new(source),
            response: Arc::default(),
            version: 0,
            expires: 0,
            stores: 0,
            serves: 0,
            next_update: 0,
            queued: None,
            updating: false,
            update_once: false,
            successes: 0,
            failures: 0,
            failed_in_row: 0,
            last_update: 0,
            status: 0,
            error: None,
        });
        entry.stores += 1;
        Some((
            StoreRef {
                table: self.clone(),
                key,
            },
            new,
        ))
    }

    /// A hold on the entry `key` for something that serves or shows it.
    pub fn serve(&self, key: &Key) -> Option<ServeRef> {
        self.lock().entries.get_mut(key)?.serves += 1;
        Some(ServeRef {
            table: self.clone(),
            key: *key,
        })
    }

    /// The end of `ssl_sock_load_ocsp()` for an entry which is to be updated
    /// on its own: a new one is put in the order, one that is already there
    /// and has a responder only when nothing has it.
    pub(super) fn schedule(&self, key: &Key, new: bool, now: i64) {
        {
            let mut inner = self.lock();
            let idle = inner
                .entries
                .get(key)
                .is_some_and(|e| e.queued.is_none() && !e.updating);
            if new || idle {
                inner.insert(key, now);
            }
        }
        self.wake();
    }

    /// `ssl_sock_load_ocsp_response()`: checks a response and keeps it in the
    /// entry `into`, or in that of the certificate it is about. `id` is the
    /// certificate it has to be about.
    pub fn load(
        &self,
        bytes: &[u8],
        into: Option<&Key>,
        id: Option<&CertId>,
        now: i64,
        status: &mut Option<Status>,
    ) -> Result<(), Refused> {
        let checked = read(bytes, id, now, status)?;
        {
            let mut inner = self.lock();
            let target = match into {
                Some(key) => *key,
                None => {
                    let refused = |what: &str| Refused {
                        message: format!("OCSP single response: {what}"),
                        code: super::code::VERIFY_FAILED,
                    };
                    let target =
                        key(&checked.id).ok_or_else(|| refused("Certificate ID too long"))?;
                    if !inner.entries.contains_key(&target) {
                        return Err(refused(
                            "Certificate ID does not match any certificate or issuer",
                        ));
                    }
                    target
                }
            };
            inner.store(&target, bytes, checked.expires);
        }
        late(checked.expires, now)
    }

    /// The identifiers, in the order of their encoding.
    pub fn keys(&self) -> Vec<Key> {
        self.lock().entries.keys().copied().collect()
    }

    /// The identifier, the path and the response of an entry.
    pub fn get(&self, key: &Key) -> Option<Shown> {
        let inner = self.lock();
        let entry = inner.entries.get(key)?;
        Some((
            entry.id.clone(),
            entry.source.path.clone(),
            entry.response.clone(),
        ))
    }

    /// `update ssl ocsp-response`: puts the entry at the head of the order.
    /// One which is not in it is updated once and does not stay.
    pub fn request_update(&self, key: &Key) -> bool {
        let mut inner = self.lock();
        let Some(entry) = inner.entries.get(key) else {
            return false;
        };
        if !entry.updating {
            let once = entry.queued.is_none();
            inner.unqueue(key);
            if let Some(entry) = inner.entries.get_mut(key) {
                entry.next_update = 0;
                entry.update_once = once;
            }
            inner.queue(key);
        }
        drop(inner);
        self.wake();
        true
    }

    /// Takes the first of the order out of it, if its time has come.
    pub fn take_due(&self, now: i64) -> Due {
        let mut inner = self.lock();
        let Some((&(at, _), &key)) = inner.order.first_key_value() else {
            return Due::Nothing;
        };
        if at > now {
            return Due::Wait(at - now);
        }
        inner.unqueue(&key);
        let Some(entry) = inner.entries.get_mut(&key) else {
            return Due::Nothing;
        };
        entry.serves += 1;
        entry.updating = true;
        entry.status = 0;
        let job = Job {
            source: entry.source.clone(),
            id: entry.id.clone(),
            held: ServeRef {
                table: self.clone(),
                key,
            },
        };
        inner.updating = Some(key);
        Due::Update(job)
    }

    /// Seconds until the first of the order is due, `None` when it is empty.
    pub fn until_due(&self, now: i64) -> Option<i64> {
        let inner = self.lock();
        let (&(at, _), _) = inner.order.first_key_value()?;
        Some((at - now).max(0))
    }

    /// An update which brought a response: the counts of successes and
    /// failures.
    pub fn succeeded(&self, job: &Job, now: i64) -> (u32, u32) {
        let mut inner = self.lock();
        inner.updating = None;
        let mut counts = (0, 0);
        if let Some(entry) = inner.entries.get_mut(job.held.key()) {
            entry.successes = entry.successes.wrapping_add(1);
            entry.last_update = now;
            entry.status = 1;
            entry.error = None;
            counts = (entry.successes, entry.failures);
        }
        inner.insert(job.held.key(), now);
        counts
    }

    /// An update which got an answer and failed with it: the counts of
    /// successes and failures.
    pub fn failed(&self, job: &Job, status: u8, error: Option<String>, now: i64) -> (u32, u32) {
        let mut inner = self.lock();
        inner.updating = None;
        let mut counts = (0, 0);
        if let Some(entry) = inner.entries.get_mut(job.held.key()) {
            entry.failures = entry.failures.wrapping_add(1);
            entry.status = status;
            entry.error = error;
            counts = (entry.successes, entry.failures);
        }
        inner.insert_after_error(job.held.key(), now);
        counts
    }

    /// An update which could not be asked for at all.
    pub fn abandoned(&self, job: &Job, now: i64) {
        let mut inner = self.lock();
        inner.updating = None;
        if let Some(entry) = inner.entries.get_mut(job.held.key()) {
            entry.failures = entry.failures.wrapping_add(1);
        }
        inner.insert_after_error(job.held.key(), now);
    }

    /// The entry being updated, then those of the order.
    pub fn updates(&self) -> Vec<UpdateInfo> {
        let inner = self.lock();
        inner
            .updating
            .iter()
            .chain(inner.order.values())
            .filter_map(|key| inner.entries.get(key))
            .map(Entry::info)
            .collect()
    }
}

/// What `ckch_data` holds of OCSP: the response which is still to be loaded,
/// and the entry once there is one.
#[derive(Default, Debug)]
pub struct Held(Arc<Mutex<HeldState>>);

#[derive(Default, Debug, Clone)]
struct HeldState {
    response: Option<Arc<[u8]>>,
    entry: Option<StoreRef>,
}

/// A copy of its own, as C copies a `ckch_data` for a transaction.
impl Clone for Held {
    fn clone(&self) -> Self {
        let state = self.lock().clone();
        Self(Arc::new(Mutex::new(state)))
    }
}

impl Held {
    fn lock(&self) -> MutexGuard<'_, HeldState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn of(response: Option<Vec<u8>>) -> Self {
        Self(Arc::new(Mutex::new(HeldState {
            response: response.map(Into::into),
            entry: None,
        })))
    }

    /// Drops the identifier and keeps the hold on its entry, which therefore
    /// stays for as long as the process does.
    pub fn forget_entry(&self) {
        if let Some(entry) = self.lock().entry.take() {
            std::mem::forget(entry);
        }
    }

    /// Lets the response and the entry go.
    pub fn release(&self) {
        *self.lock() = HeldState::default();
    }

    /// The same data under another name: what is loaded into one is loaded
    /// into both.
    pub fn share(&self) -> Self {
        Self(self.0.clone())
    }

    /// A response which has been read and is to be loaded.
    pub fn replace(&self, response: Vec<u8>) {
        self.lock().response = Some(response.into());
    }

    /// The response which has been read and not yet loaded.
    pub fn response(&self) -> Option<Arc<[u8]>> {
        self.lock().response.clone()
    }

    /// The key of the entry, `data->ocsp_cid`.
    pub fn key(&self) -> Option<Key> {
        self.lock().entry.as_ref().map(|e| e.key)
    }

    /// A hold for something that serves the response.
    pub fn serve(&self) -> Option<ServeRef> {
        self.lock().entry.as_ref()?.serve()
    }

    /// Lets the response go, which has been loaded.
    pub(super) fn consumed(&self) {
        self.lock().response = None;
    }

    pub(super) fn set_entry(&self, entry: StoreRef) {
        self.lock().entry = Some(entry);
    }
}
