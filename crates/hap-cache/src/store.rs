//! The objects of one cache, their size in blocks and the order in which they
//! make room.
//!
//! An object is a row of blocks of [`BLOCK_SIZE`] bytes, counted as C lays it
//! out. Rows nobody uses wait in a queue with the free blocks, from which new
//! blocks are taken at the head; a row which is written or read is out of it
//! and cannot be evicted. A row outlives its place in the index: it is
//! replaced, expired or invalidated there and keeps its blocks until the queue
//! comes to it. The lock is held for bookkeeping only, never while anything is
//! sent: a reader has its own reference to what it reads.
//! C: cache.c: get_entry, insert_entry, delete_entry, cache_free_blocks,
//! cache_make_room; shctx.c

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use hap_http::message::StatusLine;
use parking_lot::Mutex;

use crate::hints::{Hints, link_hints};
use crate::vary::{SECONDARY_KEY_LEN, SecondaryKey, reduce, serves};

/// `CACHE_BLOCKSIZE`
const BLOCK_SIZE: u32 = 1024;

/// What C's entry takes of the first block (`sizeof(struct cache_entry)`).
pub const ENTRY_SIZE: u32 = 168;

/// `CACHE_TREE_NUM`: the index is in this many parts, which `show cache` walks
/// one after the other.
const TREES: usize = 8;

/// The longest `Link` value a stored response gives a hint of.
const MAX_HINT_LINK: usize = 1024;

/// What the store needs to know of a `cache` section.
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    pub blocks: u32,
    pub max_object_size: u32,
    pub max_secondary_entries: u32,
    /// `early-hints` is not off.
    pub early_hints: bool,
    pub early_hints_ratio: u8,
    /// Bytes of hints one response can give (`tune.bufsize`).
    pub hint_room: usize,
    /// The body bytes C holds in one block of a message, for each of which it
    /// counts four more.
    pub data_block: usize,
}

/// Names and values one after the other.
#[derive(Debug, Default, Clone)]
struct Fields(Vec<u8>);

impl Fields {
    fn push(&mut self, name: &[u8], value: &[u8]) {
        self.0.extend_from_slice(&(name.len() as u32).to_le_bytes());
        self.0
            .extend_from_slice(&(value.len() as u32).to_le_bytes());
        self.0.extend_from_slice(name);
        self.0.extend_from_slice(value);
    }

    fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        let mut rest = self.0.as_slice();
        std::iter::from_fn(move || {
            let (name, tail) = rest.split_first_chunk::<4>()?;
            let (value, tail) = tail.split_first_chunk::<4>()?;
            let (name, tail) = tail.split_at_checked(u32::from_le_bytes(*name) as usize)?;
            let (value, tail) = tail.split_at_checked(u32::from_le_bytes(*value) as usize)?;
            rest = tail;
            Some((name, value))
        })
    }
}

/// A stored response.
#[derive(Debug, Clone)]
pub struct Stored {
    pub status: StatusLine,
    headers: Fields,
    body: Vec<u8>,
    trailers: Fields,
    pub end_of_trailers: bool,
}

impl Stored {
    pub fn new(status: StatusLine) -> Stored {
        Stored {
            status,
            headers: Fields::default(),
            body: Vec::new(),
            trailers: Fields::default(),
            end_of_trailers: false,
        }
    }

    pub fn add_header(&mut self, name: &[u8], value: &[u8]) {
        self.headers.push(name, value);
    }

    pub fn headers(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.headers.iter()
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn trailers(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.trailers.iter()
    }

    /// The `ETag` a conditional request is compared with, the last one.
    pub fn etag(&self) -> Option<&[u8]> {
        let etags = self.headers().filter(|(name, _)| *name == b"etag");
        etags.last().map(|(_, value)| value)
    }

    fn hints(&self, room: usize) -> Hints {
        let links = self
            .headers()
            .filter(|(name, value)| *name == b"link" && value.len() <= MAX_HINT_LINK);
        link_hints(links.map(|(_, value)| value), room)
    }
}

#[derive(Debug)]
enum Content {
    /// Still being written.
    None,
    Full(Arc<Stored>),
    /// An entry stripped to its hints.
    Hints(Hints),
}

/// What is known of a response when it is stored.
#[derive(Debug, Clone, Copy)]
pub struct Meta {
    /// The `Age` it came with.
    pub age: u32,
    pub last_modified: i64,
    /// Seconds it lives from now.
    pub lifetime: u32,
}

#[derive(Debug)]
struct Entry {
    /// The first four bytes of the key; 0 once it is out of the index.
    tree_key: u32,
    /// References: the index's and the readers'.
    references: i32,
    complete: bool,
    stripped: bool,
    key: [u8; 20],
    expire: u32,
    latest_validation: u32,
    age: u32,
    last_modified: i64,
    signature: u32,
    secondary: SecondaryKey,
    /// Of the last variant of a key: how many there are.
    variants: u32,
    last_clear: u32,
    content: Content,
}

#[derive(Debug)]
struct Row {
    /// Bytes C would use.
    length: u32,
    blocks: u32,
    /// Who keeps it out of the queue (the reference count of `shctx`).
    holds: u32,
    /// Where it is in the queue, if it is.
    queued: Option<i64>,
    /// Whether it is in the list of hints, and where in its list.
    recency: Option<(bool, u64)>,
    entry: Entry,
}

#[derive(Debug, Clone, Copy)]
enum Segment {
    Free(u32),
    Row(u64),
}

#[derive(Debug, Default)]
struct State {
    rows: HashMap<u64, Row>,
    next_row: u64,
    /// The free blocks and the rows nobody holds, taken from the front.
    queue: BTreeMap<i64, Segment>,
    front: i64,
    back: i64,
    /// Blocks in the queue (`nbav`).
    available: u32,
    index: [BTreeMap<u32, Vec<u64>>; TREES],
    /// The rows with whole responses and with hints, oldest use first; only
    /// kept where hints are.
    full: BTreeMap<u64, u64>,
    hints: BTreeMap<u64, u64>,
    uses: u64,
    hints_blocks: u32,
}

fn tree(tree_key: u32) -> usize {
    tree_key as usize % TREES
}

fn tree_key(key: &[u8; 20]) -> u32 {
    let mut first = [0; 4];
    first.copy_from_slice(&key[..4]);
    u32::from_le_bytes(first)
}

impl State {
    fn push_back(&mut self, segment: Segment) -> i64 {
        self.back += 1;
        self.queue.insert(self.back, segment);
        self.back
    }

    fn push_front_free(&mut self, blocks: u32) {
        if blocks == 0 {
            return;
        }
        if let Some(mut first) = self.queue.first_entry()
            && let Segment::Free(free) = first.get_mut()
        {
            *free += blocks;
            return;
        }
        self.front -= 1;
        self.queue.insert(self.front, Segment::Free(blocks));
    }

    fn row(&mut self, id: u64) -> Option<&mut Row> {
        self.rows.get_mut(&id)
    }

    /// The first variant of `key` (`eb32_lookup`).
    fn first_of(&self, key: &[u8; 20]) -> Option<u64> {
        let wanted = tree_key(key);
        let &id = self.index[tree(wanted)].get(&wanted)?.first()?;
        (self.rows.get(&id)?.entry.key == *key).then_some(id)
    }

    /// `get_entry()`
    fn get(&mut self, key: &[u8; 20], now: u32, delete_expired: bool) -> Option<u64> {
        let id = self.first_of(key)?;
        if delete_expired && self.rows.get(&id)?.entry.expire <= now {
            self.release_entry(id);
            return None;
        }
        Some(id)
    }

    /// The variant of `first`'s key which serves `wanted`
    /// (`get_secondary_entry()`).
    fn get_variant(
        &mut self,
        first: u64,
        key: &[u8; 20],
        wanted: &SecondaryKey,
        now: u32,
        delete_expired: bool,
    ) -> Option<u64> {
        let entry = &self.rows.get(&first)?.entry;
        if entry.signature == 0 {
            return None;
        }
        let variants = self.index[tree(entry.tree_key)]
            .get(&entry.tree_key)?
            .clone();
        let from = variants.iter().position(|&id| id == first)?;
        let mut found = None;
        for &id in &variants[from..] {
            let Some(row) = self.rows.get(&id) else {
                continue;
            };
            let mut reduced = *wanted;
            reduce(&mut reduced, row.entry.signature);
            if serves(&row.entry.secondary, &reduced) {
                found = Some(id);
                break;
            }
            if delete_expired && row.entry.expire <= now {
                self.release_entry(id);
            }
        }
        let id = found?;
        let entry = &self.rows.get(&id)?.entry;
        if entry.key != *key {
            return None;
        }
        if entry.expire <= now {
            if delete_expired {
                self.release_entry(id);
            }
            return None;
        }
        Some(id)
    }

    /// Takes the entry out of the index (`delete_entry()`), updating the count
    /// its variants keep.
    fn delete_entry(&mut self, id: u64) {
        let Some(row) = self.rows.get(&id) else {
            return;
        };
        let (wanted, signature, variants) =
            (row.entry.tree_key, row.entry.signature, row.entry.variants);
        if wanted == 0 {
            return;
        }
        let part = &mut self.index[tree(wanted)];
        if let Some(list) = part.get_mut(&wanted)
            && let Some(at) = list.iter().position(|&other| other == id)
        {
            if signature != 0 {
                if at + 1 < list.len() {
                    let last = list[list.len() - 1];
                    if let Some(row) = self.rows.get_mut(&last) {
                        row.entry.variants = row.entry.variants.wrapping_sub(1);
                    }
                } else if at > 0
                    && let Some(row) = self.rows.get_mut(&list[at - 1])
                {
                    row.entry.variants = variants.wrapping_sub(1);
                }
            }
            list.remove(at);
            if list.is_empty() {
                part.remove(&wanted);
            }
        }
        if let Some(row) = self.row(id) {
            row.entry.tree_key = 0;
        }
    }

    /// Drops a reference to the entry, which leaves the index with its last.
    fn release_entry(&mut self, id: u64) {
        let Some(row) = self.row(id) else {
            return;
        };
        row.entry.references -= 1;
        if row.entry.references <= 0 {
            self.delete_entry(id);
        }
    }

    /// Takes the row out of the queue (`shctx_row_detach()`).
    fn hold(&mut self, id: u64) {
        let Some(row) = self.rows.get_mut(&id) else {
            return;
        };
        row.holds += 1;
        if let Some(at) = row.queued.take() {
            self.available -= row.blocks;
            self.queue.remove(&at);
        }
    }

    fn leave_lists(&mut self, id: u64) {
        let Some(row) = self.rows.get_mut(&id) else {
            return;
        };
        if let Some((hints, at)) = row.recency.take() {
            if hints {
                self.hints.remove(&at);
            } else {
                self.full.remove(&at);
            }
        }
    }

    /// Puts the row at the young end of the list it belongs to.
    fn used(&mut self, id: u64) {
        self.leave_lists(id);
        let Some(row) = self.rows.get_mut(&id) else {
            return;
        };
        self.uses += 1;
        let stripped = row.entry.stripped;
        row.recency = Some((stripped, self.uses));
        if stripped {
            self.hints.insert(self.uses, id);
        } else {
            self.full.insert(self.uses, id);
        }
    }

    /// Gives a row back (`cache_row_reattach()`): the last who held it puts it
    /// at the end of the queue.
    fn reattach(&mut self, settings: &Settings, id: u64) {
        let Some(row) = self.rows.get(&id) else {
            return;
        };
        if settings.early_hints && (row.recency.is_some() || row.entry.complete) {
            self.used(id);
        }
        let Some(row) = self.rows.get_mut(&id) else {
            return;
        };
        row.holds = row.holds.saturating_sub(1);
        if row.holds != 0 {
            return;
        }
        let blocks = row.blocks;
        self.available += blocks;
        if row.length == 0 && row.entry.tree_key == 0 {
            // Nothing was ever written to it.
            self.rows.remove(&id);
            self.push_back(Segment::Free(blocks));
        } else {
            let at = self.push_back(Segment::Row(id));
            if let Some(row) = self.row(id) {
                row.queued = Some(at);
            }
        }
    }

    /// Drops a row in the queue with all it holds: the blocks are free and at
    /// the head (`shctx_row_truncate()` to nothing, and `free_block`).
    fn evict(&mut self, id: u64) {
        self.leave_lists(id);
        if let Some(row) = self.row(id) {
            let (blocks, stripped) = (row.blocks, row.entry.stripped);
            row.entry.complete = false;
            row.entry.stripped = false;
            if stripped {
                self.hints_blocks = self.hints_blocks.saturating_sub(blocks);
            }
        }
        self.delete_entry(id);
        if let Some(row) = self.rows.remove(&id) {
            if let Some(at) = row.queued {
                self.queue.remove(&at);
            }
            self.push_front_free(row.blocks);
        }
    }

    /// A response which is not stored after all, before anything of it was
    /// written (`out:` of `http_action_store_cache`).
    fn discard(&mut self, settings: &Settings, id: u64) {
        if let Some(row) = self.row(id) {
            row.length = 0;
        }
        self.release_entry(id);
        self.reattach(settings, id);
    }

    /// An aborted store (`cache_row_abort()`).
    fn abort(&mut self, settings: &Settings, id: u64) {
        self.release_entry(id);
        self.reattach(settings, id);
        if self
            .rows
            .get(&id)
            .is_some_and(|r| r.holds == 0 && r.entry.tree_key == 0)
        {
            self.evict(id);
        }
    }

    /// Shrinks a row nobody holds to the hints of its response
    /// (`cache_strip_entry()`). False if that would free no block.
    fn strip(&mut self, id: u64, hints: Hints) -> bool {
        let length = ENTRY_SIZE + hints.size() as u32;
        let Some(row) = self.row(id) else {
            return false;
        };
        let blocks = length.div_ceil(BLOCK_SIZE);
        if blocks >= row.blocks {
            return false;
        }
        let freed = row.blocks - blocks;
        row.blocks = blocks;
        row.length = length;
        row.entry.stripped = true;
        row.entry.content = Content::Hints(hints);
        // The row is in the queue, so the blocks stay counted as available.
        self.push_front_free(freed);
        self.used(id);
        self.hints_blocks += blocks;
        true
    }

    /// Frees one row the way a cache with hints prefers
    /// (`cache_make_room()`).
    fn make_room(&mut self, settings: &Settings) -> bool {
        // 64 bits: the product of two settings.
        let cap = u64::from(settings.blocks) * u64::from(settings.early_hints_ratio) / 100;
        let can_strip = u64::from(self.hints_blocks) < cap;
        let cold =
            |rows: &HashMap<u64, Row>, id: &u64| rows.get(id).is_some_and(|row| row.holds == 0);
        if !can_strip && let Some(&id) = self.hints.values().find(|id| cold(&self.rows, id)) {
            self.evict(id);
            return true;
        }
        let Some(&id) = self.full.values().find(|id| cold(&self.rows, id)) else {
            return false;
        };
        let Some(row) = self.rows.get(&id) else {
            return false;
        };
        if can_strip
            && row.entry.tree_key != 0
            && let Content::Full(stored) = &row.entry.content
        {
            let hints = stored.hints(settings.hint_room);
            if !hints.is_empty() && self.strip(id, hints) {
                return true;
            }
        }
        self.evict(id);
        true
    }

    /// Takes `length` more bytes for the row `id`, or the first block of a new
    /// one (`shctx_row_reserve_hot()`).
    fn reserve(&mut self, settings: &Settings, id: Option<u64>, length: u32) -> Option<u64> {
        let most = u64::from(settings.max_object_size);
        let used = id.and_then(|id| self.rows.get(&id)).map_or(0, |r| r.length);
        if most > 0 && u64::from(used) + u64::from(length) > most {
            return None;
        }
        let mut needed = i64::from(length);
        if let Some(id) = id {
            let row = self.rows.get(&id)?;
            let spare = i64::from(BLOCK_SIZE) * i64::from(row.blocks) - i64::from(row.length);
            if spare > 0 {
                needed -= spare;
                if needed <= 0 {
                    return Some(id);
                }
            }
        }
        if needed > i64::from(self.available) * i64::from(BLOCK_SIZE) || needed <= 0 {
            return None;
        }
        let id = id.unwrap_or_else(|| {
            self.next_row += 1;
            self.rows.insert(self.next_row, Row::new());
            self.next_row
        });
        while needed > 0 {
            let Some((&at, &segment)) = self.queue.first_key_value() else {
                break;
            };
            match segment {
                Segment::Row(head) => {
                    if !self.make_room(settings) {
                        self.evict(head);
                    }
                }
                Segment::Free(free) => {
                    if free > 1 {
                        self.queue.insert(at, Segment::Free(free - 1));
                    } else {
                        self.queue.remove(&at);
                    }
                    self.available -= 1;
                    if let Some(row) = self.row(id) {
                        row.blocks += 1;
                    }
                    needed -= i64::from(BLOCK_SIZE);
                }
            }
        }
        Some(id)
    }

    /// `insert_entry()`: false if the new entry is not to be kept, and is out
    /// of the index again.
    fn insert(&mut self, settings: &Settings, id: u64, now: u32) -> bool {
        let Some(row) = self.row(id) else {
            return false;
        };
        row.entry.references = 1;
        let (wanted, key, signature) = (row.entry.tree_key, row.entry.key, row.entry.signature);
        let list = self.index[tree(wanted)].entry(wanted).or_default();
        let previous = list.last().copied();
        list.push(id);
        let mut count = 0;
        let mut last_clear = now;
        if let Some(previous) = previous {
            let Some(other) = self.rows.get(&previous) else {
                return false;
            };
            if other.entry.key != key || signature == 0 {
                // A collision of the four bytes, or a variant nobody asked for.
                if let Some(row) = self.row(id) {
                    row.entry.signature = 0;
                }
                self.release_entry(id);
                return false;
            }
            count = other.entry.variants;
            last_clear = other.entry.last_clear;
            if count >= settings.max_secondary_entries {
                if last_clear == now {
                    self.release_entry(id);
                    return false;
                }
                let (alive, tail) = self.clear_expired(wanted, id, now);
                count = alive;
                if count >= settings.max_secondary_entries {
                    if let Some(row) = tail.and_then(|tail| self.row(tail)) {
                        row.entry.last_clear = now;
                    }
                    self.release_entry(id);
                    return false;
                }
            }
        }
        if let Some(row) = self.row(id) {
            row.entry.variants = count + 1;
            row.entry.last_clear = last_clear;
        }
        true
    }

    /// Releases the expired variants before `new`: how many are alive, and the
    /// last of them.
    fn clear_expired(&mut self, wanted: u32, new: u64, now: u32) -> (u32, Option<u64>) {
        let list = self.index[tree(wanted)].get(&wanted).cloned();
        let mut alive = 0;
        let mut tail = None;
        for id in list.unwrap_or_default().into_iter().rev() {
            if id == new {
                continue;
            }
            match self.rows.get(&id) {
                Some(row) if row.entry.expire > now => {
                    tail.get_or_insert(id);
                    alive += 1;
                }
                _ => self.release_entry(id),
            }
        }
        (alive, tail)
    }
}

impl Row {
    fn new() -> Row {
        Row {
            length: 0,
            blocks: 0,
            holds: 1,
            queued: None,
            recency: None,
            entry: Entry {
                tree_key: 0,
                references: 0,
                complete: false,
                stripped: false,
                key: [0; 20],
                expire: 0,
                latest_validation: 0,
                age: 0,
                last_modified: 0,
                signature: 0,
                secondary: [0; SECONDARY_KEY_LEN],
                variants: 0,
                last_clear: 0,
                content: Content::None,
            },
        }
    }
}

/// One `cache` section's store.
#[derive(Debug)]
pub struct Cache {
    name: Vec<u8>,
    settings: Settings,
    state: Mutex<State>,
}

/// What a lookup finds.
#[derive(Debug)]
pub enum Found {
    Hit(Hit),
    Miss(Miss),
}

#[derive(Debug, Default)]
pub struct Miss {
    /// What a `103` may say about the response which is not here.
    pub hints: Hints,
}

/// A response being read: its blocks stay until it is dropped.
#[derive(Debug)]
pub struct Hit {
    cache: Arc<Cache>,
    row: u64,
    pub stored: Arc<Stored>,
    age: u32,
    latest_validation: u32,
    pub last_modified: i64,
}

impl Hit {
    /// The `Age` it is served with.
    pub fn age(&self, now: u32) -> u32 {
        let here = (now.wrapping_sub(self.latest_validation) as i32).max(0) as u32;
        here.saturating_add(self.age).min(crate::policy::MAX_AGE)
    }

    pub fn cache(&self) -> &Arc<Cache> {
        &self.cache
    }
}

impl Drop for Hit {
    fn drop(&mut self) {
        let mut state = self.cache.state.lock();
        state.release_entry(self.row);
        state.reattach(&self.cache.settings, self.row);
    }
}

/// A response being stored. Dropped before [`Writer::complete`], it leaves
/// nothing to be served: its blocks are free at once if the head was written,
/// and after those in the queue if not (the two ways C gives a row up).
#[derive(Debug)]
pub struct Writer {
    cache: Arc<Cache>,
    row: u64,
    stored: Option<Stored>,
    /// The bytes of the message in C's buffers so far, the head included, and
    /// the blocks of body data counted for them.
    filled: usize,
    blocks: usize,
    done: bool,
}

impl Writer {
    /// Takes `length` more bytes of C's layout.
    fn take(&mut self, length: usize) -> bool {
        let length = u32::try_from(length).unwrap_or(u32::MAX);
        let mut state = self.cache.state.lock();
        if state
            .reserve(&self.cache.settings, Some(self.row), length)
            .is_none()
        {
            return false;
        }
        if let Some(row) = state.row(self.row) {
            row.length += length;
        }
        true
    }

    /// Stores the head, which C counts as `length` bytes.
    pub fn head(&mut self, stored: Stored, length: usize, meta: Meta, now: u32) -> bool {
        if !self.take(length) {
            return false;
        }
        self.stored = Some(stored);
        // The body begins in the buffer which has the head.
        self.filled = length;
        self.date(meta, now);
        true
    }

    fn date(&mut self, meta: Meta, now: u32) {
        let mut state = self.cache.state.lock();
        if let Some(row) = state.row(self.row) {
            row.entry.age = meta.age;
            row.entry.last_modified = meta.last_modified;
            row.entry.latest_validation = now;
            row.entry.expire = now.wrapping_add(meta.lifetime);
        }
    }

    /// Stores nothing but hints, which completes the entry.
    pub fn hints(mut self, hints: Hints, meta: Meta, now: u32) {
        if !self.take(hints.size()) {
            return;
        }
        self.date(meta, now);
        self.done = true;
        let mut state = self.cache.state.lock();
        if let Some(row) = state.row(self.row) {
            row.entry.complete = true;
            row.entry.stripped = true;
            row.entry.content = Content::Hints(hints);
            let blocks = row.blocks;
            state.hints_blocks += blocks;
        }
        state.reattach(&self.cache.settings, self.row);
    }

    /// The secondary key with the encodings of the response.
    pub fn set_secondary(&mut self, secondary: &SecondaryKey) {
        if let Some(row) = self.cache.state.lock().row(self.row) {
            row.entry.secondary = *secondary;
        }
    }

    /// Sizes the body if its length is known.
    pub fn expect(&mut self, length: usize) {
        if let Some(stored) = &mut self.stored {
            let most = self.cache.settings.max_object_size as usize;
            stored.body.reserve_exact(length.min(most));
        }
    }

    /// Bytes of the body. They are counted as C holds them when they come as
    /// fast as they can, whatever the pieces they arrive in here.
    #[must_use]
    pub fn data(&mut self, data: &[u8]) -> bool {
        let filled = self.filled + data.len();
        let blocks = filled.div_ceil(self.cache.settings.data_block.max(1));
        if !self.take(4 * (blocks - self.blocks) + data.len()) {
            return false;
        }
        (self.filled, self.blocks) = (filled, blocks);
        if let Some(stored) = &mut self.stored {
            stored.body.extend_from_slice(data);
        }
        true
    }

    #[must_use]
    pub fn trailer(&mut self, name: &[u8], value: &[u8]) -> bool {
        if !self.take(4 + name.len() + value.len()) {
            return false;
        }
        if let Some(stored) = &mut self.stored {
            stored.trailers.push(name, value);
        }
        true
    }

    #[must_use]
    pub fn end_of_trailers(&mut self) -> bool {
        if !self.take(4 + 1) {
            return false;
        }
        if let Some(stored) = &mut self.stored {
            stored.end_of_trailers = true;
        }
        true
    }

    /// The whole response is here: it can be served from now on.
    pub fn complete(mut self) {
        let Some(mut stored) = self.stored.take() else {
            return;
        };
        stored.body.shrink_to_fit();
        self.done = true;
        let mut state = self.cache.state.lock();
        if let Some(row) = state.row(self.row) {
            row.entry.complete = true;
            row.entry.content = Content::Full(Arc::new(stored));
        }
        state.reattach(&self.cache.settings, self.row);
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let settings = &self.cache.settings;
        let mut state = self.cache.state.lock();
        if self.stored.is_some() {
            state.abort(settings, self.row);
        } else {
            state.discard(settings, self.row);
        }
    }
}

/// Where `show cache` stands in a store.
#[derive(Debug, Default, Clone, Copy)]
pub struct Position {
    tree: usize,
    key: u32,
}

/// An entry as `show cache` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// An address which tells entries apart.
    pub id: u64,
    pub hash: u32,
    pub secondary: SecondaryKey,
    pub hints: bool,
    pub size: u32,
    pub blocks: u32,
    pub holds: u32,
    /// Seconds left.
    pub expire: i64,
}

impl Cache {
    pub fn new(name: Vec<u8>, settings: Settings) -> Arc<Cache> {
        let mut state = State {
            available: settings.blocks,
            ..State::default()
        };
        state.push_back(Segment::Free(settings.blocks));
        Arc::new(Cache {
            name,
            settings,
            state: Mutex::new(state),
        })
    }

    pub fn name(&self) -> &[u8] {
        &self.name
    }

    /// The blocks nobody holds (`show cache`).
    pub fn available(&self) -> u32 {
        self.state.lock().available
    }

    /// What a `cache-use` rule finds for `key`. `secondary` builds the
    /// request's secondary key, or says that it has none. `hints` asks for
    /// those of an entry which cannot be served.
    pub fn lookup(
        self: &Arc<Cache>,
        key: &[u8; 20],
        now: u32,
        secondary: &mut dyn FnMut() -> Option<SecondaryKey>,
        wants_hints: bool,
    ) -> Found {
        let miss = || Found::Miss(Miss::default());
        let settings = &self.settings;
        let mut state = self.state.lock();
        let Some(mut id) = state.get(key, now, false) else {
            return miss();
        };
        let Some(row) = state.row(id) else {
            return miss();
        };
        let entry = &row.entry;
        if !(entry.expire > now && entry.complete && !entry.stripped) {
            let mut found = Miss::default();
            if settings.early_hints && wants_hints && (entry.stripped || entry.complete) {
                if let Content::Hints(hints) = &entry.content {
                    found.hints = hints.clone();
                    state.used(id);
                } else if let Content::Full(stored) = &entry.content {
                    found.hints = stored.hints(settings.hint_room);
                    let cap = u64::from(settings.blocks) * u64::from(settings.early_hints_ratio);
                    let cold = state.rows.get(&id).is_some_and(|r| r.holds == 0);
                    if !found.hints.is_empty() && cold && u64::from(state.hints_blocks) < cap / 100
                    {
                        state.strip(id, found.hints.clone());
                    }
                }
            }
            return Found::Miss(found);
        }
        let signature = entry.signature;
        let retain = |state: &mut State, id: u64| {
            if let Some(row) = state.row(id) {
                row.entry.references += 1;
                state.hold(id);
            }
        };
        let release = |state: &mut State, id: u64| {
            state.release_entry(id);
            state.reattach(settings, id);
        };
        retain(&mut state, id);
        if signature != 0 {
            // The key is built without the lock.
            drop(state);
            let wanted = secondary();
            state = self.state.lock();
            let variant = wanted
                .and_then(|wanted| state.get_variant(id, key, &wanted, now, false))
                .filter(|&variant| {
                    state
                        .rows
                        .get(&variant)
                        .is_some_and(|r| r.entry.complete && !r.entry.stripped)
                });
            match variant {
                Some(variant) if variant == id => {}
                Some(variant) => {
                    retain(&mut state, variant);
                    release(&mut state, id);
                    id = variant;
                }
                None => {
                    release(&mut state, id);
                    return miss();
                }
            }
        }
        let Some(row) = state.rows.get(&id) else {
            return miss();
        };
        let Content::Full(stored) = &row.entry.content else {
            release(&mut state, id);
            return miss();
        };
        Found::Hit(Hit {
            cache: self.clone(),
            row: id,
            stored: stored.clone(),
            age: row.entry.age,
            latest_validation: row.entry.latest_validation,
            last_modified: row.entry.last_modified,
        })
    }

    /// A successful unsafe request drops what is stored for its key; of the
    /// variants only the first.
    pub fn invalidate(&self, key: &[u8; 20], now: u32) {
        let mut state = self.state.lock();
        if let Some(id) = state.get(key, now, true) {
            state.release_entry(id);
        }
    }

    /// Starts storing a response for `key`, replacing what is there, or `None`
    /// if it is not to be stored.
    pub fn begin(
        self: &Arc<Cache>,
        key: &[u8; 20],
        signature: u32,
        secondary: &SecondaryKey,
        now: u32,
    ) -> Option<Writer> {
        let wanted = tree_key(key);
        if wanted == 0 {
            return None;
        }
        let mut state = self.state.lock();
        let mut old = state.get(key, now, true);
        if signature != 0 {
            old = old.and_then(|first| state.get_variant(first, key, secondary, now, true));
        }
        if let Some(old) = old {
            // Another is on its way: this one would only take space.
            if !state.rows.get(&old)?.entry.complete {
                return None;
            }
            state.release_entry(old);
        }
        let id = state.reserve(&self.settings, None, ENTRY_SIZE)?;
        let row = state.row(id)?;
        row.entry.tree_key = wanted;
        row.entry.key = *key;
        row.entry.signature = signature;
        if signature != 0 {
            row.entry.secondary = *secondary;
        }
        // Until the lifetime is known, for who comes in between.
        row.entry.expire = now.wrapping_add(2);
        if !state.insert(&self.settings, id, now) {
            if let Some(row) = state.row(id) {
                row.entry.tree_key = 0;
            }
            state.reattach(&self.settings, id);
            return None;
        }
        state.row(id)?.length = ENTRY_SIZE;
        drop(state);
        Some(Writer {
            cache: self.clone(),
            row: id,
            stored: None,
            filled: 0,
            blocks: 0,
            done: false,
        })
    }

    /// The entries from `from` on, at most `most` of them, for `show cache`:
    /// of each key the first variant, expired ones left out, in the order C
    /// walks its trees. With them, where to go on.
    pub fn show(&self, from: Position, most: usize, now: u32) -> (Vec<Shown>, Option<Position>) {
        let state = self.state.lock();
        let mut shown = Vec::new();
        let mut key = from.key;
        for part in from.tree..TREES {
            for (&at, list) in state.index[part].range(key..) {
                if shown.len() >= most {
                    let next = Position {
                        tree: part,
                        key: at,
                    };
                    return (shown, Some(next));
                }
                let Some(row) = list.first().and_then(|id| state.rows.get(id)) else {
                    continue;
                };
                if row.entry.expire > now {
                    shown.push(Shown {
                        id: list[0],
                        hash: tree_key(&row.entry.key),
                        secondary: row.entry.secondary,
                        hints: row.entry.stripped,
                        size: row.length,
                        blocks: row.blocks,
                        holds: row.holds,
                        expire: i64::from(row.entry.expire) - i64::from(now),
                    });
                }
            }
            key = 0;
        }
        (shown, None)
    }
}
