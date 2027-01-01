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
//! C: cache.c: http_action_req_cache_use, http_action_store_cache,
//! cache_store_*

mod queue;
mod rows;
mod state;
mod stored;

use std::sync::Arc;

use parking_lot::Mutex;

use crate::hints::Hints;
use crate::vary::SecondaryKey;
use queue::Segment;
use state::{BLOCK_SIZE, Content, State, TREES, tree_key};
#[cfg(test)]
pub(crate) use stored::PIECE;
pub(crate) use stored::Pool;
pub use stored::{Body, Stored};

/// What C's entry takes of the first block (`sizeof(struct cache_entry)`).
pub const ENTRY_SIZE: u32 = 168;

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

/// What is known of a response when it is stored.
#[derive(Debug, Clone, Copy)]
pub struct Meta {
    /// The `Age` it came with.
    pub age: u32,
    pub last_modified: i64,
    /// Seconds it lives from now.
    pub lifetime: u32,
}

/// One `cache` section's store.
#[derive(Debug)]
pub struct Cache {
    name: Vec<u8>,
    settings: Settings,
    state: Mutex<State>,
    /// What the bodies are made of.
    pool: Arc<Pool>,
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
    row: u32,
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
    row: u32,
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
    pub fn head(&mut self, mut stored: Stored, length: usize, meta: Meta, now: u32) -> bool {
        if !self.take(length) {
            return false;
        }
        stored.body = Body::of(self.cache.pool.clone());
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
            stored.body.expect(length.min(most));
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
            stored.body.push(data);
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
        stored.body.shrink();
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
        state.queue.push_back(Segment::Free(settings.blocks));
        Arc::new(Cache {
            name,
            settings,
            state: Mutex::new(state),
            pool: Pool::new(settings.blocks as usize * BLOCK_SIZE as usize),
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
                    let cold = state.rows.get(id).is_some_and(|r| r.holds == 0);
                    if !found.hints.is_empty() && cold && u64::from(state.hints_blocks) < cap / 100
                    {
                        state.strip(id, found.hints.clone());
                    }
                }
            }
            return Found::Miss(found);
        }
        let signature = entry.signature;
        let retain = |state: &mut State, id: u32| {
            if let Some(row) = state.row(id) {
                row.entry.references += 1;
                state.hold(id);
            }
        };
        let release = |state: &mut State, id: u32| {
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
                        .get(variant)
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
        let Some(row) = state.rows.get(id) else {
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
            if !state.rows.get(old)?.entry.complete {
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
                let Some(row) = list.first().and_then(|&id| state.rows.get(id)) else {
                    continue;
                };
                if row.entry.expire > now {
                    shown.push(Shown {
                        id: u64::from(list[0]) + 1,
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
