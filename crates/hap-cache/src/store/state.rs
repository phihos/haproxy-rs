//! The rows of one cache, its queue of blocks and its index, under the cache's
//! lock.
//! C: cache.c: get_entry, insert_entry, delete_entry, cache_free_blocks,
//! cache_make_room; shctx.c

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use super::stored::Stored;
use super::{ENTRY_SIZE, Settings};
use crate::hints::Hints;
use crate::vary::{SECONDARY_KEY_LEN, SecondaryKey, reduce, serves};

/// `CACHE_BLOCKSIZE`
const BLOCK_SIZE: u32 = 1024;

/// `CACHE_TREE_NUM`: the index is in this many parts, which `show cache` walks
/// one after the other.
pub(super) const TREES: usize = 8;

#[derive(Debug)]
pub(super) enum Content {
    /// Still being written.
    None,
    Full(Arc<Stored>),
    /// An entry stripped to its hints.
    Hints(Hints),
}

#[derive(Debug)]
pub(super) struct Entry {
    /// The first four bytes of the key; 0 once it is out of the index.
    pub(super) tree_key: u32,
    /// References: the index's and the readers'.
    pub(super) references: i32,
    pub(super) complete: bool,
    pub(super) stripped: bool,
    pub(super) key: [u8; 20],
    pub(super) expire: u32,
    pub(super) latest_validation: u32,
    pub(super) age: u32,
    pub(super) last_modified: i64,
    pub(super) signature: u32,
    pub(super) secondary: SecondaryKey,
    /// Of the last variant of a key: how many there are.
    pub(super) variants: u32,
    pub(super) last_clear: u32,
    pub(super) content: Content,
}

#[derive(Debug)]
pub(super) struct Row {
    /// Bytes C would use.
    pub(super) length: u32,
    pub(super) blocks: u32,
    /// Who keeps it out of the queue (the reference count of `shctx`).
    pub(super) holds: u32,
    /// Where it is in the queue, if it is.
    pub(super) queued: Option<i64>,
    /// Whether it is in the list of hints, and where in its list.
    pub(super) recency: Option<(bool, u64)>,
    pub(super) entry: Entry,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Segment {
    Free(u32),
    Row(u64),
}

#[derive(Debug, Default)]
pub(super) struct State {
    pub(super) rows: HashMap<u64, Row>,
    pub(super) next_row: u64,
    /// The free blocks and the rows nobody holds, taken from the front.
    pub(super) queue: BTreeMap<i64, Segment>,
    pub(super) front: i64,
    pub(super) back: i64,
    /// Blocks in the queue (`nbav`).
    pub(super) available: u32,
    pub(super) index: [BTreeMap<u32, Vec<u64>>; TREES],
    /// The rows with whole responses and with hints, oldest use first; only
    /// kept where hints are.
    pub(super) full: BTreeMap<u64, u64>,
    pub(super) hints: BTreeMap<u64, u64>,
    pub(super) uses: u64,
    pub(super) hints_blocks: u32,
}

pub(super) fn tree(tree_key: u32) -> usize {
    tree_key as usize % TREES
}

pub(super) fn tree_key(key: &[u8; 20]) -> u32 {
    let mut first = [0; 4];
    first.copy_from_slice(&key[..4]);
    u32::from_le_bytes(first)
}

impl State {
    pub(super) fn push_back(&mut self, segment: Segment) -> i64 {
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

    pub(super) fn row(&mut self, id: u64) -> Option<&mut Row> {
        self.rows.get_mut(&id)
    }

    /// The first variant of `key` (`eb32_lookup`).
    fn first_of(&self, key: &[u8; 20]) -> Option<u64> {
        let wanted = tree_key(key);
        let &id = self.index[tree(wanted)].get(&wanted)?.first()?;
        (self.rows.get(&id)?.entry.key == *key).then_some(id)
    }

    /// `get_entry()`
    pub(super) fn get(&mut self, key: &[u8; 20], now: u32, delete_expired: bool) -> Option<u64> {
        let id = self.first_of(key)?;
        if delete_expired && self.rows.get(&id)?.entry.expire <= now {
            self.release_entry(id);
            return None;
        }
        Some(id)
    }

    /// The variant of `first`'s key which serves `wanted`
    /// (`get_secondary_entry()`).
    pub(super) fn get_variant(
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
    pub(super) fn release_entry(&mut self, id: u64) {
        let Some(row) = self.row(id) else {
            return;
        };
        row.entry.references -= 1;
        if row.entry.references <= 0 {
            self.delete_entry(id);
        }
    }

    /// Takes the row out of the queue (`shctx_row_detach()`).
    pub(super) fn hold(&mut self, id: u64) {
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
    pub(super) fn used(&mut self, id: u64) {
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
    pub(super) fn reattach(&mut self, settings: &Settings, id: u64) {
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
    pub(super) fn discard(&mut self, settings: &Settings, id: u64) {
        if let Some(row) = self.row(id) {
            row.length = 0;
        }
        self.release_entry(id);
        self.reattach(settings, id);
    }

    /// An aborted store (`cache_row_abort()`).
    pub(super) fn abort(&mut self, settings: &Settings, id: u64) {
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
    pub(super) fn strip(&mut self, id: u64, hints: Hints) -> bool {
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
    pub(super) fn reserve(
        &mut self,
        settings: &Settings,
        id: Option<u64>,
        length: u32,
    ) -> Option<u64> {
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
    pub(super) fn insert(&mut self, settings: &Settings, id: u64, now: u32) -> bool {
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
    pub(super) fn new() -> Row {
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
