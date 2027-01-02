//! One file of patterns (`pat_ref`): its entries by generation, the indexes
//! over them and what `show map` says about it.
//! C: pattern.c: pat_ref_*

use hap_core::msg;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::cache::{State, new_domain};
use super::ordered::{Ids, Ordered};
use super::parse::{Parsed, Value, parse_value};
use super::tables::Tables;
use super::{Index, IndexError, IndexKind, Parser, Text};

/// The number of the next entry of any file, which orders the entries of one.
static NEXT_ENTRY: AtomicU64 = AtomicU64::new(0);

/// An entry of a file, as written.
#[derive(Debug, Clone)]
pub struct Line {
    pub key: Text,
    pub value: Option<Text>,
    /// The line it was read from, 0 if it was not.
    pub number: u32,
}

/// Why the value of an entry was not changed.
#[derive(Debug, PartialEq, Eq)]
pub enum SetError {
    /// No entry has the key, or the reference.
    NotFound,
    /// An index cannot read the value.
    Value(Vec<u8>),
}

/// What a configuration line loaded a file for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub map: bool,
    pub acl: bool,
}

/// How far a dump of one generation has come.
#[derive(Debug, Clone, Copy)]
pub struct Listing {
    generation: u32,
    after: Option<u64>,
}

impl Listing {
    pub fn new(generation: u32) -> Listing {
        Listing {
            generation,
            after: None,
        }
    }
}

/// Entries taken out of a file. Nothing sees them anymore; freeing many takes
/// a while, which can be spread out with [`Retired::free`].
pub struct Retired(Vec<Box<dyn Iterator<Item = ()> + Send>>);

impl Retired {
    /// Frees up to `count` of them, and says whether some are left.
    pub fn free(&mut self, mut count: usize) -> bool {
        while count > 0 {
            let Some(last) = self.0.last_mut() else {
                return false;
            };
            if last.next().is_none() {
                self.0.pop();
            }
            count -= 1;
        }
        true
    }

    pub(super) fn keep(&mut self, items: impl Iterator<Item = ()> + Send + 'static) {
        self.0.push(Box::new(items));
    }
}

#[derive(Debug, Default)]
struct Generation {
    lines: Ordered<Line>,
    /// The ids of the lines with each key, in order.
    by_key: HashMap<Text, Ids>,
}

impl Generation {
    fn insert(&mut self, id: u64, line: Line) {
        // One hash for each line of a file of a million.
        match self.by_key.entry(line.key.clone()) {
            Entry::Occupied(found) => found.into_mut().insert(id),
            Entry::Vacant(place) => {
                place.insert(Ids::One(id));
            }
        }
        self.lines.insert(id, line);
    }

    fn remove(&mut self, id: u64) -> bool {
        let Some(line) = self.lines.remove(id) else {
            return false;
        };
        if self
            .by_key
            .get_mut(&line.key)
            .is_some_and(|ids| ids.remove(id))
        {
            self.by_key.remove(&line.key);
        }
        true
    }
}

/// What happens to the entries of a file, as bits (`EVENT_HDL_SUB_PAT_REF_*`).
pub mod change {
    pub const ADD: u32 = 1;
    pub const DEL: u32 = 2;
    pub const SET: u32 = 4;
    pub const COMMIT: u32 = 8;
    pub const CLEAR: u32 = 16;
}

/// Who is told of changes. It must not call back into the file.
type Watcher = Box<dyn Fn(u32) + Send + Sync>;

#[derive(Default)]
struct Watch(Option<Watcher>);

impl std::fmt::Debug for Watch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Watch")
    }
}

#[derive(Debug, Default)]
struct Contents {
    /// Where it was loaded from, for `show map`.
    display: Vec<u8>,
    /// The first configuration line that uses it.
    first_use: Option<(Vec<u8>, u32)>,
    usage: (bool, bool),
    /// The generation in use.
    current: u32,
    /// The highest one `prepare` has given out.
    next: u32,
    /// Those that have been given an entry and not purged.
    /// Boxed: a node of the map holds room for eleven, and each ACL
    /// expression written in place has a map of its own with one.
    generations: BTreeMap<u32, Box<Generation>>,
    /// In the order they were made.
    indexes: Vec<Arc<Index>>,
    /// What the caches of lookups ask about, the count of entries included.
    state: Arc<State>,
    /// Entries ever added and removed (`PatternsAdded`, `PatternsFreed`).
    added: u64,
    freed: u64,
    watch: Watch,
}

impl Contents {
    fn tell(&self, change: u32) {
        if let Some(watch) = &self.watch.0 {
            watch(change);
        }
    }

    /// Where the indexes keep a generation: `None` for the one in use.
    fn place(&self, generation: u32) -> Option<u32> {
        (generation != self.current).then_some(generation)
    }

    /// How many classes of index the first `count` indexes have.
    fn classes(&self, count: usize) -> u64 {
        let first = |at: usize| {
            let class = self.indexes[at].kind.class();
            !self.indexes[..at].iter().any(|i| i.kind.class() == class)
        };
        (0..count).filter(|&at| first(at)).count() as u64
    }

    /// Adds to C's `entry_cnt`, which wraps.
    fn count(&self, change: u64) {
        self.state.entries.fetch_add(change, Ordering::Relaxed);
    }

    /// The generations from `from` to `to`, counting round.
    fn within(&self, from: u32, to: u32) -> Vec<u32> {
        let inside = |n: &u32| n.wrapping_sub(from) <= to.wrapping_sub(from);
        self.generations.keys().copied().filter(inside).collect()
    }

    /// [`File::delete_key_in`].
    fn delete_key(&mut self, generation: u32, key: &[u8]) -> bool {
        let found = self.generations.get(&generation);
        let Some(ids) = found.and_then(|g| g.by_key.get(key)) else {
            return false;
        };
        // From the last, which is taken out of a list of ids without moving
        // the others: a key may have as many entries as the file.
        for id in ids.as_slice().to_vec().into_iter().rev() {
            self.remove(generation, id);
        }
        self.tell(change::DEL);
        true
    }

    /// [`File::set_value_in`].
    fn set_value(&mut self, generation: u32, key: &[u8], value: &[u8]) -> Result<(), SetError> {
        let found = self.generations.get(&generation);
        let ids = found
            .and_then(|g| g.by_key.get(key))
            .map(|ids| ids.as_slice().to_vec())
            .ok_or(SetError::NotFound)?;
        for id in ids {
            self.assign(generation, id, value)?;
        }
        if generation == self.current {
            self.tell(change::SET);
        }
        Ok(())
    }

    fn generation_of(&self, id: u64) -> Option<u32> {
        self.generations
            .iter()
            .find_map(|(&n, g)| g.lines.contains(id).then_some(n))
    }

    /// Gives an entry a value which every index can read, or changes nothing.
    fn assign(&mut self, generation: u32, id: u64, value: &[u8]) -> Result<(), SetError> {
        let value = Text::from(value);
        let parsed = self
            .indexes
            .iter()
            .map(|i| {
                let data = i.kind.values.map(|t| parse_value(&value, t)).transpose()?;
                Ok(data.map(|data| Value::new(data, &value)))
            })
            .collect::<Result<Vec<Option<Value>>, _>>()
            .map_err(SetError::Value)?;
        let place = self.place(generation);
        for (index, data) in self.indexes.iter().zip(parsed) {
            if let Some(data) = data {
                index.change(place, |tables| tables.set_data(id, data));
            }
        }
        let line = self
            .generations
            .get_mut(&generation)
            .and_then(|g| g.lines.get_mut(id))
            .ok_or(SetError::NotFound)?;
        line.value = Some(value);
        Ok(())
    }

    fn add(
        &mut self,
        generation: u32,
        key: &[u8],
        value: Option<&[u8]>,
        parser: Parser<'_>,
    ) -> Result<u64, Vec<u8>> {
        let (key, value) = (Text::from(key), value.map(Text::from));
        let mut parsed: Vec<Parsed> = Vec::with_capacity(self.indexes.len());
        let mut refused = None;
        for index in &self.indexes {
            match index.kind.parse(&key, value.as_ref(), parser) {
                Ok(p) => parsed.push(p),
                Err(e) => {
                    refused = Some(e);
                    break;
                }
            }
        }
        let classes = self.classes(parsed.len());
        self.added += 1;
        if let Some(message) = refused {
            // C appends the entry, gives it to one index after the other and
            // removes it again when one refuses.
            self.generations.entry(generation).or_default();
            self.count(classes.wrapping_sub(1));
            self.state.changed();
            self.freed += 1;
            return Err(message);
        }
        self.count(classes);
        let id = NEXT_ENTRY.fetch_add(1, Ordering::Relaxed);
        let place = self.place(generation);
        for (index, parsed) in self.indexes.iter().zip(parsed) {
            index.reindex(place, |tables| tables.insert(id, parsed));
            if place.is_none() {
                index.screen(false);
            }
        }
        let line = Line {
            key,
            value,
            number: 0,
        };
        self.generations
            .entry(generation)
            .or_default()
            .insert(id, line);
        if generation == self.current {
            self.tell(change::ADD);
        }
        Ok(id)
    }

    fn remove(&mut self, generation: u32, id: u64) -> bool {
        let Some(found) = self.generations.get_mut(&generation) else {
            return false;
        };
        if !found.remove(id) {
            return false;
        }
        let place = self.place(generation);
        for index in &self.indexes {
            index.reindex(place, |tables| tables.remove(id));
            if place.is_none() {
                index.screen(false);
            }
        }
        self.count(u64::MAX);
        self.freed += 1;
        true
    }

    /// Removes the generations from `from` to `to`, counting round
    /// (`pat_ref_purge_range`).
    fn purge(&mut self, from: u32, to: u32) -> Retired {
        let wanted = self.within(from, to);
        let mut retired = Retired(Vec::new());
        for n in wanted {
            let Some(generation) = self.generations.remove(&n) else {
                continue;
            };
            let count = generation.lines.len() as u64;
            self.count(count.wrapping_neg());
            self.freed += count;
            let place = self.place(n);
            for index in &self.indexes {
                let tables = if count > 0 {
                    index.take(place)
                } else {
                    index.take_empty(place)
                };
                tables.retire(&mut retired);
            }
            retired.keep(generation.lines.into_values().map(drop));
            retired.keep(generation.by_key.into_values().map(drop));
        }
        // Also where there was nothing to remove.
        if self.current.wrapping_sub(from) <= to.wrapping_sub(from) {
            self.tell(change::CLEAR);
        }
        retired
    }
}

/// The patterns of a file, or inline ones, shared by everything that uses them.
#[derive(Debug)]
pub struct File {
    /// The path, empty for inline patterns.
    pub name: Vec<u8>,
    /// Whether it was read as keys and values.
    pub two_columns: bool,
    /// What `#<id>` names it by; -1 until numbered.
    id: AtomicI32,
    contents: Mutex<Contents>,
}

impl File {
    pub(super) fn new(name: &[u8], two_columns: bool, lines: Vec<super::Line>) -> File {
        let mut contents = Contents {
            added: lines.len() as u64,
            ..Contents::default()
        };
        if !lines.is_empty() {
            let generation = contents.generations.entry(0).or_default();
            generation.by_key.reserve(lines.len());
            for line in lines {
                let id = NEXT_ENTRY.fetch_add(1, Ordering::Relaxed);
                generation.insert(id, line);
            }
        }
        File {
            name: name.to_vec(),
            two_columns,
            id: AtomicI32::new(-1),
            contents: Mutex::new(contents),
        }
    }

    /// The configuration has been read: the lists get their screens, also
    /// for what came after those they had.
    pub(super) fn loaded(&self) {
        for index in &self.lock().indexes {
            index.screen(true);
        }
    }

    fn lock(&self) -> MutexGuard<'_, Contents> {
        self.contents.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Has `watcher` told of every change from now on; the first one stays.
    pub fn watch(&self, watcher: impl Fn(u32) + Send + Sync + 'static) {
        self.lock().watch.0.get_or_insert_with(|| Box::new(watcher));
    }

    pub fn id(&self) -> i32 {
        self.id.load(Ordering::Relaxed)
    }

    pub(super) fn set_id(&self, id: i32) {
        self.id.store(id, Ordering::Relaxed);
    }

    /// Records a configuration line that uses the file `name`
    /// (`pattern_read_from_file`).
    pub fn used_by(&self, usage: Usage, name: &[u8], config: &[u8], line: u32) {
        let mut contents = self.lock();
        let what = if usage.map { "map" } else { "acl" };
        let by = msg!("{} at file '{}' line {}", what, config, line);
        contents
            .first_use
            .get_or_insert_with(|| (config.to_vec(), line));
        if contents.display.is_empty() {
            contents.display = [b"pattern loaded from file '", name, b"' used by "].concat();
        } else {
            contents.display.extend_from_slice(b", by ");
        }
        contents.display.extend_from_slice(&by);
        contents.usage.0 |= usage.map;
        contents.usage.1 |= usage.acl;
    }

    /// The same for `set-vars-from-map`, which says nothing about a file that
    /// is already loaded.
    pub fn loaded_by_variables(&self, name: &[u8], config: &[u8], line: u32) {
        let mut contents = self.lock();
        if contents.display.is_empty() {
            contents.display = [
                b"map file '",
                name,
                b"' loaded by set-vars-from-map at ",
                msg!("{}:{}", config, line).as_slice(),
            ]
            .concat();
            contents.usage.0 = true;
        }
    }

    /// Records the `acl` line whose inline patterns these are.
    pub(crate) fn inline_of(&self, keyword: &str, config: &[u8], line: u32) {
        let mut contents = self.lock();
        contents.display = msg!("acl '{}' file '{}' line {}", keyword, config, line);
        contents
            .first_use
            .get_or_insert_with(|| (config.to_vec(), line));
        contents.usage.1 = true;
    }

    pub fn display(&self) -> Vec<u8> {
        self.lock().display.clone()
    }

    /// Whether the map commands list it.
    pub fn is_map(&self) -> bool {
        self.lock().usage.0
    }

    /// Whether the ACL commands list it.
    pub fn is_acl(&self) -> bool {
        self.lock().usage.1
    }

    /// The generation in use and the highest one prepared.
    pub fn versions(&self) -> (u32, u32) {
        let contents = self.lock();
        (contents.current, contents.next)
    }

    pub fn entry_count(&self) -> u64 {
        self.lock().state.entries.load(Ordering::Relaxed)
    }

    /// How many entries have been added and removed.
    pub fn changes(&self) -> (u64, u64) {
        let contents = self.lock();
        (contents.added, contents.freed)
    }

    /// How many entries the generation in use has.
    pub fn len(&self) -> usize {
        let contents = self.lock();
        contents
            .generations
            .get(&contents.current)
            .map_or(0, |g| g.lines.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The entries in use and their ids, in order.
    pub fn entries(&self) -> Vec<(u64, Line)> {
        let contents = self.lock();
        contents
            .generations
            .get(&contents.current)
            .into_iter()
            .flat_map(|g| g.lines.iter().map(|(id, line)| (id, line.clone())))
            .collect()
    }

    /// Passes the entries after those `listing` has passed to `take` until it
    /// refuses one. False when there are no more. The file may change between
    /// two calls: new entries are listed, removed ones are not.
    pub fn list(&self, listing: &mut Listing, mut take: impl FnMut(u64, &Line) -> bool) -> bool {
        let contents = self.lock();
        let Some(generation) = contents.generations.get(&listing.generation) else {
            return false;
        };
        let from = listing.after.map_or(0, |after| after + 1);
        for (id, line) in generation.lines.starting_at(from) {
            if !take(id, line) {
                return true;
            }
            listing.after = Some(id);
        }
        false
    }

    /// The value of an entry, as written.
    pub fn value_of(&self, id: u64) -> Option<Text> {
        let contents = self.lock();
        let generation = contents.generations.get(&contents.generation_of(id)?)?;
        generation.lines.get(id)?.value.clone()
    }

    /// The pattern of an entry, as written.
    pub fn key_of(&self, id: u64) -> Option<Text> {
        let contents = self.lock();
        let generation = contents.generations.get(&contents.generation_of(id)?)?;
        generation.lines.get(id).map(|line| line.key.clone())
    }

    /// One index of each class, in the order they were made.
    pub fn matchers(&self) -> Vec<Arc<Index>> {
        let contents = self.lock();
        let mut found: Vec<Arc<Index>> = Vec::new();
        for index in &contents.indexes {
            if !found.iter().any(|i| i.kind.class() == index.kind.class()) {
                found.push(index.clone());
            }
        }
        found
    }

    /// The index of this kind, built if there is none yet.
    pub fn index(&self, kind: IndexKind, parser: Parser<'_>) -> Result<Arc<Index>, IndexError> {
        let mut contents = self.lock();
        if let Some(index) = contents.indexes.iter().find(|i| i.kind == kind) {
            return Ok(index.clone());
        }
        let class = kind.class();
        let alike = contents.indexes.iter().find(|i| i.kind.class() == class);
        let domain = alike.map(|i| i.domain);
        let mut current = Tables::default();
        let mut others = BTreeMap::new();
        let mut count = 0;
        for (&n, generation) in &contents.generations {
            let mut tables = Tables::default();
            tables.reserve(kind, generation.lines.len());
            for (id, line) in generation.lines.iter() {
                let parsed =
                    kind.parse(&line.key, line.value.as_ref(), parser)
                        .map_err(|message| IndexError {
                            message,
                            line: line.number,
                        })?;
                tables.insert(id, parsed);
                count += 1;
            }
            if n == contents.current {
                current = tables;
            } else {
                others.insert(n, tables);
            }
        }
        if domain.is_none() {
            contents.count(count);
        }
        let domain = domain.unwrap_or_else(new_domain);
        let state = contents.state.clone();
        let index = Arc::new(Index::new(kind, current, others, state, domain));
        contents.indexes.push(index.clone());
        Ok(index)
    }

    /// Appends an entry to the generation in use and returns its id. It is
    /// stored in the file and all its indexes, or nowhere if one of them
    /// refuses it.
    pub fn add(
        &self,
        key: &[u8],
        value: Option<&[u8]>,
        parser: Parser<'_>,
    ) -> Result<u64, Vec<u8>> {
        let mut contents = self.lock();
        let current = contents.current;
        contents.add(current, key, value, parser)
    }

    /// [`File::add`] into the generation `generation` (`add map @<ver>`).
    pub fn add_to(
        &self,
        generation: u32,
        key: &[u8],
        value: Option<&[u8]>,
        parser: Parser<'_>,
    ) -> Result<u64, Vec<u8>> {
        self.lock().add(generation, key, value, parser)
    }

    /// Appends an entry unless one has this key as written (`add-acl`).
    pub fn add_new(&self, key: &[u8], parser: Parser<'_>) -> Result<(), Vec<u8>> {
        let mut contents = self.lock();
        let current = contents.current;
        let found = contents.generations.get(&current);
        if found.is_some_and(|g| g.by_key.contains_key(key)) {
            return Ok(());
        }
        contents.add(current, key, None, parser).map(drop)
    }

    /// Gives every entry with this key the value (`set map`).
    pub fn set_value(&self, key: &[u8], value: &[u8]) -> Result<(), SetError> {
        let mut contents = self.lock();
        let current = contents.current;
        contents.set_value(current, key, value)
    }

    /// [`File::set_value`] in the generation `generation` (`pat_ref_gen_set`).
    pub fn set_value_in(&self, generation: u32, key: &[u8], value: &[u8]) -> Result<(), SetError> {
        self.lock().set_value(generation, key, value)
    }

    /// Gives the entry `id`, of any generation, the value (`set map #0x...`).
    pub fn set_value_of(&self, id: u64, value: &[u8]) -> Result<(), SetError> {
        let mut contents = self.lock();
        let generation = contents.generation_of(id).ok_or(SetError::NotFound)?;
        contents.assign(generation, id, value)
    }

    /// Gives every entry with this key the value, or appends one (`set-map`).
    pub fn set_key(&self, key: &[u8], value: &[u8], parser: Parser<'_>) -> Result<(), Vec<u8>> {
        let mut contents = self.lock();
        let current = contents.current;
        let found = contents.generations.get(&current);
        let ids = found.and_then(|g| g.by_key.get(key));
        let Some(ids) = ids.map(|ids| ids.as_slice().to_vec()) else {
            return contents.add(current, key, Some(value), parser).map(drop);
        };
        for id in ids {
            if let Err(SetError::Value(message)) = contents.assign(current, id, value) {
                return Err(message);
            }
        }
        contents.tell(change::SET);
        Ok(())
    }

    /// Removes the entry `id`, of any generation. False if there is none.
    pub fn delete(&self, id: u64) -> bool {
        let mut contents = self.lock();
        match contents.generation_of(id) {
            Some(generation) if contents.remove(generation, id) => {
                contents.tell(change::DEL);
                true
            }
            _ => false,
        }
    }

    /// Removes every entry with this key (`del map`, `del-acl`), of which one
    /// change is told. False if there is none.
    pub fn delete_key(&self, key: &[u8]) -> bool {
        let mut contents = self.lock();
        let current = contents.current;
        contents.delete_key(current, key)
    }

    /// [`File::delete_key`] in the generation `generation` (`pat_ref_gen_delete`).
    pub fn delete_key_in(&self, generation: u32, key: &[u8]) -> bool {
        self.lock().delete_key(generation, key)
    }

    /// Numbers a new generation (`prepare map`).
    pub fn prepare(&self) -> u32 {
        let mut contents = self.lock();
        contents.next = contents.next.wrapping_add(1);
        contents.next
    }

    /// Puts the prepared generation `generation` in use and removes the older
    /// ones. `None` if it cannot be committed (`commit map`).
    pub fn commit(&self, generation: u32) -> Option<Retired> {
        let contents = self.lock();
        let prepared = contents.next.wrapping_sub(contents.current);
        if generation.wrapping_sub(contents.current.wrapping_add(1)) >= prepared {
            return None;
        }
        Self::put_in_use(contents, generation)
    }

    /// [`File::commit`] as a script has it (`pat_ref_commit`): any generation newer than the one in use,
    /// also one which was given up. The one in use is committed too, which removes the older ones; its number
    /// comes again from `prepare` after one which was given up has been committed.
    pub fn commit_newer(&self, generation: u32) -> Option<Retired> {
        let mut contents = self.lock();
        if generation == contents.current {
            let last = generation.wrapping_sub(1);
            return Some(contents.purge(last.wrapping_sub(u32::MAX >> 1), last));
        }
        Self::put_in_use(contents, generation)
    }

    fn put_in_use(mut contents: MutexGuard<'_, Contents>, generation: u32) -> Option<Retired> {
        let current = contents.current;
        if generation.wrapping_sub(current) as i32 <= 0 {
            return None;
        }
        let previous = contents
            .generations
            .contains_key(&current)
            .then_some(current);
        let last = generation.wrapping_sub(1);
        let first = last.wrapping_sub(u32::MAX >> 1);
        let removes = contents.within(first, last).iter().any(|n| {
            let found = contents.generations.get(n);
            found.is_some_and(|g| g.lines.len() > 0)
        });
        for index in &contents.indexes {
            index.swap(previous, generation, removes);
        }
        contents.current = generation;
        contents.tell(change::COMMIT);
        Some(contents.purge(first, last))
    }

    /// The value of the first entry of `generation` with this key (`pat_ref_gen_find_elt`); `Some(None)`
    /// for an entry without one.
    pub fn find_in(&self, generation: u32, key: &[u8]) -> Option<Option<Text>> {
        let contents = self.lock();
        let found = contents.generations.get(&generation)?;
        let id = found.by_key.get(key)?.first()?;
        found.lines.get(id).map(|line| line.value.clone())
    }

    /// Whether `generation` is newer than the one in use (`pat_ref_may_commit`).
    pub fn may_commit(&self, generation: u32) -> bool {
        generation.wrapping_sub(self.lock().current) as i32 > 0
    }

    /// Removes what was put into `generation` and hands its number out again if it is the last one
    /// (`pat_ref_giveup`).
    pub fn give_up(&self, generation: u32) -> Retired {
        let mut contents = self.lock();
        let retired = contents.purge(generation, generation);
        if contents.next == generation {
            contents.next = generation.wrapping_sub(1);
        }
        retired
    }

    /// Removes every generation (`Patref:purge`).
    pub fn purge_all(&self) -> Retired {
        self.lock().purge(0, u32::MAX)
    }

    /// Removes the entries of one generation (`clear map`).
    pub fn clear(&self, generation: u32) -> Retired {
        self.lock().purge(generation, generation)
    }
}
