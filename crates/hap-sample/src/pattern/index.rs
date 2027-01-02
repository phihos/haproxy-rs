//! The entries of one file arranged for one way of matching.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use super::cache::{self, State, Ticket};
use super::parse::{Listed, Shape, Value};
use super::tables::Tables;
use super::{Entry, IndexKind, Match};
use crate::regex::Captures;
use crate::sample::Data;

/// Why a file could not be indexed: the message and the line at fault.
#[derive(Debug)]
pub struct IndexError {
    pub message: Vec<u8>,
    pub line: u32,
}

/// What a lookup that says how it matched found.
#[derive(Debug)]
pub struct Hit {
    /// The entry, unless the method matches without looking at any (`bool`).
    pub id: Option<u64>,
    /// The entry's value as this index reads it.
    pub data: Option<Data>,
    /// Looked up in a tree rather than one by one (`idx=`).
    pub tree: bool,
}

/// The entries of one file arranged for one way of matching. Only the file
/// changes it.
#[derive(Debug)]
pub struct Index {
    pub(super) kind: IndexKind,
    /// Of the generation in use: all that lookups look at.
    current: RwLock<Tables>,
    /// Of the others, by number.
    others: Mutex<BTreeMap<u32, Tables>>,
    /// Of the file.
    state: Arc<State>,
    /// What the cache knows its class by.
    pub(super) domain: u64,
    /// How many patterns of all generations are matched one by one.
    listed: AtomicUsize,
}

impl Index {
    pub(super) fn new(
        kind: IndexKind,
        current: Tables,
        others: BTreeMap<u32, Tables>,
        state: Arc<State>,
        domain: u64,
    ) -> Index {
        let listed = others.values().chain([&current]).map(|t| t.listed.len());
        let index = Index {
            state,
            domain,
            listed: AtomicUsize::new(listed.sum()),
            kind,
            current: RwLock::new(current),
            others: Mutex::new(others),
        };
        index.screen(false);
        index
    }

    /// Whether the patterns are expressions, which a screen serves.
    fn is_expressions(&self) -> bool {
        matches!(self.kind.method, Match::Reg | Match::Regm)
    }

    /// Builds the screen of the tables in use where they want one (`any`: also
    /// for a change or two). They are searched as they were in the meantime:
    /// a search waits only for the new screen to be put in place. Only the
    /// file, which no one else changes then, may ask.
    pub(super) fn screen(&self, any: bool) {
        if !self.is_expressions() {
            return;
        }
        let screen = self.read().new_screen(any);
        if let Some(screen) = screen {
            let old = self.write().set_screen(screen);
            drop(old);
        }
    }

    /// Whether the tables in use have a screen, and how many changes it is
    /// behind.
    #[cfg(test)]
    pub(super) fn screened(&self) -> (bool, usize) {
        self.read().screened()
    }

    /// The patterns, in the order they were declared.
    pub fn patterns(&self) -> Vec<Vec<u8>> {
        let tables = self.read();
        let entries = tables.entries.iter();
        entries.map(|(_, slot)| slot.key.to_vec()).collect()
    }

    /// Whether `key` is one of the patterns as written, whatever the flags.
    pub fn has_pattern(&self, key: &[u8]) -> bool {
        let tables = self.read();
        let mut entries = tables.entries.iter();
        entries.any(|(_, slot)| *slot.key == *key)
    }

    pub fn method(&self) -> Match {
        self.kind.method
    }

    /// Whether letters match either case.
    pub fn ignores_case(&self) -> bool {
        self.kind.flags.ignore_case
    }

    fn read(&self) -> RwLockReadGuard<'_, Tables> {
        self.current.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Tables> {
        self.current.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn others(&self) -> MutexGuard<'_, BTreeMap<u32, Tables>> {
        self.others.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes the tables of a generation, `None` for the one in use.
    pub(super) fn change(&self, generation: Option<u32>, apply: impl FnOnce(&mut Tables)) {
        let apply = |tables: &mut Tables| {
            let before = tables.listed.len();
            apply(tables);
            let now = tables.listed.len();
            // Wraps for a removal, which the addition undoes.
            let by = now.wrapping_sub(before);
            self.listed.fetch_add(by, Ordering::Relaxed);
        };
        match generation {
            None => apply(&mut self.write()),
            Some(n) => apply(self.others().entry(n).or_default()),
        }
    }

    /// [`Index::change`] that puts an entry in or takes one out.
    pub(super) fn reindex(&self, generation: Option<u32>, apply: impl FnOnce(&mut Tables)) {
        self.change(generation, |tables| {
            apply(tables);
            self.state.changed();
        });
    }

    /// Puts the generation `next` in use, and the one that was, `previous`,
    /// aside if it has entries. `forget`: entries will be removed, which the
    /// cache must not give out in the meantime.
    pub(super) fn swap(&self, previous: Option<u32>, next: u32, forget: bool) {
        let mut others = self.others();
        let mut tables = others.remove(&next).unwrap_or_default();
        // Before any search sees them.
        if self.is_expressions()
            && let Some(screen) = tables.new_screen(true)
        {
            tables.set_screen(screen);
        }
        let mut current = self.write();
        let old = std::mem::replace(&mut *current, tables);
        if forget {
            self.state.changed();
        }
        drop(current);
        if let Some(n) = previous {
            others.insert(n, old);
        }
    }

    /// Removes a generation, `None` for the one in use, and hands it over.
    pub(super) fn take(&self, generation: Option<u32>) -> Tables {
        let taken = match generation {
            None => {
                let mut current = self.write();
                let taken = std::mem::take(&mut *current);
                self.state.changed();
                taken
            }
            Some(n) => {
                let taken = self.others().remove(&n);
                self.state.changed();
                taken.unwrap_or_default()
            }
        };
        self.listed.fetch_sub(taken.listed.len(), Ordering::Relaxed);
        taken
    }

    /// [`Index::take`] of a generation without entries, which changes nothing
    /// a cache knows.
    pub(super) fn take_empty(&self, generation: Option<u32>) -> Tables {
        match generation {
            None => std::mem::take(&mut *self.write()),
            Some(n) => self.others().remove(&n).unwrap_or_default(),
        }
    }

    /// What the lookup of this index may remember, `None` if C's does not.
    /// The caller holds the tables in use.
    fn ticket(&self) -> Option<Ticket> {
        let least = match self.kind.method {
            Match::Str | Match::Bin | Match::Beg | Match::Sub | Match::End => 20,
            Match::Reg => 5,
            _ => return None,
        };
        let cached = cache::enabled()
            && self.listed.load(Ordering::Relaxed) > 0
            && self.state.entries.load(Ordering::Relaxed) >= least;
        cached.then(|| Ticket {
            domain: self.domain,
            revision: self.state.revision(),
        })
    }

    /// The first pattern that matches `value`, which must be of the type the
    /// method expects.
    pub fn find(&self, value: &Data) -> Option<Entry> {
        let tables = self.read();
        let id = tables.find(self.kind, value, self.ticket())?;
        tables.entry(id)
    }

    /// [`Index::find`] with what `get map` and `get acl` report.
    pub fn explain(&self, value: &Data) -> Option<Hit> {
        match self.kind.method {
            // C: pat_match_nothing
            Match::Bool => (value.sint() != 0).then_some(Hit {
                id: None,
                data: None,
                tree: false,
            }),
            _ => {
                let tables = self.read();
                let id = tables.find(self.kind, value, self.ticket())?;
                let slot = tables.entries.get(id)?;
                Some(Hit {
                    id: Some(id),
                    data: slot.data.as_ref().map(Value::data),
                    tree: matches!(slot.shape, Shape::Key(_) | Shape::V4(..) | Shape::V6(..)),
                })
            }
        }
    }

    /// The captures of the first regex that matches, for `map_regm`.
    pub fn find_captures(&self, text: &[u8]) -> Option<(Entry, Captures)> {
        if text.is_empty() {
            return None;
        }
        let tables = self.read();
        tables.first_expression(text, |id, p| {
            let Listed::Regex(r) = p else { return None };
            let found = r.captures(text)?;
            Some((tables.entry(id)?, found))
        })
    }
}
