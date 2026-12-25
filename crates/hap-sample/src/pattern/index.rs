//! The entries of one file arranged for one way of matching.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use super::parse::{Listed, Shape};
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
}

impl Index {
    pub(super) fn new(kind: IndexKind, current: Tables, others: BTreeMap<u32, Tables>) -> Index {
        Index {
            kind,
            current: RwLock::new(current),
            others: Mutex::new(others),
        }
    }

    /// The first pattern of the generation in use which is a regex that
    /// cannot be run.
    pub(super) fn unrunnable(&self) -> Option<Vec<u8>> {
        let tables = self.read();
        let found = tables
            .entries
            .iter()
            .filter(|(_, (_, shape))| {
                matches!(shape, Shape::Listed(Listed::Regex(r)) if r.unrunnable())
            })
            .min_by_key(|(id, _)| **id);
        found.map(|(_, (entry, _))| entry.key.clone())
    }

    /// The patterns, in the order they were declared.
    pub fn patterns(&self) -> Vec<Vec<u8>> {
        let tables = self.read();
        let mut ids: Vec<&u64> = tables.entries.keys().collect();
        ids.sort_unstable();
        ids.into_iter()
            .filter_map(|id| tables.entries.get(id).map(|(e, _)| e.key.clone()))
            .collect()
    }

    /// Whether `key` is one of the patterns as written, whatever the flags.
    pub fn has_pattern(&self, key: &[u8]) -> bool {
        self.read().entries.values().any(|(e, _)| e.key == key)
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
        match generation {
            None => apply(&mut self.write()),
            Some(n) => apply(self.others().entry(n).or_default()),
        }
    }

    /// Puts the generation `next` in use, and the one that was, `previous`,
    /// aside if it has entries.
    pub(super) fn swap(&self, previous: Option<u32>, next: u32) {
        let mut others = self.others();
        let tables = others.remove(&next).unwrap_or_default();
        let old = std::mem::replace(&mut *self.write(), tables);
        if let Some(n) = previous {
            others.insert(n, old);
        }
    }

    /// Removes a generation, `None` for the one in use, and hands it over.
    pub(super) fn take(&self, generation: Option<u32>) -> Tables {
        match generation {
            None => std::mem::take(&mut *self.write()),
            Some(n) => self.others().remove(&n).unwrap_or_default(),
        }
    }

    /// The first pattern that matches `value`, which must be of the type the
    /// method expects.
    pub fn find(&self, value: &Data) -> Option<Arc<Entry>> {
        let tables = self.read();
        let id = tables.find(self.kind, value)?;
        tables.entries.get(&id).map(|(entry, _)| entry.clone())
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
                let id = tables.find(self.kind, value)?;
                let (entry, shape) = tables.entries.get(&id)?;
                Some(Hit {
                    id: Some(id),
                    data: entry.data.clone(),
                    tree: matches!(shape, Shape::Key(_) | Shape::V4(..) | Shape::V6(..)),
                })
            }
        }
    }

    /// The captures of the first regex that matches, for `map_regm`.
    pub fn find_captures(&self, text: &[u8]) -> Option<(Arc<Entry>, Captures)> {
        if text.is_empty() {
            return None;
        }
        let tables = self.read();
        tables.listed().find_map(|(id, p)| {
            let Listed::Regex(r) = p else { return None };
            let found = r.captures_at(text, 0)?;
            Some((tables.entries.get(&id)?.0.clone(), found))
        })
    }
}
