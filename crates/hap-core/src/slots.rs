//! A list that threads read while another one adds to it or removes from it:
//! the servers of a backend and the proxies of the process.
//!
//! # How the lists of servers and backends grow and shrink
//!
//! A server or a backend is known everywhere by its number in its list (the
//! balancer's members, queues, connections kept for later, counters, a
//! stream's own server). So:
//!
//! * Nothing ever moves. What the configuration declares is one contiguous
//!   vector; what is added later goes into chunks which double in size and are
//!   made once. Reading takes no lock: an index into the vector, or one atomic
//!   load more for an added entry, so a request pays nothing for it.
//! * A number is never used again. Removing only marks the entry
//!   ([`Slots::remove`]); [`Slots::live`] passes it by. A thread which holds
//!   the number still, having chosen the server just before it went, finds it,
//!   in maintenance and without connections, not another server in its place.
//!   The price is that what an entry owns stays until the process ends; the
//!   caller drops the heavy parts.
//! * Whoever adds an entry to parallel lists (a server's line and its state)
//!   adds to the list readers start from last.
//!
//! Changes are made by one thread at a time under the caller's own lock
//! (`Shared::changes`); [`Slots::add`] has a lock of its own so that misuse
//! cannot lose an entry.

use std::fmt;
use std::ops::{Index, IndexMut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

/// The first chunk of added entries holds this many, each later one twice as
/// many as the one before.
const FIRST: usize = 8;
const CHUNKS: usize = 28;

struct Entry<T> {
    value: T,
    removed: AtomicBool,
}

impl<T> Entry<T> {
    fn new(value: T) -> Entry<T> {
        Entry {
            value,
            removed: AtomicBool::new(false),
        }
    }
}

type Chunk<T> = Box<[OnceLock<Entry<T>>]>;

pub struct Slots<T> {
    base: Vec<Entry<T>>,
    chunks: [OnceLock<Chunk<T>>; CHUNKS],
    /// Entries in the chunks, published once they are written.
    added: AtomicUsize,
    adding: Mutex<()>,
}

/// Where the `n`-th added entry is: its chunk and its place there.
fn place(n: usize) -> (usize, usize) {
    let chunk = (n / FIRST + 1).ilog2() as usize;
    (chunk, n - FIRST * ((1 << chunk) - 1))
}

impl<T> Slots<T> {
    pub fn new() -> Slots<T> {
        Slots::default()
    }

    /// How many entries there are, the removed ones included: one more than
    /// the last number.
    pub fn len(&self) -> usize {
        self.base.len() + self.added.load(Ordering::Acquire)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn entry(&self, at: usize) -> Option<&Entry<T>> {
        match at.checked_sub(self.base.len()) {
            None => self.base.get(at),
            Some(n) => {
                if n >= self.added.load(Ordering::Acquire) {
                    return None;
                }
                let (chunk, index) = place(n);
                self.chunks[chunk].get()?[index].get()
            }
        }
    }

    /// The entry `at`, removed or not.
    pub fn get(&self, at: usize) -> Option<&T> {
        self.entry(at).map(|e| &e.value)
    }

    /// For the configuration, before anything is added at run time.
    pub fn get_mut(&mut self, at: usize) -> Option<&mut T> {
        if let Some(n) = at.checked_sub(self.base.len()) {
            let (chunk, index) = place(n);
            return Some(
                &mut self.chunks.get_mut(chunk)?.get_mut()?[index]
                    .get_mut()?
                    .value,
            );
        }
        self.base.get_mut(at).map(|e| &mut e.value)
    }

    /// Appends before the list is shared.
    pub fn push(&mut self, value: T) {
        if *self.added.get_mut() == 0 {
            self.base.push(Entry::new(value));
        } else {
            self.add(value);
        }
    }

    /// Takes the last entry off before the list is shared.
    pub fn pop(&mut self) -> Option<T> {
        if *self.added.get_mut() == 0 {
            return self.base.pop().map(|e| e.value);
        }
        let n = *self.added.get_mut() - 1;
        let (chunk, index) = place(n);
        *self.added.get_mut() = n;
        Some(self.chunks[chunk].get_mut()?[index].take()?.value)
    }

    /// Appends while others read, and returns the number of the entry.
    pub fn add(&self, value: T) -> usize {
        let _adding = self.adding.lock().unwrap_or_else(|e| e.into_inner());
        let n = self.added.load(Ordering::Acquire);
        let (chunk, index) = place(n);
        let slots = self.chunks[chunk]
            .get_or_init(|| (0..FIRST << chunk).map(|_| OnceLock::new()).collect());
        // Nothing was written there: `added` counts what was.
        let _ = slots[index].set(Entry::new(value));
        self.added.store(n + 1, Ordering::Release);
        self.base.len() + n
    }

    /// Marks the entry `at` as gone. Its number and value stay.
    pub fn remove(&self, at: usize) {
        if let Some(entry) = self.entry(at) {
            entry.removed.store(true, Ordering::Release);
        }
    }

    pub fn is_removed(&self, at: usize) -> bool {
        self.entry(at)
            .is_none_or(|e| e.removed.load(Ordering::Acquire))
    }

    /// Every entry there ever was, in order, so that the position is the
    /// number. Most callers want [`Slots::live`].
    pub fn iter(&self) -> Iter<'_, T> {
        Iter {
            slots: self,
            front: 0,
            back: self.len(),
        }
    }

    /// The entries still there, each with its number.
    pub fn live(&self) -> impl DoubleEndedIterator<Item = (usize, &T)> {
        (0..self.len()).filter_map(|at| {
            let entry = self.entry(at)?;
            (!entry.removed.load(Ordering::Acquire)).then_some((at, &entry.value))
        })
    }

    /// Whether an entry is still there.
    pub fn any_live(&self) -> bool {
        self.live().next().is_some()
    }

    pub fn first(&self) -> Option<&T> {
        self.get(0)
    }

    pub fn last(&self) -> Option<&T> {
        self.len().checked_sub(1).and_then(|at| self.get(at))
    }

    pub fn last_mut(&mut self) -> Option<&mut T> {
        self.len().checked_sub(1).and_then(|at| self.get_mut(at))
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        let base = self.base.iter_mut().map(|e| &mut e.value);
        let added = self.chunks.iter_mut().filter_map(OnceLock::get_mut);
        base.chain(
            added
                .flat_map(|chunk| chunk.iter_mut())
                .filter_map(OnceLock::get_mut)
                .map(|e| &mut e.value),
        )
    }
}

/// [`Slots::iter`]
pub struct Iter<'a, T> {
    slots: &'a Slots<T>,
    front: usize,
    back: usize,
}

impl<'a, T> Iterator for Iter<'a, T> {
    type Item = &'a T;

    fn next(&mut self) -> Option<&'a T> {
        if self.front >= self.back {
            return None;
        }
        self.front += 1;
        self.slots.get(self.front - 1)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.back - self.front;
        (left, Some(left))
    }
}

impl<T> DoubleEndedIterator for Iter<'_, T> {
    fn next_back(&mut self) -> Option<Self::Item> {
        if self.front >= self.back {
            return None;
        }
        self.back -= 1;
        self.slots.get(self.back)
    }
}

impl<T> ExactSizeIterator for Iter<'_, T> {}

impl<'a, T> IntoIterator for &'a Slots<T> {
    type Item = &'a T;
    type IntoIter = Iter<'a, T>;

    fn into_iter(self) -> Iter<'a, T> {
        self.iter()
    }
}

impl<'a, T> IntoIterator for &'a mut Slots<T> {
    type Item = &'a mut T;
    type IntoIter = Box<dyn Iterator<Item = &'a mut T> + 'a>;

    fn into_iter(self) -> Self::IntoIter {
        Box::new(self.iter_mut())
    }
}

impl<T> Index<usize> for Slots<T> {
    type Output = T;

    #[inline]
    fn index(&self, at: usize) -> &T {
        match self.get(at) {
            Some(value) => value,
            None => panic!("no entry {at} among {}", self.len()),
        }
    }
}

impl<T> IndexMut<usize> for Slots<T> {
    fn index_mut(&mut self, at: usize) -> &mut T {
        let len = self.len();
        match self.get_mut(at) {
            Some(value) => value,
            None => panic!("no entry {at} among {len}"),
        }
    }
}

impl<T> Default for Slots<T> {
    fn default() -> Slots<T> {
        Slots {
            base: Vec::new(),
            chunks: [const { OnceLock::new() }; CHUNKS],
            added: AtomicUsize::new(0),
            adding: Mutex::new(()),
        }
    }
}

impl<T> From<Vec<T>> for Slots<T> {
    fn from(values: Vec<T>) -> Slots<T> {
        Slots {
            base: values.into_iter().map(Entry::new).collect(),
            ..Slots::default()
        }
    }
}

impl<T> FromIterator<T> for Slots<T> {
    fn from_iter<I: IntoIterator<Item = T>>(values: I) -> Slots<T> {
        Slots::from(values.into_iter().collect::<Vec<T>>())
    }
}

impl<T> Extend<T> for Slots<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, values: I) {
        for value in values {
            self.push(value);
        }
    }
}

/// A copy of what is still there, numbered anew only if something was removed.
impl<T: Clone> Clone for Slots<T> {
    fn clone(&self) -> Slots<T> {
        self.live().map(|(_, value)| value.clone()).collect()
    }
}

impl<T: fmt::Debug> fmt::Debug for Slots<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_stay_while_entries_come_and_go() {
        let slots: Slots<usize> = (0..3).collect();
        let first = &slots[0];
        for value in 3..100 {
            assert_eq!(slots.add(value), value);
        }
        assert_eq!((*first, slots.len()), (0, 100));
        assert!(slots.iter().copied().eq(0..100));
        assert!(slots.iter().rev().copied().eq((0..100).rev()));
        slots.remove(1);
        slots.remove(50);
        assert!(slots.is_removed(50) && !slots.is_removed(51));
        assert_eq!(slots.live().count(), 98);
        assert_eq!((slots[50], slots.get(100)), (50, None));
    }

    #[test]
    fn readers_see_only_what_is_complete() {
        let slots: Slots<Vec<u32>> = Slots::new();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for value in 0..5000 {
                    slots.add(vec![value; 3]);
                }
            });
            for _ in 0..3 {
                scope.spawn(|| {
                    while slots.len() < 5000 {
                        for (at, value) in slots.live() {
                            assert_eq!(value.as_slice(), [at as u32; 3]);
                        }
                    }
                });
            }
        });
    }
}
