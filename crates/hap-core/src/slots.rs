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
//!   ([`Slots::remove`]), in a bitmap which [`Slots::live`] passes over 64
//!   numbers at a time, so that what was removed costs a walk next to nothing.
//!   A thread which holds the number still, having chosen the server just
//!   before it went, finds it, in maintenance and without connections, not
//!   another server in its place. The price is that the entry itself stays
//!   until the process ends, as this safe code hands out references to it
//!   without counting them; what it owns elsewhere, the caller drops.
//! * An added entry is a box of its own: room not yet used in a chunk costs a
//!   pointer and not an entry.
//! * Whoever adds an entry to parallel lists (a server's line and its state)
//!   adds to the list readers start from last.
//!
//! Changes are made by one thread at a time under the caller's own lock
//! (`Shared::changes`); [`Slots::add`] has a lock of its own so that misuse
//! cannot lose an entry.

use std::fmt;
use std::ops::{Index, IndexMut};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

/// The first chunk of added entries holds this many, each later one twice as
/// many as the one before.
const FIRST: usize = 8;
const CHUNKS: usize = 28;

type Chunk<T> = Box<[OnceLock<Box<T>>]>;

pub struct Slots<T> {
    base: Vec<T>,
    /// Made with the first entry added or removed. A list is in each backend,
    /// in its state and in the name of each server: without this it is some
    /// 1300 bytes in each, which few ever use.
    more: OnceLock<Box<More<T>>>,
}

/// What a list has once it has changed.
struct More<T> {
    chunks: [OnceLock<Chunk<T>>; CHUNKS],
    /// A set bit for each number removed, 64 numbers to a word; the words are
    /// placed as added entries are.
    gone: [OnceLock<Box<[AtomicU64]>>; CHUNKS],
    /// Entries in the chunks, published once they are written.
    added: AtomicUsize,
    adding: Mutex<()>,
}

impl<T> More<T> {
    fn new() -> Box<More<T>> {
        Box::new(More {
            chunks: [const { OnceLock::new() }; CHUNKS],
            gone: [const { OnceLock::new() }; CHUNKS],
            added: AtomicUsize::new(0),
            adding: Mutex::new(()),
        })
    }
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
    #[inline]
    pub fn len(&self) -> usize {
        self.base.len() + self.added()
    }

    #[inline]
    fn added(&self) -> usize {
        self.more
            .get()
            .map_or(0, |more| more.added.load(Ordering::Acquire))
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The entry `at`, removed or not.
    #[inline]
    pub fn get(&self, at: usize) -> Option<&T> {
        // Only what the configuration declares is worth a place in the
        // caller's code.
        match self.base.get(at) {
            Some(value) => Some(value),
            None => self.get_added(at),
        }
    }

    #[inline(never)]
    fn get_added(&self, at: usize) -> Option<&T> {
        let n = at.checked_sub(self.base.len())?;
        let more = self.more.get()?;
        if n >= more.added.load(Ordering::Acquire) {
            return None;
        }
        let (chunk, index) = place(n);
        more.chunks[chunk].get()?[index].get().map(Box::as_ref)
    }

    /// For the configuration, before anything is added at run time.
    pub fn get_mut(&mut self, at: usize) -> Option<&mut T> {
        if let Some(n) = at.checked_sub(self.base.len()) {
            let (chunk, index) = place(n);
            let slot = &mut self.more.get_mut()?.chunks.get_mut(chunk)?.get_mut()?[index];
            return slot.get_mut().map(Box::as_mut);
        }
        self.base.get_mut(at)
    }

    #[cold]
    #[inline(never)]
    fn missing(&self, at: usize) -> ! {
        panic!("no entry {at} among {}", self.len())
    }

    /// Appends before the list is shared.
    pub fn push(&mut self, value: T) {
        if self.added() == 0 {
            self.base.push(value);
        } else {
            self.add(value);
        }
    }

    /// Takes the last entry off before the list is shared.
    pub fn pop(&mut self) -> Option<T> {
        if self.added() == 0 {
            return self.base.pop();
        }
        let more = self.more.get_mut()?;
        let n = *more.added.get_mut() - 1;
        let (chunk, index) = place(n);
        *more.added.get_mut() = n;
        more.chunks[chunk].get_mut()?[index].take().map(|b| *b)
    }

    /// Appends while others read, and returns the number of the entry.
    pub fn add(&self, value: T) -> usize {
        let more = self.more.get_or_init(More::new);
        let _adding = more.adding.lock().unwrap_or_else(|e| e.into_inner());
        let n = more.added.load(Ordering::Acquire);
        let (chunk, index) = place(n);
        let slots = more.chunks[chunk]
            .get_or_init(|| (0..FIRST << chunk).map(|_| OnceLock::new()).collect());
        // Nothing was written there: `added` counts what was.
        let _ = slots[index].set(Box::new(value));
        more.added.store(n + 1, Ordering::Release);
        self.base.len() + n
    }

    /// Marks the entry `at` as gone. Its number and value stay.
    pub fn remove(&self, at: usize) {
        if at >= self.len() {
            return;
        }
        let (chunk, index) = place(at / 64);
        let words = self.more.get_or_init(More::new).gone[chunk]
            .get_or_init(|| (0..FIRST << chunk).map(|_| AtomicU64::new(0)).collect());
        words[index].fetch_or(1 << (at % 64), Ordering::Release);
    }

    /// The removed among the 64 numbers which `at` is one of.
    #[inline]
    fn gone(&self, at: usize) -> u64 {
        let (chunk, index) = place(at / 64);
        self.more
            .get()
            .and_then(|more| more.gone[chunk].get())
            .map_or(0, |words| words[index].load(Ordering::Acquire))
    }

    #[inline]
    pub fn is_removed(&self, at: usize) -> bool {
        at >= self.len() || self.gone(at) & (1 << (at % 64)) != 0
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
    pub fn live(&self) -> Live<'_, T> {
        self.live_from(0)
    }

    /// Those of [`Slots::live`] numbered `from` or higher.
    pub fn live_from(&self, from: usize) -> Live<'_, T> {
        Live {
            slots: self,
            front: from,
            back: self.len(),
        }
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
        let base = self.base.iter_mut();
        let added = self
            .more
            .get_mut()
            .into_iter()
            .flat_map(|more| more.chunks.iter_mut())
            .filter_map(OnceLock::get_mut);
        base.chain(
            added
                .flat_map(|chunk| chunk.iter_mut())
                .filter_map(OnceLock::get_mut)
                .map(Box::as_mut),
        )
    }
}

/// [`Slots::live`]
pub struct Live<'a, T> {
    slots: &'a Slots<T>,
    front: usize,
    back: usize,
}

impl<'a, T> Iterator for Live<'a, T> {
    type Item = (usize, &'a T);

    fn next(&mut self) -> Option<Self::Item> {
        while self.front < self.back {
            let there = !self.slots.gone(self.front) >> (self.front % 64);
            if there == 0 {
                self.front = (self.front / 64 + 1) * 64;
                continue;
            }
            let at = self.front + there.trailing_zeros() as usize;
            if at >= self.back {
                break;
            }
            self.front = at + 1;
            return Some((at, self.slots.get(at)?));
        }
        None
    }
}

impl<T> DoubleEndedIterator for Live<'_, T> {
    fn next_back(&mut self) -> Option<Self::Item> {
        while self.front < self.back {
            let last = self.back - 1;
            let there = !self.slots.gone(last) << (63 - last % 64);
            if there == 0 {
                self.back = last - last % 64;
                continue;
            }
            let at = last - there.leading_zeros() as usize;
            if at < self.front {
                break;
            }
            self.back = at;
            return Some((at, self.slots.get(at)?));
        }
        None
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

    /// So that `skip` costs the same however much it skips.
    fn nth(&mut self, n: usize) -> Option<&'a T> {
        self.front = self.front.saturating_add(n).min(self.back);
        self.next()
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

    // Always: left to itself the compiler calls it, some 2000 instructions a
    // request in all.
    #[inline(always)]
    fn index(&self, at: usize) -> &T {
        match self.get(at) {
            Some(value) => value,
            None => self.missing(at),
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
            more: OnceLock::new(),
        }
    }
}

impl<T> From<Vec<T>> for Slots<T> {
    fn from(values: Vec<T>) -> Slots<T> {
        Slots {
            base: values,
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
    fn a_walk_passes_what_was_removed() {
        let slots: Slots<usize> = (0..70).collect();
        for value in 70..2000 {
            slots.add(value);
        }
        let left = [0, 63, 64, 127, 700, 1999];
        for at in (0..2000).filter(|at| !left.contains(at)) {
            slots.remove(at);
        }
        slots.remove(5000);
        assert!(slots.live().map(|(at, _)| at).eq(left));
        assert!(
            slots
                .live()
                .rev()
                .map(|(_, v)| *v)
                .eq(left.into_iter().rev())
        );
        let mut both = slots.live();
        assert_eq!(both.next_back(), Some((1999, &1999)));
        assert!(both.map(|(at, _)| at).eq([0, 63, 64, 127, 700]));
        assert!(slots.is_removed(5000) && !slots.is_removed(127));
        assert!(
            slots
                .live_from(64)
                .map(|(at, _)| at)
                .eq([64, 127, 700, 1999])
        );
        assert_eq!(slots.live_from(2000).next(), None);
        assert!(slots.iter().skip(1998).copied().eq([1998, 1999]));
        assert_eq!(slots.iter().nth(3000), None);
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
