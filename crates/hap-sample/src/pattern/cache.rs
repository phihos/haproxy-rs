//! The last results of the lookups which go through a list, one cache for
//! each thread (`tune.pattern.cache-size`).
//! C: pattern.c: pat_lru_tree, lru.c
//!
//! A result is known by a seeded hash of the value alone. It counts for the
//! indexes of one class of one file, as long as the revision of that file is
//! the one it was found under. The revision moves whenever an entry is put
//! into an index or removed from one; an index moves it while it is locked for
//! writing, and a lookup reads it while it holds the lock for reading.

use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use xxhash_rust::xxh3::xxh3_64_with_seed;

/// What a file tells the caches of all threads.
#[derive(Debug, Default)]
pub(super) struct State {
    revision: AtomicU64,
    /// C's `entry_cnt`: up by one for each entry and class of index, down by
    /// one for each entry removed, so it can wrap below zero.
    pub(super) entries: AtomicU64,
}

impl State {
    /// Forgets every result found in the file so far.
    pub(super) fn changed(&self) {
        self.revision.fetch_add(1, Ordering::Release);
    }

    pub(super) fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }
}

/// Where a lookup's result belongs.
#[derive(Debug, Clone, Copy)]
pub(super) struct Ticket {
    /// One class of index of one file.
    pub(super) domain: u64,
    pub(super) revision: u64,
}

/// A number no other class of index has.
pub(super) fn new_domain() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// No node.
const NONE: u32 = u32::MAX;

#[derive(Debug)]
struct Node {
    hash: u64,
    domain: u64,
    revision: u64,
    found: Option<u64>,
    newer: u32,
    older: u32,
}

/// The results, the least recently used of which makes room for a new one.
#[derive(Debug)]
struct Lru {
    size: usize,
    slots: HashMap<u64, u32>,
    nodes: Vec<Node>,
    newest: u32,
    oldest: u32,
}

impl Lru {
    fn new(size: usize) -> Lru {
        Lru {
            size,
            slots: HashMap::new(),
            nodes: Vec::new(),
            newest: NONE,
            oldest: NONE,
        }
    }

    fn unlink(&mut self, at: u32) {
        let Some(node) = self.nodes.get(at as usize) else {
            return;
        };
        let (newer, older) = (node.newer, node.older);
        match self.nodes.get_mut(newer as usize) {
            Some(n) => n.older = older,
            None => self.newest = older,
        }
        match self.nodes.get_mut(older as usize) {
            Some(n) => n.newer = newer,
            None => self.oldest = newer,
        }
    }

    fn make_newest(&mut self, at: u32) {
        let before = self.newest;
        if let Some(node) = self.nodes.get_mut(at as usize) {
            node.newer = NONE;
            node.older = before;
        }
        match self.nodes.get_mut(before as usize) {
            Some(n) => n.newer = at,
            None => self.oldest = at,
        }
        self.newest = at;
    }

    fn get(&mut self, hash: u64, ticket: Ticket) -> Option<Option<u64>> {
        let at = *self.slots.get(&hash)?;
        let node = self.nodes.get(at as usize)?;
        if node.domain != ticket.domain || node.revision != ticket.revision {
            return None;
        }
        let found = node.found;
        if self.newest != at {
            self.unlink(at);
            self.make_newest(at);
        }
        Some(found)
    }

    fn put(&mut self, hash: u64, ticket: Ticket, found: Option<u64>) {
        let node = Node {
            hash,
            domain: ticket.domain,
            revision: ticket.revision,
            found,
            newer: NONE,
            older: NONE,
        };
        let at = match self.slots.get(&hash) {
            Some(&at) => {
                self.unlink(at);
                at
            }
            None if self.nodes.len() < self.size => {
                let at = self.nodes.len() as u32;
                self.nodes.push(node);
                self.slots.insert(hash, at);
                self.make_newest(at);
                return;
            }
            None => {
                let at = self.oldest;
                self.unlink(at);
                if let Some(old) = self.nodes.get(at as usize) {
                    self.slots.remove(&old.hash);
                }
                self.slots.insert(hash, at);
                at
            }
        };
        if let Some(place) = self.nodes.get_mut(at as usize) {
            *place = node;
        }
        self.make_newest(at);
    }
}

thread_local! {
    static CACHE: RefCell<Option<Lru>> = const { RefCell::new(None) };
}

/// Gives the calling thread a cache of `size` results, none for 0. A thread
/// which never calls this searches every time, as C does before its threads
/// run.
pub fn start_cache(size: u32) {
    let cache = (size > 0).then(|| Lru::new(size as usize));
    CACHE.with_borrow_mut(|place| *place = cache);
}

/// Whether the calling thread keeps results.
pub(super) fn enabled() -> bool {
    CACHE.with_borrow(Option::is_some)
}

fn seed() -> u64 {
    static SEED: OnceLock<u64> = OnceLock::new();
    *SEED.get_or_init(|| RandomState::new().build_hasher().finish())
}

/// The result of looking `text` up: the one remembered, unless it names an
/// entry which `present` denies, else that of `search`.
pub(super) fn recall(
    ticket: Ticket,
    text: &[u8],
    present: impl Fn(u64) -> bool,
    search: impl FnOnce() -> Option<u64>,
) -> Option<u64> {
    let hash = xxh3_64_with_seed(text, seed() ^ ticket.domain);
    let known = CACHE.with_borrow_mut(|cache| cache.as_mut()?.get(hash, ticket));
    if let Some(found) = known
        && found.is_none_or(&present)
    {
        return found;
    }
    let found = search();
    CACHE.with_borrow_mut(|cache| {
        if let Some(cache) = cache {
            cache.put(hash, ticket, found);
        }
    });
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticket(revision: u64) -> Ticket {
        Ticket {
            domain: 1,
            revision,
        }
    }

    #[test]
    fn drops_the_least_recently_used() {
        let mut lru = Lru::new(3);
        for hash in 0..3 {
            lru.put(hash, ticket(0), Some(hash));
        }
        assert_eq!(lru.get(0, ticket(0)), Some(Some(0)));
        lru.put(3, ticket(0), None);
        assert_eq!(lru.get(1, ticket(0)), None);
        assert_eq!(lru.get(2, ticket(0)), Some(Some(2)));
        assert_eq!(lru.get(3, ticket(0)), Some(None));
        // Another revision is another result, which takes its place.
        assert_eq!(lru.get(0, ticket(1)), None);
        lru.put(0, ticket(1), Some(9));
        assert_eq!(lru.get(0, ticket(1)), Some(Some(9)));
        lru.put(4, ticket(1), Some(4));
        assert_eq!(lru.nodes.len(), 3);
        assert_eq!(lru.slots.len(), 3);
        assert_eq!(lru.get(2, ticket(0)), None);
        assert_eq!(lru.get(3, ticket(0)), Some(None));

        let mut one = Lru::new(1);
        for hash in 0..10 {
            one.put(hash, ticket(0), Some(hash));
            assert_eq!(one.get(hash, ticket(0)), Some(Some(hash)));
        }
        assert_eq!((one.nodes.len(), one.slots.len()), (1, 1));
    }
}
