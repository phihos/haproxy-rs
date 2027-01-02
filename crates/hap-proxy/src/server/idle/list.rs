//! The connections which wait for one server on one thread, found by their kind
//! and key, by their name and by their age without a walk over them.
//!
//! Those of one kind and key are linked in the order they were put here, which
//! is the order C takes equal hashes of its trees in (`srv_lookup_conn`), and
//! the shared ones in one more such list, which is the order they are purged
//! and closed in (`idle_conn_list`). A few such lists are looked through; many
//! are found by a hash of their key, which is keyed as that of every standard
//! map is.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

use super::{Key, Kind};

/// No place.
const NONE: u32 = u32::MAX;

/// The bits of a name which say where its connection is.
const SLOT_BITS: u32 = 28;

/// How many lists of one kind and key are looked through before their keys are
/// hashed. Nearly every server has one key, and two kinds of it.
const FEW: usize = 4;

/// What a list needs to know of a connection.
pub(super) trait Listed {
    fn kind(&self) -> Kind;
    fn key(&self) -> &Key;
    /// Only its own thread may take it.
    fn bound(&self) -> bool;
    /// Tells it the name it is listed under.
    fn named(&mut self, name: u64);
    /// That name.
    fn name(&self) -> u64;
}

/// Where a connection stands in one of the lists.
#[derive(Clone, Copy)]
struct Link {
    prev: u32,
    next: u32,
}

const UNLINKED: Link = Link {
    prev: NONE,
    next: NONE,
};

#[derive(Clone, Copy)]
struct Ends {
    head: u32,
    tail: u32,
}

const EMPTY: Ends = Ends {
    head: NONE,
    tail: NONE,
};

struct Node<T> {
    /// Among those of its kind and key.
    same: Link,
    /// Among the shared ones; a session's own is not linked.
    age: Link,
    item: T,
}

/// The lists by kind and key. None of them is empty.
enum Chains {
    Few(Vec<Ends>),
    /// By [`identity`]. Connections whose keys differ and whose identities do
    /// not share a list, which a look-up passes over.
    Many(Box<Hashed>),
}

type Hashed = HashMap<u64, Ends, BuildHasherDefault<AsIs>>;

/// Of what is a keyed hash already.
#[derive(Default)]
struct AsIs(u64);

impl Hasher for AsIs {
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(byte);
        }
    }

    fn write_u64(&mut self, value: u64) {
        self.0 = value;
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

pub(super) struct List<T> {
    slots: Vec<Option<Node<T>>>,
    vacant: Vec<u32>,
    chains: Chains,
    age: Ends,
    /// By [`Kind`].
    counts: [u32; 3],
    bound: u32,
}

impl<T> Default for List<T> {
    fn default() -> List<T> {
        List {
            slots: Vec::new(),
            vacant: Vec::new(),
            chains: Chains::Few(Vec::new()),
            age: EMPTY,
            counts: [0; 3],
            bound: 0,
        }
    }
}

/// The keyed hash of the key, another one for each kind and for those bound to
/// their thread.
fn identity(kind: Kind, bound: bool, key: &Key) -> u64 {
    let which = (kind as u64) << 1 | u64::from(bound);
    key.hashed() ^ which.wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

impl<T: Listed> List<T> {
    fn node(&self, at: u32) -> Option<&Node<T>> {
        self.slots.get(at as usize)?.as_ref()
    }

    fn node_mut(&mut self, at: u32) -> Option<&mut Node<T>> {
        self.slots.get_mut(at as usize)?.as_mut()
    }

    /// The place of the connection named `name`, if it is here.
    fn at(&self, name: u64) -> Option<u32> {
        let at = (name & ((1 << SLOT_BITS) - 1)) as u32;
        (self.node(at)?.item.name() == name).then_some(at)
    }

    pub(super) fn get(&self, name: u64) -> Option<&T> {
        Some(&self.node(self.at(name)?)?.item)
    }

    pub(super) fn count(&self, kind: Kind) -> u32 {
        self.counts[kind as usize]
    }

    /// Those others may take.
    pub(super) fn shared(&self) -> u32 {
        self.count(Kind::Idle) + self.count(Kind::Safe)
    }

    /// All of them, in no particular order.
    pub(super) fn iter(&self) -> impl Iterator<Item = &T> {
        self.slots.iter().flatten().map(|node| &node.item)
    }

    /// Whether the list which begins at `head` is that of `kind`, `bound` and
    /// `key`.
    fn is_of(&self, head: u32, kind: Kind, bound: bool, key: &Key) -> bool {
        self.node(head).is_some_and(|node| {
            let item = &node.item;
            item.kind() == kind && item.bound() == bound && item.key() == key
        })
    }

    /// The first of `kind` and `key`, bound or not.
    fn head(&self, kind: Kind, bound: bool, key: &Key) -> Option<u32> {
        match &self.chains {
            Chains::Few(few) => few
                .iter()
                .map(|ends| ends.head)
                .find(|&head| self.is_of(head, kind, bound, key)),
            Chains::Many(map) => {
                let mut at = map.get(&identity(kind, bound, key))?.head;
                while at != NONE && !self.is_of(at, kind, bound, key) {
                    at = self.node(at)?.same.next;
                }
                (at != NONE).then_some(at)
            }
        }
    }

    /// The name of the connection which has waited longest of those of `kind`
    /// for `key`; with `others`, of those another thread may take.
    pub(super) fn first(&self, kind: Kind, key: &Key, others: bool) -> Option<u64> {
        if self.count(kind) == 0 {
            return None;
        }
        let name = |at: Option<u32>| at.and_then(|at| self.node(at)).map(|node| node.item.name());
        let free = name(self.head(kind, false, key));
        if others || self.bound == 0 {
            return free;
        }
        // The lower name is the older.
        let bound = name(self.head(kind, true, key));
        free.into_iter().chain(bound).min()
    }

    /// The name of the shared connection which has waited longest.
    pub(super) fn oldest_shared(&self) -> Option<u64> {
        self.node(self.age.head).map(|node| node.item.name())
    }

    /// Puts `item` behind all, under a name which holds `serial`, which is
    /// higher than any before, and returns that name.
    pub(super) fn push(&mut self, serial: u64, mut item: T) -> u64 {
        let at = self.vacant.pop().unwrap_or_else(|| {
            self.slots.push(None);
            (self.slots.len() - 1) as u32
        });
        let name = (serial << SLOT_BITS) | u64::from(at);
        item.named(name);
        let (kind, bound) = (item.kind(), item.bound());
        self.counts[kind as usize] += 1;
        self.bound += u32::from(bound);

        let tail = self.join(at, kind, bound, item.key());
        let mut node = Node {
            same: Link {
                prev: tail,
                next: NONE,
            },
            age: UNLINKED,
            item,
        };
        if kind != Kind::Private {
            node.age.prev = self.age.tail;
            match self.node_mut(self.age.tail) {
                Some(last) => last.age.next = at,
                None => self.age.head = at,
            }
            self.age.tail = at;
        }
        if let Some(last) = self.node_mut(tail) {
            last.same.next = at;
        }
        self.slots[at as usize] = Some(node);
        name
    }

    /// Makes the place `at` the tail of the list of its kind and key, and
    /// returns the one which was, `NONE` for a list made now.
    fn join(&mut self, at: u32, kind: Kind, bound: bool, key: &Key) -> u32 {
        let new = Ends { head: at, tail: at };
        if let Chains::Few(few) = &self.chains {
            let found = few
                .iter()
                .position(|ends| self.is_of(ends.head, kind, bound, key));
            let len = few.len();
            if found.is_none() && len == FEW {
                self.hash_keys();
            } else if let Chains::Few(few) = &mut self.chains {
                return match found {
                    Some(found) => std::mem::replace(&mut few[found].tail, at),
                    None => {
                        few.push(new);
                        NONE
                    }
                };
            }
        }
        let Chains::Many(many) = &mut self.chains else {
            return NONE;
        };
        match many.entry(identity(kind, bound, key)) {
            std::collections::hash_map::Entry::Occupied(mut ends) => {
                std::mem::replace(&mut ends.get_mut().tail, at)
            }
            std::collections::hash_map::Entry::Vacant(place) => {
                place.insert(new);
                NONE
            }
        }
    }

    /// Turns the few lists into a map of them. Two whose hashes are equal
    /// would become one, which the keyed hash makes as good as impossible;
    /// one is put behind the other then.
    fn hash_keys(&mut self) {
        let Chains::Few(few) = &mut self.chains else {
            return;
        };
        let few = std::mem::take(few);
        let mut map = Hashed::with_capacity_and_hasher(2 * FEW, Default::default());
        for ends in few {
            let Some(node) = self.node(ends.head) else {
                continue;
            };
            let item = &node.item;
            let hash = identity(item.kind(), item.bound(), item.key());
            match map.get_mut(&hash) {
                Some(before) => {
                    let last = std::mem::replace(&mut before.tail, ends.tail);
                    if let Some(last) = self.node_mut(last) {
                        last.same.next = ends.head;
                    }
                    if let Some(head) = self.node_mut(ends.head) {
                        head.same.prev = last;
                    }
                }
                None => {
                    map.insert(hash, ends);
                }
            }
        }
        self.chains = Chains::Many(Box::new(map));
    }

    /// Takes the connection named `name` out, if it is here.
    pub(super) fn remove(&mut self, name: u64) -> Option<T> {
        let at = self.at(name)?;
        let node = self.slots.get_mut(at as usize)?.take()?;
        let (same, age) = (node.same, node.age);
        let (kind, bound) = (node.item.kind(), node.item.bound());
        self.counts[kind as usize] -= 1;
        self.bound -= u32::from(bound);
        self.vacant.push(at);

        if kind != Kind::Private {
            match self.node_mut(age.prev) {
                Some(before) => before.age.next = age.next,
                None => self.age.head = age.next,
            }
            match self.node_mut(age.next) {
                Some(after) => after.age.prev = age.prev,
                None => self.age.tail = age.prev,
            }
        }
        if let Some(before) = self.node_mut(same.prev) {
            before.same.next = same.next;
        }
        if let Some(after) = self.node_mut(same.next) {
            after.same.prev = same.prev;
        }
        // The list itself knows its ends only.
        if same.prev == NONE || same.next == NONE {
            self.leave(at, same, kind, bound, node.item.key());
        }
        if self.slots.len() == self.vacant.len() {
            // Nothing is left: begin again, by the few.
            self.slots.clear();
            self.vacant.clear();
            if matches!(self.chains, Chains::Many(_)) {
                self.chains = Chains::Few(Vec::new());
            }
        }
        Some(node.item)
    }

    /// Moves the ends of the list of `kind` and `key` off the place `at`.
    fn leave(&mut self, at: u32, same: Link, kind: Kind, bound: bool, key: &Key) {
        let moved = |ends: &mut Ends| {
            if ends.head == at {
                ends.head = same.next;
            }
            if ends.tail == at {
                ends.tail = same.prev;
            }
            ends.head == NONE
        };
        match &mut self.chains {
            Chains::Few(few) => {
                let found = few.iter().position(|e| e.head == at || e.tail == at);
                if let Some(found) = found
                    && moved(&mut few[found])
                {
                    few.swap_remove(found);
                }
            }
            Chains::Many(map) => {
                let hash = identity(kind, bound, key);
                if let Some(ends) = map.get_mut(&hash)
                    && moved(ends)
                {
                    map.remove(&hash);
                }
            }
        }
    }

    /// Drops all, the shared ones in the order they came.
    pub(super) fn clear(&mut self) {
        while let Some(name) = self.oldest_shared() {
            drop(self.remove(name));
        }
        *self = List::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hap_core::addr::Address;

    struct Item {
        name: u64,
        kind: Kind,
        key: Key,
        bound: bool,
    }

    impl Listed for Item {
        fn kind(&self) -> Kind {
            self.kind
        }

        fn key(&self) -> &Key {
            &self.key
        }

        fn bound(&self) -> bool {
            self.bound
        }

        fn named(&mut self, name: u64) {
            self.name = name;
        }

        fn name(&self) -> u64 {
            self.name
        }
    }

    fn key(port: u16) -> Key {
        Key::new(Address::V4(std::net::Ipv4Addr::LOCALHOST), port)
    }

    #[test]
    fn a_key_hashed_before_is_the_same_key() {
        let (hashed, fresh) = (key(1), key(1));
        let identities = |key: &Key| {
            [Kind::Idle, Kind::Safe, Kind::Private]
                .map(|kind| [identity(kind, false, key), identity(kind, true, key)])
        };
        let first = identities(&hashed);
        assert_eq!(hashed, fresh);
        assert_eq!(identities(&fresh), first);
        assert_eq!(identities(&hashed.clone()), first);
        let mut all = first.concat();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), 6);
        // What is added to a key makes another.
        let named = hashed.with(super::super::Extra {
            name: Some(b"n".to_vec()),
            ..Default::default()
        });
        assert_ne!(identities(&named), first);
    }

    /// What the list answers must be what a walk over all of them in the order
    /// they came would, whatever is put and taken, with few keys and with many.
    #[test]
    fn answers_as_a_walk_would() {
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut random = move |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        let kinds = [Kind::Idle, Kind::Safe, Kind::Private];
        for keys in [1, 2, 5, 40] {
            let mut list = List::<Item>::default();
            let mut walked: Vec<(u64, Kind, u16, bool)> = Vec::new();
            let mut serial = 0;
            let mut gone = Vec::new();
            for turn in 0..6000 {
                // Grows and empties in turns.
                let grows = (turn / 700) % 2 == 0;
                if walked.is_empty() || random(10) < if grows { 7 } else { 3 } {
                    let kind = kinds[random(3) as usize];
                    let port = random(keys) as u16;
                    let bound = random(8) == 0;
                    serial += 1;
                    let item = Item {
                        name: 0,
                        kind,
                        key: key(port),
                        bound,
                    };
                    let name = list.push(serial, item);
                    walked.push((name, kind, port, bound));
                } else {
                    let at = match random(3) {
                        0 => 0,
                        1 => walked.len() - 1,
                        _ => random(walked.len() as u64) as usize,
                    };
                    let (name, ..) = walked.remove(at);
                    assert_eq!(list.remove(name).map(|i| i.name), Some(name));
                    gone.push(name);
                }
                if let Some(&name) = gone.get(random(gone.len().max(1) as u64) as usize) {
                    assert!(list.get(name).is_none() && list.remove(name).is_none());
                }
                let (kind, port) = (kinds[random(3) as usize], random(keys) as u16);
                for others in [false, true] {
                    let first = walked
                        .iter()
                        .find(|w| w.1 == kind && w.2 == port && !(others && w.3));
                    assert_eq!(list.first(kind, &key(port), others), first.map(|w| w.0));
                }
                let oldest = walked.iter().find(|w| w.1 != Kind::Private);
                assert_eq!(list.oldest_shared(), oldest.map(|w| w.0));
                let count = |kind| walked.iter().filter(|w| w.1 == kind).count();
                assert_eq!(list.count(kind) as usize, count(kind));
                assert_eq!(list.iter().count(), walked.len());
            }
        }
    }
}
