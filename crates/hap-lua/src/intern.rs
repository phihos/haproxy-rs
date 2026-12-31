//! Where a string is found by its bytes: the short ones in a hash set of their handles, the long ones which are
//! keys in an ordered map.

use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::Arc;

use crate::heap::MAX_HASHED;
use crate::value::StrRef;

/// The keys of one heap's hash, drawn once from the system's randomness.
#[derive(Clone, Copy)]
struct Keys(u64, u64);

impl Default for Keys {
    fn default() -> Keys {
        let random = RandomState::new();
        // The multiplier is odd, so that no byte of a string is lost.
        Keys(random.hash_one(0_u8), random.hash_one(1_u8) | 1)
    }
}

impl Keys {
    #[inline]
    fn hash(self, bytes: &[u8]) -> u32 {
        let mut hasher = self.build_hasher();
        hasher.write_usize(bytes.len());
        hasher.write(bytes);
        (hasher.finish() >> 32) as u32
    }
}

impl BuildHasher for Keys {
    type Hasher = Folded;

    fn build_hasher(&self) -> Folded {
        Folded {
            hash: self.0,
            key: self.1,
        }
    }
}

/// A keyed multiply-and-fold hash, for keys of at most [`MAX_HASHED`] bytes: SipHash costs
/// several times as much, and every field a script names is looked up through it.
struct Folded {
    hash: u64,
    key: u64,
}

impl Folded {
    fn fold(&mut self, value: u64) {
        let product = u128::from(self.hash ^ value) * u128::from(self.key);
        self.hash = product as u64 ^ (product >> 64) as u64;
    }
}

impl Hasher for Folded {
    fn write(&mut self, bytes: &[u8]) {
        let (words, rest) = bytes.as_chunks::<8>();
        for &word in words {
            self.fold(u64::from_le_bytes(word));
        }
        let mut last = [0; 8];
        last[..rest.len()].copy_from_slice(rest);
        self.fold(u64::from_le_bytes(last));
    }

    fn write_usize(&mut self, value: usize) {
        self.fold(value as u64);
    }

    fn finish(&self) -> u64 {
        let mut last = Folded { ..*self };
        last.fold(0x2d35_8dcc_aa6c_78a5);
        last.hash
    }
}

/// A short string in the set: its hash and the slot of the arena which has its bytes.
#[derive(Clone, Copy)]
struct Slot {
    hash: u32,
    index: u32,
}

/// No string has this index: it would be the handle of a long one.
const FREE: Slot = Slot {
    hash: 0,
    index: u32::MAX,
};

/// The short strings, found by their bytes. A map which holds the bytes takes some 30 to 60 bytes a string;
/// this takes 11 to 21, and reads the bytes of a candidate from the arena. Linear probing, at most three
/// quarters full, and an entry is removed by moving those behind it up.
#[derive(Default)]
pub(crate) struct Short {
    /// Empty, or a power of two.
    slots: Box<[Slot]>,
    len: usize,
    keys: Keys,
}

impl Short {
    /// The least number of slots which `len` strings leave a quarter of free.
    fn room(len: usize) -> usize {
        match len {
            0 => 0,
            len => (len + len / 3 + 1).next_power_of_two().max(8),
        }
    }

    /// The hash of `bytes`, which [`Short::find`] and [`Short::insert`] take.
    #[inline]
    pub fn hash(&self, bytes: &[u8]) -> u32 {
        self.keys.hash(bytes)
    }

    /// The index of the string whose bytes `is_it` finds to be those looked for.
    #[inline]
    pub fn find(&self, hash: u32, is_it: impl Fn(u32) -> bool) -> Option<u32> {
        let mask = self.slots.len().checked_sub(1)?;
        let mut at = hash as usize & mask;
        loop {
            let slot = self.slots[at];
            if slot.index == FREE.index {
                return None;
            }
            if slot.hash == hash && is_it(slot.index) {
                return Some(slot.index);
            }
            at = (at + 1) & mask;
        }
    }

    fn place(slots: &mut [Slot], new: Slot) {
        let mask = slots.len() - 1;
        let mut at = new.hash as usize & mask;
        while slots[at].index != FREE.index {
            at = (at + 1) & mask;
        }
        slots[at] = new;
    }

    fn resize(&mut self, size: usize) {
        let mut slots = vec![FREE; size].into_boxed_slice();
        for &slot in &self.slots {
            if slot.index != FREE.index {
                Short::place(&mut slots, slot);
            }
        }
        self.slots = slots;
    }

    /// Adds a string which is not in the set.
    pub fn insert(&mut self, hash: u32, index: u32) {
        self.len += 1;
        if self.len * 4 > self.slots.len() * 3 {
            self.resize(Short::room(self.len));
        }
        Short::place(&mut self.slots, Slot { hash, index });
    }

    fn remove(&mut self, hash: u32, index: u32) {
        let Some(mask) = self.slots.len().checked_sub(1) else {
            return;
        };
        let mut hole = hash as usize & mask;
        while self.slots[hole].index != index {
            if self.slots[hole].index == FREE.index {
                return;
            }
            hole = (hole + 1) & mask;
        }
        self.len -= 1;
        let mut at = hole;
        loop {
            at = (at + 1) & mask;
            let slot = self.slots[at];
            if slot.index == FREE.index {
                break;
            }
            // It may move up if the hole is not before where its search begins.
            let home = slot.hash as usize & mask;
            if at.wrapping_sub(home) & mask >= at.wrapping_sub(hole) & mask {
                self.slots[hole] = slot;
                hole = at;
            }
        }
        self.slots[hole] = FREE;
    }

    fn trim(&mut self) {
        let size = Short::room(self.len);
        if size < self.slots.len() {
            self.resize(size);
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.len
    }
}

/// Where a string is found by its bytes.
///
/// As in C, only short strings are interned: equal ones share a handle, found by a keyed hash. A longer one is an object
/// of its own each time it is made, so that making it costs no more than copying it, and equality is of bytes
/// ([`Heap::same_string`]). Tables look keys up by handle, so among equal long strings one is chosen to be the key,
/// the first that was stored in a table ([`Heap::stored_key`]). Those are ordered by length, then by bytes: they are
/// never hashed, and whoever chooses the text cannot make lookups degenerate.
#[derive(Default)]
pub(crate) struct Interned {
    pub short: Short,
    long: BTreeMap<usize, BTreeMap<Arc<[u8]>, StrRef>>,
    /// By index: the long string is the one chosen as key.
    chosen: Vec<bool>,
}

impl Interned {
    /// The long string equal to `bytes` which is a key.
    pub fn long(&self, bytes: &[u8]) -> Option<StrRef> {
        self.long.get(&bytes.len())?.get(bytes).copied()
    }

    pub fn is_chosen(&self, index: usize) -> bool {
        self.chosen.get(index) == Some(&true)
    }

    pub fn choose(&mut self, data: Arc<[u8]>, key: StrRef) {
        let at = key.index();
        if at >= self.chosen.len() {
            self.chosen.resize(at + 1, false);
        }
        self.chosen[at] = true;
        self.long.entry(data.len()).or_default().insert(data, key);
    }

    /// Forgets the string at `index`, which is being freed.
    pub fn remove(&mut self, bytes: &[u8], index: usize) {
        if bytes.len() <= MAX_HASHED {
            self.short.remove(self.short.hash(bytes), index as u32);
        } else if self.is_chosen(index) {
            self.chosen[index] = false;
            if let Some(same) = self.long.get_mut(&bytes.len()) {
                same.remove(bytes);
                if same.is_empty() {
                    self.long.remove(&bytes.len());
                }
            }
        }
    }

    pub fn trim(&mut self) {
        self.short.trim();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_left_is_found_after_removals_and_growth() {
        let mut set = Short::default();
        let texts: Vec<String> = (0..5000).map(|i| format!("s{i}")).collect();
        let find = |set: &Short, i: usize| {
            let bytes = texts[i].as_bytes();
            set.find(set.hash(bytes), |at| texts[at as usize].as_bytes() == bytes)
        };
        for (i, text) in texts.iter().enumerate() {
            assert_eq!(find(&set, i), None);
            set.insert(set.hash(text.as_bytes()), i as u32);
        }
        // Every second one goes, then most of the rest: the runs close up each time.
        for keep in [2, 63] {
            for (i, text) in texts.iter().enumerate() {
                if i % keep != 0 {
                    set.remove(set.hash(text.as_bytes()), i as u32);
                }
            }
            set.trim();
            for i in 0..texts.len() {
                let kept = i % 2 == 0 && (keep == 2 || i % 63 == 0);
                assert_eq!(find(&set, i), kept.then_some(i as u32), "{i}");
            }
        }
    }

    #[test]
    fn a_run_which_wraps_round_the_end_closes_up() {
        let mut set = Short::default();
        // All of one hash near the end of eight slots.
        for index in 0..5 {
            set.insert(6, index);
        }
        set.remove(6, 0);
        set.remove(6, 2);
        for index in 0..5 {
            let found = set.find(6, |at| at == index);
            assert_eq!(found, (index != 0 && index != 2).then_some(index));
        }
        assert_eq!(set.len(), 3);
    }
}
