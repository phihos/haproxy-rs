//! Tables: an array part and a hash part.
//!
//! The layout (chained scatter table with Brent's variation, power-of-two sizes, the choice of the array size on
//! rehash and the border search of `#`) follows `ltable.c`, because scripts can see it: the order of `pairs` for
//! integer keys and the value of `#t` for a table with holes depend on it.

use std::cell::Cell;

use crate::number::float_to_int;
use crate::value::{FuncRef, StrRef, TableRef, ThreadRef, UserDataRef, Value};

/// Largest key that may live in the array part.
const MAX_ARRAY: u64 = 1 << 31;
/// Largest number of hash nodes.
const MAX_NODES: usize = 1 << 30;

/// An entry of the hash part. The key is kept as its kind and its bits, beside the other small fields: a
/// [`Value`] of its own would make the node a quarter larger.
#[derive(Clone, Copy)]
pub(crate) struct Node {
    pub value: Value,
    bits: u64,
    next: i32,
    kind: Kind,
    /// The key was collected: it only serves to continue a traversal with `next`.
    pub dead: bool,
}

/// Which [`Value`] a key is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Nil,
    Bool,
    Int,
    Float,
    Str,
    Table,
    Function,
    UserData,
    Thread,
    LightUserData,
}

/// A key as a node holds it. No float key has an integral value or is NaN, so equal keys have equal bits.
#[inline]
fn packed(key: Value) -> (Kind, u64) {
    match key {
        Value::Nil => (Kind::Nil, 0),
        Value::Bool(b) => (Kind::Bool, b.into()),
        Value::Int(i) => (Kind::Int, i as u64),
        Value::Float(f) => (Kind::Float, f.to_bits()),
        Value::Str(s) => (Kind::Str, s.0.into()),
        Value::Table(r) => (Kind::Table, r.0.into()),
        Value::Function(r) => (Kind::Function, r.0.into()),
        Value::UserData(r) => (Kind::UserData, r.0.into()),
        Value::Thread(r) => (Kind::Thread, r.0.into()),
        Value::LightUserData(p) => (Kind::LightUserData, p as u64),
    }
}

impl Node {
    #[inline]
    pub fn key(&self) -> Value {
        match self.kind {
            Kind::Nil => Value::Nil,
            Kind::Bool => Value::Bool(self.bits != 0),
            Kind::Int => Value::Int(self.bits as i64),
            Kind::Float => Value::Float(f64::from_bits(self.bits)),
            Kind::Str => Value::Str(StrRef(self.bits as u32)),
            Kind::Table => Value::Table(TableRef(self.bits as u32)),
            Kind::Function => Value::Function(FuncRef(self.bits as u32)),
            Kind::UserData => Value::UserData(UserDataRef(self.bits as u32)),
            Kind::Thread => Value::Thread(ThreadRef(self.bits as u32)),
            Kind::LightUserData => Value::LightUserData(self.bits as usize),
        }
    }

    /// Whether this node's key is the string `key`, not collected.
    #[inline]
    fn holds_str(&self, key: StrRef) -> bool {
        self.kind == Kind::Str && self.bits == u64::from(key.0) && !self.dead
    }
}

const FREE: Node = Node {
    value: Value::Nil,
    bits: 0,
    next: 0,
    kind: Kind::Nil,
    dead: false,
};

/// Why a key cannot be stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    Nil,
    NaN,
    Overflow,
    /// The table would grow by more bytes than allowed; it is unchanged.
    Memory(usize),
}

impl KeyError {
    pub(crate) fn message(self) -> &'static str {
        match self {
            KeyError::Nil => "table index is nil",
            KeyError::NaN => "table index is NaN",
            KeyError::Overflow => "table overflow",
            KeyError::Memory(_) => "not enough memory",
        }
    }
}

#[derive(Default)]
pub(crate) struct Table {
    pub array: Box<[Value]>,
    /// Where the last border was found; never larger than `array.len()`, which is at most [`MAX_ARRAY`].
    limit: Cell<u32>,
    /// Free nodes are below this position.
    last_free: u32,
    pub nodes: Box<[Node]>,
    pub metatable: Option<TableRef>,
    /// Listed for finalization.
    pub finalizable: bool,
}

/// A float key with an integer value is the integer key.
fn normalise(key: Value) -> Value {
    match key {
        Value::Float(f) => float_to_int(f).map_or(key, Value::Int),
        _ => key,
    }
}

fn array_index(key: i64) -> Option<usize> {
    ((key as u64).wrapping_sub(1) < MAX_ARRAY).then_some(key as usize)
}

fn mix(x: u64) -> u64 {
    x.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 24
}

fn float_hash(f: f64) -> u64 {
    if !f.is_finite() {
        return 0;
    }
    // frexp
    let bits = f.to_bits();
    let raw = ((bits >> 52) & 0x7ff) as i32;
    let (fraction, exponent) = if f == 0.0 {
        (f, 0)
    } else if raw == 0 {
        let scaled = f * 2f64.powi(54);
        let e = ((scaled.to_bits() >> 52) & 0x7ff) as i32 - 1022 - 54;
        (
            f64::from_bits((scaled.to_bits() & !(0x7ff << 52)) | (1022 << 52)),
            e,
        )
    } else {
        (
            f64::from_bits((bits & !(0x7ff << 52)) | (1022 << 52)),
            raw - 1022,
        )
    };
    let n = (fraction * -f64::from(i32::MIN)) as i64;
    let u = (exponent as u32).wrapping_add(n as u32);
    u64::from(if u <= i32::MAX as u32 { u } else { !u })
}

fn ceil_log2(x: usize) -> usize {
    x.next_power_of_two().trailing_zeros() as usize
}

impl Table {
    pub fn with_capacity(array: usize, hash: usize) -> Table {
        let mut t = Table {
            array: vec![Value::Nil; array].into_boxed_slice(),
            limit: Cell::new(array as u32),
            ..Table::default()
        };
        t.set_node_count(hash);
        t
    }

    /// Bytes this table accounts for.
    pub fn size_bytes(&self) -> usize {
        56 + self.array.len() * 16 + self.nodes.len() * 24
    }

    /// Bytes a table made by `with_capacity` accounts for.
    pub fn size_for(array: usize, hash: usize) -> usize {
        let nodes = match hash {
            0 => 0,
            n => n.min(MAX_NODES).next_power_of_two(),
        };
        array.saturating_mul(16).saturating_add(nodes * 24 + 56)
    }

    fn main_position(&self, key: Value) -> usize {
        let size = self.nodes.len();
        let by_mod = |h: u64| (h % ((size as u64 - 1) | 1)) as usize;
        let by_mask = |h: u64| h as usize & (size - 1);
        match key {
            Value::Int(i) => by_mod(i as u64),
            Value::Float(f) => by_mod(float_hash(f)),
            Value::Str(s) => by_mask(mix(u64::from(s.0))),
            Value::Bool(b) => by_mask(u64::from(b)),
            Value::Table(r) => by_mod(mix(u64::from(r.0))),
            Value::Function(r) => by_mod(mix(u64::from(r.0))),
            Value::UserData(r) => by_mod(mix(u64::from(r.0))),
            Value::Thread(r) => by_mod(mix(u64::from(r.0))),
            Value::LightUserData(p) => by_mod(p as u64),
            Value::Nil => 0,
        }
    }

    fn chain_next(&self, i: usize) -> Option<usize> {
        match self.nodes[i].next {
            0 => None,
            n => Some((i as isize + n as isize) as usize),
        }
    }

    /// The node holding `key`. With `dead`, collected keys match too.
    fn find_node(&self, key: Value, dead: bool) -> Option<usize> {
        if self.nodes.is_empty() {
            return None;
        }
        let (kind, bits) = packed(key);
        let mut i = self.main_position(key);
        loop {
            let n = &self.nodes[i];
            if n.kind == kind && n.bits == bits && (dead || !n.dead) {
                return Some(i);
            }
            i = self.chain_next(i)?;
        }
    }

    #[inline]
    pub fn get_int(&self, key: i64) -> Value {
        let index = (key as u64).wrapping_sub(1);
        if index < u64::from(self.limit.get()) {
            self.array[index as usize]
        } else {
            self.get_past_limit(key)
        }
    }

    fn get_past_limit(&self, key: i64) -> Value {
        let index = (key as u64).wrapping_sub(1);
        if index < self.array.len() as u64 {
            self.limit.set(key as u32);
            self.array[index as usize]
        } else {
            self.find_node(Value::Int(key), false)
                .map_or(Value::Nil, |i| self.nodes[i].value)
        }
    }

    /// `get` for a string key, which most are: the value where it lies.
    #[inline]
    pub fn get_str(&self, key: StrRef) -> &Value {
        const NIL: &Value = &Value::Nil;
        if self.nodes.is_empty() {
            return NIL;
        }
        let mut i = mix(u64::from(key.0)) as usize & (self.nodes.len() - 1);
        loop {
            let node = &self.nodes[i];
            if node.holds_str(key) {
                return &node.value;
            }
            match node.next {
                0 => return NIL,
                n => i = (i as isize + n as isize) as usize,
            }
        }
    }

    /// Replaces what `key` holds, if it holds something and `value` is something: the table does not
    /// grow or shrink, and no metamethod can be asked.
    #[inline]
    pub fn replace_str(&mut self, key: StrRef, value: Value) -> bool {
        if self.nodes.is_empty() || value.is_nil() {
            return false;
        }
        let mut i = mix(u64::from(key.0)) as usize & (self.nodes.len() - 1);
        loop {
            let node = &mut self.nodes[i];
            if node.holds_str(key) {
                let present = !node.value.is_nil();
                if present {
                    node.value = value;
                }
                return present;
            }
            match node.next {
                0 => return false,
                n => i = (i as isize + n as isize) as usize,
            }
        }
    }

    #[inline]
    pub fn get(&self, key: Value) -> Value {
        if let Value::Str(s) = key {
            return *self.get_str(s);
        }
        match normalise(key) {
            Value::Int(i) => self.get_int(i),
            Value::Nil => Value::Nil,
            key => self
                .find_node(key, false)
                .map_or(Value::Nil, |i| self.nodes[i].value),
        }
    }

    /// Stores into an existing array slot or node. Returns false when the key has neither.
    fn set_existing(&mut self, key: Value, value: Value) -> bool {
        if let Value::Int(i) = key {
            let index = (i as u64).wrapping_sub(1);
            if index < self.array.len() as u64 {
                // C finds the slot as `get_int` does, which moves the limit.
                if index >= u64::from(self.limit.get()) {
                    self.limit.set(i as u32);
                }
                self.array[index as usize] = value;
                return true;
            }
        }
        self.set_node(key, value)
    }

    /// The hash part's half of [`Table::set_existing`], apart so that a store into the array part does not pay
    /// for it.
    #[inline(never)]
    fn set_node(&mut self, key: Value, value: Value) -> bool {
        match self.find_node(key, false) {
            Some(n) => {
                self.nodes[n].value = value;
                true
            }
            None => false,
        }
    }

    /// Stores `value`, growing the table by at most `room` bytes.
    pub fn set(&mut self, key: Value, value: Value, room: usize) -> Result<(), KeyError> {
        let key = normalise(key);
        match key {
            Value::Nil => return Err(KeyError::Nil),
            Value::Float(f) if f.is_nan() => return Err(KeyError::NaN),
            _ => {}
        }
        if !self.set_existing(key, value) && !value.is_nil() {
            self.insert(key, value, room)?;
        }
        Ok(())
    }

    fn free_position(&mut self) -> Option<usize> {
        while self.last_free > 0 {
            self.last_free -= 1;
            let at = self.last_free as usize;
            if self.nodes[at].kind == Kind::Nil {
                return Some(at);
            }
        }
        None
    }

    /// Adds a key that is not in the table.
    fn insert(&mut self, key: Value, value: Value, room: usize) -> Result<(), KeyError> {
        if self.nodes.is_empty() {
            return self.rehash(key, value, room);
        }
        let mut mp = self.main_position(key);
        if !self.nodes[mp].value.is_nil() {
            let Some(free) = self.free_position() else {
                return self.rehash(key, value, room);
            };
            let mut other = self.main_position(self.nodes[mp].key());
            if other != mp {
                // The colliding node is not in its main position: move it to the free one.
                while let Some(next) = self.chain_next(other) {
                    if next == mp {
                        break;
                    }
                    other = next;
                }
                self.nodes[other].next = (free as isize - other as isize) as i32;
                self.nodes[free] = self.nodes[mp];
                if self.nodes[mp].next != 0 {
                    self.nodes[free].next += (mp as isize - free as isize) as i32;
                }
                self.nodes[mp] = FREE;
            } else {
                if let Some(next) = self.chain_next(mp) {
                    self.nodes[free].next = (next as isize - free as isize) as i32;
                } else {
                    self.nodes[free].next = 0;
                }
                self.nodes[mp].next = (free as isize - mp as isize) as i32;
                mp = free;
            }
        }
        let node = &mut self.nodes[mp];
        (node.kind, node.bits) = packed(key);
        node.value = value;
        node.dead = false;
        Ok(())
    }

    fn set_node_count(&mut self, size: usize) {
        let size = if size == 0 {
            0
        } else {
            1 << ceil_log2(size.min(MAX_NODES))
        };
        self.nodes = vec![FREE; size].into_boxed_slice();
        self.last_free = size as u32;
    }

    /// Resizes both parts and puts every entry where it now belongs.
    fn resize(&mut self, array: usize, hash: usize, room: usize) -> Result<(), KeyError> {
        if hash > MAX_NODES {
            return Err(KeyError::Overflow);
        }
        let growth = Table::size_for(array, hash).saturating_sub(self.size_bytes());
        if growth > room {
            return Err(KeyError::Memory(growth));
        }
        let old_nodes = std::mem::take(&mut self.nodes);
        self.set_node_count(hash);
        let old_array = self.array.len();
        if array < old_array {
            let mut kept = std::mem::take(&mut self.array).into_vec();
            let vanishing = kept.split_off(array);
            self.array = kept.into_boxed_slice();
            self.limit.set(array as u32);
            for (offset, value) in vanishing.into_iter().enumerate() {
                if !value.is_nil() {
                    self.set(Value::Int((array + offset + 1) as i64), value, usize::MAX)?;
                }
            }
        } else {
            if array > old_array {
                let mut grown = std::mem::take(&mut self.array).into_vec();
                grown.reserve_exact(array - old_array);
                grown.resize(array, Value::Nil);
                self.array = grown.into_boxed_slice();
            }
            self.limit.set(array as u32);
        }
        for node in old_nodes {
            if !node.value.is_nil() {
                self.set(node.key(), node.value, usize::MAX)?;
            }
        }
        Ok(())
    }

    /// Grows the array part to `size`, as a table constructor does.
    pub fn reserve_array(&mut self, size: usize, room: usize) -> Result<(), KeyError> {
        if size > self.array.len() {
            self.resize(size, self.nodes.len(), room)?;
        }
        Ok(())
    }

    /// Finds the best sizes for the current keys plus `key`, resizes and inserts.
    fn rehash(&mut self, key: Value, value: Value, room: usize) -> Result<(), KeyError> {
        // counts[i] is the number of integer keys in (2^(i-1), 2^i].
        let mut counts = [0usize; 33];
        let mut integers = 0;
        let mut count = |k: usize, integers: &mut usize| {
            counts[ceil_log2(k)] += 1;
            *integers += 1;
        };
        let mut total = 0;
        for (i, v) in self.array.iter().enumerate() {
            if !v.is_nil() {
                count(i + 1, &mut integers);
                total += 1;
            }
        }
        for node in &self.nodes {
            if !node.value.is_nil() {
                total += 1;
                if let Value::Int(k) = node.key()
                    && let Some(k) = array_index(k)
                {
                    count(k, &mut integers);
                }
            }
        }
        if let Value::Int(k) = key
            && let Some(k) = array_index(k)
        {
            count(k, &mut integers);
        }
        total += 1;
        // The largest power of two with more than half of its slots in use.
        let (mut below, mut in_array, mut array) = (0, 0, 0);
        for (i, &n) in counts.iter().enumerate() {
            let size = 1usize << i;
            if integers <= size / 2 {
                break;
            }
            below += n;
            if below > size / 2 {
                array = size;
                in_array = below;
            }
        }
        self.resize(array, total - in_array, room)?;
        self.set(key, value, usize::MAX)
    }

    fn binary_search(&self, mut i: usize, mut j: usize) -> usize {
        while j - i > 1 {
            let m = (i + j) / 2;
            if self.array[m - 1].is_nil() {
                j = m;
            } else {
                i = m;
            }
        }
        i
    }

    /// A border, the value of `#t`.
    pub fn length(&self) -> i64 {
        let mut limit = self.limit.get() as usize;
        let size = self.array.len();
        let pow2_size = size == 0 || size.is_power_of_two();
        if limit > 0 && self.array[limit - 1].is_nil() {
            if limit >= 2 && !self.array[limit - 2].is_nil() {
                if pow2_size && !(limit - 1).is_power_of_two() && limit != 1 {
                    self.limit.set(limit as u32 - 1);
                }
                return limit as i64 - 1;
            }
            let border = self.binary_search(0, limit);
            if pow2_size && border > size / 2 {
                self.limit.set(border as u32);
            }
            return border as i64;
        }
        if limit != size {
            if self.array[limit].is_nil() {
                return limit as i64;
            }
            limit = size;
            if self.array[limit - 1].is_nil() {
                let border = self.binary_search(self.limit.get() as usize, limit);
                self.limit.set(border as u32);
                return border as i64;
            }
        }
        if self.nodes.is_empty() || self.get_int(limit as i64 + 1).is_nil() {
            return limit as i64;
        }
        self.hash_border(limit as u64) as i64
    }

    /// Unbounded search for a border past the array part; `j + 1` is present.
    fn hash_border(&self, mut j: u64) -> u64 {
        if j == 0 {
            j = 1;
        }
        let mut i;
        loop {
            i = j;
            if j <= i64::MAX as u64 / 2 {
                j *= 2;
            } else {
                j = i64::MAX as u64;
                if self.get_int(j as i64).is_nil() {
                    break;
                }
                return j;
            }
            if self.get_int(j as i64).is_nil() {
                break;
            }
        }
        while j - i > 1 {
            let m = (i + j) / 2;
            if self.get_int(m as i64).is_nil() {
                j = m;
            } else {
                i = m;
            }
        }
        i
    }

    /// The entry after `key` in traversal order. `Err` when `key` is not a key of the table.
    pub fn next(&self, key: Value) -> Result<Option<(Value, Value)>, ()> {
        let size = self.array.len();
        let start = match key {
            Value::Nil => 0,
            Value::Int(i) if (i as u64).wrapping_sub(1) < size as u64 => i as usize,
            _ => {
                // A live entry first: a collected key may reuse its handle.
                let node = self
                    .find_node(key, false)
                    .or_else(|| self.find_node(key, true));
                size + 1 + node.ok_or(())?
            }
        };
        if let Some(i) = (start..size).find(|&i| !self.array[i].is_nil()) {
            return Ok(Some((Value::Int(i as i64 + 1), self.array[i])));
        }
        Ok(self.nodes[start.max(size) - size..]
            .iter()
            .find(|n| !n.value.is_nil())
            .map(|n| (n.key(), n.value)))
    }

    /// Entries in traversal order.
    pub fn iter(&self) -> impl Iterator<Item = (Value, Value)> + '_ {
        let array = self
            .array
            .iter()
            .enumerate()
            .map(|(i, &v)| (Value::Int(i as i64 + 1), v));
        array
            .chain(self.nodes.iter().map(|n| (n.key(), n.value)))
            .filter(|(_, v)| !v.is_nil())
    }

    /// Removes the values for which `gone` holds (weak tables).
    pub fn remove_if(&mut self, gone: impl Fn(Value, Value) -> bool) {
        for (i, v) in self.array.iter_mut().enumerate() {
            if !v.is_nil() && gone(Value::Int(i as i64 + 1), *v) {
                *v = Value::Nil;
            }
        }
        for n in &mut self.nodes {
            if !n.value.is_nil() && gone(n.key(), n.value) {
                n.value = Value::Nil;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int(i: i64) -> Value {
        Value::Int(i)
    }

    #[test]
    fn sequence_lives_in_the_array_part() {
        let mut t = Table::default();
        for i in 1..=100 {
            t.set(int(i), int(i * 2), usize::MAX).unwrap();
        }
        assert_eq!(t.length(), 100);
        assert_eq!(t.array.len(), 128);
        let mut key = Value::Nil;
        let mut n = 0;
        while let Some((k, v)) = t.next(key).unwrap() {
            n += 1;
            assert_eq!((k, v), (int(n), int(n * 2)));
            key = k;
        }
        assert_eq!(n, 100);
    }

    #[test]
    fn float_keys_become_integers_and_bad_keys_are_refused() {
        let mut t = Table::default();
        t.set(Value::Float(2.0), int(1), usize::MAX).unwrap();
        assert_eq!(t.get(int(2)), int(1));
        assert_eq!(t.set(Value::Nil, int(1), usize::MAX), Err(KeyError::Nil));
        assert_eq!(
            t.set(Value::Float(f64::NAN), int(1), usize::MAX),
            Err(KeyError::NaN)
        );
    }

    #[test]
    fn a_refused_growth_leaves_the_table_unchanged() {
        let mut t = Table::default();
        for i in 1..=4 {
            t.set(int(i), int(i), usize::MAX).unwrap();
        }
        let size = t.size_bytes();
        assert_eq!(t.set(int(5), int(5), 8), Err(KeyError::Memory(64)));
        assert_eq!((t.size_bytes(), t.length()), (size, 4));
        assert_eq!(t.get(int(5)), Value::Nil);
    }

    #[test]
    fn every_kind_of_key_is_given_back_from_its_node() {
        let keys = [
            Value::Bool(false),
            Value::Bool(true),
            int(i64::MIN),
            Value::Float(0.5),
            Value::Float(f64::NEG_INFINITY),
            Value::Str(StrRef::long(3)),
            Value::Table(TableRef(u32::MAX)),
            Value::Function(FuncRef(1)),
            Value::UserData(UserDataRef(2)),
            Value::Thread(ThreadRef(3)),
            Value::LightUserData(usize::MAX),
        ];
        let mut t = Table::default();
        for (i, &key) in keys.iter().enumerate() {
            t.set(key, int(i as i64), usize::MAX).unwrap();
        }
        for (i, &key) in keys.iter().enumerate() {
            assert_eq!(t.get(key), int(i as i64));
        }
        let found: Vec<_> = t.iter().collect();
        assert_eq!(found.len(), keys.len());
        for (key, value) in found {
            let Value::Int(i) = value else { panic!() };
            assert_eq!(key, keys[i as usize]);
        }
        // What a node and a table cost: a script may have millions of each.
        assert_eq!((size_of::<Node>(), size_of::<Option<Table>>()), (32, 56));
    }

    #[test]
    fn traversal_survives_clearing() {
        let mut t = Table::default();
        for i in 1..=50 {
            t.set(int(i * 1000), int(i), usize::MAX).unwrap();
        }
        let mut key = Value::Nil;
        let mut n = 0;
        while let Some((k, _)) = t.next(key).unwrap() {
            t.set(k, Value::Nil, usize::MAX).unwrap();
            key = k;
            n += 1;
        }
        assert_eq!(n, 50);
        assert!(t.next(int(7)).is_err());
    }
}
