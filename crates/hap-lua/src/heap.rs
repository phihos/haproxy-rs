//! The heap: one arena per kind of object, addressed by index.
//!
//! `unsafe` is not available, so Lua values are indices into these arenas instead of pointers. A handle costs a bounds
//! check and an occupancy check on every access, and an object cannot be reached without the heap at hand; in return
//! a stale or forged handle yields a neutral answer instead of undefined behaviour. Collection is stop-the-world mark
//! and sweep (see `gc`), run by the VM between instructions once the allocated size has doubled since the last one.
//! The sizes counted are those C Lua would use for the same objects, approximately.

use std::any::Any;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::Arc;

use crate::bytecode::Proto;
use crate::table::{KeyError, Table};
use crate::value::{FuncRef, StrRef, TableRef, ThreadRef, UpvalRef, UserDataRef, Value};
use crate::vm::{HostFn, Thread};

pub(crate) struct Arena<T> {
    pub slots: Vec<Option<T>>,
    pub marks: Vec<bool>,
    pub free: Vec<u32>,
}

impl<T> Default for Arena<T> {
    fn default() -> Arena<T> {
        Arena {
            slots: Vec::new(),
            marks: Vec::new(),
            free: Vec::new(),
        }
    }
}

impl<T> Arena<T> {
    pub fn insert(&mut self, object: T) -> u32 {
        if let Some(i) = self.free.pop() {
            self.slots[i as usize] = Some(object);
            i
        } else {
            self.slots.push(Some(object));
            self.marks.push(false);
            (self.slots.len() - 1) as u32
        }
    }

    pub fn get(&self, i: usize) -> Option<&T> {
        self.slots.get(i)?.as_ref()
    }

    pub fn get_mut(&mut self, i: usize) -> Option<&mut T> {
        self.slots.get_mut(i)?.as_mut()
    }

    /// Marks slot `i`; true when it was not marked before.
    pub fn mark(&mut self, i: usize) -> bool {
        match self.marks.get_mut(i) {
            Some(m) if !*m => {
                *m = true;
                true
            }
            _ => false,
        }
    }

    pub fn marked(&self, i: usize) -> bool {
        self.marks.get(i).copied().unwrap_or(false)
    }
}

pub(crate) enum Function {
    Lua {
        proto: Arc<Proto>,
        upvalues: Box<[UpvalRef]>,
    },
    Host {
        f: HostFn,
        upvalues: Vec<Value>,
    },
}

impl Function {
    pub fn size_bytes(&self) -> usize {
        match self {
            Function::Lua { upvalues, .. } => 32 + 8 * upvalues.len(),
            Function::Host { upvalues, .. } => 32 + 16 * upvalues.len(),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Upvalue {
    /// Still a stack slot of a thread.
    Open(ThreadRef, usize),
    Closed(Value),
}

pub(crate) struct UserData {
    pub data: Box<dyn Any + Send>,
    pub metatable: Option<TableRef>,
    pub user_values: Vec<Value>,
    pub size: usize,
    /// Listed for finalization.
    pub finalizable: bool,
}

impl UserData {
    pub fn size_bytes(&self) -> usize {
        40 + self.size + 16 * self.user_values.len()
    }
}

/// The allocation would pass the memory limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutOfMemory;

/// The longest string which is hashed (`LUAI_MAXSHORTLEN`).
const MAX_HASHED: usize = 40;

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

/// Which strings exist, so that equal ones share a handle.
///
/// Short ones are found by a keyed hash. Longer ones are never hashed: they are ordered by length, then by bytes, so
/// that finding one costs a few comparisons which mostly stop at the length or the first differing byte, and whoever
/// chooses the text cannot make lookups degenerate.
#[derive(Default)]
pub(crate) struct Interned {
    short: HashMap<Arc<[u8]>, u32, Keys>,
    long: BTreeMap<usize, BTreeMap<Arc<[u8]>, u32>>,
}

impl Interned {
    fn get(&self, bytes: &[u8]) -> Option<u32> {
        if bytes.len() <= MAX_HASHED {
            self.short.get(bytes).copied()
        } else {
            self.long.get(&bytes.len())?.get(bytes).copied()
        }
    }

    fn insert(&mut self, data: Arc<[u8]>, index: u32) {
        if data.len() <= MAX_HASHED {
            self.short.insert(data, index);
        } else {
            self.long.entry(data.len()).or_default().insert(data, index);
        }
    }

    pub fn remove(&mut self, bytes: &[u8]) {
        if bytes.len() <= MAX_HASHED {
            self.short.remove(bytes);
        } else if let Some(same) = self.long.get_mut(&bytes.len()) {
            same.remove(bytes);
            if same.is_empty() {
                self.long.remove(&bytes.len());
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct Heap {
    pub strings: Arena<Arc<[u8]>>,
    pub interned: Interned,
    pub tables: Arena<Table>,
    pub functions: Arena<Function>,
    pub userdata: Arena<UserData>,
    pub threads: Arena<Thread>,
    pub upvalues: Arena<Upvalue>,
    /// Bytes in use.
    pub total: usize,
    /// Largest `total` allowed; 0 for no limit.
    pub limit: usize,
    /// Bytes in use when the limit was set, which may be above it.
    pub floor: usize,
    /// Collect when `total` passes this.
    pub threshold: usize,
    /// Counts collections, to mark shared prototypes once each.
    pub epoch: u32,
    /// Objects with `__gc`, in the order their metatable was set.
    pub finalizable: Vec<Value>,
    /// Unreachable objects whose finalizer has not run yet.
    pub to_finalize: VecDeque<Value>,
}

impl Heap {
    /// Bytes that can still be allocated.
    pub fn room(&self) -> usize {
        match self.limit {
            0 => usize::MAX,
            limit => limit.saturating_sub(self.total),
        }
    }

    /// The limit holds after every operation. `floor` is what was in use when a lower limit was set.
    pub fn check_limit(&self) {
        debug_assert!(
            self.limit == 0 || self.total <= self.limit.max(self.floor),
            "{} bytes in use, limit {}",
            self.total,
            self.limit
        );
    }

    /// Accounts `bytes` more, unless that passes the limit.
    pub fn charge(&mut self, bytes: usize) -> Result<(), OutOfMemory> {
        let total = self.total.saturating_add(bytes);
        if self.limit != 0 && total > self.limit {
            // Make the next safe point collect.
            self.threshold = 0;
            return Err(OutOfMemory);
        }
        self.total = total;
        Ok(())
    }

    pub fn intern(&mut self, bytes: &[u8]) -> Result<StrRef, OutOfMemory> {
        if let Some(i) = self.interned.get(bytes) {
            return Ok(StrRef(i));
        }
        self.charge(25 + bytes.len())?;
        let data: Arc<[u8]> = Arc::from(bytes);
        let i = self.strings.insert(data.clone());
        self.interned.insert(data, i);
        Ok(StrRef(i))
    }

    pub fn existing(&self, bytes: &[u8]) -> Option<StrRef> {
        self.interned.get(bytes).map(StrRef)
    }

    pub fn str(&self, s: StrRef) -> &[u8] {
        self.strings.get(s.index()).map_or(&[], |b| b)
    }

    /// The bytes of a string, kept alive independently of the heap.
    pub fn shared_str(&self, s: StrRef) -> Arc<[u8]> {
        self.strings
            .get(s.index())
            .cloned()
            .unwrap_or_else(|| Arc::from(&b""[..]))
    }

    pub fn table(&self, t: TableRef) -> Option<&Table> {
        self.tables.get(t.index())
    }

    pub fn new_table(&mut self, table: Table) -> Result<TableRef, OutOfMemory> {
        self.charge(table.size_bytes())?;
        Ok(TableRef(self.tables.insert(table)))
    }

    /// Runs `change` on a table and accounts for its growth.
    pub fn update_table<R>(
        &mut self,
        t: TableRef,
        change: impl FnOnce(&mut Table) -> R,
    ) -> Option<R> {
        let table = self.tables.get_mut(t.index())?;
        let before = table.size_bytes();
        let result = change(table);
        let after = table.size_bytes();
        self.total = (self.total + after).saturating_sub(before);
        self.check_limit();
        Some(result)
    }

    pub fn raw_get(&self, t: TableRef, key: Value) -> Value {
        self.table(t).map_or(Value::Nil, |t| t.get(key))
    }

    /// `t[key] = value` without metamethods. Fails with the table unchanged when its growth does not fit.
    pub fn raw_set(&mut self, t: TableRef, key: Value, value: Value) -> Result<(), KeyError> {
        let room = self.room();
        self.update_table(t, |t| t.set(key, value, room))
            .unwrap_or(Ok(()))
    }

    /// The prototype of a function written in Lua.
    #[inline]
    pub(crate) fn proto(&self, function: FuncRef) -> Option<&Arc<Proto>> {
        match self.functions.get(function.index()) {
            Some(Function::Lua { proto, .. }) => Some(proto),
            _ => None,
        }
    }

    pub fn new_function(&mut self, function: Function) -> Result<FuncRef, OutOfMemory> {
        self.charge(function.size_bytes())?;
        Ok(FuncRef(self.functions.insert(function)))
    }

    pub fn new_upvalue(&mut self, upvalue: Upvalue) -> Result<UpvalRef, OutOfMemory> {
        self.charge(40)?;
        Ok(UpvalRef(self.upvalues.insert(upvalue)))
    }

    pub fn new_userdata(&mut self, userdata: UserData) -> Result<UserDataRef, OutOfMemory> {
        self.charge(40 + userdata.size)?;
        Ok(UserDataRef(self.userdata.insert(userdata)))
    }

    /// Notes whether an object is in the finalizer list; returns what it was.
    pub fn set_finalizable(&mut self, object: Value, listed: bool) -> bool {
        let flag = match object {
            Value::Table(t) => self.tables.get_mut(t.index()).map(|t| &mut t.finalizable),
            Value::UserData(u) => self.userdata.get_mut(u.index()).map(|u| &mut u.finalizable),
            _ => None,
        };
        flag.is_none_or(|f| std::mem::replace(f, listed))
    }

    pub fn metatable_of(&self, value: Value) -> Option<TableRef> {
        match value {
            Value::Table(t) => self.table(t)?.metatable,
            Value::UserData(u) => self.userdata.get(u.index())?.metatable,
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_strings_share_a_handle_at_every_length() {
        let mut heap = Heap::default();
        let lengths = [0, 1, MAX_HASHED, MAX_HASHED + 1, 1000];
        let made: Vec<StrRef> = lengths
            .iter()
            .map(|&n| heap.intern(&vec![b'a'; n]).unwrap())
            .collect();
        for (&n, &s) in lengths.iter().zip(&made) {
            assert_eq!(heap.intern(&vec![b'a'; n]).unwrap(), s);
            assert_eq!(heap.str(s).len(), n);
        }
        let mut other = vec![b'a'; 1000];
        other[999] = b'b';
        let other = heap.intern(&other).unwrap();
        assert_ne!(other, made[4]);
        for n in lengths {
            heap.interned.remove(&vec![b'a'; n]);
        }
        assert_eq!(heap.interned.long.len(), 1);
        heap.interned.remove(heap.str(other).to_vec().as_slice());
        assert!(heap.interned.long.is_empty() && heap.interned.short.is_empty());
    }
}
