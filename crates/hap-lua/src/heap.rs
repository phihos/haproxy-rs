//! The heap: one arena per kind of object, addressed by index.
//!
//! `unsafe` is not available, so Lua values are indices into these arenas instead of pointers. A handle costs a bounds
//! check and an occupancy check on every access, and an object cannot be reached without the heap at hand; in return
//! a stale or forged handle yields a neutral answer instead of undefined behaviour. Collection is stop-the-world mark
//! and sweep (see `gc`), run by the VM between instructions once the allocated size has doubled since the last one.
//! The sizes counted are those C Lua would use for the same objects, approximately.

use std::any::Any;
use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::Arc;

use crate::bytecode::Proto;
use crate::gc::Cycle;
use crate::intern::Interned;
use crate::table::{KeyError, Table};
use crate::value::{FuncRef, StrRef, TableRef, ThreadRef, UpvalRef, UserDataRef, Value};
use crate::vm::{HostFn, Thread};

/// Not reached by the collector.
pub(crate) const WHITE: u8 = 0;
/// Reached: waiting to be traversed, or traversed.
pub(crate) const MARKED: u8 = 1;
/// Reached, and written to since: to be traversed once more before the sweep.
pub(crate) const AGAIN: u8 = 2;

/// The slots from which an arena is cut back after a peak. A script which only makes garbage stays below it
/// and does not pay for growing again after each collection.
const CUT_FROM: usize = 1 << 18;

pub(crate) struct Arena<T> {
    pub slots: Vec<Option<T>>,
    pub marks: Vec<Cell<u8>>,
    pub free: Vec<u32>,
    /// The sweep is under way: what is made now is not to be taken by it.
    pub black: bool,
}

impl<T> Default for Arena<T> {
    fn default() -> Arena<T> {
        Arena {
            slots: Vec::new(),
            marks: Vec::new(),
            free: Vec::new(),
            black: false,
        }
    }
}

impl<T> Arena<T> {
    pub fn insert(&mut self, object: T) -> u32 {
        let mark = Cell::new(if self.black { MARKED } else { WHITE });
        if let Some(i) = self.free.pop() {
            self.slots[i as usize] = Some(object);
            self.marks[i as usize] = mark;
            i
        } else {
            self.slots.push(Some(object));
            self.marks.push(mark);
            (self.slots.len() - 1) as u32
        }
    }

    /// Gives back the room for slots which have never been used.
    fn trim(&mut self) {
        self.slots.shrink_to_fit();
        self.marks.shrink_to_fit();
        self.free.shrink_to_fit();
    }

    /// After a full collection: gives the room of the free slots at the end back, if they are more than half of a
    /// large arena. An object is where its handle says, so what lies below a live one stays. A free list
    /// which loses entries keeps its order.
    fn cut(&mut self) {
        if self.slots.len() < CUT_FROM {
            return;
        }
        let used = self.slots.iter().rposition(Option::is_some);
        let used = used.map_or(0, |last| last + 1);
        if used > self.slots.len() / 2 {
            return;
        }
        self.slots.truncate(used);
        self.marks.truncate(used);
        self.free.retain(|&i| (i as usize) < used);
        self.trim();
    }

    pub fn get(&self, i: usize) -> Option<&T> {
        self.slots.get(i)?.as_ref()
    }

    pub fn get_mut(&mut self, i: usize) -> Option<&mut T> {
        self.slots.get_mut(i)?.as_mut()
    }

    /// Marks slot `i`; true when it was not marked before.
    pub fn mark(&self, i: usize) -> bool {
        match self.marks.get(i) {
            Some(m) if m.get() == WHITE => {
                m.set(MARKED);
                true
            }
            _ => false,
        }
    }

    /// Forgets all marks, those a cycle which was not ended has left included.
    pub fn whiten(&mut self) {
        self.black = false;
        for mark in &self.marks {
            mark.set(WHITE);
        }
    }

    pub fn marked(&self, i: usize) -> bool {
        self.marks.get(i).is_some_and(|m| m.get() != WHITE)
    }

    /// Whether slot `i` was marked and is to be traversed once more from now on.
    fn again(&self, i: usize) -> bool {
        match self.marks.get(i) {
            Some(m) if m.get() == MARKED => {
                m.set(AGAIN);
                true
            }
            _ => false,
        }
    }
}

pub(crate) enum Function {
    Lua {
        proto: Arc<Proto>,
        upvalues: Box<[UpvalRef]>,
    },
    Host {
        f: HostFn,
        upvalues: Box<[Value]>,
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
pub(crate) const MAX_HASHED: usize = 40;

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
    /// The collection under way, if it is one done in steps.
    pub cycle: Cycle,
    /// That one is marking, which every write of a reference asks: a `bool` of its own, which is quicker.
    pub marking: bool,
    /// A cycle in steps has been begun since the marks were last cleared: some may be left.
    pub stale: bool,
}

impl Heap {
    /// `object` has been given a reference: while a collection marks in steps, one which has been looked at is to
    /// be looked at again (`luaC_barrierback`). Threads are looked at again in any case, and so are upvalues.
    #[inline]
    pub fn written(&mut self, object: Value) {
        if self.marking {
            self.revisit(object);
        }
    }

    #[cold]
    fn revisit(&mut self, object: Value) {
        let again = match object {
            Value::Table(t) => self.tables.again(t.index()),
            Value::Function(f) => self.functions.again(f.index()),
            Value::UserData(u) => self.userdata.again(u.index()),
            _ => false,
        };
        if again {
            self.cycle.again.push(object);
        }
    }

    /// A string which is found by its bytes may be one nothing holds, which the sweep has not come to yet.
    #[inline]
    fn found(&self, s: StrRef) -> StrRef {
        if self.strings.black {
            self.strings.mark(s.index());
        }
        s
    }

    /// Gives back what arenas and the map of strings have reserved beyond what they hold.
    pub fn trim(&mut self) {
        self.strings.trim();
        self.tables.trim();
        self.functions.trim();
        self.userdata.trim();
        self.threads.trim();
        self.upvalues.trim();
        self.interned.trim();
    }

    /// [`Arena::cut`] for every arena, when a full collection has swept them all.
    pub fn cut(&mut self) {
        self.strings.cut();
        self.tables.cut();
        self.functions.cut();
        self.userdata.cut();
        self.threads.cut();
        self.upvalues.cut();
    }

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
        if bytes.len() > MAX_HASHED {
            self.charge(25 + bytes.len())?;
            return Ok(StrRef::long(self.strings.insert(Arc::from(bytes))));
        }
        let hash = self.interned.short.hash(bytes);
        if let Some(i) = self.short(hash, bytes) {
            return Ok(self.found(StrRef(i)));
        }
        self.charge(25 + bytes.len())?;
        let i = self.strings.insert(Arc::from(bytes));
        self.interned.short.insert(hash, i);
        Ok(StrRef(i))
    }

    /// The short string of `bytes`, whose hash is `hash`.
    #[inline]
    fn short(&self, hash: u32, bytes: &[u8]) -> Option<u32> {
        let same = |at: u32| self.strings.get(at as usize).is_some_and(|s| **s == *bytes);
        self.interned.short.find(hash, same)
    }

    /// The short string of `bytes`, or the long one which is a key, if there is one.
    pub fn existing(&self, bytes: &[u8]) -> Option<StrRef> {
        let found = if bytes.len() <= MAX_HASHED {
            self.short(self.interned.short.hash(bytes), bytes)
                .map(StrRef)
        } else {
            self.interned.long(bytes)
        };
        found.map(|s| self.found(s))
    }

    /// Whether two strings have the same bytes.
    #[inline]
    pub fn same_string(&self, a: StrRef, b: StrRef) -> bool {
        a == b || (a.is_long() && b.is_long() && self.str(a) == self.str(b))
    }

    /// The key under which `t[key]` is to be looked for.
    #[inline]
    pub fn key(&self, key: Value) -> Value {
        match key {
            Value::Str(s) if s.is_long() => Value::Str(self.chosen_key(s).unwrap_or(s)),
            _ => key,
        }
    }

    /// The key under which `t[key]` is to be stored: a long string which has no equal among the keys becomes
    /// the one.
    #[inline]
    pub fn stored_key(&mut self, key: Value) -> Value {
        match key {
            Value::Str(s) if s.is_long() => match self.chosen_key(s) {
                Some(chosen) => Value::Str(chosen),
                None => {
                    if let Some(data) = self.strings.get(s.index()) {
                        self.interned.choose(data.clone(), s);
                    }
                    key
                }
            },
            _ => key,
        }
    }

    /// The long string equal to `s` which is a key; `s` itself if it is.
    fn chosen_key(&self, s: StrRef) -> Option<StrRef> {
        if self.interned.is_chosen(s.index()) {
            return Some(s);
        }
        self.existing(self.strings.get(s.index())?)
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
        self.written(Value::Table(t));
        let table = self.tables.get_mut(t.index())?;
        let before = table.size_bytes();
        let result = change(table);
        let after = table.size_bytes();
        self.total = (self.total + after).saturating_sub(before);
        self.check_limit();
        Some(result)
    }

    pub fn raw_get(&self, t: TableRef, key: Value) -> Value {
        let Some(table) = self.table(t) else {
            return Value::Nil;
        };
        let key = match key {
            Value::Str(s) if s.is_long() => self.key(key),
            _ => key,
        };
        table.get(key)
    }

    /// `t[key] = value` without metamethods. Fails with the table unchanged when its growth does not fit.
    #[inline]
    pub fn raw_set(&mut self, t: TableRef, key: Value, value: Value) -> Result<(), KeyError> {
        let room = self.room();
        let key = match key {
            Value::Str(s) if s.is_long() && value.is_nil() => self.key(key),
            Value::Str(s) if s.is_long() => self.stored_key(key),
            _ => key,
        };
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
    fn short_strings_share_a_handle_and_long_ones_a_key() {
        let mut heap = Heap::default();
        let short = heap.intern(&[b'a'; MAX_HASHED]).unwrap();
        assert_eq!(heap.intern(&[b'a'; MAX_HASHED]).unwrap(), short);
        let text = [b'a'; MAX_HASHED + 1];
        let (first, second) = (heap.intern(&text).unwrap(), heap.intern(&text).unwrap());
        assert_ne!(first, second);
        assert!(heap.same_string(first, second) && !heap.same_string(first, short));
        assert_eq!(heap.key(Value::Str(second)), Value::Str(second));
        assert_eq!(heap.stored_key(Value::Str(first)), Value::Str(first));
        assert_eq!(heap.stored_key(Value::Str(second)), Value::Str(first));
        assert_eq!(heap.key(Value::Str(second)), Value::Str(first));
        // Freeing the other leaves the key, freeing the key forgets it.
        heap.interned.remove(&text, second.index());
        assert_eq!(heap.key(Value::Str(second)), Value::Str(first));
        heap.interned.remove(&text, first.index());
        assert!(heap.interned.long(&text).is_none() && !heap.interned.is_chosen(first.index()));
        heap.interned.remove(&[b'a'; MAX_HASHED], short.index());
        assert_eq!(heap.interned.short.len(), 0);
    }

    #[test]
    fn a_large_arena_is_cut_after_its_last_object_when_most_of_it_is_free() {
        let mut arena = Arena::default();
        let count = CUT_FROM as u32 + 10;
        for i in 0..count {
            assert_eq!(arena.insert(i), i);
        }
        let free = |arena: &mut Arena<u32>, i: u32| {
            arena.slots[i as usize] = None;
            arena.free.push(i);
        };
        // The last object stays: nothing can be cut.
        for i in 10..count - 1 {
            free(&mut arena, i);
        }
        arena.cut();
        assert_eq!(arena.slots.len(), count as usize);
        free(&mut arena, count - 1);
        free(&mut arena, 3);
        arena.cut();
        assert_eq!((arena.slots.len(), arena.marks.len()), (10, 10));
        // What lies below the end is free as before, and is given out first.
        assert_eq!(arena.free, [3]);
        assert_eq!(arena.insert(1), 3);
        assert_eq!(arena.insert(2), 10);
    }
}
