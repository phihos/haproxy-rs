//! The heap: one arena per kind of object, addressed by index.
//!
//! `unsafe` is not available, so Lua values are indices into these arenas instead of pointers. A handle costs a bounds
//! check and an occupancy check on every access, and an object cannot be reached without the heap at hand; in return
//! a stale or forged handle yields a neutral answer instead of undefined behaviour. Collection is stop-the-world mark
//! and sweep (see `gc`), run by the VM between instructions once the allocated size has doubled since the last one.
//! The sizes counted are those C Lua would use for the same objects, approximately.

use std::any::Any;
use std::collections::{HashMap, VecDeque};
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

#[derive(Default)]
pub(crate) struct Heap {
    pub strings: Arena<Arc<[u8]>>,
    pub interned: HashMap<Arc<[u8]>, u32>,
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
        if let Some(&i) = self.interned.get(bytes) {
            return Ok(StrRef(i));
        }
        self.charge(25 + bytes.len())?;
        let data: Arc<[u8]> = Arc::from(bytes);
        let i = self.strings.insert(data.clone());
        self.interned.insert(data, i);
        Ok(StrRef(i))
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
