//! The table library (`ltablib.c`). Everything goes through metamethods, as `lua_geti` and `lua_seti` do, so each
//! function is a [`Task`].

mod sort;

use std::sync::Arc;

use super::buffer::Buffer;
use super::task::{self, Request, Task};
use super::{LibFn, register};
use crate::error::LuaError;
use crate::value::{Type, Value};
use crate::vm::thread::MAX_STACK;
use crate::vm::{Action, Lua};

type Outcome = Result<Action, LuaError>;

/// What a function does with its table.
const READ: u8 = 1;
const WRITE: u8 = 2;
const LENGTH: u8 = 4;

/// A table, or a value whose metatable makes it behave like one (`checktab`).
fn check_table(lua: &mut Lua, index: usize, what: u8) -> Result<Value, LuaError> {
    let value = lua.arg(index);
    if lua.arg_type(index) != Some(Type::Table) {
        let has = |lua: &mut Lua, name: &str| -> Result<bool, LuaError> {
            let Some(metatable) = lua.metatable(value) else {
                return Ok(false);
            };
            Ok(!lua.get_field(metatable, name)?.is_nil())
        };
        let fields = [(READ, "__index"), (WRITE, "__newindex"), (LENGTH, "__len")];
        let mut usable = lua.metatable(value).is_some();
        for (bit, name) in fields {
            if usable && what & bit != 0 {
                usable = has(lua, name)?;
            }
        }
        if !usable {
            return Err(lua.arg_type_error(index, "table"));
        }
    }
    Ok(value)
}

enum InsertState {
    Read(i64),
    Write(i64),
    Last,
    Finished,
}

struct Insert {
    state: InsertState,
    position: i64,
}

impl Task for Insert {
    fn step(&mut self, lua: &mut Lua, answer: Value) -> Result<Request, LuaError> {
        let table = lua.arg(1);
        loop {
            match self.state {
                InsertState::Read(i) if i > self.position => {
                    self.state = InsertState::Write(i);
                    return Ok(Request::Get(table, Value::Int(i - 1)));
                }
                InsertState::Read(_) => self.state = InsertState::Last,
                InsertState::Write(i) => {
                    self.state = InsertState::Read(i - 1);
                    return Ok(Request::Set(table, Value::Int(i), answer));
                }
                InsertState::Last => {
                    self.state = InsertState::Finished;
                    let value = lua.arg(lua.top());
                    return Ok(Request::Set(table, Value::Int(self.position), value));
                }
                InsertState::Finished => return Ok(Request::Done(0)),
            }
        }
    }
}

fn insert(lua: &mut Lua) -> Outcome {
    let table = check_table(lua, 1, READ | WRITE | LENGTH)?;
    task::with_length(lua, table, |lua, length| {
        // The first empty element.
        let end = length.wrapping_add(1);
        let (state, position) = match lua.top() {
            2 => (InsertState::Last, end),
            3 => {
                let position = lua.check_integer(2)?;
                if (position as u64).wrapping_sub(1) >= end as u64 {
                    return Err(lua.arg_error(2, "position out of bounds"));
                }
                (InsertState::Read(end), position)
            }
            _ => return Err(lua.error_from_host("wrong number of arguments to 'insert'")),
        };
        task::run(lua, Insert { state, position })
    })
}

enum RemoveState {
    Start,
    Result,
    Read,
    Write,
    Clear,
    Finished,
}

struct Remove {
    state: RemoveState,
    size: i64,
    position: i64,
}

impl Task for Remove {
    fn step(&mut self, lua: &mut Lua, answer: Value) -> Result<Request, LuaError> {
        let table = lua.arg(1);
        loop {
            match self.state {
                RemoveState::Start => {
                    self.state = RemoveState::Result;
                    return Ok(Request::Get(table, Value::Int(self.position)));
                }
                RemoveState::Result => {
                    // The result stays in slot 3 while the rest moves.
                    lua.push(answer)?;
                    self.state = RemoveState::Read;
                }
                RemoveState::Read if self.position < self.size => {
                    self.state = RemoveState::Write;
                    return Ok(Request::Get(table, Value::Int(self.position + 1)));
                }
                RemoveState::Read => self.state = RemoveState::Clear,
                RemoveState::Write => {
                    self.state = RemoveState::Read;
                    let at = self.position;
                    self.position += 1;
                    return Ok(Request::Set(table, Value::Int(at), answer));
                }
                RemoveState::Clear => {
                    self.state = RemoveState::Finished;
                    return Ok(Request::Set(table, Value::Int(self.position), Value::Nil));
                }
                RemoveState::Finished => return Ok(Request::Done(1)),
            }
        }
    }
}

fn remove(lua: &mut Lua) -> Outcome {
    let table = check_table(lua, 1, READ | WRITE | LENGTH)?;
    task::with_length(lua, table, |lua, size| {
        let position = lua.opt_integer(2, size)?;
        if position != size && (position as u64).wrapping_sub(1) > size as u64 {
            return Err(lua.arg_error(2, "position out of bounds"));
        }
        lua.set_top(2)?;
        task::run(
            lua,
            Remove {
                state: RemoveState::Start,
                size,
                position,
            },
        )
    })
}

struct Move {
    first: i64,
    /// Where the first element goes.
    to: i64,
    count: i64,
    done: i64,
    backwards: bool,
    /// Stack index of the destination.
    target: usize,
    /// Ask whether source and destination are equal first.
    compare: bool,
    comparing: bool,
    write: bool,
}

impl Task for Move {
    fn step(&mut self, lua: &mut Lua, answer: Value) -> Result<Request, LuaError> {
        if self.compare {
            self.compare = false;
            self.comparing = true;
            return Ok(Request::Equal(lua.arg(1), lua.arg(self.target)));
        }
        if self.comparing {
            self.comparing = false;
            self.backwards = !answer.truthy();
        }
        if self.done >= self.count {
            let target = lua.arg(self.target);
            lua.push(target)?;
            return Ok(Request::Done(1));
        }
        let i = if self.backwards {
            self.count - 1 - self.done
        } else {
            self.done
        };
        if self.write {
            self.write = false;
            self.done += 1;
            let key = Value::Int(self.to.wrapping_add(i));
            Ok(Request::Set(lua.arg(self.target), key, answer))
        } else {
            self.write = true;
            Ok(Request::Get(
                lua.arg(1),
                Value::Int(self.first.wrapping_add(i)),
            ))
        }
    }
}

fn move_range(lua: &mut Lua) -> Outcome {
    let first = lua.check_integer(2)?;
    let last = lua.check_integer(3)?;
    let to = lua.check_integer(4)?;
    let target = if lua.arg(5).is_nil() { 1 } else { 5 };
    check_table(lua, 1, READ)?;
    check_table(lua, target, WRITE)?;
    let mut task = Move {
        first,
        to,
        count: 0,
        done: 0,
        backwards: false,
        target,
        compare: false,
        comparing: false,
        write: false,
    };
    if last >= first {
        if !(first > 0 || last < i64::MAX.wrapping_add(first)) {
            return Err(lua.arg_error(3, "too many elements to move"));
        }
        task.count = last - first + 1;
        if to > i64::MAX - task.count + 1 {
            return Err(lua.arg_error(4, "destination wrap around"));
        }
        // Elements move upwards from the start, unless that would overwrite what is still to move.
        if !(to > last || to <= first) {
            task.backwards = true;
            task.compare = target != 1;
        }
    }
    task::run(lua, task)
}

struct Concat {
    separator: Arc<[u8]>,
    i: i64,
    last: i64,
    out: Buffer,
    asked: bool,
}

impl Task for Concat {
    fn step(&mut self, lua: &mut Lua, answer: Value) -> Result<Request, LuaError> {
        if self.asked {
            lua.working.at(self.i as usize);
            let Some(text) = lua.string_like(answer).map(|t| t.into_owned()) else {
                let (kind, i) = (answer.type_name(), self.i);
                return Err(lua.error_from_host(format!(
                    "invalid value ({kind}) at index {i} in table for 'concat'"
                )));
            };
            self.out.push(lua, &text)?;
            if self.i == self.last {
                self.i = self.last.wrapping_add(1);
            } else {
                let separator = self.separator.clone();
                self.out.push(lua, &separator)?;
                self.i += 1;
            }
            self.asked = false;
            if self.i > self.last || self.i == i64::MIN {
                return self.finish(lua);
            }
        }
        if self.i > self.last {
            return self.finish(lua);
        }
        self.asked = true;
        self.out.hold(lua)?;
        Ok(Request::Get(lua.arg(1), Value::Int(self.i)))
    }
}

impl Concat {
    fn finish(&mut self, lua: &mut Lua) -> Result<Request, LuaError> {
        let result = self.out.string(lua)?;
        lua.push(result)?;
        Ok(Request::Done(1))
    }
}

fn concat(lua: &mut Lua) -> Outcome {
    let table = check_table(lua, 1, READ | LENGTH)?;
    task::with_length(lua, table, |lua, length| {
        let separator = lua.opt_bytes(2, b"")?;
        let i = lua.opt_integer(3, 1)?;
        let last = lua.opt_integer(4, length)?;
        lua.set_top(4)?;
        let out = Buffer::with_slot(lua)?;
        task::run(
            lua,
            Concat {
                separator,
                i,
                last,
                out,
                asked: false,
            },
        )
    })
}

fn pack(lua: &mut Lua) -> Outcome {
    let n = lua.top();
    let table = lua.create_table(n, 1)?;
    lua.insert_below(n, Value::Table(table))?;
    // A new table has no metamethods.
    for i in 1..=n {
        let value = lua.arg(i + 1);
        lua.raw_set(table, Value::Int(i as i64), value)?;
    }
    lua.set_field(table, "n", Value::Int(n as i64))?;
    lua.set_top(1)?;
    Ok(Action::Return(1))
}

struct Unpack {
    next: i64,
    last: i64,
    count: usize,
    asked: bool,
}

impl Task for Unpack {
    fn step(&mut self, lua: &mut Lua, answer: Value) -> Result<Request, LuaError> {
        if self.asked {
            lua.push(answer)?;
            if self.next == self.last {
                return Ok(Request::Done(self.count));
            }
            self.next += 1;
        }
        self.asked = true;
        Ok(Request::Get(lua.arg(1), Value::Int(self.next)))
    }
}

fn unpack_range(lua: &mut Lua, first: i64, last: i64) -> Outcome {
    if first > last {
        return Ok(Action::Return(0));
    }
    let n = (last as u64).wrapping_sub(first as u64);
    let used = lua.stack_used();
    if n >= i32::MAX as u64 || used + n as usize + 1 + 5 > MAX_STACK {
        return Err(lua.error_from_host("too many results to unpack"));
    }
    lua.reserve_values(n as usize + 1)
        .map_err(|_| lua.error_from_host("too many results to unpack"))?;
    task::run(
        lua,
        Unpack {
            next: first,
            last,
            count: n as usize + 1,
            asked: false,
        },
    )
}

fn unpack(lua: &mut Lua) -> Outcome {
    let first = lua.opt_integer(2, 1)?;
    if lua.arg(3).is_nil() {
        let table = lua.arg(1);
        task::with_length(lua, table, move |lua, last| unpack_range(lua, first, last))
    } else {
        let last = lua.check_integer(3)?;
        unpack_range(lua, first, last)
    }
}

pub(crate) fn open(lua: &mut Lua) -> Result<(), LuaError> {
    let functions: [(&str, LibFn); 7] = [
        ("concat", concat),
        ("insert", insert),
        ("pack", pack),
        ("unpack", unpack),
        ("remove", remove),
        ("move", move_range),
        ("sort", sort::sort),
    ];
    register(lua, "table", &functions).map(drop)
}
