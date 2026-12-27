//! `core.queue()`: values handed from one function to another (`hlua_queue_*`).
//!
//! `pop_wait` suspends the function and lets the next `push` wake it, through the [`Signal`] its host gave. A
//! host without one, a stream, looks again after [`LOOK_AGAIN_MS`].

use std::collections::VecDeque;
use std::sync::{Arc, Weak};

use super::core::{Outcome, nothing};
use super::{Shared, Signal, lock};
use crate::error::LuaError;
use crate::value::{TableRef, Value};
use crate::vm::{Action, Lua, Ref};

/// The registry name of the class.
const CLASS: &str = "Queue";

/// What a queue holds at most; a `push` past this answers false.
const MAX_ITEMS: usize = 1 << 16;

/// What an item counts towards `tune.lua.maxmem`.
const ITEM_BYTES: usize = 32;

/// How long a function which nothing can wake waits before it looks into the queue again.
const LOOK_AGAIN_MS: u64 = 10;

#[derive(Default)]
struct Queue {
    /// The items are held by the registry, so that those of a queue which is collected stay (`hlua_queue_gc`
    /// frees its items without releasing their references).
    items: VecDeque<Ref>,
    /// Those `__gc` has taken away, which `size` goes on counting.
    taken: usize,
    waiting: Vec<Weak<dyn Signal>>,
}

fn class(lua: &mut Lua) -> Result<TableRef, LuaError> {
    let registry = lua.registry;
    if let Value::Table(class) = lua.get_field(registry, CLASS)? {
        return Ok(class);
    }
    let class = lua.create_table(0, 1)?;
    lua.set_field(registry, CLASS, Value::Table(class))?;
    let tostring = lua.create_function(Vec::new(), |lua| {
        let text = lua.new_string("HAProxy class Queue")?;
        lua.push(text)?;
        Ok(Action::Return(1))
    })?;
    lua.set_field(class, "__tostring", tostring)?;
    let collect = lua.create_function(Vec::new(), collect)?;
    lua.set_field(class, "__gc", collect)?;
    Ok(class)
}

/// `hlua_queue_gc`
fn collect(lua: &mut Lua) -> Outcome {
    let queue = check(lua)?;
    if let Some(queue) = lua.userdata_mut::<Queue>(queue) {
        queue.taken += queue.items.len();
        queue.items.clear();
    }
    Ok(Action::Return(0))
}

/// `hlua_check_queue`: the userdata of the queue in argument 1.
fn check(lua: &mut Lua) -> Result<Value, LuaError> {
    let object = lua.arg(1);
    let class = class(lua)?;
    if let Value::Table(table) = object
        && lua.metatable(object) == Some(class)
    {
        let queue = lua.raw_get(table, Value::Int(0));
        if lua.userdata::<Queue>(queue).is_some() {
            return Ok(queue);
        }
    }
    Err(lua.arg_error(1, "(null)"))
}

fn returns(lua: &mut Lua, value: Value) -> Outcome {
    lua.push(value)?;
    Ok(Action::Return(1))
}

fn size(lua: &mut Lua) -> Outcome {
    let queue = check(lua)?;
    let size = lua
        .userdata::<Queue>(queue)
        .map_or(0, |q| q.items.len() + q.taken);
    returns(lua, Value::Int(size as i64))
}

fn push(lua: &mut Lua) -> Outcome {
    let queue = check(lua)?;
    if lua.top() != 2 || lua.arg(2) == Value::Nil {
        return Err(lua.error_from_host("unexpected argument"));
    }
    let have = lua.userdata::<Queue>(queue).map_or(0, |q| q.items.len());
    if have >= MAX_ITEMS || lua.resize_userdata(queue, (have + 1) * ITEM_BYTES).is_err() {
        return returns(lua, Value::Bool(false));
    }
    let value = lua.arg(2);
    let item = lua.create_ref(value)?;
    if let Some(queue) = lua.userdata_mut::<Queue>(queue) {
        queue.items.push_back(item);
        for waiting in queue.waiting.drain(..) {
            if let Some(signal) = waiting.upgrade() {
                signal.raise();
            }
        }
    }
    returns(lua, Value::Bool(true))
}

/// The first item, if there is one.
fn take(lua: &mut Lua, queue: Value) -> Result<Option<Value>, LuaError> {
    let Some(item) = lua
        .userdata_mut::<Queue>(queue)
        .and_then(|q| q.items.pop_front())
    else {
        return Ok(None);
    };
    let have = lua.userdata::<Queue>(queue).map_or(0, |q| q.items.len());
    lua.resize_userdata(queue, have * ITEM_BYTES)?;
    let value = lua.deref_ref(&item);
    lua.release(item);
    Ok(Some(value))
}

fn pop(lua: &mut Lua) -> Outcome {
    let queue = check(lua)?;
    let value = take(lua, queue)?.unwrap_or(Value::Nil);
    returns(lua, value)
}

/// Has the running function woken by the next `push`; false where nothing runs which may wait.
fn register(lua: &mut Lua, data: &Shared, queue: Value) -> bool {
    let signal = match &mut lock(data).running {
        Some(running) if running.may_yield => match &running.signal {
            Some(signal) => Some(Arc::downgrade(signal)),
            None => {
                running.wake = Some(LOOK_AGAIN_MS);
                None
            }
        },
        _ => return false,
    };
    if let (Some(signal), Some(queue)) = (signal, lua.userdata_mut::<Queue>(queue)) {
        queue
            .waiting
            .retain(|other| other.strong_count() != 0 && !Weak::ptr_eq(other, &signal));
        queue.waiting.push(signal);
    }
    true
}

fn requires_task(lua: &mut Lua, name: &str) -> LuaError {
    lua.error_from_host(format!(
        "{name}() may only be used within task context (requires yielding)"
    ))
}

fn alarm(lua: &mut Lua, data: &Shared) -> Outcome {
    let queue = check(lua)?;
    // Unlike `pop_wait`, it is not the function which waits.
    let wake = lock(data).running.as_ref().and_then(|r| r.wake);
    if !register(lua, data, queue) {
        return Err(requires_task(lua, "alarm"));
    }
    if let Some(running) = &mut lock(data).running {
        running.wake = wake;
    }
    nothing()
}

fn may_wait(data: &Shared) -> bool {
    lock(data).running.as_ref().is_some_and(|r| r.may_yield)
}

fn wait_for_item(lua: &mut Lua, data: Shared) -> Outcome {
    let queue = check(lua)?;
    if let Some(value) = take(lua, queue)? {
        return returns(lua, value);
    }
    if !register(lua, &data, queue) {
        return Err(requires_task(lua, "pop_wait"));
    }
    Ok(Action::Yield {
        values: 0,
        then: Some(Box::new(move |lua, _| wait_for_item(lua, data))),
    })
}

fn pop_wait(lua: &mut Lua, data: &Shared) -> Outcome {
    check(lua)?;
    if !may_wait(data) {
        return Err(requires_task(lua, "pop_wait"));
    }
    wait_for_item(lua, data.clone())
}

/// `core.queue()`
pub(super) fn new(lua: &mut Lua, data: &Shared) -> Outcome {
    let class = class(lua)?;
    let object = lua.create_table(0, 0)?;
    lua.set_metatable(Value::Table(object), Some(class));
    let queue = lua.create_userdata(Queue::default(), 0)?;
    lua.raw_set(object, Value::Int(0), queue)?;
    type Plain = fn(&mut Lua) -> Outcome;
    let plain: [(&str, Plain); 2] = [("size", size), ("pop", pop)];
    for (name, function) in plain {
        let function = lua.create_function(Vec::new(), function)?;
        lua.set_field(object, name, function)?;
    }
    super::core::add(lua, data, object, "pop_wait", pop_wait)?;
    let function = lua.create_function(Vec::new(), push)?;
    lua.set_field(object, "push", function)?;
    super::core::add(lua, data, object, "alarm", alarm)?;
    returns(lua, Value::Table(object))
}
