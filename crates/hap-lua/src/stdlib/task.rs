//! Library functions that may have to run Lua code (metamethods, comparators, replacement functions).
//!
//! In C they call back into Lua from the middle of a loop. Here the loop is a [`Task`]: a state machine that asks for
//! one operation at a time. The driver performs it, directly when no Lua code is involved, and otherwise returns an
//! [`Action::Call`] and goes on when the call is done. So there is no recursion however long the loop is.
//!
//! Values a task keeps between steps must be on the stack of the function, where the collector sees them.

use crate::error::LuaError;
use crate::value::{TableRef, Value};
use crate::vm::call::{GoStep, Resumable, Stepped};
use crate::vm::direct::Direct;
use crate::vm::exec::Protos;
use crate::vm::{Action, CallStatus, Lua, ProtectedBy};

type Outcome = Result<Action, LuaError>;

/// What a task needs next.
pub(crate) enum Request {
    /// `object[key]` with metamethods.
    Get(Value, Value),
    /// `object[key] = value` with metamethods.
    Set(Value, Value, Value),
    /// `a < b` with metamethods.
    Less(Value, Value),
    /// Call the function below the `args` values on top of the stack, for one result.
    Call { args: usize },
    /// The same, leaving `results` values on the stack.
    CallFor { args: usize, results: usize },
    /// The string `tostring` gives a value, `__tostring` included.
    ToString(Value),
    /// `a == b` with the `__eq` metamethod.
    Equal(Value, Value),
    /// Return the top `n` values.
    Done(usize),
    /// A call which [`call`] has begun goes on in the run loop.
    Underway { host: usize, step: Stepped },
}

pub(crate) trait Task: Send + Sized + 'static {
    /// `answer` is the result of the previous request (nil at first and after `Set`). It is not rooted: a task that
    /// keeps it must store it on the stack before it allocates.
    fn step(&mut self, lua: &mut Lua, answer: Value) -> Result<Request, LuaError>;
}

/// What is left to do with a result that a metamethod produced.
#[derive(Clone, Copy)]
enum Finish {
    Value,
    Truth,
    Nothing,
    Text,
}

pub(crate) fn run(lua: &mut Lua, task: impl Task) -> Outcome {
    // Boxed once: each call of Lua code hands the box to the frame and back.
    let running = Box::new(Running {
        task,
        finish: Finish::Nothing,
        protos: Protos::default(),
    });
    drive(lua, running, Value::Nil)
}

/// The table itself, when a read or write of `object` can call nothing.
pub(crate) fn plain(lua: &Lua, object: Value) -> Option<TableRef> {
    match object {
        Value::Table(t) => lua.heap.table(t)?.metatable.is_none().then_some(t),
        _ => None,
    }
}

/// A task which waits for a call, and what it makes of the result.
struct Running<T> {
    task: T,
    finish: Finish,
    protos: Protos,
}

impl<T: Task> Resumable for Running<T> {
    fn resume(self: Box<Self>, lua: &mut Lua) -> Outcome {
        let answer = answered(lua, self.finish)?;
        drive(lua, self, answer)
    }
}

/// What the returned call gives the task.
fn answered(lua: &mut Lua, finish: Finish) -> Result<Value, LuaError> {
    Ok(match finish {
        Finish::Nothing => Value::Nil,
        Finish::Value => lua.pop(),
        Finish::Truth => Value::Bool(lua.pop().truthy()),
        Finish::Text => {
            let result = lua.pop();
            lua.tostring_result(result)?
        }
    })
}

/// `Call { args: 2 }` for a task which goes on at once: the function is run here
/// and its result is given, or what the task is to ask for instead.
pub(crate) fn call(lua: &mut Lua, protos: &mut Protos) -> Result<Value, Request> {
    match lua.call_direct(protos, 2, 1) {
        Direct::Returned => Ok(lua.pop()),
        Direct::Not => Err(Request::Call { args: 2 }),
        Direct::Left { host, step } => Err(Request::Underway { host, step }),
    }
}

fn drive<T: Task>(lua: &mut Lua, mut running: Box<Running<T>>, mut answer: Value) -> Outcome {
    loop {
        lua.work(1);
        let request = running.task.step(lua, answer)?;
        // What needs no Lua code and allocates nothing is done here and now.
        match request {
            Request::Get(object, key) => {
                if let Some(table) = plain(lua, object) {
                    answer = lua.raw_get(table, key);
                    continue;
                }
            }
            Request::Set(object, key, value) => {
                if let Some(table) = plain(lua, object) {
                    lua.raw_set(table, key, value)?;
                    answer = Value::Nil;
                    continue;
                }
            }
            _ => {}
        }
        let pinned = lua.pinned.len();
        // The values of a request are on no stack until the operation has pushed them.
        match request {
            Request::Get(a, b) | Request::Less(a, b) | Request::Equal(a, b) => {
                lua.pinned.extend_from_slice(&[a, b])
            }
            Request::Set(a, b, c) => lua.pinned.extend_from_slice(&[a, b, c]),
            Request::ToString(a) => lua.pinned.push(a),
            _ => {}
        }
        let performed = match request {
            Request::Underway { host, step } => {
                running.finish = Finish::Value;
                lua.bind_task_at(host, running);
                return Ok(Action::Go(Box::new(GoStep(step))));
            }
            Request::Done(n) => return Ok(Action::Return(n)),
            Request::Get(object, key) => {
                if lua.fetch(object, key)? {
                    Err(lua.pop())
                } else {
                    Ok((2, 1, Finish::Value))
                }
            }
            Request::Set(object, key, value) => {
                if lua.store(object, key, value)? {
                    Err(Value::Nil)
                } else {
                    Ok((3, 0, Finish::Nothing))
                }
            }
            Request::Less(a, b) => match lua.compare_less(a, b)? {
                Some(result) => Err(Value::Bool(result)),
                None => Ok((2, 1, Finish::Truth)),
            },
            Request::Call { args } => Ok((args, 1, Finish::Value)),
            Request::CallFor { args, results } => Ok((args, results, Finish::Nothing)),
            Request::ToString(value) => match lua.string_without_call(value)? {
                Some(text) => Err(text),
                None => Ok((1, 1, Finish::Text)),
            },
            Request::Equal(a, b) => match lua.compare_equal(a, b)? {
                Some(result) => Err(Value::Bool(result)),
                None => Ok((2, 1, Finish::Truth)),
            },
        };
        // What the request held is on the stack or stored by now: a long loop must not pile it up.
        lua.pinned.truncate(pinned);
        let (args, results, finish) = match performed {
            Ok(call) => call,
            Err(immediate) => {
                answer = immediate;
                continue;
            }
        };
        running.finish = finish;
        match lua.call_direct(&mut running.protos, args, results) {
            Direct::Returned => {
                answer = answered(lua, finish)?;
                continue;
            }
            Direct::Left { host, step } => {
                lua.bind_task_at(host, running);
                return Ok(Action::Go(Box::new(GoStep(step))));
            }
            Direct::Not => {}
        }
        lua.bind_task(running);
        return Ok(Action::CallBound {
            args,
            results: Some(results),
        });
    }
}

/// `luaL_len`: goes on with the length of `object`, after calling `__len` if there is one.
pub(crate) fn with_length(
    lua: &mut Lua,
    object: Value,
    then: impl FnOnce(&mut Lua, i64) -> Outcome + Send + 'static,
) -> Outcome {
    if let Some(length) = lua.length_without_call(object)? {
        return then(lua, length);
    }
    Ok(Action::Call {
        args: 2,
        results: Some(1),
        protect: ProtectedBy::Nothing,
        yieldable: false,
        then: Box::new(move |lua, _: CallStatus| {
            let result = lua.pop();
            let length = lua.length_result(result)?;
            then(lua, length)
        }),
    })
}
