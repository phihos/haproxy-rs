//! The coroutine library (`lcorolib.c`).

use super::{LibFn, register};
use crate::error::{ErrorKind, LuaError};
use crate::value::{ThreadRef, Type, Value};
use crate::vm::thread::ThreadState;
use crate::vm::{Action, CallStatus, Lua};

type Outcome = Result<Action, LuaError>;

fn give(lua: &mut Lua, value: Value) -> Outcome {
    lua.push(value)?;
    Ok(Action::Return(1))
}

fn thread_arg(lua: &mut Lua) -> Result<ThreadRef, LuaError> {
    match lua.arg(1) {
        Value::Thread(t) => Ok(t),
        _ => Err(lua.arg_type_error(1, "thread")),
    }
}

fn new_thread(lua: &mut Lua) -> Result<Value, LuaError> {
    let function = lua.check_type(1, Type::Function)?;
    lua.create_thread(function).map(Value::Thread)
}

fn create(lua: &mut Lua) -> Outcome {
    let thread = new_thread(lua)?;
    give(lua, thread)
}

fn resume(lua: &mut Lua) -> Outcome {
    let thread = thread_arg(lua)?;
    Ok(Action::Resume {
        thread,
        args: lua.top() - 1,
        then: Box::new(|lua, status| match status {
            CallStatus::Ok(n) | CallStatus::Resumed(n) => {
                lua.insert_below(n, Value::Bool(true))?;
                Ok(Action::Return(n + 1))
            }
            CallStatus::Error(_) => {
                lua.insert_below(1, Value::Bool(false))?;
                Ok(Action::Return(2))
            }
        }),
    })
}

/// Raises the error that ended a wrapped coroutine, adding the position of the caller to a message.
fn propagate(lua: &mut Lua, kind: ErrorKind) -> Outcome {
    let value = lua.pop();
    if kind != ErrorKind::Memory
        && let Value::Str(s) = value
    {
        let message = lua.heap.str(s).to_vec();
        return Err(lua.error_from_host(message));
    }
    Err(LuaError { value, kind })
}

/// The function `wrap` returns; its upvalue is the coroutine.
fn wrapped(lua: &mut Lua) -> Outcome {
    let Value::Thread(thread) = lua.upvalue(1) else {
        return Ok(Action::Return(0));
    };
    Ok(Action::Resume {
        thread,
        args: lua.top(),
        then: Box::new(move |lua, status| match status {
            CallStatus::Ok(n) | CallStatus::Resumed(n) => Ok(Action::Return(n)),
            CallStatus::Error(kind) => {
                let died = lua
                    .state_of(thread)
                    .is_some_and(|t| matches!(t.state, ThreadState::Error(..)));
                if !died {
                    return propagate(lua, kind);
                }
                // Close its to-be-closed variables first; they may raise another error.
                lua.pop();
                Ok(Action::Close {
                    thread,
                    then: Box::new(move |lua, status| {
                        let kind = match status {
                            CallStatus::Error(kind) => kind,
                            _ => kind,
                        };
                        propagate(lua, kind)
                    }),
                })
            }
        }),
    })
}

fn wrap(lua: &mut Lua) -> Outcome {
    let thread = new_thread(lua)?;
    lua.push(thread)?;
    let function = lua.create_function(vec![thread], wrapped)?;
    give(lua, function)
}

fn yield_values(lua: &mut Lua) -> Outcome {
    Ok(Action::Yield {
        values: lua.top(),
        then: None,
    })
}

fn status_of(lua: &Lua, thread: ThreadRef) -> &'static str {
    if thread == lua.current_thread() {
        return "running";
    }
    match lua.state_of(thread).map(|t| t.state) {
        Some(ThreadState::Start | ThreadState::Suspended | ThreadState::Preempted) => "suspended",
        Some(ThreadState::Active) => "normal",
        _ => "dead",
    }
}

fn status(lua: &mut Lua) -> Outcome {
    let thread = thread_arg(lua)?;
    let name = lua.new_string(status_of(lua, thread))?;
    give(lua, name)
}

fn isyieldable(lua: &mut Lua) -> Outcome {
    let thread = if lua.arg_type(1).is_none() {
        lua.current_thread()
    } else {
        thread_arg(lua)?
    };
    let yieldable = if thread == lua.current_thread() {
        lua.thread.yieldable()
    } else {
        lua.state_of(thread).is_some_and(|t| t.yieldable())
    };
    give(lua, Value::Bool(yieldable))
}

fn running(lua: &mut Lua) -> Outcome {
    let thread = lua.current_thread();
    let main = lua.thread.main;
    lua.push(Value::Thread(thread))?;
    lua.push(Value::Bool(main))?;
    Ok(Action::Return(2))
}

fn close(lua: &mut Lua) -> Outcome {
    let thread = thread_arg(lua)?;
    let status = status_of(lua, thread);
    if !matches!(status, "suspended" | "dead") {
        return Err(lua.error_from_host(format!("cannot close a {status} coroutine")));
    }
    Ok(Action::Close {
        thread,
        then: Box::new(|lua, status| {
            if let CallStatus::Error(_) = status {
                lua.insert_below(1, Value::Bool(false))?;
                return Ok(Action::Return(2));
            }
            lua.push(Value::Bool(true))?;
            Ok(Action::Return(1))
        }),
    })
}

pub(crate) fn open_coroutine(lua: &mut Lua) {
    let functions: [(&str, LibFn); 8] = [
        ("create", create),
        ("resume", resume),
        ("running", running),
        ("status", status),
        ("wrap", wrap),
        ("yield", yield_values),
        ("isyieldable", isyieldable),
        ("close", close),
    ];
    // A state without a memory limit cannot fail to open a library.
    let _ = register(lua, "coroutine", &functions);
}
