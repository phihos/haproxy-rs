//! Running a registered function for a stream (`hlua_action`, `hlua_ctx_resume`).

use std::sync::Arc;

use super::trace::traceback;
use super::txn;
use super::{Host, Platform, RuleKind, State, lock};
use crate::error::{ErrorKind, LuaError};
use crate::value::{ThreadRef, Value};
use crate::vm::{Hook, Ref, Resume};

/// What an action may return (`enum act_return`).
pub mod act {
    pub const CONTINUE: i64 = 0;
    pub const STOP: i64 = 1;
    pub const YIELD: i64 = 2;
    pub const ERROR: i64 = 3;
    pub const DONE: i64 = 4;
    pub const DENY: i64 = 5;
    pub const ABORT: i64 = 6;
    pub const INVALID: i64 = 7;
}

/// When a suspended function wants to go on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wake {
    /// At once, after others had their turn.
    Now,
    /// After this many milliseconds.
    After(u64),
    /// When something happens to the stream.
    Event,
}

/// What [`State::resume`] came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Returned this `act.*` value; `wake` is what `act.wake_time` asked for.
    Done {
        action: i64,
        wake: Option<u64>,
    },
    /// Suspended.
    Again(Wake),
    /// The text of the error.
    Error(Vec<u8>),
    Timeout,
    BurstTimeout,
    OutOfMemory,
    /// It yielded where that is not allowed.
    NotAllowed,
}

/// What a stream keeps in one state from one call to the next.
#[derive(Debug, Default)]
pub struct StreamContext {
    /// `txn:set_priv`
    private: Option<Ref>,
    /// The last value a function returned: C leaves it on the stack of the stream's coroutine, where a later
    /// function which returns nothing finds it.
    returned: Option<i64>,
}

impl StreamContext {
    /// Whether dropping it would keep a value alive in the state.
    pub fn holds_value(&self) -> bool {
        self.private.is_some()
    }
}

/// A call of a function which has not ended.
#[derive(Debug)]
pub struct Coroutine {
    thread: ThreadRef,
    anchor: Ref,
    /// The arguments of the rule, until the first resume.
    pending: Option<Call>,
    /// CPU milliseconds used by the calls that are over.
    spent: u64,
}

/// What the first resume passes to the function: the TXN object and the words of the rule.
#[derive(Debug)]
pub struct Call {
    pub args: Vec<Vec<u8>>,
    /// Whether the stream speaks HTTP.
    pub http: bool,
}

/// The state of the function that is running.
#[derive(Debug, Default)]
pub(crate) struct Running {
    pub private: Option<Ref>,
    /// `done()` was called: the error that follows is the way out.
    pub exit: bool,
    /// `core.yield()`
    pub immediate: bool,
    /// The milliseconds `core.sleep`, `core.wait` and `act.wake_time` asked for.
    pub wake: Option<u64>,
}

/// The timers of one call of [`State::resume`].
#[derive(Clone, Copy)]
struct Timers {
    started: u64,
    spent: u64,
    burst_ms: u64,
    session_ms: u64,
}

impl Timers {
    /// `hlua_timer_check`
    fn expired(&self, now: u64) -> Option<Outcome> {
        let burst = now.saturating_sub(self.started);
        if self.burst_ms != 0 && burst > self.burst_ms {
            Some(Outcome::BurstTimeout)
        } else if self.session_ms != 0 && self.spent + burst > self.session_ms {
            Some(Outcome::Timeout)
        } else {
            None
        }
    }
}

fn hook(platform: Arc<dyn Platform>, timers: Timers) -> impl FnMut(bool) -> Hook + Send {
    move |yieldable| {
        if yieldable {
            return Hook::Yield;
        }
        match timers.expired(platform.cpu_ms()) {
            Some(Outcome::BurstTimeout) => Hook::Abort(b"burst timeout".to_vec()),
            Some(_) => Hook::Abort(b"execution timeout".to_vec()),
            None => Hook::Continue,
        }
    }
}

/// `lua_tointeger`
fn integer(state: &State, value: Value) -> i64 {
    match state.lua.to_number(value) {
        Some(Value::Int(i)) => i,
        Some(Value::Float(f)) => crate::number::float_to_int(f).unwrap_or(0),
        _ => 0,
    }
}

impl State {
    /// A coroutine which will run the action `name` of `kind`; `None` if this state has no such action.
    pub fn start(
        &mut self,
        kind: RuleKind,
        name: &[u8],
        call: Call,
    ) -> Option<Result<Coroutine, Outcome>> {
        let function = {
            let data = lock(&self.data);
            let action = data
                .actions
                .iter()
                .find(|a| a.kind == kind && a.name == name)?;
            self.lua.deref_ref(&action.function)
        };
        Some(self.with_memory(|state| {
            let thread = state
                .lua
                .create_thread(function)
                .map_err(|_| Outcome::OutOfMemory)?;
            let anchor = state
                .lua
                .create_ref(Value::Thread(thread))
                .map_err(|_| Outcome::OutOfMemory)?;
            Ok(Coroutine {
                thread,
                anchor,
                pending: Some(call),
                spent: 0,
            })
        }))
    }

    /// The values the first resume takes.
    fn arguments(&mut self, call: &Call) -> Result<Vec<Value>, LuaError> {
        let classes = lock(&self.data)
            .classes
            .as_ref()
            .map(|c| c.values(&self.lua));
        let Some(classes) = classes else {
            return Ok(Vec::new());
        };
        let mut args = vec![txn::new(&mut self.lua, &classes, call.http)?];
        for word in &call.args {
            args.push(self.lua.new_string(super::c_bytes(word))?);
        }
        Ok(args)
    }

    /// Runs the coroutine until it ends, suspends itself or has had its turn. `may_yield` is false where the
    /// rules cannot wait.
    pub fn resume(
        &mut self,
        coroutine: &mut Coroutine,
        context: &mut StreamContext,
        host: &mut dyn Host,
        may_yield: bool,
    ) -> Outcome {
        self.with_memory(|state| state.resume_limited(coroutine, context, host, may_yield))
    }

    fn resume_limited(
        &mut self,
        coroutine: &mut Coroutine,
        context: &mut StreamContext,
        host: &mut dyn Host,
        may_yield: bool,
    ) -> Outcome {
        let mut args = match coroutine.pending.take() {
            Some(call) => match self.arguments(&call) {
                Ok(args) => args,
                Err(_) => return Outcome::OutOfMemory,
            },
            None => Vec::new(),
        };
        let count = match self.settings.forced_yield {
            0 if self.id == 0 => (10_000 / u64::from(self.threads.max(1))).max(500),
            0 => 10_000,
            count => u64::from(count),
        };
        let timers = Timers {
            started: self.platform.cpu_ms(),
            spent: coroutine.spent,
            burst_ms: self.settings.burst_ms.into(),
            session_ms: self.settings.session_ms.into(),
        };
        lock(&self.data).running = Some(Running {
            private: context.private.take(),
            ..Running::default()
        });
        let outcome = loop {
            self.lua
                .set_hook(count, hook(self.platform.clone(), timers));
            if let Some(running) = &mut lock(&self.data).running {
                running.immediate = false;
                running.wake = None;
            }
            let resumed = self.lua.resume_hosted(coroutine.thread, &args, host);
            args.clear();
            let (exit, immediate, wake) = match &lock(&self.data).running {
                Some(running) => (running.exit, running.immediate, running.wake),
                None => (false, false, None),
            };
            match resumed {
                Resume::Done(values) => {
                    let action = match values.last() {
                        Some(&value) => {
                            let action = integer(self, value);
                            context.returned = Some(action);
                            action
                        }
                        None => context.returned.unwrap_or(act::CONTINUE),
                    };
                    break Outcome::Done { action, wake };
                }
                Resume::Preempted | Resume::Yielded(_) => {
                    let forced = matches!(resumed, Resume::Preempted);
                    if let Some(expired) = timers.expired(self.platform.cpu_ms()) {
                        break expired;
                    }
                    if !may_yield {
                        if forced || immediate {
                            continue;
                        }
                        break Outcome::NotAllowed;
                    }
                    break Outcome::Again(match wake {
                        _ if forced || immediate => Wake::Now,
                        Some(ms) => Wake::After(ms),
                        None => Wake::Event,
                    });
                }
                Resume::Error(error) => {
                    if exit {
                        let action = integer(self, error.value);
                        context.returned = Some(action);
                        break Outcome::Done { action, wake };
                    }
                    break self.failure(coroutine.thread, error);
                }
            }
        };
        self.lua.clear_hook();
        coroutine.spent += self.platform.cpu_ms().saturating_sub(timers.started);
        context.private = lock(&self.data).running.take().and_then(|r| r.private);
        if !matches!(outcome, Outcome::Done { .. } | Outcome::Again(_)) {
            context.returned = None;
        }
        outcome
    }

    fn failure(&mut self, thread: ThreadRef, error: LuaError) -> Outcome {
        if error.kind == ErrorKind::Memory {
            return Outcome::OutOfMemory;
        }
        let text = self.text_of(error.value);
        let mut message = format!("[state-id {}] ", self.id).into_bytes();
        if error.kind == ErrorKind::Handler {
            message.extend_from_slice(b"message handler error");
            if let Some(text) = text {
                message.extend_from_slice(b": ");
                message.extend(text);
            }
            return Outcome::Error(message);
        }
        let trace = traceback(&self.lua, thread);
        match text {
            Some(text) => {
                message.extend_from_slice(b"runtime error: ");
                message.extend(text);
                message.extend_from_slice(b" from ");
            }
            None => message.extend_from_slice(b"unknown runtime error from "),
        }
        message.extend(trace);
        Outcome::Error(message)
    }

    /// Forgets a call, ended or not.
    pub fn finish(&mut self, coroutine: Coroutine) {
        self.with_memory(|state| state.lua.release(coroutine.anchor));
    }

    /// Forgets what a stream kept.
    pub fn release(&mut self, context: StreamContext) {
        if let Some(private) = context.private {
            self.with_memory(|state| state.lua.release(private));
        }
    }
}
