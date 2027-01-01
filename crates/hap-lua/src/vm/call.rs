//! Calls, returns, errors and coroutine switches. Nothing here recurses with the depth of the Lua program.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};

use super::exec::Protos;
use super::hooks;
use super::thread::{
    AfterHook, FRAME_BYTES, Frame, FrameKind, HEADROOM, HostFrame, LuaFrame, MAX_C_DEPTH,
    MAX_STACK, Meta, Protect, SLOT_BYTES, Then, Thread, ThreadState,
};
use super::{Event, Lua, Resume};
use crate::api::Host;
use crate::error::{ErrorKind, LuaError};
use crate::heap::{Function, Upvalue};
use crate::value::{FuncRef, ThreadRef, Value, copy_slot};

/// `__call` handlers that are not functions themselves, one behind the other.
const MAX_CALL_CHAIN: usize = 10_000;

/// Why a continuation runs.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum CallStatus {
    /// The call or resume finished; its `n` results are on top of the stack.
    Ok(usize),
    /// The protected call or resume failed; the error value is on top of the stack.
    Error(ErrorKind),
    /// The coroutine was resumed after yielding, with `n` values on top of the stack.
    Resumed(usize),
}

/// What a host function does after a call, resume or yield. It must keep Lua values on the stack, not in the closure:
/// the collector does not look there.
pub type Continuation =
    Box<dyn FnOnce(&mut Lua, CallStatus) -> Result<Action, LuaError> + Send + 'static>;

/// A continuation which keeps its box from one call to the next: a library
/// function which calls Lua in a loop allocates once, not for each call.
pub(crate) trait Resumable: Send {
    /// The call it waited for has returned.
    fn resume(self: Box<Self>, lua: &mut Lua) -> Result<Action, LuaError>;
}

/// What a host frame does when what it waits for is done.
pub(crate) enum Cont {
    Once(Continuation),
    /// Only for [`Action::CallBound`]: an unprotected call without a yield.
    Task(Box<dyn Resumable>),
}

impl Cont {
    #[inline]
    fn run(self, lua: &mut Lua, status: CallStatus) -> Result<Action, LuaError> {
        match self {
            Cont::Once(k) => k(lua, status),
            Cont::Task(task) => task.resume(lua),
        }
    }
}

/// How a call made by a host function treats errors.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum ProtectedBy {
    /// Errors pass through.
    Nothing,
    /// `pcall`: the continuation gets the error.
    Catch,
    /// `xpcall`: the handler, at this index of the host function's stack, transforms the error first.
    Handler(usize),
}

/// The result of a host function.
pub enum Action {
    /// The top `n` values of the stack are the results.
    Return(usize),
    /// Call the function below the `args` values on top of the stack, then continue.
    Call {
        args: usize,
        results: Option<usize>,
        protect: ProtectedBy,
        yieldable: bool,
        then: Continuation,
    },
    /// [`Action::Call`], unprotected and without a yield, for a function whose
    /// continuation [`Lua::bind_task`] has already given its frame.
    #[doc(hidden)]
    CallBound { args: usize, results: Option<usize> },
    /// What the run loop does next, for a function which has begun a call
    /// itself ([`Lua::call_direct`]).
    #[doc(hidden)]
    Go(Box<GoStep>),
    /// Suspend the coroutine, passing the top `values` values to the resumer. Without a continuation the arguments of
    /// the next resume are the results of the function.
    Yield {
        values: usize,
        then: Option<Continuation>,
    },
    /// Resume `thread` with the `args` values on top of the stack.
    Resume {
        thread: ThreadRef,
        args: usize,
        then: Continuation,
    },
    /// Ask the host of the running [`Lua::resume_hosted`] or [`Lua::call_hosted`] for something, then do what the
    /// function says. It works wherever a function may run: nothing is suspended.
    Host(HostCall),
    /// [`Action::Host`] for a function which carries nothing over: its second half reads the arguments from the
    /// stack again, so that nothing is copied or allocated.
    Hosted(HostStep),
    /// The same for a keyword of `f` or `c`, which the second half is told of.
    #[doc(hidden)]
    Keyword(crate::api::KeywordCall),
    /// Close the pending to-be-closed variables of a suspended or dead coroutine (`coroutine.close`).
    Close {
        thread: ThreadRef,
        then: Continuation,
    },
}

/// The second half of a host function which needs the host's data.
pub type HostCall =
    Box<dyn FnOnce(&mut Lua, &mut dyn Host) -> Result<Action, LuaError> + Send + 'static>;

/// [`Action::Hosted`].
pub type HostStep = fn(&mut Lua, &mut dyn Host) -> Result<Action, LuaError>;

/// [`Action::Go`]'s step.
pub struct GoStep(pub(crate) Stepped);

/// What the run loop does next.
pub(crate) enum Step {
    /// The top frame is a Lua function: execute it.
    Run,
    /// The top frame is a host function that returned this.
    Act(Action),
    Exit(Resume),
    /// A function which [`Lua::call_direct`] runs has returned.
    Back,
}

pub(crate) type Stepped = Result<Step, LuaError>;

impl Lua {
    /// The status of a coroutine that is not running.
    pub(crate) fn state_of(&self, thread: ThreadRef) -> Option<&Thread> {
        self.heap.threads.get(thread.index())
    }

    /// Makes `thread` the running one, putting the current one back into the heap.
    pub(crate) fn switch_to(&mut self, thread: ThreadRef) {
        let Some(slot) = self.heap.threads.get_mut(thread.index()) else {
            return;
        };
        let mut next = std::mem::take(slot);
        if let Some(count) = self.host_count() {
            self.thread.host_left = Some(self.untrapped.take().unwrap_or(self.countdown));
            self.countdown = next.host_left.take().unwrap_or(count);
        }
        let previous = std::mem::replace(&mut self.thread, next);
        if let Some(slot) = self.heap.threads.get_mut(self.thread_ref.index()) {
            *slot = previous;
        }
        self.thread_ref = thread;
    }

    pub(super) fn run_thread(
        &mut self,
        thread: ThreadRef,
        args: &[Value],
        host: &mut dyn Host,
    ) -> Resume {
        let home = self.thread_ref;
        if thread == home {
            return self.refuse("cannot resume non-suspended coroutine");
        }
        let state = self.state_of(thread).map(|t| t.state);
        match state {
            Some(ThreadState::Start | ThreadState::Suspended | ThreadState::Preempted) => {}
            _ => return self.refuse("cannot resume dead coroutine"),
        }
        // The host sets its hook before each resume, which starts the thread's count anew.
        if let Some(t) = self.heap.threads.get_mut(thread.index()) {
            t.host_left = None;
        }
        self.switch_to(thread);
        self.root = thread;
        self.thread.c_depth = 1 + self.thread.c_calls;
        // What a panic would leave as the run found it.
        let (directs, finalizing) = (self.directs, self.finalizing);
        let pinned = self.pinned.len();
        // Nothing of the run is looked at after a panic but what is put right below.
        let run = catch_unwind(AssertUnwindSafe(|| {
            let step = self.enter_thread(args);
            self.run(step, host)
        }));
        let panicked = run.is_err();
        let outcome = run.unwrap_or_else(|panic| {
            (self.directs, self.finalizing) = (directs, finalizing);
            self.pinned.truncate(pinned);
            self.abandon(thread, panic.as_ref())
        });
        self.switch_to(home);
        self.root = home;
        if thread != self.main && home == self.main && !panicked {
            self.collect_between_runs(&outcome);
        }
        outcome
    }

    /// Ends the coroutines a panic has gone through, so that the state serves on: the running one and the one
    /// which was resumed. Neither is resumed again, and their frames are dropped.
    fn abandon(&mut self, thread: ThreadRef, panic: &(dyn Any + Send)) -> Resume {
        let text = panic
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("unknown panic");
        let message = format!("internal error: {text}");
        let value = self.new_string(&message).unwrap_or(self.memory_message);
        for _ in 0..2 {
            // Closures made before keep what they saw.
            self.close_upvalues(0);
            self.thread.frames.clear();
            self.thread.to_close.clear();
            self.thread.c_depth = 0;
            self.thread.c_calls = 0;
            self.thread.finalizers = 0;
            self.thread.state = ThreadState::Dead;
            if self.thread_ref == thread {
                break;
            }
            self.switch_to(thread);
        }
        Resume::Error(LuaError {
            value,
            kind: ErrorKind::Panic,
        })
    }

    /// What the host's calls have allocated is collected here too: a function which only hands out
    /// what it is given runs no instruction which allocates.
    fn collect_between_runs(&mut self, outcome: &Resume) {
        if self.heap.total <= self.heap.threshold || self.gc_stopped || self.in_finalizer() {
            return;
        }
        let kept = self.pinned.len();
        match outcome {
            Resume::Done(values) | Resume::Yielded(values) => self.pinned.extend_from_slice(values),
            Resume::Error(error) => self.pinned.push(error.value),
            Resume::Preempted => {}
        }
        self.collect_some();
        self.finalize_host_objects();
        self.pinned.truncate(kept);
    }

    fn refuse(&mut self, message: &str) -> Resume {
        match self.new_string(message) {
            Ok(value) => Resume::Error(LuaError::runtime(value)),
            Err(e) => Resume::Error(e),
        }
    }

    /// C reads what an uncaught error left on a coroutine with functions of its own under `lua_pcall`, which
    /// the coroutine's call hook is told of: `count` calls of a function which does nothing are made above the
    /// frames of `thread`, if its hook wants calls or returns.
    pub(crate) fn report_calls(&mut self, thread: ThreadRef, count: usize, host: &mut dyn Host) {
        let home = self.thread_ref;
        if thread == home {
            return;
        }
        self.switch_to(thread);
        self.root = thread;
        let wanted = self.thread.script.is_some()
            && (self.hook_wants(hooks::CALL) || self.hook_wants(hooks::RETURN));
        if wanted && let Ok(nothing) = self.create_library_function(|_| Ok(Action::Return(0))) {
            let (state, frames, top) =
                (self.thread.state, self.thread.frames.len(), self.thread.top);
            // Over the error itself, which the state no longer roots while the hook runs.
            let error = match state {
                ThreadState::Error(value, _) => value,
                _ => Value::Nil,
            };
            for _ in 0..count {
                self.thread.state = ThreadState::Active;
                let kept = self.thread.live_top();
                self.thread.top = kept;
                if self.push_all(&[error, nothing]).is_err() {
                    break;
                }
                let at = kept + 1;
                let step = self.call_frame(at, at, Then::Report, true, true, false);
                let outcome = self.run(step, host);
                while self.thread.frames.len() > frames {
                    self.thread.pop_frame();
                }
                self.thread.top = top;
                if !matches!(outcome, Resume::Done(_)) {
                    break;
                }
            }
            self.thread.state = state;
        }
        self.switch_to(home);
        self.root = home;
    }

    /// Starts or continues the running thread with these arguments.
    fn enter_thread(&mut self, args: &[Value]) -> Stepped {
        let n = args.len();
        let state = self.thread.state;
        self.thread.state = ThreadState::Active;
        match state {
            ThreadState::Start => {
                self.push_all(args)?;
                self.call_at(
                    self.thread.top - n - 1,
                    Then::Results { wanted: None },
                    false,
                )
            }
            ThreadState::Preempted => Ok(Step::Run),
            _ => {
                // The host function that yielded is on top.
                self.push_all(args)?;
                let continuation = match self.thread.frames.last_mut().map(|f| &mut f.kind) {
                    Some(FrameKind::Host(f)) => f.continuation.take(),
                    _ => None,
                };
                match continuation {
                    Some(k) => {
                        self.headroom();
                        k.run(self, CallStatus::Resumed(n)).map(Step::Act)
                    }
                    None => Ok(Step::Act(Action::Return(n))),
                }
            }
        }
    }

    fn run(&mut self, mut step: Stepped, host: &mut dyn Host) -> Resume {
        let mut protos = Protos::default();
        loop {
            self.heap.check_limit();
            step = match step {
                // No function which `call_direct` runs is left to the loop.
                Ok(Step::Run | Step::Back) => self.execute(&mut protos, Some(&mut *host)),
                Ok(Step::Act(Action::Host(call))) => call(self, host).map(Step::Act),
                Ok(Step::Act(Action::Hosted(call))) => call(self, host).map(Step::Act),
                Ok(Step::Act(Action::Keyword(call))) => call.run(self, host).map(Step::Act),
                Ok(Step::Act(action)) => self.act(action),
                Ok(Step::Exit(outcome)) => return outcome,
                Err(error) => self.throw(error),
            };
        }
    }

    /// Makes slots below `size` exist. `keep` is what the caller holds that is not on the stack.
    #[inline]
    fn ensure_stack_keeping(&mut self, size: usize, keep: &[Value]) -> Result<(), LuaError> {
        if size <= self.thread.stack.len() {
            return Ok(());
        }
        self.grow_stack(size, keep)
    }

    fn grow_stack(&mut self, size: usize, keep: &[Value]) -> Result<(), LuaError> {
        let len = self.thread.stack.len();
        if size > MAX_STACK {
            if self.thread.overflowed {
                return Err(self.handler_error()?);
            }
            self.thread.overflowed = true;
            return Err(self.error("stack overflow"));
        }
        let new_len = size.max(len * 2).clamp(32, MAX_STACK);
        self.make_room((new_len - len) * SLOT_BYTES, keep)?;
        // The collection may have shrunk the stack.
        let grown = new_len.saturating_sub(self.thread.stack.len());
        self.heap
            .charge(grown * SLOT_BYTES)
            .map_err(|_| self.memory_error())?;
        self.thread.stack.resize(new_len, Value::Nil);
        Ok(())
    }

    fn ensure_stack(&mut self, size: usize) -> Result<(), LuaError> {
        self.ensure_stack_keeping(size, &[])
    }

    /// Room for what a continuation pushes, if there is memory for it.
    #[inline]
    pub(super) fn headroom(&mut self) {
        // Pushing reports the failure.
        let _ = self.ensure_stack(self.thread.top + HEADROOM);
    }

    /// Accounts for one more frame.
    fn reserve_frame(&mut self, keep: &[Value]) -> Result<(), LuaError> {
        if self.thread.frames.len() < self.thread.frame_room {
            return Ok(());
        }
        let room = (self.thread.frame_room * 2).max(8);
        self.make_room((room - self.thread.frame_room) * FRAME_BYTES, keep)?;
        // The collection may have shrunk the room.
        let grown = room.saturating_sub(self.thread.frame_room);
        self.heap
            .charge(grown * FRAME_BYTES)
            .map_err(|_| self.memory_error())?;
        self.thread.frame_room = room;
        Ok(())
    }

    pub(crate) fn push_all(&mut self, values: &[Value]) -> Result<(), LuaError> {
        self.ensure_stack_keeping(self.thread.top + values.len(), values)?;
        let top = self.thread.top;
        self.thread.stack[top..top + values.len()].copy_from_slice(values);
        self.thread.top += values.len();
        Ok(())
    }

    /// Pushes a value on the stack of the running function. The first 20 pushes of a host function cannot fail.
    #[inline]
    pub fn push(&mut self, value: Value) -> Result<(), LuaError> {
        let top = self.thread.top;
        match self.thread.stack.get_mut(top) {
            Some(slot) => {
                *slot = value;
                self.thread.top = top + 1;
                Ok(())
            }
            None => self.push_all(&[value]),
        }
    }

    /// `LUA_ERRERR`
    fn handler_error(&mut self) -> Result<LuaError, LuaError> {
        Ok(LuaError {
            value: self.new_string("error in error handling")?,
            kind: ErrorKind::Handler,
        })
    }

    /// The C stack check made when C calls into Lua.
    fn check_c_depth(&mut self) -> Result<(), LuaError> {
        if self.thread.c_depth + 1 == MAX_C_DEPTH {
            return Err(self.error("C stack overflow"));
        }
        if self.thread.c_depth + 1 >= MAX_C_DEPTH / 10 * 11 {
            return Err(self.handler_error()?);
        }
        Ok(())
    }

    /// Calls the function in slot `func`; its arguments reach up to the top. Results go to `func` unless `then` says
    /// otherwise.
    pub(crate) fn call_at(&mut self, func: usize, then: Then, c_call: bool) -> Stepped {
        self.call_frame(func, func, then, c_call, false, false)
    }

    pub(crate) fn call_frame(
        &mut self,
        func: usize,
        ret: usize,
        then: Then,
        c_call: bool,
        no_yield: bool,
        tail: bool,
    ) -> Stepped {
        let mut callee = self.thread.stack[func];
        let mut chain = 0;
        let function = loop {
            if let Value::Function(f) = callee {
                break f;
            }
            // `__call` gets the object as its first argument.
            let handler = self.metamethod(callee, Event::Call);
            if handler.is_nil() {
                return Err(self.call_error(callee));
            }
            chain += 1;
            if chain > MAX_CALL_CHAIN {
                return Err(self.error("stack overflow"));
            }
            self.ensure_stack_keeping(self.thread.top + 1, &[handler])?;
            let top = self.thread.top;
            self.thread.stack.copy_within(func..top, func + 1);
            self.thread.stack[func] = handler;
            self.thread.top += 1;
            callee = handler;
        };
        if c_call {
            self.check_c_depth()?;
        }
        match self.function(function) {
            Some(Function::Lua { proto, .. }) => {
                let (vararg, params, size) = (
                    proto.vararg,
                    proto.params as usize,
                    proto.max_stack as usize,
                );
                let nargs = self.thread.top - func - 1;
                let mut base = func + 1;
                let mut varargs = 0;
                self.reserve_frame(&[])?;
                self.ensure_stack(self.thread.top + size + params + 2)?;
                if vararg && nargs > params {
                    // The function and its parameters move above the extra arguments.
                    varargs = nargs - params;
                    let moved = self.thread.top;
                    self.thread
                        .stack
                        .copy_within(func..func + 1 + params, moved);
                    self.thread.stack[func + 1..func + 1 + params].fill(Value::Nil);
                    // Order: extras, function, parameters.
                    self.thread.stack[func..moved + 1 + params].rotate_left(1 + params);
                    base = func + varargs + 1;
                    self.thread.stack[base - 1] = Value::Function(function);
                }
                let filled = base + nargs.min(params);
                let top = base + size;
                self.thread.stack[filled..top].fill(Value::Nil);
                self.thread.top = top;
                self.thread.push_frame(Frame {
                    kind: FrameKind::Lua(LuaFrame {
                        closure: function,
                        pc: 0,
                        base,
                        top,
                        varargs,
                        hook_pc: 0,
                        hook_yielded: false,
                        second_counted: false,
                    }),
                    ret,
                    then,
                    tail,
                    c_call,
                    no_yield,
                });
                Ok(Step::Run)
            }
            Some(Function::Host { f, .. }) => {
                let f = f.clone();
                self.reserve_frame(&[])?;
                self.ensure_stack(self.thread.top + HEADROOM)?;
                self.thread.push_frame(Frame {
                    kind: FrameKind::Host(HostFrame {
                        function,
                        base: func + 1,
                        continuation: None,
                        protect: None,
                    }),
                    ret,
                    then,
                    tail,
                    c_call,
                    no_yield,
                });
                if self.thread.script.is_some() && self.hook_wants(hooks::CALL) {
                    return self.call_hook("call", None, AfterHook::Call);
                }
                f.call(self).map(Step::Act)
            }
            None => Err(self.error("attempt to call a collected function")),
        }
    }

    /// Makes sure slots below `size` exist.
    pub(crate) fn reserve_stack(&mut self, size: usize) -> Result<(), LuaError> {
        self.ensure_stack(size)
    }

    /// `return f(...)`: a Lua function takes over the frame of its caller.
    pub(crate) fn tail_call(&mut self, func: usize) -> Stepped {
        let is_lua = matches!(
            self.thread.stack[func],
            Value::Function(f) if matches!(self.function(f), Some(Function::Lua { .. }))
        );
        if !is_lua {
            // The `Return` that follows passes the results on.
            return self.call_at(func, Then::Results { wanted: None }, false);
        }
        let base = match self.thread.frames.last().map(|f| &f.kind) {
            Some(FrameKind::Lua(f)) => f.base,
            _ => 0,
        };
        self.close_upvalues(base);
        let Some(frame) = self.thread.pop_frame() else {
            return Ok(Step::Run);
        };
        let n = self.thread.top - func;
        self.thread.stack.copy_within(func..func + n, frame.ret);
        self.thread.top = frame.ret + n;
        let step = self.call_frame(
            frame.ret,
            frame.ret,
            frame.then,
            frame.c_call,
            frame.no_yield,
            true,
        );
        // C keeps the frame, and with it what the host's hook has marked.
        if matches!(
            frame.kind,
            FrameKind::Lua(LuaFrame {
                hook_yielded: true,
                ..
            })
        ) && let Some(FrameKind::Lua(f)) = self.thread.frames.last_mut().map(|f| &mut f.kind)
        {
            f.hook_yielded = true;
        }
        step
    }

    /// [`Lua::bind_task`] for the frame `host`, above which a call runs.
    pub(crate) fn bind_task_at(&mut self, host: usize, task: Box<dyn Resumable>) {
        let frame = self.thread.frames.get_mut(host);
        if let Some(FrameKind::Host(frame)) = frame.map(|f| &mut f.kind) {
            frame.continuation = Some(Cont::Task(task));
            frame.protect = None;
        }
    }

    /// Gives the running host function the task which goes on after its next
    /// [`Action::CallBound`].
    pub(crate) fn bind_task(&mut self, task: Box<dyn Resumable>) {
        if let Some(frame) = self.top_host_frame() {
            frame.continuation = Some(Cont::Task(task));
            frame.protect = None;
        }
    }

    fn top_host_frame(&mut self) -> Option<&mut HostFrame> {
        match self.thread.frames.last_mut().map(|f| &mut f.kind) {
            Some(FrameKind::Host(f)) => Some(f),
            _ => None,
        }
    }

    fn act(&mut self, action: Action) -> Stepped {
        match action {
            // `run` hands these to the host before they get here.
            Action::Host(_) | Action::Hosted(_) | Action::Keyword(_) => Err(self.error("no host")),
            Action::Return(n) => self.finish(n),
            Action::Call {
                args,
                results,
                protect,
                yieldable,
                then,
            } => {
                let func = self.thread.top.saturating_sub(args + 1);
                if let Some(frame) = self.top_host_frame() {
                    frame.continuation = Some(Cont::Once(then));
                    let base = frame.base;
                    frame.protect = match protect {
                        ProtectedBy::Nothing => None,
                        ProtectedBy::Catch => Some(Protect {
                            handler: None,
                            level: func,
                            unwinding: None,
                        }),
                        ProtectedBy::Handler(i) => Some(Protect {
                            handler: Some(base + i),
                            level: func,
                            unwinding: None,
                        }),
                    };
                }
                self.call_frame(
                    func,
                    func,
                    Then::Results { wanted: results },
                    true,
                    !yieldable,
                    false,
                )
            }
            Action::CallBound { args, results } => {
                let func = self.thread.top.saturating_sub(args + 1);
                let then = Then::Results { wanted: results };
                self.call_frame(func, func, then, true, true, false)
            }
            Action::Go(step) => step.0,
            Action::Yield { values, then } => self.do_yield(values, then),
            Action::Resume { thread, args, then } => self.do_resume(thread, args, then),
            Action::Close { thread, then } => self.do_close(thread, then),
        }
    }

    fn do_yield(&mut self, values: usize, then: Option<super::Continuation>) -> Stepped {
        if !self.thread.yieldable() {
            let message = if self.thread.main && self.thread.resumer.is_none() {
                "attempt to yield from outside a coroutine"
            } else {
                "attempt to yield across a C-call boundary"
            };
            return Err(self.error(message));
        }
        if let Some(frame) = self.top_host_frame() {
            frame.continuation = then.map(Cont::Once);
        }
        let from = self.thread.top.saturating_sub(values);
        let yielded = self.thread.stack[from..self.thread.top].to_vec();
        self.thread.top = from;
        self.thread.state = ThreadState::Suspended;
        self.thread.interrupt_closes();
        if self.thread_ref == self.root {
            return Ok(Step::Exit(Resume::Yielded(yielded)));
        }
        self.back_to_resumer(&yielded, None)
    }

    /// Switches to the coroutine that resumed the running one and continues its resume.
    fn back_to_resumer(&mut self, values: &[Value], error: Option<ErrorKind>) -> Stepped {
        let Some(resumer) = self.thread.resumer.take() else {
            return Ok(Step::Exit(Resume::Done(values.to_vec())));
        };
        self.switch_to(resumer);
        self.thread.state = ThreadState::Active;
        self.push_all(values)?;
        let status = error.map_or(CallStatus::Ok(values.len()), CallStatus::Error);
        let continuation = self.top_host_frame().and_then(|f| f.continuation.take());
        match continuation {
            Some(k) => {
                self.headroom();
                k.run(self, status).map(Step::Act)
            }
            None => Ok(Step::Act(Action::Return(values.len()))),
        }
    }

    fn do_resume(&mut self, thread: ThreadRef, args: usize, then: super::Continuation) -> Stepped {
        let from = self.thread.top.saturating_sub(args);
        let refusal = if thread == self.thread_ref {
            Some("cannot resume non-suspended coroutine")
        } else {
            match self.state_of(thread).map(|t| t.state) {
                Some(ThreadState::Start | ThreadState::Suspended | ThreadState::Preempted) => None,
                Some(ThreadState::Active) => Some("cannot resume non-suspended coroutine"),
                _ => Some("cannot resume dead coroutine"),
            }
        };
        let depth = self.thread.c_depth + 1;
        let refusal = refusal.or_else(|| (depth >= MAX_C_DEPTH).then_some("C stack overflow"));
        if let Some(message) = refusal {
            self.thread.top = from;
            let message = self.new_string(message)?;
            self.push(message)?;
            return then(self, CallStatus::Error(ErrorKind::Runtime)).map(Step::Act);
        }
        let values = self.thread.stack[from..self.thread.top].to_vec();
        self.thread.top = from;
        if let Some(frame) = self.top_host_frame() {
            frame.continuation = Some(Cont::Once(then));
        }
        let resumer = self.thread_ref;
        self.pinned.extend_from_slice(&values);
        self.switch_to(thread);
        self.thread.resumer = Some(resumer);
        self.thread.c_depth = depth + self.thread.c_calls;
        self.enter_thread(&values)
    }

    fn do_close(&mut self, thread: ThreadRef, then: super::Continuation) -> Stepped {
        if let Some(frame) = self.top_host_frame() {
            frame.continuation = Some(Cont::Once(then));
        }
        let resumer = self.thread_ref;
        let depth = self.thread.c_depth + 1;
        self.switch_to(thread);
        self.thread.resumer = Some(resumer);
        let error = match self.thread.state {
            ThreadState::Error(value, kind) => Some(LuaError { value, kind }),
            _ => None,
        };
        while self.thread.pop_frame().is_some() {}
        self.thread.c_depth = depth;
        let value = error.map_or(Value::Nil, |e| e.value);
        self.reserve_frame(&[value])?;
        self.thread.state = ThreadState::Active;
        // A frame of no function that collects what `__close` raises.
        self.thread.push_frame(Frame {
            kind: FrameKind::Host(HostFrame {
                function: FuncRef(u32::MAX),
                base: 0,
                continuation: None,
                protect: Some(Protect {
                    handler: None,
                    level: 0,
                    unwinding: None,
                }),
            }),
            ret: 0,
            then: Then::Results { wanted: None },
            tail: false,
            c_call: false,
            no_yield: true,
        });
        self.close_level(0, 0, error)
    }

    /// Closes what is above `level` for the protected frame `catcher`, then hands it the error.
    fn close_level(&mut self, catcher: usize, level: usize, error: Option<LuaError>) -> Stepped {
        // Caught: `__close` methods run with hooks again (`luaD_pcall`).
        self.thread.hook_failed = false;
        while self.thread.frames.len() > catcher + 1 {
            self.thread.pop_frame();
        }
        self.close_upvalues(level);
        let value = error.map_or(Value::Nil, |e| e.value);
        if let Some(&slot) = self.thread.to_close.last()
            && slot >= level
        {
            self.thread.to_close.pop();
            let protect = self.top_host_frame().and_then(|f| f.protect.as_mut());
            if let Some(p) = protect {
                p.unwinding = error.map(Box::new);
            }
            // The call goes above everything still to be closed.
            let top = slot + 1;
            self.thread.top = top;
            let object = self.thread.stack[slot];
            let handler = self.metamethod(object, Event::Close);
            self.push_all(&[handler, object, value])?;
            return self.call_frame(top, top, Then::Unwind { catcher }, true, false, false);
        }
        let closing = self
            .thread
            .frames
            .get(catcher)
            .is_some_and(|f| matches!(&f.kind, FrameKind::Host(h) if h.function.0 == u32::MAX));
        if closing {
            // `coroutine.close` is done: the coroutine is dead.
            self.thread.pop_frame();
            self.thread.top = 0;
            self.thread.state = ThreadState::Dead;
            return match error {
                Some(e) => self.back_to_resumer(&[e.value], Some(e.kind)),
                None => self.back_to_resumer(&[], None),
            };
        }
        // Caught: C shrinks the stack again.
        self.thread.overflowed = false;
        self.thread.top = level;
        self.push(value)?;
        let kind = error.map_or(ErrorKind::Runtime, |e| e.kind);
        let continuation = self.top_host_frame().and_then(|f| {
            f.protect = None;
            f.continuation.take()
        });
        match continuation {
            Some(k) => {
                self.headroom();
                k.run(self, CallStatus::Error(kind)).map(Step::Act)
            }
            None => Ok(Step::Act(Action::Return(1))),
        }
    }

    /// Finds who catches an error and gets there.
    pub(crate) fn throw(&mut self, mut error: LuaError) -> Stepped {
        let catcher = self.thread.frames.iter().rposition(|f| {
            matches!(&f.kind, FrameKind::Host(h) if h.protect.is_some())
                || matches!(f.then, Then::Finalizer { .. })
        });
        let Some(catcher) = catcher else {
            return self.die(error);
        };
        if let then @ Then::Finalizer { .. } = self.thread.frames[catcher].then {
            // An error in a finalizer is only a warning.
            while self.thread.frames.len() > catcher + 1 {
                self.thread.pop_frame();
            }
            if let Some(frame) = self.thread.pop_frame() {
                self.close_upvalues(frame.ret);
            }
            return self.deliver(then, 0, 0);
        }
        let (handler, level) = match &self.thread.frames[catcher].kind {
            FrameKind::Host(HostFrame {
                protect: Some(p), ..
            }) => (p.handler, p.level),
            _ => (None, 0),
        };
        if let Some(handler) = handler
            && error.kind == ErrorKind::Runtime
        {
            // The message handler runs where the error happened.
            let function = self.thread.stack[handler];
            let top = self.thread.live_top();
            self.thread.top = top;
            self.push_all(&[function, error.value])?;
            // Each round of a handler that fails goes one C level deeper, past the usual limit.
            let depth = self.thread.c_depth + 1;
            if function.is_function() && depth < MAX_C_DEPTH / 10 * 11 {
                if depth == MAX_C_DEPTH {
                    self.thread.stack[top + 1] = self.new_string("C stack overflow")?;
                }
                let then = Then::Handler { catcher };
                let step = self.call_frame(top, top, then, false, true, false);
                self.count_c_call();
                return step;
            }
            error = self.handler_error()?;
        }
        self.close_level(catcher, level, Some(error))
    }

    /// Makes the top frame count towards the C stack, after its call was not checked against the limit.
    fn count_c_call(&mut self) {
        if let Some(frame) = self.thread.frames.last_mut()
            && !frame.c_call
        {
            frame.c_call = true;
            self.thread.c_depth += 1;
            self.thread.c_calls += 1;
        }
    }

    /// An error nothing in the coroutine catches.
    fn die(&mut self, error: LuaError) -> Stepped {
        self.thread.state = ThreadState::Error(error.value, error.kind);
        if self.thread_ref == self.root {
            return Ok(Step::Exit(Resume::Error(error)));
        }
        self.back_to_resumer(&[error.value], Some(error.kind))
    }

    pub(crate) fn close_upvalues(&mut self, level: usize) {
        while let Some(&(slot, up)) = self.thread.open.last() {
            if slot < level {
                break;
            }
            self.thread.open.pop();
            if let Some(cell) = self.heap.upvalues.get_mut(up.index()) {
                *cell = Upvalue::Closed(self.thread.stack[slot]);
            }
        }
    }

    /// The top frame returns the `n` values on top of the stack.
    pub(crate) fn finish(&mut self, n: usize) -> Stepped {
        let n = n.min(self.thread.top);
        self.returned();
        if self.thread.script.is_some()
            && let Some(step) = self.return_hook(n)
        {
            return step;
        }
        self.finish_unhooked(n)
    }

    #[cold]
    fn return_hook(&mut self, n: usize) -> Option<Stepped> {
        if !self.hook_wants(hooks::RETURN) || self.top_host_frame().is_none() {
            return None;
        }
        let results = u32::try_from(n).unwrap_or(u32::MAX);
        Some(self.call_hook("return", None, AfterHook::Return(results)))
    }

    #[inline(always)]
    fn finish_unhooked(&mut self, n: usize) -> Stepped {
        let Some((ret, then)) = self.thread.leave_frame() else {
            return Ok(Step::Run);
        };
        let from = self.thread.top.saturating_sub(n);
        match n {
            1 => copy_slot(&mut self.thread.stack, from, ret),
            _ => self.thread.stack.copy_within(from..from + n, ret),
        }
        self.deliver(then, ret, n)
    }

    /// `n` results are at `ret`; `then` says what happens to them.
    fn deliver(&mut self, then: Then, ret: usize, n: usize) -> Stepped {
        match then {
            Then::Results { wanted } => {
                let count = wanted.unwrap_or(n);
                if count > n {
                    self.ensure_stack(ret + count)?;
                    self.thread.stack[ret + n..ret + count].fill(Value::Nil);
                }
                self.thread.top = ret + count;
                match self.thread.frames.last_mut().map(|f| &mut f.kind) {
                    Some(FrameKind::Lua(f)) => {
                        if wanted.is_some() {
                            self.thread.top = f.top;
                        }
                        Ok(Step::Run)
                    }
                    Some(FrameKind::Host(f)) => match f.continuation.take() {
                        Some(k) => {
                            f.protect = None;
                            self.headroom();
                            k.run(self, CallStatus::Ok(count)).map(Step::Act)
                        }
                        None => Ok(Step::Act(Action::Return(count))),
                    },
                    None => self.thread_done(ret, count),
                }
            }
            Then::Direct { wanted } => {
                self.ensure_stack(ret + wanted)?;
                if wanted > n {
                    self.thread.stack[ret + n..ret + wanted].fill(Value::Nil);
                }
                self.thread.top = ret + wanted;
                Ok(Step::Back)
            }
            Then::Meta { meta, top } => {
                let result = if n == 0 {
                    Value::Nil
                } else {
                    self.thread.stack[ret]
                };
                self.thread.top = top;
                self.finish_meta(meta, result)
            }
            Then::Close { top, interrupted } => {
                // The instruction that closes runs again.
                if let Some(FrameKind::Lua(f)) = self.thread.frames.last_mut().map(|f| &mut f.kind)
                {
                    f.pc -= 1;
                }
                self.hook_has_seen_it();
                // Nor does the host's hook count it again, unless there was a yield in between.
                if !interrupted && self.untrapped.is_none() {
                    self.countdown = self.countdown.saturating_add(1);
                }

                self.thread.top = top;
                Ok(Step::Run)
            }
            Then::Finalizer { top } => {
                self.thread.top = top;
                match self.thread.frames.last_mut().map(|f| &mut f.kind) {
                    Some(FrameKind::Host(f)) => match f.continuation.take() {
                        Some(k) => {
                            self.headroom();
                            k.run(self, CallStatus::Ok(0)).map(Step::Act)
                        }
                        None => Ok(Step::Act(Action::Return(0))),
                    },
                    _ => Ok(Step::Run),
                }
            }
            Then::Handler { catcher } => {
                let value = if n == 0 {
                    Value::Nil
                } else {
                    self.thread.stack[ret]
                };
                let level = match &self.thread.frames[catcher].kind {
                    FrameKind::Host(HostFrame {
                        protect: Some(p), ..
                    }) => p.level,
                    _ => 0,
                };
                self.close_level(catcher, level, Some(LuaError::runtime(value)))
            }
            Then::Hook { top, after } => {
                self.thread.top = top;
                match after {
                    AfterHook::Instruction => {
                        if let Some(FrameKind::Lua(f)) =
                            self.thread.frames.last_mut().map(|f| &mut f.kind)
                        {
                            f.pc -= 1;
                            // C: rethook() leaves `oldpc` at this very instruction, so
                            // that a `line` event follows a `count` one.
                            f.hook_pc = u32::try_from(f.pc + 2).unwrap_or(u32::MAX);
                        }
                        Ok(Step::Run)
                    }
                    AfterHook::Call => {
                        let function = self.top_host_frame().map(|f| f.function);
                        match function.and_then(|f| self.function(f)) {
                            Some(Function::Host { f, .. }) => f.clone().call(self).map(Step::Act),
                            _ => Err(self.error("attempt to call a collected function")),
                        }
                    }
                    AfterHook::Return(n) => self.finish_unhooked(n as usize),
                }
            }
            Then::Report => Ok(Step::Exit(Resume::Done(Vec::new()))),
            Then::Unwind { catcher } => {
                let (level, error) = match &mut self.thread.frames[catcher].kind {
                    FrameKind::Host(HostFrame {
                        protect: Some(p), ..
                    }) => (p.level, p.unwinding.take().map(|e| *e)),
                    _ => (0, None),
                };
                self.close_level(catcher, level, error)
            }
        }
    }

    /// The function a coroutine started with has returned.
    fn thread_done(&mut self, ret: usize, n: usize) -> Stepped {
        let values = self.thread.stack[ret..ret + n].to_vec();
        self.thread.state = ThreadState::Dead;
        if self.thread_ref == self.root {
            return Ok(Step::Exit(Resume::Done(values)));
        }
        self.back_to_resumer(&values, None)
    }

    /// Calls a metamethod from an instruction of the running Lua frame.
    pub(crate) fn call_meta(&mut self, function: Value, args: &[Value], meta: Meta) -> Stepped {
        let saved = self.thread.top;
        let at = self.thread.live_top();
        self.thread.top = at;
        self.push(function)?;
        self.push_all(args)?;
        self.call_frame(at, at, Then::Meta { meta, top: saved }, true, false, false)
    }

    /// Runs one pending finalizer on top of the running frame.
    pub(crate) fn call_finalizer(&mut self, then_step: impl FnOnce() -> Step) -> Stepped {
        while let Some(object) = self.heap.to_finalize.pop_front() {
            let function = self.metamethod(object, Event::Gc);
            if !function.is_function() {
                continue;
            }
            let saved = self.thread.top;
            let at = self.thread.live_top();
            self.thread.top = at;
            self.push_all(&[function, object])?;
            let then = Then::Finalizer { top: saved };
            return self.call_frame(at, at, then, true, true, false);
        }
        Ok(then_step())
    }
}
