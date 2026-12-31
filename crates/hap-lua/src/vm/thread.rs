//! A coroutine: its stack and its call frames. Frames are data, never the host stack, so that a coroutine can be
//! suspended anywhere.

use super::hooks::ScriptHook;

use super::call::Cont;
use crate::error::{ErrorKind, LuaError};
use crate::value::{FuncRef, ThreadRef, UpvalRef, Value};

/// Slots a thread may use (`LUAI_MAXSTACK`).
pub(crate) const MAX_STACK: usize = 1_000_000;
/// Nesting of calls that C makes through its own stack (`LUAI_MAXCCALLS`).
pub(crate) const MAX_C_DEPTH: usize = 200;
/// Slots a host function and a continuation can push without the stack growing (`LUA_MINSTACK`).
pub(crate) const HEADROOM: usize = 20;
/// What a thread counts for in the memory limit, besides its stack and frames.
pub(crate) const THREAD_BYTES: usize = 200;
pub(crate) const SLOT_BYTES: usize = 16;
pub(crate) const FRAME_BYTES: usize = 64;

/// What to do with the first result of a metamethod called by an instruction.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Meta {
    /// Store into this stack slot.
    Store(usize),
    /// Finish a comparison: skip the following jump unless the result, negated or not, equals `k`.
    Compare { k: bool, negate: bool },
    /// Continue a concatenation of `n` values from slot `a`.
    Concat { a: usize, n: usize },
    /// `__newindex`: nothing to keep.
    Discard,
}

/// Where control goes when a frame returns.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Then {
    /// An ordinary call: results go to the function's slot, adjusted to the number wanted.
    Results { wanted: Option<usize> },
    /// A call which [`Lua::call_direct`] runs: its return goes back there.
    ///
    /// [`Lua::call_direct`]: super::Lua::call_direct
    Direct { wanted: usize },
    /// A metamethod called by the instruction the caller was executing; `top` is restored.
    Meta { meta: Meta, top: usize },
    /// `__close` called by `Close` or `Return`, which run again afterwards. `interrupted` once the thread has
    /// yielded in it: C then fetches, and counts, the instruction a second time.
    Close { top: usize, interrupted: bool },
    /// A `__gc` finalizer.
    Finalizer { top: usize },
    /// The hook of `debug.sethook`.
    Hook { top: usize, after: AfterHook },
    /// The message handler of the `xpcall` in frame `catcher`.
    Handler { catcher: usize },
    /// A `__close` called while unwinding to frame `catcher`.
    Unwind { catcher: usize },
    /// A call the host makes on a thread an error has ended, see [`Lua::report_calls`]: nothing below goes on.
    ///
    /// [`Lua::report_calls`]: crate::Lua::report_calls
    Report,
}

/// What goes on once a hook has returned.
#[derive(Clone, Copy, Debug)]
pub(crate) enum AfterHook {
    /// The instruction before which it was called.
    Instruction,
    /// The host function of the frame below, which `call` was told of.
    Call,
    /// The return of that function, with this many results.
    Return(u32),
}

pub(crate) struct LuaFrame {
    /// Its function has the prototype: a frame holds none of its own, whose
    /// holders would be counted at each call and return.
    pub closure: FuncRef,
    pub pc: usize,
    /// Registers are `base .. top`.
    pub base: usize,
    pub top: usize,
    /// Extra arguments of a vararg function, just below `base - 1`.
    pub varargs: usize,
    /// For `debug.sethook`: 0 before the frame has run, 1 once it has, then
    /// two more than the last instruction a `line` hook looked at.
    pub hook_pc: u32,
    /// The host's hook yielded here (`CIST_HOOKYIELD`): the next time the count runs out while this
    /// frame runs, the hook is not called. C sets the hook anew before a resume, so that it cannot tell
    /// that this is another instruction than the one it yielded at.
    pub hook_yielded: bool,
    /// The running arithmetic instruction goes on as C's second one, which the host's hook has
    /// been told of.
    pub second_counted: bool,
}

pub(crate) struct Protect {
    /// Slot of the message handler.
    pub handler: Option<usize>,
    /// Slot of the protected function; everything from here is unwound.
    pub level: usize,
    /// The error being propagated while `__close` methods run. Boxed, as is what
    /// is rare in a frame: one of more than 128 bytes is copied by a call.
    pub unwinding: Option<Box<LuaError>>,
}

pub(crate) struct HostFrame {
    pub function: FuncRef,
    pub base: usize,
    pub continuation: Option<Cont>,
    pub protect: Option<Protect>,
}

pub(crate) enum FrameKind {
    Lua(LuaFrame),
    Host(HostFrame),
}

pub(crate) struct Frame {
    pub kind: FrameKind,
    /// Slot the results go to.
    pub ret: usize,
    pub then: Then,
    /// A tail call replaced the caller.
    pub tail: bool,
    /// Counts towards the C stack depth.
    pub c_call: bool,
    /// A coroutine cannot yield across this frame.
    pub no_yield: bool,
}

// Entering a function writes one in place; beyond 128 bytes it is a `memcpy`.
const _: () = assert!(std::mem::size_of::<Frame>() <= 128);

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum ThreadState {
    /// Not started: the function is on the stack.
    Start,
    Suspended,
    /// Stopped by the instruction hook, to be continued.
    Preempted,
    /// Running, or waiting for a coroutine it resumed.
    Active,
    Dead,
    /// Died by an error; the frames remain for tracebacks.
    Error(Value, ErrorKind),
}

pub(crate) struct Thread {
    pub stack: Vec<Value>,
    /// One past the last value in use.
    pub top: usize,
    pub frames: Vec<Frame>,
    /// Frames accounted for.
    pub frame_room: usize,
    /// Open upvalues with their slots, in ascending order.
    pub open: Vec<(usize, UpvalRef)>,
    /// The stack overflowed and the error is not caught yet: another one is
    /// an error in error handling (`luaD_growstack` in its extra space).
    pub overflowed: bool,
    /// Slots holding to-be-closed values, in ascending order.
    pub to_close: Vec<usize>,
    pub state: ThreadState,
    /// Frames that forbid yielding.
    pub no_yield: usize,
    /// C stack depth: that of the resumer plus frames with `c_call`.
    pub c_depth: usize,
    pub resumer: Option<ThreadRef>,
    /// Running `__gc` frames; no collection starts inside one.
    pub finalizers: usize,
    /// Running frames of hooks.
    pub hooks: usize,
    /// Frames with `c_call`.
    pub c_calls: usize,
    /// Where the live stack ends for the next collection, when an instruction knows better than `live_top`.
    pub collect_top: Option<usize>,
    /// The instructions between two calls of the host's hook, which a coroutine gets from the one that
    /// made it; 0 without a hook.
    pub hook_count: u32,
    /// What is left of the count of the host's hook while the thread does not run, which every thread
    /// has of its own (`L->hookcount`); `None` for the whole count.
    pub host_left: Option<u64>,
    /// What `debug.sethook` has set, in place of the host's hook.
    pub script: Option<Box<ScriptHook>>,
    /// A hook could not be called: C leaves hooks off for the message handler
    /// which gets that error, until the error is caught (`luaD_hook` sets
    /// `allowhook` back only when the call returns).
    pub hook_failed: bool,
    /// The thread cannot yield at all (the main thread, and calls made by the host).
    pub main: bool,
}

impl Default for Thread {
    fn default() -> Thread {
        Thread {
            stack: Vec::new(),
            top: 0,
            frames: Vec::new(),
            frame_room: 0,
            open: Vec::new(),
            overflowed: false,
            to_close: Vec::new(),
            state: ThreadState::Start,
            no_yield: 0,
            c_depth: 0,
            resumer: None,
            finalizers: 0,
            hooks: 0,
            c_calls: 0,
            collect_top: None,
            hook_count: 0,
            host_left: None,
            script: None,
            hook_failed: false,
            main: false,
        }
    }
}

impl Thread {
    pub fn yieldable(&self) -> bool {
        !self.main && self.no_yield == 0
    }

    /// Whether no events are due: in a hook, or in a finalizer (`GCTM`).
    pub fn hooks_off(&self) -> bool {
        self.finalizers != 0 || self.hooks != 0 || self.hook_failed
    }

    /// The thread yields: what calls `__close` is left in the middle of its instruction.
    pub fn interrupt_closes(&mut self) {
        for frame in &mut self.frames {
            if let Then::Close { interrupted, .. } = &mut frame.then {
                *interrupted = true;
            }
        }
    }

    pub fn push_frame(&mut self, frame: Frame) {
        self.no_yield += usize::from(frame.no_yield);
        self.c_depth += usize::from(frame.c_call);
        self.c_calls += usize::from(frame.c_call);
        self.finalizers += usize::from(matches!(frame.then, Then::Finalizer { .. }));
        self.hooks += usize::from(matches!(frame.then, Then::Hook { .. }));
        self.frames.push(frame);
    }

    pub fn pop_frame(&mut self) -> Option<Frame> {
        let frame = self.frames.pop()?;
        self.no_yield -= usize::from(frame.no_yield);
        self.c_depth -= usize::from(frame.c_call);
        self.c_calls -= usize::from(frame.c_call);
        self.finalizers -= usize::from(matches!(frame.then, Then::Finalizer { .. }));
        self.hooks -= usize::from(matches!(frame.then, Then::Hook { .. }));
        Some(frame)
    }

    /// Ends the top frame and gives where its results go and what becomes of
    /// them, without moving the whole frame out to read those two.
    #[inline]
    pub fn leave_frame(&mut self) -> Option<(usize, Then)> {
        let frame = self.frames.last()?;
        let (ret, then) = (frame.ret, frame.then);
        self.no_yield -= usize::from(frame.no_yield);
        self.c_depth -= usize::from(frame.c_call);
        self.c_calls -= usize::from(frame.c_call);
        self.finalizers -= usize::from(matches!(then, Then::Finalizer { .. }));
        self.hooks -= usize::from(matches!(then, Then::Hook { .. }));
        self.frames.truncate(self.frames.len() - 1);
        Some((ret, then))
    }

    /// One past the last slot that can still be read.
    pub fn live_top(&self) -> usize {
        match self.frames.last().map(|f| &f.kind) {
            Some(FrameKind::Lua(f)) => self.top.max(f.top),
            _ => self.top,
        }
    }

    pub fn size_bytes(&self) -> usize {
        THREAD_BYTES + self.stack.len() * SLOT_BYTES + self.frame_room * FRAME_BYTES
    }

    /// The slots that must exist: all that a frame or an open variable can still name.
    fn slots_in_use(&self) -> usize {
        let frames = self.frames.iter().map(|f| match &f.kind {
            FrameKind::Lua(f) => f.top,
            FrameKind::Host(f) => f.protect.as_ref().map_or(f.base, |p| p.level.max(f.base)),
        });
        frames
            .chain(self.to_close.last().map(|&s| s + 1))
            .chain(self.open.last().map(|&(s, _)| s + 1))
            .fold(self.live_top(), usize::max)
    }

    /// Gives back stack and frames that recursion left behind (`luaD_shrinkstack`).
    pub fn shrink(&mut self) {
        let used = self.slots_in_use() + HEADROOM;
        if self.stack.len() > 3 * used {
            self.stack.truncate(2 * used);
            self.stack.shrink_to_fit();
        }
        let frames = self.frames.len() + 8;
        if self.frame_room > 3 * frames {
            self.frame_room = 2 * frames;
            self.frames.shrink_to(self.frame_room);
        }
    }
}
