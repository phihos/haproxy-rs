//! A Lua function which a library function calls and which cannot yield there
//! (an order function, a replacement function, `__index`) is run from where it
//! is called, without the round trip over the run loop and the continuation.
//!
//! The frames are those of an ordinary call, so that anything but a plain
//! return is handed to the run loop as it is: an error, a hook, a library
//! function which calls Lua itself or asks for the host.

use super::Lua;
use super::call::{Step, Stepped};
use super::exec::Protos;
use super::thread::{Frame, FrameKind, LuaFrame, MAX_C_DEPTH, Then};
use crate::heap::Function;
use crate::value::{Value, copy_slot};

/// Functions one inside the other which run this way: each takes a level of
/// the host's stack, where the ones beyond it take none.
const MAX_DIRECT: u8 = 8;

/// What became of [`Lua::call_direct`].
pub(crate) enum Direct {
    /// Nothing was done: the function is to be called the ordinary way.
    Not,
    /// It has returned, and its results are on top of the stack.
    Returned,
    /// It goes on in the run loop: the continuation is to be given to the
    /// frame `host`, and `step` back to the loop.
    Left { host: usize, step: Stepped },
}

impl Lua {
    /// Calls the function below the `args` values on top of the stack for
    /// `results` values, as [`Action::CallBound`](super::Action) does, and runs
    /// it here if it can.
    pub(crate) fn call_direct(
        &mut self,
        protos: &mut Protos,
        args: usize,
        results: usize,
    ) -> Direct {
        let func = self.thread.top.saturating_sub(args + 1);
        if !self.enter_direct(func, results) {
            return Direct::Not;
        }
        let at = self.thread.frames.len() - 1;
        self.heap.check_limit();
        self.directs += 1;
        let step = self.execute(protos, None);
        self.directs -= 1;
        if let Ok(Step::Back) = step {
            // As before a continuation runs.
            self.headroom();
            return Direct::Returned;
        }
        // It returns as any other call now.
        if let Some(frame) = self.thread.frames.get_mut(at)
            && let Then::Direct { wanted } = frame.then
        {
            frame.then = Then::Results {
                wanted: Some(wanted),
            };
        }
        Direct::Left { host: at - 1, step }
    }

    /// The frame of a call which runs in [`Lua::call_direct`]: a plain Lua
    /// function, no hook of a script, and nothing to grow or to refuse.
    fn enter_direct(&mut self, func: usize, results: usize) -> bool {
        let Value::Function(function) = self.thread.stack[func] else {
            return false;
        };
        let Some(Function::Lua { proto, .. }) = self.function(function) else {
            return false;
        };
        let (params, size) = (proto.params as usize, proto.max_stack as usize);
        let nargs = self.thread.top - func - 1;
        if proto.vararg
            || self.directs >= MAX_DIRECT
            || self.thread.script.is_some()
            || self.thread.c_depth + 1 >= MAX_C_DEPTH
            || self.thread.frames.len() >= self.thread.frame_room
            || self.thread.top + size + params + 2 > self.thread.stack.len()
        {
            return false;
        }
        let base = func + 1;
        let top = base + size;
        self.thread.stack[base + nargs.min(params)..top].fill(Value::Nil);
        self.thread.top = top;
        self.thread.push_frame(Frame {
            kind: FrameKind::Lua(LuaFrame {
                closure: function,
                pc: 0,
                base,
                top,
                varargs: 0,
                hook_pc: 0,
                hook_yielded: false,
                second_counted: false,
            }),
            ret: func,
            then: Then::Direct { wanted: results },
            tail: false,
            c_call: true,
            no_yield: true,
        });
        true
    }

    /// The common return of such a function, which has nothing to close.
    #[inline]
    pub(super) fn leave_direct(&mut self, base: usize, first: usize, n: usize) -> bool {
        let Some(frame) = self.thread.frames.last() else {
            return false;
        };
        let Then::Direct { wanted } = frame.then else {
            return false;
        };
        // `finish` grows the stack for the rare results which do not fit.
        if self.thread.script.is_some()
            || !self.thread.to_close.is_empty()
            || frame.ret + wanted > self.thread.stack.len()
        {
            return false;
        }
        if self
            .thread
            .open
            .last()
            .is_some_and(|&(slot, _)| slot >= base)
        {
            self.close_upvalues(base);
        }
        let Some((ret, _)) = self.thread.leave_frame() else {
            return false;
        };
        let stack = &mut self.thread.stack;
        match n.min(wanted) {
            1 => copy_slot(stack, first, ret),
            moved => stack.copy_within(first..first + moved, ret),
        }
        if wanted > n {
            stack[ret + n..ret + wanted].fill(Value::Nil);
        }
        self.thread.top = ret + wanted;
        self.returned();
        true
    }
}
