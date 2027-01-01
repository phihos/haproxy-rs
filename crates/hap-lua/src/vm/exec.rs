//! The instruction loop.

use std::sync::Arc;

use super::call::{Action, Step, Stepped};
use super::ops::{self, Source};
use super::thread::{Frame, FrameKind, HEADROOM, HostFrame, LuaFrame, Then, ThreadState};
use super::{Event, Hook, HostFn, Lua, Resume, hooks};
use crate::api::Host;
use crate::bytecode::{ArithOp, Op, Proto, Rk};
use crate::error::LuaError;
use crate::heap::{Function, Upvalue};
use crate::number::float_to_int;
use crate::table::Table;
use crate::value::{FuncRef, TableRef, UpvalRef, Value, copy_slot};

/// The prototypes a run of the loop has at hand. Calls go back and forth
/// between a few functions, and counting the holders of one at each of them
/// costs more than looking here.
#[derive(Default)]
pub(crate) struct Protos {
    held: [Option<Arc<Proto>>; 4],
    next: usize,
}

impl Protos {
    #[inline]
    fn keep(&mut self, proto: &Arc<Proto>) -> &Proto {
        let found = self
            .held
            .iter()
            .position(|held| held.as_ref().is_some_and(|held| Arc::ptr_eq(held, proto)));
        let at = found.unwrap_or_else(|| {
            let at = self.next;
            self.next = (at + 1) % self.held.len();
            self.held[at] = None;
            at
        });
        self.held[at].get_or_insert_with(|| proto.clone())
    }
}

/// What a `for` loop does with its limit.
enum Limit {
    Skip,
    At(i64),
}

impl Lua {
    fn lua_frame(&mut self) -> Option<&mut LuaFrame> {
        match self.thread.frames.last_mut().map(|f| &mut f.kind) {
            Some(FrameKind::Lua(f)) => Some(f),
            _ => None,
        }
    }

    /// The running instruction is one which C does not fetch: the host's hook
    /// does not count it. A script's hook looks for itself (`untraced`).
    #[inline]
    fn uncount(&mut self) {
        if self.untrapped.is_none() {
            self.countdown = self.countdown.wrapping_add(1);
        }
    }

    /// Whether the instruction about to run is the return after a tail call of a function of the
    /// library, which C does not fetch: the host's hook is not due there, but in the caller.
    fn returns_at_once(&mut self, code: &[Op]) -> bool {
        self.untrapped.is_none()
            && self.lua_frame().is_some_and(|frame| {
                matches!(code.get(frame.pc), Some(Op::Return { tail: true, .. }))
            })
    }

    /// The count has run out in the frame at which the host's hook last yielded: it starts again, and
    /// the hook is not called.
    fn hook_yielded_here(&mut self) -> bool {
        let here = self.lua_frame();
        if !here.is_some_and(|frame| std::mem::take(&mut frame.hook_yielded)) {
            return false;
        }
        self.countdown = match self.hook.as_ref() {
            _ if self.soon.is_some() || self.short_count => 1,
            Some((count, _)) => *count,
            None => u64::MAX,
        };
        true
    }

    /// The count has run out before the trapped return came: the hook finds its mask for returns still
    /// set, and only shortens the count to one instruction.
    fn trapped_count(&mut self) -> bool {
        if !std::mem::take(&mut self.return_trap) {
            return false;
        }
        self.short_count = true;
        self.countdown = 1;
        true
    }

    /// Counts for the host's hook the second instruction C has for arithmetic which calls a
    /// metamethod or converts a string. `true` when the hook is due before it: the instruction
    /// then runs again, after the hook, without counting it twice.
    #[cold]
    #[inline(never)]
    pub(super) fn count_second(&mut self) -> bool {
        if self.untrapped.is_some() {
            return false;
        }
        let due = self.countdown == 0;
        let Some(frame) = self.lua_frame() else {
            return false;
        };
        if std::mem::take(&mut frame.second_counted) {
            return false;
        }
        if due {
            frame.second_counted = true;
            frame.pc -= 1;
        } else {
            self.countdown -= 1;
        }
        due
    }

    /// The count has run out and no script watches: the host's hook is due, unless this is an
    /// instruction at which C's is not. What ends `execute`, if the hook does.
    #[cold]
    #[inline(never)]
    fn host_trap(&mut self, code: &[Op]) -> Option<Stepped> {
        let at_root = self.thread_ref == self.root;
        if self.returns_at_once(code) || self.hook_yielded_here() || at_root && self.trapped_count()
        {
            return None;
        }
        // C's hook sets the whole count anew, unless it yields: then the host does.
        self.short_count = false;
        let yieldable = self.thread.yieldable() && self.thread_ref == self.root;
        let hook = match self.soon.filter(|_| at_root) {
            // Not here: the count goes on until it can.
            Some(rest) if !yieldable && rest > 0 => {
                self.soon = Some(rest - 1);
                self.countdown = 1;
                Hook::Continue
            }
            Some(_) => {
                let hook = self.run_hook(yieldable);
                if yieldable {
                    self.soon = None;
                } else {
                    self.soon = Some(self.countdown);
                    self.countdown = 1;
                }
                hook
            }
            None => self.run_hook(yieldable),
        };
        match hook {
            Hook::Continue => {}
            Hook::Trap => {
                self.return_trap = true;
                if !at_root {
                    self.trap_root();
                }
            }
            Hook::Yield => {
                if yieldable {
                    if let Some(frame) = self.lua_frame() {
                        frame.hook_yielded = true;
                    }
                    self.thread.state = ThreadState::Preempted;
                    self.thread.interrupt_closes();
                    return Some(Ok(Step::Exit(Resume::Preempted)));
                }
            }
            Hook::Inspect(look) => look(self, self.thread_ref),
            Hook::Abort(message) => {
                return Some(
                    self.new_string(message)
                        .and_then(|value| Err(LuaError::runtime(value))),
                );
            }
        }
        None
    }

    pub(crate) fn skip_instruction(&mut self) {
        if let Some(f) = self.lua_frame() {
            f.pc += 1;
        }
    }

    fn jump_to(&mut self, pc: usize) {
        if let Some(f) = self.lua_frame() {
            f.pc = pc;
        }
    }

    fn upvalue_cell(&self, frame_closure: crate::value::FuncRef, up: u8) -> Option<UpvalRef> {
        match self.function(frame_closure)? {
            Function::Lua { upvalues, .. } => upvalues.get(up as usize).copied(),
            Function::Host { .. } => None,
        }
    }

    /// `stack[dst] = table[key]` where `table` holds it under a string, so that no metamethod can be
    /// asked. The value goes from the table to the slot without a stop on the way, where it would
    /// stall the next instruction.
    #[inline]
    fn present(&mut self, table: Value, key: Value, dst: usize) -> bool {
        let (Value::Table(table), Value::Str(key)) = (table, key) else {
            return false;
        };
        let Some(table) = self.heap.tables.get(table.index()) else {
            return false;
        };
        let value = table.get_str(key);
        if value.is_nil() {
            return false;
        }
        self.thread.stack[dst] = *value;
        true
    }

    /// `table[key] = value` where `table` holds something under the string already.
    #[inline]
    fn replaced(&mut self, table: Value, key: Value, value: Value) -> bool {
        let (Value::Table(table), Value::Str(key)) = (table, key) else {
            return false;
        };
        // While a collection marks, the store is left to the full way, which notes the table.
        if self.heap.marking {
            return false;
        }
        let table = self.heap.tables.get_mut(table.index());
        table.is_some_and(|table| table.replace_str(key, value))
    }

    /// The string of `bytes`, if it can be had without collecting.
    pub(crate) fn intern_at_once(&mut self, bytes: &[u8]) -> Option<Value> {
        self.heap.intern(bytes).ok().map(Value::Str)
    }

    pub(crate) fn upvalue_value(&self, cell: UpvalRef) -> Value {
        match self.heap.upvalues.get(cell.index()) {
            Some(&Upvalue::Closed(v)) => v,
            Some(&Upvalue::Open(thread, slot)) => {
                let stack = if thread == self.thread_ref {
                    Some(&self.thread.stack)
                } else {
                    self.heap.threads.get(thread.index()).map(|t| &t.stack)
                };
                stack.and_then(|s| s.get(slot)).copied().unwrap_or_default()
            }
            None => Value::Nil,
        }
    }

    pub(crate) fn set_upvalue(&mut self, cell: UpvalRef, value: Value) {
        match self.heap.upvalues.get_mut(cell.index()) {
            Some(Upvalue::Closed(v)) => *v = value,
            Some(&mut Upvalue::Open(thread, slot)) => {
                let stack = if thread == self.thread_ref {
                    Some(&mut self.thread.stack)
                } else {
                    self.heap
                        .threads
                        .get_mut(thread.index())
                        .map(|t| &mut t.stack)
                };
                if let Some(v) = stack.and_then(|s| s.get_mut(slot)) {
                    *v = value;
                }
            }
            None => {}
        }
    }

    /// The open upvalue for a stack slot of the running thread.
    fn find_upvalue(&mut self, slot: usize) -> Result<UpvalRef, LuaError> {
        match self.thread.open.binary_search_by_key(&slot, |&(s, _)| s) {
            Ok(i) => Ok(self.thread.open[i].1),
            Err(i) => {
                let thread = self.thread_ref;
                // No collection here: the cells a closure is being given are not referenced yet.
                let up = self
                    .heap
                    .new_upvalue(Upvalue::Open(thread, slot))
                    .map_err(|_| self.memory_error())?;
                self.thread.open.insert(i, (slot, up));
                Ok(up)
            }
        }
    }

    fn closure(&mut self, proto: &Proto, index: u32) -> Result<Value, LuaError> {
        let Some(child) = proto.protos.get(index as usize).cloned() else {
            return Ok(Value::Nil);
        };
        let Some((base, parent)) = self.lua_frame().map(|f| (f.base, f.closure)) else {
            return Ok(Value::Nil);
        };
        let mut upvalues = Vec::with_capacity(child.upvalues.len());
        for d in &child.upvalues {
            let cell = if d.in_stack {
                self.find_upvalue(base + d.index as usize)?
            } else {
                self.upvalue_cell(parent, d.index).unwrap_or(UpvalRef(0))
            };
            upvalues.push(cell);
        }
        let upvalues: Box<[UpvalRef]> = upvalues.into();
        let function = Function::Lua {
            proto: child,
            upvalues,
        };
        self.heap
            .new_function(function)
            .map(Value::Function)
            .map_err(|_| self.memory_error())
    }

    /// Calls `__close` for the highest to-be-closed slot at or above `level`; the running instruction is repeated.
    fn close_one(&mut self, level: usize, top: usize) -> Option<Stepped> {
        let slot = *self.thread.to_close.last()?;
        if slot < level {
            return None;
        }
        self.thread.to_close.pop();
        let object = self.thread.stack[slot];
        let handler = self.metamethod(object, Event::Close);
        let at = self.thread.live_top();
        self.thread.top = at;
        if let Err(e) = self.push_all(&[handler, object, Value::Nil]) {
            return Some(Err(e));
        }
        let then = Then::Close {
            top,
            interrupted: false,
        };
        Some(self.call_frame(at, at, then, true, false, false))
    }

    fn for_limit(&mut self, init: i64, limit: Value, step: i64) -> Result<Limit, LuaError> {
        let number = self.to_number(limit);
        let rounded = match number {
            Some(Value::Int(i)) => Some(i),
            Some(Value::Float(f)) => float_to_int(if step < 0 { f.ceil() } else { f.floor() }),
            _ => None,
        };
        let limit = match (rounded, number) {
            (Some(i), _) => i,
            (None, Some(Value::Float(f))) => {
                if 0.0 < f {
                    if step < 0 {
                        return Ok(Limit::Skip);
                    }
                    i64::MAX
                } else {
                    if step > 0 {
                        return Ok(Limit::Skip);
                    }
                    i64::MIN
                }
            }
            _ => return Err(self.for_error(limit, "limit")),
        };
        let skip = if step > 0 { init > limit } else { init < limit };
        Ok(if skip { Limit::Skip } else { Limit::At(limit) })
    }

    fn for_number(&mut self, value: Value, what: &str) -> Result<f64, LuaError> {
        match self.to_number(value) {
            Some(Value::Int(i)) => Ok(i as f64),
            Some(Value::Float(f)) => Ok(f),
            _ => Err(self.for_error(value, what)),
        }
    }

    /// Prepares a numeric loop in the registers from `a`; true when it does not run at all.
    fn for_prepare(&mut self, a: usize) -> Result<bool, LuaError> {
        let (init, limit, step) = (
            self.thread.stack[a],
            self.thread.stack[a + 1],
            self.thread.stack[a + 2],
        );
        if let (Value::Int(init), Value::Int(step)) = (init, step) {
            if step == 0 {
                return Err(self.error("'for' step is zero"));
            }
            self.thread.stack[a + 3] = Value::Int(init);
            let Limit::At(limit) = self.for_limit(init, limit, step)? else {
                return Ok(true);
            };
            // The limit slot holds the number of iterations left.
            let count = if step > 0 {
                (limit.wrapping_sub(init) as u64) / step as u64
            } else {
                (init.wrapping_sub(limit) as u64) / ((-(step + 1)) as u64 + 1)
            };
            self.thread.stack[a + 1] = Value::Int(count as i64);
            return Ok(false);
        }
        let limit = self.for_number(limit, "limit")?;
        let step = self.for_number(step, "step")?;
        let init = self.for_number(init, "initial")?;
        if step == 0.0 {
            return Err(self.error("'for' step is zero"));
        }
        if if 0.0 < step {
            limit < init
        } else {
            init < limit
        } {
            return Ok(true);
        }
        self.thread.stack[a + 1] = Value::Float(limit);
        self.thread.stack[a + 2] = Value::Float(step);
        self.thread.stack[a] = Value::Float(init);
        self.thread.stack[a + 3] = Value::Float(init);
        Ok(false)
    }

    /// One more iteration of a numeric loop, if there is one.
    fn for_step(&mut self, a: usize) -> bool {
        let stack = &mut self.thread.stack;
        match (stack[a], stack[a + 1], stack[a + 2]) {
            (Value::Int(index), Value::Int(count), Value::Int(step)) => {
                if count == 0 {
                    return false;
                }
                let index = index.wrapping_add(step);
                stack[a + 1] = Value::Int((count as u64 - 1) as i64);
                stack[a] = Value::Int(index);
                stack[a + 3] = Value::Int(index);
                true
            }
            (Value::Float(index), Value::Float(limit), Value::Float(step)) => {
                let index = index + step;
                let more = if 0.0 < step {
                    index <= limit
                } else {
                    limit <= index
                };
                if more {
                    stack[a] = Value::Float(index);
                    stack[a + 3] = Value::Float(index);
                }
                more
            }
            _ => false,
        }
    }

    /// The common call, of a Lua function without extra arguments, where nothing
    /// has to grow: what [`Lua::call_frame`] does then, and nothing else.
    #[inline]
    fn enter_lua(&mut self, func: usize, wanted: Option<usize>) -> bool {
        let Value::Function(function) = self.thread.stack[func] else {
            return false;
        };
        let Some(Function::Lua { proto, .. }) = self.function(function) else {
            return false;
        };
        let (params, size) = (proto.params as usize, proto.max_stack as usize);
        let nargs = self.thread.top - func - 1;
        if proto.vararg && nargs > params
            || self.thread.frames.len() >= self.thread.frame_room
            || self.thread.top + size + params + 2 > self.thread.stack.len()
        {
            return false;
        }
        let base = func + 1;
        let top = base + size;
        self.thread.stack[base + nargs.min(params)..top].fill(Value::Nil);
        self.thread.top = top;
        // Such a frame counts for nothing that `push_frame` keeps.
        self.thread.frames.push(Frame {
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
            then: Then::Results { wanted },
            tail: false,
            c_call: false,
            no_yield: false,
        });
        true
    }

    /// The common return, to a Lua caller, of a frame which has nothing to close
    /// and no hook to tell: what [`Lua::finish`] does then, and nothing else.
    #[inline]
    fn leave_to_lua(&mut self, base: usize, first: usize, n: usize) -> bool {
        let thread = &mut self.thread;
        if thread.script.as_ref().is_some_and(|s| s.mask != 0) || !thread.to_close.is_empty() {
            return false;
        }
        let [.., caller, frame] = thread.frames.as_slice() else {
            return false;
        };
        let (FrameKind::Lua(caller), Then::Results { wanted }, false, false) =
            (&caller.kind, frame.then, frame.c_call, frame.no_yield)
        else {
            return false;
        };
        let (ret, caller_top) = (frame.ret, caller.top);
        let count = wanted.unwrap_or(n);
        if ret + count > thread.stack.len() {
            return false;
        }
        if thread.open.last().is_some_and(|&(slot, _)| slot >= base) {
            self.close_upvalues(base);
        }
        let thread = &mut self.thread;
        thread.frames.pop();
        // All of them, as `finish` does: what stays above the wanted ones is
        // what a stale register reads.
        match n {
            1 => copy_slot(&mut thread.stack, first, ret),
            _ => thread.stack.copy_within(first..first + n, ret),
        }
        if count > n {
            thread.stack[ret + n..ret + count].fill(Value::Nil);
        }
        thread.top = match wanted {
            Some(_) => caller_top,
            None => ret + count,
        };
        self.returned();
        true
    }

    /// [`Lua::call_at`] from a running instruction. A function of the library
    /// which returns at once is finished here, and `None` says to go on with
    /// the caller: leaving the loop and coming back costs more than most of
    /// them.
    fn call_and_go_on(
        &mut self,
        func: usize,
        then: Then,
        c_call: bool,
        host: &mut Option<&mut dyn Host>,
    ) -> Result<Option<Step>, LuaError> {
        if !c_call {
            if self.call_leaf(func, then) {
                return Ok(None);
            }
            if let Then::Results { wanted } = then
                && let Some((function, f)) = self.plain_host(func)
            {
                return self.call_host(func, wanted, function, &f, host);
            }
        }
        let depth = self.thread.frames.len();
        let returned = match self.call_at(func, then, c_call)? {
            Step::Act(Action::Return(n)) => n,
            Step::Act(action) => match self.answer(action, host)? {
                Action::Return(n) => n,
                other => return Ok(Some(Step::Act(other))),
            },
            other => return Ok(Some(other)),
        };
        self.heap.check_limit();
        Ok(match self.finish(returned)? {
            Step::Run if self.thread.frames.len() == depth => {
                self.pinned.clear();
                None
            }
            other => Some(other),
        })
    }

    /// The host function in slot `func`, if calling it from an instruction needs nothing that
    /// [`Lua::call_frame`] does besides making its frame: no hook wants to be told and nothing has to grow.
    #[inline]
    fn plain_host(&self, func: usize) -> Option<(FuncRef, HostFn)> {
        let thread = &self.thread;
        if thread.script.is_some()
            || thread.frames.len() >= thread.frame_room
            || thread.top + HEADROOM > thread.stack.len()
        {
            return None;
        }
        let Value::Function(function) = thread.stack[func] else {
            return None;
        };
        match self.function(function) {
            Some(Function::Host { f, .. }) => Some((function, f.clone())),
            _ => None,
        }
    }

    /// [`Lua::call_and_go_on`] for such a function: what [`Lua::call_frame`] and [`Lua::finish`] do, and
    /// nothing else.
    #[inline]
    fn call_host(
        &mut self,
        func: usize,
        wanted: Option<usize>,
        function: FuncRef,
        f: &HostFn,
        host: &mut Option<&mut dyn Host>,
    ) -> Result<Option<Step>, LuaError> {
        // Such a frame counts for nothing that `push_frame` keeps.
        self.thread.frames.push(Frame {
            kind: FrameKind::Host(HostFrame {
                function,
                base: func + 1,
                continuation: None,
                protect: None,
            }),
            ret: func,
            then: Then::Results { wanted },
            tail: false,
            c_call: false,
            no_yield: false,
        });
        let depth = self.thread.frames.len();
        let n = match f.call(self)? {
            Action::Return(n) => n,
            action => match self.answer(action, host)? {
                Action::Return(n) => n,
                other => return Ok(Some(Step::Act(other))),
            },
        };
        self.heap.check_limit();
        // A script's hook which the function has set is told of the return, and whatever else it has done
        // to the frames is looked at the general way.
        if self.thread.script.is_none() && self.thread.frames.len() == depth {
            let n = n.min(self.thread.top);
            self.returned();
            let first = self.thread.top - n;
            if let [.., caller, _] = self.thread.frames.as_slice()
                && let FrameKind::Lua(caller) = &caller.kind
            {
                let (top, count) = (caller.top, wanted.unwrap_or(n));
                self.thread.frames.pop();
                match n {
                    1 => copy_slot(&mut self.thread.stack, first, func),
                    _ => self.thread.stack.copy_within(first..first + n, func),
                }
                if count > n {
                    self.reserve_stack(func + count)?;
                    self.thread.stack[func + n..func + count].fill(Value::Nil);
                }
                self.thread.top = if wanted.is_some() { top } else { func + count };
                self.pinned.clear();
                return Ok(None);
            }
        }
        let depth = depth - 1;
        Ok(match self.finish(n)? {
            Step::Run if self.thread.frames.len() == depth => {
                self.pinned.clear();
                None
            }
            other => Some(other),
        })
    }

    /// What a function which needs the host's data does with it, without a trip over the run loop, which
    /// would leave the instruction loop and come back for each call.
    #[inline]
    fn answer(
        &mut self,
        action: Action,
        host: &mut Option<&mut dyn Host>,
    ) -> Result<Action, LuaError> {
        let Some(host) = host.as_deref_mut() else {
            return Ok(action);
        };
        match action {
            Action::Hosted(call) => call(self, host),
            Action::Keyword(call) => call.run(self, host),
            Action::Host(call) => call(self, host),
            other => Ok(other),
        }
    }

    /// Calls the function in slot `func` without a frame, if it has a [`Leaf`](super::Leaf) which takes these
    /// arguments and nothing could tell: no hook wants the call, and a frame could be had without growing
    /// anything.
    #[inline]
    fn call_leaf(&mut self, func: usize, then: Then) -> bool {
        let Value::Function(f) = self.thread.stack[func] else {
            return false;
        };
        let short = match self.function(f) {
            Some(Function::Host {
                f: f @ (HostFn::Leaf(..) | HostFn::Slice(..) | HostFn::Make(..)),
                ..
            }) => f,
            _ => return false,
        };
        let (leaf, slice, make) = match *short {
            HostFn::Leaf(_, leaf) => (Some(leaf), None, None),
            HostFn::Slice(_, slice) => (None, Some(slice), None),
            HostFn::Make(_, make) => (None, None, Some(make)),
            _ => return false,
        };
        let Then::Results { wanted } = then else {
            return false;
        };
        let top = self.thread.top;
        let end = func + wanted.unwrap_or(1).max(1);
        if self.thread.frames.len() >= self.thread.frame_room
            || end.max(top + HEADROOM) > self.thread.stack.len()
            || self.thread.script.is_some()
                && (self.hook_wants(hooks::CALL) || self.hook_wants(hooks::RETURN))
        {
            return false;
        }
        let args = &self.thread.stack[func + 1..top];
        let result = if let Some(leaf) = leaf {
            leaf(self, args)
        } else if let Some(slice) = slice {
            slice(self, args).and_then(|(of, part)| self.part_of(of, part))
        } else if let Some(make) = make {
            let mut first = [Value::Nil; 3];
            let n = args.len().min(first.len());
            first[..n].copy_from_slice(&args[..n]);
            make(self, &first[..n])
        } else {
            None
        };
        let Some(value) = result else {
            return false;
        };
        self.returned();
        self.thread.stack[func] = value;
        // As `deliver` leaves the stack of a Lua caller.
        match wanted {
            Some(count) => {
                if count > 1 {
                    self.thread.stack[func + 1..func + count].fill(Value::Nil);
                }
                self.thread.top = match self.thread.frames.last().map(|f| &f.kind) {
                    Some(FrameKind::Lua(frame)) => frame.top,
                    _ => func + count,
                };
            }
            None => self.thread.top = func + 1,
        }
        self.pinned.clear();
        true
    }

    /// Whether an instruction which allocates has to collect or finalize first.
    #[inline]
    fn safepoint_due(&self) -> bool {
        (self.heap.total > self.heap.threshold || !self.heap.to_finalize.is_empty())
            && !self.in_finalizer()
    }

    /// Collects, and runs finalizers before the instruction at `pc`, which has not run yet. The
    /// registers from `dead_from`, which it is about to fill, and those above hold nothing.
    #[cold]
    fn safepoint(&mut self, pc: usize, dead_from: usize) -> Option<Stepped> {
        if self.heap.total > self.heap.threshold && !self.gc_stopped {
            self.thread.collect_top = Some(dead_from);
            self.collect_some();
            // A step which has not looked at this thread must not leave that for a later one to go by.
            self.thread.collect_top = None;
        }
        if self.heap.to_finalize.is_empty() {
            return None;
        }
        self.jump_to(pc);
        Some(self.call_finalizer(|| Step::Run))
    }

    /// Runs instructions of the top frame until something else has to happen.
    pub(super) fn execute(
        &mut self,
        protos: &mut Protos,
        mut host: Option<&mut dyn Host>,
    ) -> Stepped {
        // Calls of Lua functions and returns to them go round here: leaving for
        // `run` and coming back costs more than the call itself.
        'frame: loop {
            // Everything an operation was holding is on a stack by now.
            self.pinned.clear();
            let Some(frame) = self.lua_frame() else {
                return Ok(Step::Exit(Resume::Done(Vec::new())));
            };
            let (base, frame_top, closure) = (frame.base, frame.top, frame.closure);
            let Some(proto) = self.heap.proto(closure) else {
                return Ok(Step::Exit(Resume::Done(Vec::new())));
            };
            let proto: &Proto = protos.keep(proto);
            let reg = |r: u8| base + r as usize;
            let code: &[Op] = &proto.code;
            if self.thread.script.is_some() || self.untrapped.is_some() {
                self.follow_script_hook();
            }
            loop {
                if self.countdown == 0
                    && self.untrapped.is_some()
                    && let Some(step) = self.script_trap()
                {
                    return step;
                }
                if self.countdown == 0
                    && let Some(step) = self.host_trap(code)
                {
                    return step;
                }
                // From 0 only for an instruction which C does not fetch, and which gives it back.
                self.countdown = self.countdown.wrapping_sub(1);
                let Some(frame) = self.lua_frame() else {
                    return Ok(Step::Run);
                };
                let pc = frame.pc;
                frame.pc = pc + 1;
                let rk = |lua: &Lua, x: Rk| match x {
                    Rk::R(r) => (lua.thread.stack[base + r as usize], Source::Register(r)),
                    Rk::K(k) => (proto.constants[k as usize], Source::None),
                };
                let val = |lua: &Lua, x: Rk| match x {
                    Rk::R(r) => lua.thread.stack[base + r as usize],
                    Rk::K(k) => proto.constants[k as usize],
                };
                let get = |lua: &Lua, r: u8| lua.thread.stack[base + r as usize];
                let constant = |k: u32| proto.constants[k as usize];
                macro_rules! set {
                    ($r:expr, $v:expr) => {{
                        let value = $v;
                        self.thread.stack[base + $r as usize] = value;
                    }};
                }
                /* Instructions that allocate are safe points. */
                macro_rules! safepoint {
                    ($dead_from:expr) => {
                        if self.safepoint_due() {
                            let dead_from = $dead_from;
                            if let Some(step) = self.safepoint(pc, dead_from) {
                                return step;
                            }
                        }
                    };
                }
                /* Runs something that may push a frame or leave the loop. */
                macro_rules! step {
                    ($e:expr) => {{
                        let depth = self.thread.frames.len();
                        match $e? {
                            Step::Run if self.thread.frames.len() == depth => {}
                            other => return Ok(other),
                        }
                    }};
                }
                /* A field of a table which has it, without the general way. */
                macro_rules! field {
                    ($t:expr, $key:expr, $a:expr, $source:expr) => {{
                        let (table, key) = ($t, $key);
                        if !self.present(table, key, reg($a)) {
                            step!(self.index_into(table, key, $source, reg($a)));
                        }
                    }};
                }
                match code[pc] {
                    Op::Move { a, b } => copy_slot(&mut self.thread.stack, reg(b), reg(a)),
                    Op::LoadK { a, k } => set!(a, constant(k)),
                    Op::LoadInt { a, i } => set!(a, Value::Int(i64::from(i))),
                    Op::LoadFloat { a, i } => set!(a, Value::Float(f64::from(i))),
                    Op::LoadBool { a, b } => set!(a, Value::Bool(b)),
                    Op::LoadFalseSkip { a } => {
                        set!(a, Value::Bool(false));
                        self.skip_instruction();
                    }
                    Op::LoadNil { a, n } => {
                        self.thread.stack[reg(a)..=reg(a) + n as usize].fill(Value::Nil);
                    }
                    Op::GetUpval { a, up } => {
                        let value = self
                            .upvalue_cell(closure, up)
                            .map_or(Value::Nil, |c| self.upvalue_value(c));
                        set!(a, value);
                    }
                    Op::SetUpval { a, up } => {
                        let value = get(self, a);
                        if let Some(cell) = self.upvalue_cell(closure, up) {
                            self.set_upvalue(cell, value);
                        }
                    }
                    Op::GetTabUp { a, up, k } => {
                        let t = self
                            .upvalue_cell(closure, up)
                            .map_or(Value::Nil, |c| self.upvalue_value(c));
                        field!(t, constant(k), a, Source::Upvalue(up));
                    }
                    Op::GetTable { a, t, key } => {
                        let (table, key) = (get(self, t), get(self, key));
                        field!(table, key, a, Source::Register(t));
                    }
                    Op::GetI { a, t, i } => {
                        let table = get(self, t);
                        let key = Value::Int(i64::from(i));
                        field!(table, key, a, Source::Register(t));
                    }
                    Op::GetField { a, t, k } => {
                        let table = get(self, t);
                        field!(table, constant(k), a, Source::Register(t));
                    }
                    Op::SetTabUp { up, k, v } => {
                        let t = self
                            .upvalue_cell(closure, up)
                            .map_or(Value::Nil, |c| self.upvalue_value(c));
                        let value = rk(self, v).0;
                        step!(self.assign(t, constant(k), value, Source::Upvalue(up)));
                    }
                    Op::SetTable { t, key, v } => {
                        let (table, key, value) = (get(self, t), get(self, key), rk(self, v).0);
                        step!(self.assign(table, key, value, Source::Register(t)));
                    }
                    Op::SetI { t, i, v } => {
                        let (table, value) = (get(self, t), rk(self, v).0);
                        let key = Value::Int(i64::from(i));
                        step!(self.assign(table, key, value, Source::Register(t)));
                    }
                    Op::SetField { t, k, v } => {
                        let (table, value) = (get(self, t), rk(self, v).0);
                        if !self.replaced(table, constant(k), value) {
                            step!(self.assign(table, constant(k), value, Source::Register(t)));
                        }
                    }
                    Op::NewTable { a, array, hash } => {
                        safepoint!(reg(a));
                        let (array, hash) = (array as usize, hash as usize);
                        self.make_room(Table::size_for(array, hash), &[])?;
                        let table: TableRef = self
                            .heap
                            .new_table(Table::with_capacity(array, hash))
                            .map_err(|_| self.memory_error())?;
                        set!(a, Value::Table(table));
                    }
                    Op::Method { a, t, key } => {
                        let object = get(self, t);
                        let key = rk(self, key).0;
                        set!(a + 1, object);
                        field!(object, key, a, Source::Register(t));
                    }
                    Op::Arith { op, a, b, c } => {
                        // The common ones here, without the call. The operands are looked at where they
                        // are and the result is written into its slot: a value put together on the way
                        // is read back before the processor has stored it, which stalls it.
                        let dst = reg(a);
                        macro_rules! int {
                            ($v:expr) => {{
                                let v = $v;
                                self.thread.stack[dst] = Value::Int(v);
                                continue;
                            }};
                        }
                        macro_rules! float {
                            ($v:expr) => {{
                                let v = $v;
                                self.thread.stack[dst] = Value::Float(v);
                                continue;
                            }};
                        }
                        let x = match b {
                            Rk::R(r) => &self.thread.stack[base + r as usize],
                            Rk::K(k) => &proto.constants[k as usize],
                        };
                        let y = match c {
                            Rk::R(r) => &self.thread.stack[base + r as usize],
                            Rk::K(k) => &proto.constants[k as usize],
                        };
                        let numbers = match (x, y) {
                            (&Value::Int(x), &Value::Int(y)) => match op {
                                ArithOp::Add => int!(x.wrapping_add(y)),
                                ArithOp::Sub => int!(x.wrapping_sub(y)),
                                ArithOp::Mul => int!(x.wrapping_mul(y)),
                                // Where the divisor is positive, Lua's is this one.
                                ArithOp::Mod if y > 0 => int!(x.rem_euclid(y)),
                                _ => None,
                            },
                            (&Value::Float(x), &Value::Float(y)) => Some((x, y)),
                            (&Value::Float(x), &Value::Int(y)) => Some((x, y as f64)),
                            (&Value::Int(x), &Value::Float(y)) => Some((x as f64, y)),
                            _ => None,
                        };
                        if let Some((x, y)) = numbers {
                            match op {
                                ArithOp::Add => float!(x + y),
                                ArithOp::Sub => float!(x - y),
                                ArithOp::Mul => float!(x * y),
                                ArithOp::Div => float!(x / y),
                                _ => {}
                            }
                        }
                        let (x, y) = (val(self, b), val(self, c));
                        match ops::arithmetic(op, x, y) {
                            Ok(v) => set!(a, v),
                            Err(ops::ArithError::ModByZero) => {
                                return Err(self.error("attempt to perform 'n%0'"));
                            }
                            Err(ops::ArithError::DivByZero) => {
                                return Err(self.error("attempt to divide by zero"));
                            }
                            Err(ops::ArithError::NotNumbers) => {
                                let (x, y) = (rk(self, b), rk(self, c));
                                step!(self.arithmetic_fallback(op, x, y, reg(a)));
                            }
                        }
                    }
                    Op::Unary { op, a, b } => {
                        let x = (get(self, b), Source::Register(b));
                        match ops::arithmetic(op, x.0, x.0) {
                            Ok(v) => set!(a, v),
                            Err(_) => step!(self.arithmetic_fallback(op, x, x, reg(a))),
                        }
                    }
                    Op::Not { a, b } => set!(a, Value::Bool(!get(self, b).truthy())),
                    Op::Len { a, b } => {
                        let v = get(self, b);
                        step!(self.length_into(v, Source::Register(b), reg(a)));
                    }
                    Op::Concat { a, n } => {
                        safepoint!(reg(a) + n as usize);
                        self.thread.top = frame_top;
                        step!(self.concat(reg(a), n as usize));
                    }
                    Op::Close { a } => {
                        let level = reg(a);
                        if let Some(step) = self.close_one(level, self.thread.top) {
                            return step;
                        }
                        self.close_upvalues(level);
                    }
                    Op::Tbc { a } => {
                        let v = get(self, a);
                        if v.truthy() {
                            if self.metamethod(v, Event::Close).is_nil() {
                                let name = proto.local_name(a as usize, pc).unwrap_or("?");
                                let message = format!("variable '{name}' got a non-closable value");
                                return Err(self.error(&message));
                            }
                            self.thread.to_close.push(reg(a));
                        }
                    }
                    Op::Jmp { offset, tested } => {
                        self.jump_to((pc as isize + 1 + offset as isize) as usize);
                        if tested {
                            self.uncount();
                        }
                    }
                    Op::Eq { b, c, k } => {
                        let (x, y) = (val(self, b), val(self, c));
                        step!(self.equal(x, y, k));
                    }
                    Op::Lt { b, c, k } => match (val(self, b), val(self, c)) {
                        (Value::Int(x), Value::Int(y)) => {
                            if (x < y) != k {
                                self.skip_instruction();
                            }
                        }
                        (x, y) => {
                            step!(self.order(x, y, false, k));
                        }
                    },
                    Op::Le { b, c, k } => match (val(self, b), val(self, c)) {
                        (Value::Int(x), Value::Int(y)) => {
                            if (x <= y) != k {
                                self.skip_instruction();
                            }
                        }
                        (x, y) => {
                            step!(self.order(x, y, true, k));
                        }
                    },
                    Op::Test { a, k } => {
                        if get(self, a).truthy() != k {
                            self.skip_instruction();
                        }
                    }
                    Op::TestSet { a, b, k } => {
                        let v = get(self, b);
                        if v.truthy() != k {
                            self.skip_instruction();
                        } else {
                            set!(a, v);
                        }
                    }
                    Op::Call { a, b, c } => {
                        safepoint!(if b != 0 {
                            reg(a) + b as usize
                        } else {
                            self.thread.top
                        });
                        if b != 0 {
                            self.thread.top = reg(a) + b as usize;
                        }
                        let wanted = (c as usize).checked_sub(1);
                        if self.enter_lua(reg(a), wanted) {
                            self.heap.check_limit();
                            continue 'frame;
                        }
                        let then = Then::Results { wanted };
                        match self.call_and_go_on(reg(a), then, false, &mut host)? {
                            None => {}
                            Some(Step::Run) => {
                                self.heap.check_limit();
                                continue 'frame;
                            }
                            Some(step) => return Ok(step),
                        }
                    }
                    Op::TailCall { a, b } => {
                        if b != 0 {
                            self.thread.top = reg(a) + b as usize;
                        }
                        match self.tail_call(reg(a))? {
                            Step::Run => {
                                self.heap.check_limit();
                                continue 'frame;
                            }
                            step => return Ok(step),
                        }
                    }
                    Op::Return { a, b, tail } => {
                        // After a tail call of a function of the library C returns at once.
                        if tail {
                            self.uncount();
                        }
                        let first = reg(a);
                        let n = match b {
                            0 => self.thread.top - first,
                            b => b as usize - 1,
                        };
                        if self.leave_to_lua(base, first, n) {
                            self.heap.check_limit();
                            continue 'frame;
                        }
                        if self.leave_direct(base, first, n) {
                            return Ok(Step::Back);
                        }
                        if let Some(step) = self.close_one(base, first + n) {
                            return step;
                        }
                        self.close_upvalues(base);
                        self.thread.top = first + n;
                        match self.finish(n)? {
                            Step::Run => {
                                self.heap.check_limit();
                                continue 'frame;
                            }
                            step => return Ok(step),
                        }
                    }
                    Op::ForPrep { a, offset } => {
                        if self.for_prepare(reg(a))? {
                            self.jump_to(pc + offset as usize + 2);
                        }
                    }
                    Op::ForLoop { a, offset } => {
                        if self.for_step(reg(a)) {
                            self.jump_to(pc + 1 - offset as usize);
                        }
                    }
                    Op::TForPrep { a, offset } => {
                        // The fourth value of the loop is closed when it ends.
                        let slot = reg(a) + 3;
                        let v = self.thread.stack[slot];
                        if v.truthy() {
                            if self.metamethod(v, Event::Close).is_nil() {
                                let message = "variable '(for state)' got a non-closable value";
                                return Err(self.error(message));
                            }
                            self.thread.to_close.push(slot);
                        }
                        self.jump_to(pc + 1 + offset as usize);
                        // The first call of the iterator is part of this instruction.
                        self.uncount();
                    }
                    Op::TForCall { a, c } => {
                        let at = reg(a) + 4;
                        self.thread.stack.copy_within(reg(a)..reg(a) + 3, at);
                        self.thread.top = at + 3;
                        let then = Then::Results {
                            wanted: Some(c as usize),
                        };
                        match self.call_and_go_on(at, then, true, &mut host)? {
                            None => {}
                            Some(Step::Run) => {
                                self.heap.check_limit();
                                continue 'frame;
                            }
                            Some(step) => return Ok(step),
                        }
                    }
                    Op::TForLoop { a, offset } => {
                        self.uncount();
                        let control = self.thread.stack[reg(a) + 4];
                        if !control.is_nil() {
                            self.thread.stack[reg(a) + 2] = control;
                            self.jump_to(pc + 1 - offset as usize);
                        }
                    }
                    Op::SetList { a, n, first } => {
                        let count = match n {
                            0 => self.thread.top - reg(a) - 1,
                            n => n as usize,
                        };
                        let Value::Table(table) = get(self, a) else {
                            return Err(self.error("attempt to fill a value that is not a table"));
                        };
                        let first = first as usize;
                        let grown = Table::size_for(first + count, 0);
                        let size = self
                            .heap
                            .table(table)
                            .map_or(0, |t| t.array.len() * 16 + 56);
                        self.make_room(grown.saturating_sub(size), &[])?;
                        let room = self.heap.room();
                        let stack = &self.thread.stack[reg(a) + 1..reg(a) + 1 + count];
                        let filled = self.heap.update_table(table, |t| {
                            t.reserve_array(first + count, room)?;
                            t.array[first..first + count].copy_from_slice(stack);
                            Ok::<_, crate::table::KeyError>(())
                        });
                        if let Some(Err(e)) = filled {
                            return Err(self.key_error(e));
                        }
                        self.thread.top = frame_top;
                    }
                    Op::Closure { a, proto: index } => {
                        safepoint!(reg(a));
                        // Room for the function and its upvalues at once: `closure` cannot collect half way.
                        let upvalues = proto
                            .protos
                            .get(index as usize)
                            .map_or(0, |p| p.upvalues.len());
                        self.make_room(32 + 48 * upvalues, &[])?;
                        let function = self.closure(proto, index)?;
                        set!(a, function);
                    }
                    Op::Vararg { a, c } => {
                        let Some(n) = self.lua_frame().map(|f| f.varargs) else {
                            continue;
                        };
                        let wanted = (c as usize).checked_sub(1);
                        let count = wanted.unwrap_or(n);
                        let dst = reg(a);
                        if dst + count + 2 > self.thread.stack.len() {
                            self.reserve_stack(dst + count + 2)?;
                        }
                        let from = base - 1 - n;
                        let copied = count.min(n);
                        self.thread.stack.copy_within(from..from + copied, dst);
                        self.thread.stack[dst + copied..dst + count].fill(Value::Nil);
                        if wanted.is_none() {
                            self.thread.top = dst + count;
                        }
                    }
                }
            }
        }
    }
}
