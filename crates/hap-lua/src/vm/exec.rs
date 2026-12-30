//! The instruction loop.

use std::sync::Arc;

use super::call::{Action, Step, Stepped};
use super::ops::{self, Source};
use super::thread::{FrameKind, LuaFrame, Then, ThreadState};
use super::{Event, Hook, Lua, Resume};
use crate::bytecode::{ArithOp, Op, Proto, Rk};
use crate::error::LuaError;
use crate::heap::{Function, Upvalue};
use crate::number::float_to_int;
use crate::table::Table;
use crate::value::{TableRef, UpvalRef, Value};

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
        let then = Then::Close { top };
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

    /// [`Lua::call_at`] from a running instruction. A function of the library
    /// which returns at once is finished here, and `None` says to go on with
    /// the caller: leaving the loop and coming back costs more than most of
    /// them.
    fn call_and_go_on(
        &mut self,
        func: usize,
        then: Then,
        c_call: bool,
    ) -> Result<Option<Step>, LuaError> {
        let depth = self.thread.frames.len();
        let returned = match self.call_at(func, then, c_call)? {
            Step::Act(Action::Return(n)) => n,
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

    /// Runs instructions of the top frame until something else has to happen.
    pub(super) fn execute(&mut self) -> Stepped {
        // Everything an operation was holding is on a stack by now.
        self.pinned.clear();
        let Some(frame) = self.lua_frame() else {
            return Ok(Step::Exit(Resume::Done(Vec::new())));
        };
        let proto: Arc<Proto> = frame.proto.clone();
        let (base, frame_top, closure) = (frame.base, frame.top, frame.closure);
        let reg = |r: u8| base + r as usize;
        loop {
            if self.countdown == 0 {
                let yieldable = self.thread.yieldable() && self.thread_ref == self.root;
                let hook = match self.soon {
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
                    Hook::Yield => {
                        if yieldable {
                            self.thread.state = ThreadState::Preempted;
                            return Ok(Step::Exit(Resume::Preempted));
                        }
                    }
                    Hook::Inspect(look) => look(self, self.thread_ref),
                    Hook::Abort(message) => {
                        let value = self.new_string(message)?;
                        return Err(LuaError::runtime(value));
                    }
                }
            }
            self.countdown -= 1;
            let Some(frame) = self.lua_frame() else {
                return Ok(Step::Run);
            };
            let pc = frame.pc;
            let op = proto.code[pc];
            frame.pc = pc + 1;
            // Instructions that allocate are safe points: collect, and run finalizers before going on.
            if matches!(
                op,
                Op::NewTable { .. } | Op::Concat { .. } | Op::Closure { .. } | Op::Call { .. }
            ) && (self.heap.total > self.heap.threshold || !self.heap.to_finalize.is_empty())
                && !self.in_finalizer()
            {
                if self.heap.total > self.heap.threshold && !self.gc_stopped {
                    // Registers the instruction is about to fill, and those above, hold nothing.
                    let dead_from = match op {
                        Op::NewTable { a, .. } | Op::Closure { a, .. } => reg(a),
                        Op::Concat { a, n } => reg(a) + n as usize,
                        Op::Call { a, b, .. } if b != 0 => reg(a) + b as usize,
                        _ => self.thread.top,
                    };
                    self.thread.collect_top = Some(dead_from);
                    self.collect_garbage();
                }
                if !self.heap.to_finalize.is_empty() {
                    // The instruction has not run yet.
                    self.jump_to(pc);
                    return self.call_finalizer(|| Step::Run);
                }
            }
            let rk = |lua: &Lua, x: Rk| match x {
                Rk::R(r) => (lua.thread.stack[base + r as usize], Source::Register(r)),
                Rk::K(k) => (proto.constants[k as usize], Source::None),
            };
            let get = |lua: &Lua, r: u8| lua.thread.stack[base + r as usize];
            let constant = |k: u32| proto.constants[k as usize];
            macro_rules! set {
                ($r:expr, $v:expr) => {{
                    let value = $v;
                    self.thread.stack[base + $r as usize] = value;
                }};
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
            match op {
                Op::Move { a, b } => set!(a, get(self, b)),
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
                    step!(self.index_into(t, constant(k), Source::Upvalue(up), reg(a)));
                }
                Op::GetTable { a, t, key } => {
                    let (table, key) = (get(self, t), get(self, key));
                    step!(self.index_into(table, key, Source::Register(t), reg(a)));
                }
                Op::GetI { a, t, i } => {
                    let table = get(self, t);
                    let key = Value::Int(i64::from(i));
                    step!(self.index_into(table, key, Source::Register(t), reg(a)));
                }
                Op::GetField { a, t, k } => {
                    let table = get(self, t);
                    step!(self.index_into(table, constant(k), Source::Register(t), reg(a)));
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
                    step!(self.assign(table, constant(k), value, Source::Register(t)));
                }
                Op::NewTable { a, array, hash } => {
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
                    step!(self.index_into(object, key, Source::Register(t), reg(a)));
                }
                Op::Arith { op, a, b, c } => {
                    let (x, y) = (rk(self, b), rk(self, c));
                    // The common ones here, without the call.
                    let fast = match (op, x.0, y.0) {
                        (ArithOp::Add, Value::Int(x), Value::Int(y)) => {
                            Ok(Value::Int(x.wrapping_add(y)))
                        }
                        (ArithOp::Sub, Value::Int(x), Value::Int(y)) => {
                            Ok(Value::Int(x.wrapping_sub(y)))
                        }
                        (ArithOp::Mul, Value::Int(x), Value::Int(y)) => {
                            Ok(Value::Int(x.wrapping_mul(y)))
                        }
                        // Where the divisor is positive, Lua's is this one.
                        (ArithOp::Mod, Value::Int(x), Value::Int(y @ 1..)) => {
                            Ok(Value::Int(x.rem_euclid(y)))
                        }
                        (ArithOp::Add, Value::Float(x), Value::Float(y)) => Ok(Value::Float(x + y)),
                        (ArithOp::Sub, Value::Float(x), Value::Float(y)) => Ok(Value::Float(x - y)),
                        (ArithOp::Mul, Value::Float(x), Value::Float(y)) => Ok(Value::Float(x * y)),
                        (ArithOp::Div, Value::Float(x), Value::Float(y)) => Ok(Value::Float(x / y)),
                        (_, x, y) => ops::arithmetic(op, x, y),
                    };
                    match fast {
                        Ok(v) => set!(a, v),
                        Err(ops::ArithError::ModByZero) => {
                            return Err(self.error("attempt to perform 'n%0'"));
                        }
                        Err(ops::ArithError::DivByZero) => {
                            return Err(self.error("attempt to divide by zero"));
                        }
                        Err(ops::ArithError::NotNumbers) => {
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
                Op::Jmp { offset } => self.jump_to((pc as isize + 1 + offset as isize) as usize),
                Op::Eq { b, c, k } => {
                    let (x, y) = (rk(self, b).0, rk(self, c).0);
                    step!(self.equal(x, y, k));
                }
                Op::Lt { b, c, k } => {
                    let (x, y) = (rk(self, b).0, rk(self, c).0);
                    step!(self.order(x, y, false, k));
                }
                Op::Le { b, c, k } => {
                    let (x, y) = (rk(self, b).0, rk(self, c).0);
                    step!(self.order(x, y, true, k));
                }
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
                    if b != 0 {
                        self.thread.top = reg(a) + b as usize;
                    }
                    let wanted = (c as usize).checked_sub(1);
                    let then = Then::Results { wanted };
                    if let Some(step) = self.call_and_go_on(reg(a), then, false)? {
                        return Ok(step);
                    }
                }
                Op::TailCall { a, b } => {
                    if b != 0 {
                        self.thread.top = reg(a) + b as usize;
                    }
                    return self.tail_call(reg(a));
                }
                Op::Return { a, b } => {
                    let first = reg(a);
                    let n = match b {
                        0 => self.thread.top - first,
                        b => b as usize - 1,
                    };
                    if let Some(step) = self.close_one(base, first + n) {
                        return step;
                    }
                    self.close_upvalues(base);
                    self.thread.top = first + n;
                    return self.finish(n);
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
                }
                Op::TForCall { a, c } => {
                    let at = reg(a) + 4;
                    self.thread.stack.copy_within(reg(a)..reg(a) + 3, at);
                    self.thread.top = at + 3;
                    let then = Then::Results {
                        wanted: Some(c as usize),
                    };
                    if let Some(step) = self.call_and_go_on(at, then, true)? {
                        return Ok(step);
                    }
                }
                Op::TForLoop { a, offset } => {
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
                    // Room for the function and its upvalues at once: `closure` cannot collect half way.
                    let upvalues = proto
                        .protos
                        .get(index as usize)
                        .map_or(0, |p| p.upvalues.len());
                    self.make_room(32 + 48 * upvalues, &[])?;
                    let function = self.closure(&proto, index)?;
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
