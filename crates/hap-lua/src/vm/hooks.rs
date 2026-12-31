//! The hook a script sets with `debug.sethook` (`ldblib.c`, `luaG_traceexec`,
//! `luaD_hookcall`). A coroutine has one hook: the script's takes the place of
//! the host's, until the host installs its own again.

use super::thread::{AfterHook, FrameKind, Then};
use super::{Lua, call::Stepped};
use crate::bytecode::{ArithOp, Op, Rk};
use crate::number::float_to_int;
use crate::value::{ThreadRef, Value};

pub(crate) const CALL: u8 = 1;
pub(crate) const RETURN: u8 = 2;
pub(crate) const LINE: u8 = 4;
pub(crate) const COUNT: u8 = 8;

/// What `debug.sethook` has set on a coroutine.
#[derive(Clone)]
pub(crate) struct ScriptHook {
    /// `None` in a coroutine made under a hook: it has the mask and the count,
    /// but no function of its own to call.
    pub function: Option<Value>,
    /// 0 when the script has turned hooks off.
    pub mask: u8,
    pub count: i32,
    /// Instructions until the next `count` event.
    left: i32,
    /// How many of the events of the next instruction have been seen to.
    seen: u8,
    /// The depth of the frame whose generic `for` has just been entered: its first call of the iterator
    /// is part of the instruction which entered.
    entered: Option<usize>,
    /// C follows an arithmetic instruction by another which calls the metamethod or converts strings,
    /// and tells the hooks of it: whether these are the events of that one, and whether a `count` was
    /// among them.
    second: Second,
}

#[derive(Clone, Copy, PartialEq)]
enum Second {
    No,
    Due,
    Counted,
}

impl ScriptHook {
    pub fn inherited(&self) -> ScriptHook {
        ScriptHook {
            function: None,
            left: self.count,
            seen: 0,
            entered: None,
            second: Second::No,
            ..self.clone()
        }
    }
}

impl Lua {
    /// Sets or, with no `function` or an empty mask, removes the hook of
    /// `thread` (`lua_sethook`).
    pub(crate) fn set_script_hook(
        &mut self,
        thread: ThreadRef,
        function: Option<Value>,
        mask: u8,
        count: i32,
    ) {
        let current = thread == self.thread_ref;
        let target = match current {
            true => Some(&mut self.thread),
            false => self.heap.threads.get_mut(thread.index()),
        };
        let Some(target) = target else {
            return;
        };
        // A new hook does not see where the running code already is.
        for frame in &mut target.frames {
            if let FrameKind::Lua(f) = &mut frame.kind {
                f.hook_pc = match f.pc {
                    0 => 0,
                    pc => u32::try_from(pc + 1).unwrap_or(u32::MAX),
                };
            }
        }
        target.hook_count = 0;
        target.script = Some(Box::new(ScriptHook {
            function: function.filter(|_| mask != 0),
            mask,
            count,
            left: count,
            seen: 0,
            entered: None,
            second: Second::No,
        }));
        if current {
            self.follow_script_hook();
        }
        if thread == self.root {
            self.return_trap = false;
        }
    }

    /// Sets the count of instructions up to the next stop of the run loop by
    /// what the running thread has: a script's hook to call, one which the
    /// script has removed, or the host's.
    pub(super) fn follow_script_hook(&mut self) {
        match &self.thread.script {
            Some(script) if script.mask != 0 => self.trap_each_instruction(),
            // Neither stops the loop (`lua_sethook` with no mask): the host's
            // hook is gone too, until it is installed again.
            Some(_) => {
                self.untrapped.get_or_insert(self.countdown);
                self.countdown = u64::MAX;
            }
            None => self.countdown = self.untrapped.take().unwrap_or(self.countdown),
        }
    }

    /// Makes the run loop stop before the next instruction, keeping the
    /// count of the host's hook for the threads without a script's.
    fn trap_each_instruction(&mut self) {
        if self.untrapped.is_none() {
            self.untrapped = Some(self.countdown);
        }
        self.countdown = 0;
    }

    /// Before an instruction at which the run loop has stopped for a script's
    /// hook. Gives the step which calls the hook, if a call is due.
    pub(super) fn script_trap(&mut self) -> Option<Stepped> {
        if !self.thread.script.as_ref().is_some_and(|s| s.mask != 0) {
            self.follow_script_hook();
            return None;
        }
        // The one instruction, after which the loop stops again.
        self.countdown = 1;
        let (event, line) = self.due_event()?;
        // The frame says where it is as if the instruction had been read.
        if let Some(FrameKind::Lua(f)) = self.thread.frames.last_mut().map(|f| &mut f.kind) {
            f.pc += 1;
        }
        self.countdown = 0;
        Some(self.call_hook(event, line, AfterHook::Instruction))
    }

    fn due_event(&mut self) -> Option<(&'static str, Option<u32>)> {
        let off = self.thread.hooks_off();
        let depth = self.thread.frames.len();
        let tbc = self.thread.to_close.last().copied();
        let script = self.thread.script.as_mut()?;
        let frame = self.thread.frames.last_mut()?;
        let tail = frame.tail;
        let FrameKind::Lua(f) = &mut frame.kind else {
            return None;
        };
        let wanted = script.function.is_some();
        if off || script.seen == 0 {
            let code = &self.heap.proto(f.closure)?.code;
            if untraced(code, f.pc, script.entered == Some(depth)) {
                // The return from the iterator leaves C's `oldpc` here all the same.
                if script.entered == Some(depth)
                    && matches!(code.get(f.pc), Some(Op::TForCall { .. }))
                {
                    f.hook_pc = u32::try_from(f.pc + 2).unwrap_or(u32::MAX);
                }
                script.entered = None;
                return None;
            }
            // After a tail call of a function of the library C returns at once: only the `return`
            // of this function is told of.
            let at_once_back = matches!(code.get(f.pc), Some(Op::Return { .. }))
                && matches!(
                    f.pc.checked_sub(1).and_then(|p| code.get(p)),
                    Some(Op::TailCall { .. })
                );
            if at_once_back {
                script.seen = 2;
            }
            // In a hook or a finalizer no event is given, but the instructions count.
            if off {
                if at_once_back {
                    script.seen = 0;
                    return None;
                }
                if matches!(code.get(f.pc), Some(Op::TForPrep { .. })) {
                    script.entered = Some(depth);
                }
                // The second instruction of an arithmetic one counts here too.
                let second = match code.get(f.pc) {
                    Some(&Op::Arith { op, b, c, .. }) => {
                        let proto = self.heap.proto(f.closure)?;
                        let operand = |operand| match operand {
                            Rk::R(r) => self.thread.stack.get(f.base + r as usize).copied(),
                            Rk::K(k) => proto.constants.get(k as usize).copied(),
                        };
                        !at_once(op, operand(b)?, operand(c)?)
                    }
                    _ => false,
                };
                for _ in 0..1 + u8::from(second) {
                    script.left -= 1;
                    if script.left <= 0 {
                        script.left = script.count;
                    }
                }
                return None;
            }
        }
        loop {
            let seen = script.seen;
            script.seen += 1;
            match seen {
                0 => {
                    if f.hook_pc == 0 {
                        f.hook_pc = 1;
                        if wanted && script.mask & CALL != 0 {
                            script.seen = 0;
                            let event = if tail { "tail call" } else { "call" };
                            return Some((event, None));
                        }
                    }
                    if script.mask & COUNT != 0 {
                        script.left -= 1;
                        if script.left <= 0 {
                            script.left = script.count;
                            if wanted {
                                if script.second == Second::Due {
                                    script.second = Second::Counted;
                                }
                                return Some(("count", None));
                            }
                        }
                    }
                }
                1 => {
                    if script.mask & LINE != 0 {
                        let last = (f.hook_pc as usize).checked_sub(2);
                        let lines = &self.heap.proto(f.closure)?.lines;
                        let new = last
                            .is_none_or(|last| f.pc <= last || lines.get(f.pc) != lines.get(last));
                        f.hook_pc = u32::try_from(f.pc + 2).unwrap_or(u32::MAX);
                        // The second instruction of an arithmetic one is on its line, and after it.
                        let new = match script.second {
                            Second::No => new,
                            Second::Due => false,
                            Second::Counted => true,
                        };
                        if wanted && new {
                            return Some(("line", lines.get(f.pc).copied()));
                        }
                    }
                }
                2 => {
                    // A `return` which has something to close runs again.
                    if wanted
                        && script.mask & RETURN != 0
                        && matches!(
                            self.heap.proto(f.closure)?.code.get(f.pc),
                            Some(Op::Return { .. })
                        )
                        && tbc.is_none_or(|slot| slot < f.base)
                    {
                        return Some(("return", None));
                    }
                }
                _ => {
                    script.seen = 0;
                    let proto = self.heap.proto(f.closure)?;
                    match proto.code.get(f.pc) {
                        Some(Op::TForPrep { .. }) => script.entered = Some(depth),
                        Some(&Op::Arith { op, b, c, .. }) if script.second == Second::No => {
                            let operand = |operand| match operand {
                                Rk::R(r) => self.thread.stack.get(f.base + r as usize).copied(),
                                Rk::K(k) => proto.constants.get(k as usize).copied(),
                            };
                            if !at_once(op, operand(b)?, operand(c)?) {
                                script.second = Second::Due;
                                continue;
                            }
                        }
                        _ => {}
                    }
                    script.second = Second::No;
                    return None;
                }
            }
        }
    }

    /// The instruction which runs again has had its `count` and `line` events.
    pub(super) fn hook_has_seen_it(&mut self) {
        if let Some(script) = &mut self.thread.script {
            script.seen = 2;
        }
    }

    /// Whether the script's hook wants to hear of `event` now.
    pub(super) fn hook_wants(&self, event: u8) -> bool {
        self.thread.script.as_ref().is_some_and(|script| {
            script.function.is_some() && script.mask & event != 0 && !self.thread.hooks_off()
        })
    }

    /// Calls the hook above the running frame.
    pub(super) fn call_hook(
        &mut self,
        event: &'static str,
        line: Option<u32>,
        after: AfterHook,
    ) -> Stepped {
        let function = self.thread.script.as_ref().and_then(|s| s.function);
        let name = self.intern_collecting(event.as_bytes())?;
        let line = line.map_or(Value::Nil, |line| Value::Int(line.into()));
        let top = self.thread.top;
        let at = self.thread.live_top();
        self.thread.top = at;
        self.push_all(&[function.unwrap_or_default(), name, line])?;
        let called = self.call_frame(at, at, Then::Hook { top, after }, true, true, false);
        self.thread.hook_failed |= called.is_err();
        called
    }
}

/// Whether arithmetic on these two is done by the one instruction.
fn at_once(op: ArithOp, x: Value, y: Value) -> bool {
    let bits = matches!(
        op,
        ArithOp::BAnd | ArithOp::BOr | ArithOp::BXor | ArithOp::Shl | ArithOp::Shr
    );
    [x, y].iter().all(|&v| match v {
        Value::Int(_) => true,
        Value::Float(f) => !bits || float_to_int(f).is_some(),
        _ => false,
    })
}

/// Whether C runs the instruction at `pc` as a part of the one before it, so that no hook hears of it: the
/// jump after a test which holds, and the instructions of a generic `for` which follow each other.
fn untraced(code: &[Op], pc: usize, entered: bool) -> bool {
    let before = pc.checked_sub(1).and_then(|before| code.get(before));
    match code.get(pc) {
        Some(Op::Jmp { .. }) => matches!(
            before,
            Some(
                Op::Eq { .. }
                    | Op::Lt { .. }
                    | Op::Le { .. }
                    | Op::Test { .. }
                    | Op::TestSet { .. }
            )
        ),
        Some(Op::TForLoop { .. }) => matches!(before, Some(Op::TForCall { .. })),
        Some(Op::TForCall { .. }) => entered,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use crate::{Hook, Lua, Resume, Value};

    /// The instructions liblua counts for a chunk, asked with a count hook of 1: the host's hook
    /// counts what C fetches, so that a run is preempted where C preempts it.
    #[test]
    fn the_host_hook_counts_as_liblua_does() {
        let cases: &[(&str, u64)] = &[
            (
                r#"local x = 0 for i = 1, 20 do if i < 10 then x = x + 1 end end"#,
                55,
            ),
            (
                r#"local x, i = 0, 0 while i < 20 do i = i + 1 if i == 3 or i > 17 then x = x + 1 end end"#,
                91,
            ),
            (r#"local i = 0 repeat i = i + 1 until i >= 20"#, 42),
            (
                r#"local a, b = 1, false for i = 1, 20 do local c = b or a local d = a and i end"#,
                107,
            ),
            (r#"local t = {1,2,3,4,5} for k, v in pairs(t) do end"#, 18),
            (
                r#"for k, v in ipairs({}) do end for k, v in ipairs({1,2}) do for a, b in ipairs({1}) do end end"#,
                32,
            ),
            (
                r#"local function f(x) return tostring(x) end for i = 1, 20 do f(i) end"#,
                146,
            ),
            (
                r#"local function f(x) return select('#', x) end local function g(x) return f(x) end for i = 1, 20 do g(i) end"#,
                227,
            ),
            (
                r#"local t = setmetatable({}, {__add = function(a, b) return 1 end}) for i = 1, 20 do local x = t + i end"#,
                111,
            ),
            (
                r#"local s = '10' for i = 1, 20 do local x = s + i local y = s * 2.5 local z = -s end"#,
                126,
            ),
            (
                r#"local mt = {__lt = function() return true end, __eq = function() return true end} local a, b = setmetatable({}, mt), setmetatable({}, mt) for i = 1, 20 do if a < b then end if a == b then end end"#,
                158,
            ),
            (
                r#"local function f(n) if n > 0 then return f(n - 1) end return math.abs(n) end f(30)"#,
                130,
            ),
        ];
        for (source, expected) in cases {
            let mut lua = Lua::new();
            lua.open_all().expect("libraries");
            let function = lua.load(source.as_bytes(), b"=count").unwrap();
            let thread = lua.create_thread(function).unwrap();
            lua.create_ref(Value::Thread(thread)).unwrap();
            lua.set_hook(1 << 40, |_| Hook::Continue);
            let before = lua.countdown;
            assert!(matches!(lua.resume(thread, &[]), Resume::Done(_)));
            // The coroutine's own count, put aside when it ended.
            let left = lua.state_of(thread).and_then(|t| t.host_left).unwrap();
            assert_eq!(before - left, *expected, "{source}");
        }
    }

    /// A slice runs one instruction less than the count; after a yield the first time the count
    /// runs out passes, as haproxy with `tune.lua.forced-yield 20` does.
    #[test]
    fn the_slices_of_a_forced_yield_are_those_of_c() {
        let source: String = (1..=200).map(|i| format!("p = {i}\n")).collect();
        let mut lua = Lua::new();
        lua.open_all().expect("libraries");
        let function = lua.load(source.as_bytes(), b"=slices").unwrap();
        let thread = lua.create_thread(function).unwrap();
        lua.create_ref(Value::Thread(thread)).unwrap();
        let mut reached = Vec::new();
        loop {
            lua.set_hook(20, |_| Hook::Yield);
            let outcome = lua.resume(thread, &[]);
            let globals = lua.globals();
            let p = lua.get_field(globals, "p").unwrap();
            if outcome != Resume::Preempted {
                break;
            }
            reached.push(p);
        }
        let expected = [19, 58, 97, 136, 175].map(Value::Int);
        assert_eq!(reached, expected);
    }

    /// A hook which asks for the trap is called again at each return, one which does not only after
    /// the whole count.
    #[test]
    fn a_hook_is_trapped_to_returns_only_when_it_asks() {
        let source = b"local function f() end
tostring(setmetatable({}, {__tostring = function() for i = 1, 10000 do f() end return '' end}))";
        let calls_of = |answer: fn() -> Hook| {
            let calls = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
            let counter = calls.clone();
            let mut lua = Lua::new();
            lua.open_all().expect("libraries");
            let function = lua.load(source, b"=count").unwrap();
            let thread = lua.create_thread(function).unwrap();
            lua.create_ref(Value::Thread(thread)).unwrap();
            lua.set_hook(1000, move |_| {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                answer()
            });
            assert!(matches!(lua.resume(thread, &[]), Resume::Done(_)));
            calls.load(std::sync::atomic::Ordering::Relaxed)
        };
        // 40,000 instructions or so.
        assert!(calls_of(|| Hook::Continue) <= 45);
        assert!(calls_of(|| Hook::Trap) > 9000);
    }

    /// Where a script which calls metamethods, unyieldable ones too, and tail calls is preempted:
    /// as `scripts/slices.py` of compare-with-liblua says of liblua.
    #[test]
    fn a_forced_yield_waits_for_the_return_after_an_unyieldable_call() {
        let source = "p = 0
local m = setmetatable({}, {__add = function() return 1 end,
  __tostring = function() local x = 1 x = x + 1 x = x + 1 return 'm' end})
local function r(n) if n > 0 then return r(n - 1) end return math.abs(n) end
for i = 1, 12 do
p = p + 1 local a = m + 1
p = p + 1 local s = tostring(m)
p = p + 1 r(2)
end";
        let mut lua = Lua::new();
        lua.open_all().expect("libraries");
        let function = lua.load(source.as_bytes(), b"=slices").unwrap();
        let thread = lua.create_thread(function).unwrap();
        lua.create_ref(Value::Thread(thread)).unwrap();
        let mut reached = Vec::new();
        loop {
            lua.set_hook(20, |yieldable| match yieldable {
                true => Hook::Yield,
                false => Hook::Trap,
            });
            if lua.resume(thread, &[]) != Resume::Preempted {
                break;
            }
            let globals = lua.globals();
            reached.push(lua.get_field(globals, "p").unwrap());
        }
        let expected = [
            1, 3, 4, 6, 7, 9, 10, 12, 13, 15, 16, 18, 19, 21, 22, 24, 25, 27, 28, 30, 31, 33, 34,
            36,
        ];
        assert_eq!(reached, expected.map(Value::Int));
    }
}
