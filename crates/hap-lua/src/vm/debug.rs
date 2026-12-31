//! What errors and tracebacks say about the running code: names of values and functions, and positions
//! (`ldebug.c`, `lauxlib.c`).

use super::ops::Source;
use super::thread::{FrameKind, Then, Thread};
use super::{Event, Lua};
use crate::bytecode::{Op, Proto, Rk};
use crate::compiler::chunk_id;
use crate::error::LuaError;
use crate::value::{ThreadRef, Value};

/// What a frame is, for a traceback.
#[derive(Clone, PartialEq, Debug)]
pub struct FrameInfo {
    /// The chunk name as messages show it; `[C]` for host functions.
    pub short_src: String,
    /// The line being executed, or `None` for host functions.
    pub current_line: Option<u32>,
    /// The line of the `function` keyword; 0 for a main chunk.
    pub line_defined: u32,
    pub what: FrameType,
    /// How the function was called: `("global", "f")`, `("method", "m")`, ...
    pub name: Option<(&'static str, String)>,
    /// The name of the function among the loaded libraries.
    pub global_name: Option<String>,
    pub tail_call: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FrameType {
    Lua,
    /// A host function.
    Host,
    /// The main function of a chunk.
    Main,
}

/// The last instruction before `last` that wrote `reg`, if that is certain.
fn find_writer(proto: &Proto, last: usize, reg: usize) -> Option<usize> {
    let mut writer = None;
    // Code before this is conditional.
    let mut jump_target = 0;
    for pc in 0..last {
        let op = proto.code[pc];
        let writes = match op {
            Op::LoadNil { a, n } => (a as usize..=a as usize + n as usize).contains(&reg),
            Op::TForCall { a, .. } => reg >= a as usize + 2,
            Op::Call { a, .. } | Op::TailCall { a, .. } => reg >= a as usize,
            Op::Jmp { offset, .. } => {
                let target = (pc as isize + 1 + offset as isize) as usize;
                if target <= last && target > jump_target {
                    jump_target = target;
                }
                false
            }
            _ => op.target().is_some_and(|a| a as usize == reg),
        };
        if writes {
            writer = (pc >= jump_target).then_some(pc);
        }
    }
    writer
}

impl Lua {
    fn constant_name(&self, proto: &Proto, k: u32) -> String {
        match proto.constants.get(k as usize) {
            Some(&Value::Str(s)) => c_text(self.heap.str(s)),
            _ => "?".to_string(),
        }
    }

    /// `(kind, name)` of the value register `reg` holds at `pc`.
    fn object_name(&self, proto: &Proto, pc: usize, reg: usize) -> Option<(&'static str, String)> {
        if let Some(name) = proto.local_name(reg, pc) {
            return Some(("local", name.to_string()));
        }
        let pc = find_writer(proto, pc, reg)?;
        let global_or_field = |table: Option<&str>| {
            if table == Some("_ENV") {
                "global"
            } else {
                "field"
            }
        };
        let table_kind = |t: u8| {
            let table = self.object_name(proto, pc, t as usize);
            global_or_field(table.as_ref().map(|(_, n)| n.as_str()))
        };
        let constant_register = |r: u8| match self.object_name(proto, pc, r as usize) {
            Some(("constant", name)) => name,
            _ => "?".to_string(),
        };
        match proto.code[pc] {
            Op::Move { a, b } if b < a => self.object_name(proto, pc, b as usize),
            Op::GetTabUp { up, k, .. } => Some((
                global_or_field(proto.upvalue_names.get(up as usize).map(|n| &**n)),
                self.constant_name(proto, k),
            )),
            Op::GetTable { t, key, .. } => {
                let name = constant_register(key);
                Some((table_kind(t), name))
            }
            Op::GetI { .. } => Some(("field", "integer index".to_string())),
            Op::GetField { t, k, .. } => Some((table_kind(t), self.constant_name(proto, k))),
            Op::GetUpval { up, .. } => {
                Some(("upvalue", proto.upvalue_names.get(up as usize)?.to_string()))
            }
            Op::LoadK { k, .. } => match proto.constants.get(k as usize) {
                Some(&Value::Str(s)) => Some(("constant", c_text(self.heap.str(s)))),
                _ => None,
            },
            Op::Method { key, .. } => {
                let name = match key {
                    Rk::K(k) => self.constant_name(proto, k),
                    Rk::R(r) => constant_register(r),
                };
                Some(("method", name))
            }
            _ => None,
        }
    }

    /// The prototype and current instruction of the Lua frame at `index` of the running thread.
    fn lua_position<'a>(&'a self, thread: &Thread, index: usize) -> Option<(&'a Proto, usize)> {
        match &thread.frames.get(index)?.kind {
            FrameKind::Lua(f) => Some((self.heap.proto(f.closure)?, f.pc.saturating_sub(1))),
            FrameKind::Host(_) => None,
        }
    }

    /// How the function in frame `index` was called, from the code of its caller.
    fn function_name(&self, thread: &Thread, index: usize) -> Option<(&'static str, String)> {
        let frame = thread.frames.get(index)?;
        if frame.tail {
            return None;
        }
        if let Then::Hook { .. } = frame.then {
            return Some(("hook", "?".to_string()));
        }
        if let Then::Finalizer { .. } = frame.then {
            return Some(("metamethod", "__gc".to_string()));
        }
        self.call_name(thread, index.checked_sub(1)?)
    }

    /// The name of what the instruction running in frame `caller` calls.
    fn call_name(&self, thread: &Thread, caller: usize) -> Option<(&'static str, String)> {
        let (proto, pc) = self.lua_position(thread, caller)?;
        let event = match *proto.code.get(pc)? {
            Op::Call { a, .. } | Op::TailCall { a, .. } => {
                return self.object_name(proto, pc, a as usize);
            }
            Op::TForCall { .. } => return Some(("for iterator", "for iterator".to_string())),
            Op::Method { .. }
            | Op::GetTabUp { .. }
            | Op::GetTable { .. }
            | Op::GetI { .. }
            | Op::GetField { .. } => Event::Index,
            Op::SetTabUp { .. } | Op::SetTable { .. } | Op::SetI { .. } | Op::SetField { .. } => {
                Event::NewIndex
            }
            Op::Arith { op, .. } | Op::Unary { op, .. } => {
                use crate::bytecode::ArithOp::*;
                match op {
                    Add => Event::Add,
                    Sub => Event::Sub,
                    Mul => Event::Mul,
                    Mod => Event::Mod,
                    Pow => Event::Pow,
                    Div => Event::Div,
                    IDiv => Event::IDiv,
                    BAnd => Event::BAnd,
                    BOr => Event::BOr,
                    BXor => Event::BXor,
                    Shl => Event::Shl,
                    Shr => Event::Shr,
                    Unm => Event::Unm,
                    BNot => Event::BNot,
                }
            }
            Op::Len { .. } => Event::Len,
            Op::Concat { .. } => Event::Concat,
            Op::Eq { .. } => Event::Eq,
            Op::Lt { .. } => Event::Lt,
            Op::Le { .. } => Event::Le,
            Op::Close { .. } | Op::Return { .. } => Event::Close,
            _ => return None,
        };
        Some(("metamethod", event.name().to_string()))
    }

    /// `chunk:line:` of the frame `level` calls up (0 is the running function), or nothing for host functions.
    pub(crate) fn position(&self, level: usize) -> Vec<u8> {
        let frames = &self.thread.frames;
        let found = frames
            .len()
            .checked_sub(level + 1)
            .and_then(|i| self.lua_position(&self.thread, i));
        match found {
            Some((proto, pc)) => {
                format!("{}:{}: ", chunk_id(&proto.source), proto.lines[pc]).into_bytes()
            }
            None => Vec::new(),
        }
    }

    /// A runtime error with the position of the running Lua function, if it is one (`luaG_runerror`).
    pub(crate) fn error(&mut self, message: &str) -> LuaError {
        let mut text = self.position(0);
        text.extend_from_slice(message.as_bytes());
        match self.intern_collecting(&text) {
            Ok(value) => LuaError::runtime(value),
            Err(e) => e,
        }
    }

    /// The name of the upvalue or register `source` in the running function, as ` (kind 'name')`.
    fn describe(&self, source: Source) -> String {
        let last = self.thread.frames.len().checked_sub(1);
        let Some((proto, pc)) = last.and_then(|i| self.lua_position(&self.thread, i)) else {
            return String::new();
        };
        let found = match source {
            Source::Register(r) => self.object_name(proto, pc, r as usize),
            Source::Upvalue(u) => proto
                .upvalue_names
                .get(u as usize)
                .map(|n| ("upvalue", n.to_string())),
            Source::None => None,
        };
        found.map_or(String::new(), |(kind, name)| format!(" ({kind} '{name}')"))
    }

    pub(crate) fn register_of_slot(&self, slot: usize) -> Source {
        match self.thread.frames.last().map(|f| &f.kind) {
            Some(FrameKind::Lua(f)) if slot >= f.base && slot < f.top => {
                Source::Register((slot - f.base) as u8)
            }
            _ => Source::None,
        }
    }

    pub(crate) fn type_error(&mut self, value: Value, source: Source, what: &str) -> LuaError {
        let message = format!(
            "attempt to {what} a {} value{}",
            self.type_name(value),
            self.describe(source)
        );
        self.error(&message)
    }

    pub(crate) fn call_error(&mut self, value: Value) -> LuaError {
        let caller = self.thread.frames.len().checked_sub(1);
        let name = caller.and_then(|i| self.call_name(&self.thread, i));
        let extra = name.map_or(String::new(), |(kind, name)| format!(" ({kind} '{name}')"));
        let message = format!("attempt to call a {} value{extra}", self.type_name(value));
        self.error(&message)
    }

    pub(crate) fn integer_error(&mut self, source: Source) -> LuaError {
        let message = format!(
            "number{} has no integer representation",
            self.describe(source)
        );
        self.error(&message)
    }

    pub(crate) fn order_error(&mut self, a: Value, b: Value) -> LuaError {
        let (a, b) = (self.type_name(a), self.type_name(b));
        let message = if a == b {
            format!("attempt to compare two {a} values")
        } else {
            format!("attempt to compare {a} with {b}")
        };
        self.error(&message)
    }

    pub(crate) fn for_error(&mut self, value: Value, what: &str) -> LuaError {
        let what = if what == "initial" {
            "initial value"
        } else {
            what
        };
        let message = format!(
            "bad 'for' {what} (number expected, got {})",
            self.type_name(value)
        );
        self.error(&message)
    }

    /// The name under which a function is found in the loaded libraries (`pushglobalfuncname`).
    pub(crate) fn global_function_name(&self, function: Value) -> Option<String> {
        let loaded = self.heap.table(self.loaded)?;
        for (name, module) in loaded.iter() {
            let Value::Str(name) = name else {
                continue;
            };
            let name = c_text(self.heap.str(name));
            if module == function {
                return Some(name);
            }
            let Value::Table(t) = module else {
                continue;
            };
            let Some(table) = self.heap.table(t) else {
                continue;
            };
            let field = table.iter().find_map(|(k, v)| match k {
                Value::Str(k) if v == function => Some(c_text(self.heap.str(k))),
                _ => None,
            });
            if let Some(field) = field {
                return Some(if name == "_G" {
                    field
                } else {
                    format!("{name}.{field}")
                });
            }
        }
        None
    }

    /// The name and argument adjustment of the running host function, for argument errors.
    pub(crate) fn running_name(&self) -> (Option<(&'static str, String)>, Value) {
        let last = self.thread.frames.len().checked_sub(1);
        let function = match self.thread.frames.last().map(|f| &f.kind) {
            Some(FrameKind::Host(f)) => Value::Function(f.function),
            _ => Value::Nil,
        };
        (
            last.and_then(|i| self.function_name(&self.thread, i)),
            function,
        )
    }

    fn frame_info(&self, thread: &Thread, index: usize) -> FrameInfo {
        let frame = &thread.frames[index];
        let name = self.function_name(thread, index);
        let tail_call = frame.tail;
        match &frame.kind {
            FrameKind::Lua(f) => {
                let pc = f.pc.saturating_sub(1);
                let proto = self.heap.proto(f.closure).cloned().unwrap_or_default();
                FrameInfo {
                    short_src: chunk_id(&proto.source),
                    current_line: proto.lines.get(pc).copied(),
                    line_defined: proto.line_defined,
                    what: if proto.line_defined == 0 {
                        FrameType::Main
                    } else {
                        FrameType::Lua
                    },
                    name,
                    global_name: self.global_function_name(Value::Function(f.closure)),
                    tail_call,
                }
            }
            FrameKind::Host(f) => FrameInfo {
                short_src: "[C]".to_string(),
                current_line: None,
                line_defined: 0,
                what: FrameType::Host,
                name,
                global_name: self.global_function_name(Value::Function(f.function)),
                tail_call,
            },
        }
    }

    /// The call frames of a coroutine, the innermost first.
    pub fn traceback(&self, thread: ThreadRef) -> Vec<FrameInfo> {
        (0..self.depth_of(thread))
            .filter_map(|level| self.frame_at(thread, level))
            .collect()
    }

    /// How many call frames a coroutine has.
    pub(crate) fn depth_of(&self, thread: ThreadRef) -> usize {
        self.frames_of(thread).map_or(0, |t| t.frames.len())
    }

    /// The call frame `level` calls up from the innermost, without looking at the others.
    pub(crate) fn frame_at(&self, thread: ThreadRef, level: usize) -> Option<FrameInfo> {
        let t = self.frames_of(thread)?;
        let index = t.frames.len().checked_sub(level.checked_add(1)?)?;
        Some(self.frame_info(t, index))
    }

    pub(crate) fn frames_of(&self, thread: ThreadRef) -> Option<&Thread> {
        if thread == self.thread_ref {
            Some(&self.thread)
        } else {
            self.state_of(thread)
        }
    }
}

/// A string as `printf("%s")` shows it: up to the first NUL.
pub(crate) fn c_text(s: &[u8]) -> String {
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf8_lossy(&s[..end]).into_owned()
}
