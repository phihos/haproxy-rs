//! `hlua_traceback()`: the call stack on one line.

use crate::value::ThreadRef;
use crate::vm::Lua;
use crate::vm::debug::{FrameInfo, FrameType};

pub(crate) fn traceback(lua: &Lua, thread: ThreadRef) -> Vec<u8> {
    join(&lua.traceback(thread), ", ")
}

/// The same with a line for each call, as a dump of a thread has it.
pub(crate) fn lines(lua: &Lua, thread: ThreadRef) -> Vec<u8> {
    join(&lua.traceback(thread), "\n")
}

fn join(frames: &[FrameInfo], between: &str) -> Vec<u8> {
    let mut parts = Vec::new();
    for frame in frames {
        let line = frame.current_line.unwrap_or(0);
        if line == 0 && frame.what == FrameType::Host && frame.name.is_none() {
            continue;
        }
        let mut text = frame.short_src.clone();
        if line > 0 {
            text.push_str(&format!(":{line}: "));
        } else {
            text.push_str(": ");
        }
        match (&frame.name, frame.what) {
            (Some((kind, name)), _) => text.push_str(&format!("in {kind} '{name}'")),
            (None, FrameType::Main) => text.push_str("in main chunk"),
            (None, FrameType::Lua) => {
                text.push_str(&format!("in function line {}", frame.line_defined));
            }
            (None, FrameType::Host) => text.push('?'),
        }
        if frame.tail_call {
            text.push_str(" ...");
        }
        parts.push(text);
    }
    parts.join(between).into_bytes()
}
