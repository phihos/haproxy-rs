//! The string library (`lstrlib.c`): plain functions here, patterns, `format` and `pack` in their own modules.
//! Characters are classified as in the C locale.

mod format;
mod pack;
mod pattern;

use std::ops::Range;
use std::sync::Arc;

use super::buffer::{Buffer, room_for_copy};
use super::{LibFn, register, set_leaves, set_make_leaves};
use crate::error::LuaError;
use crate::value::{StrRef, Type, Value};
use crate::vm::thread::MAX_STACK;
use crate::vm::{Action, CallStatus, Event, HostFn, Lua, ProtectedBy, SHORT_RESULT};

type Outcome = Result<Action, LuaError>;

/// The largest string `rep` builds (`MAXSIZE`).
const MAX_SIZE: u64 = i32::MAX as u64;

fn give(lua: &mut Lua, value: Value) -> Outcome {
    lua.push(value)?;
    Ok(Action::Return(1))
}

fn give_bytes(lua: &mut Lua, bytes: &[u8]) -> Outcome {
    let value = lua.intern_collecting(bytes)?;
    give(lua, value)
}

/// A position counted from the end when negative, clipped to 1 or more (`posrelatI`).
fn start_position(pos: i64, len: usize) -> usize {
    if pos > 0 {
        pos as usize
    } else if pos == 0 || pos < -(len as i64) {
        1
    } else {
        len - pos.unsigned_abs() as usize + 1
    }
}

/// An optional end position, clipped to `0 ..= len` (`getendpos`).
fn end_position(lua: &mut Lua, index: usize, default: i64, len: usize) -> Result<usize, LuaError> {
    let pos = lua.opt_integer(index, default)?;
    Ok(clipped_end(pos, len))
}

fn str_len(lua: &mut Lua) -> Outcome {
    let s = lua.check_bytes(1)?;
    give(lua, Value::Int(s.len() as i64))
}

fn len_at_once(lua: &Lua, args: &[Value]) -> Option<(Value, u32)> {
    let bytes = lua.bytes(*args.first()?)?;
    Some((Value::Int(bytes.len() as i64), 0))
}

/// `s:sub(i)` and `s:sub(i, j)` of integers, when the part is not empty.
fn sub_at_once(lua: &Lua, args: &[Value]) -> Option<(StrRef, Range<usize>)> {
    let (of, first, last) = match *args {
        [Value::Str(of), Value::Int(i)] | [Value::Str(of), Value::Int(i), Value::Nil] => {
            (of, i, -1)
        }
        [Value::Str(of), Value::Int(i), Value::Int(j)] => (of, i, j),
        _ => return None,
    };
    let len = lua.bytes(Value::Str(of))?.len();
    let start = start_position(first, len);
    let end = clipped_end(last, len);
    (start <= end).then(|| (of, start - 1..end))
}

/// `getendpos` of a position which is given.
fn clipped_end(pos: i64, len: usize) -> usize {
    if pos > len as i64 {
        len
    } else if pos >= 0 {
        pos as usize
    } else if pos < -(len as i64) {
        0
    } else {
        len - pos.unsigned_abs() as usize + 1
    }
}

/// `s:byte()` and `s:byte(i)`, when `i` is inside the string.
fn byte_at_once(lua: &Lua, args: &[Value]) -> Option<(Value, u32)> {
    let s = lua.bytes(*args.first()?)?;
    let first = match args {
        [_] | [_, Value::Nil] => 1,
        &[_, Value::Int(i)] => i,
        _ => return None,
    };
    let at = start_position(first, s.len());
    // The end is the position asked for, clipped as `end_position` clips it.
    let from_end = first < 0 && first >= -(s.len() as i64);
    if !(from_end || first > 0 && first <= s.len() as i64) {
        return None;
    }
    Some((Value::Int(i64::from(*s.get(at - 1)?)), 0))
}

fn sub(lua: &mut Lua) -> Outcome {
    let s = lua.check_bytes(1)?;
    let start = lua.check_integer(2)?;
    let start = start_position(start, s.len());
    let end = end_position(lua, 3, -1, s.len())?;
    if start <= end {
        lua.work_bytes(end - start);
        give_bytes(lua, &s[start - 1..end])
    } else {
        give_bytes(lua, b"")
    }
}

fn mapped(lua: &mut Lua, map: impl Fn(&[u8], &mut [u8])) -> Outcome {
    let s = lua.check_bytes(1)?;
    room_for_copy(lua, s.len())?;
    lua.work_bytes(s.len());
    let mut inline = [0; SHORT_RESULT];
    let mut heap = Vec::new();
    let out = match inline.get_mut(..s.len()) {
        Some(out) => out,
        None => {
            heap.resize(s.len(), 0);
            &mut heap[..]
        }
    };
    map(&s, out);
    give_bytes(lua, out)
}

/// The mapped string of a short one, as a [`MakeLeaf`](crate::vm::MakeLeaf).
fn mapped_at_once(lua: &mut Lua, args: &[Value], map: impl Fn(&mut [u8])) -> Option<(Value, u32)> {
    let &Value::Str(s) = args.first()? else {
        return None;
    };
    let mut inline = [0; SHORT_RESULT];
    let s = lua.heap.str(s);
    let out = inline.get_mut(..s.len())?;
    out.copy_from_slice(s);
    map(out);
    lua.intern_at_once(out).map(|value| (value, 0))
}

fn lower_at_once(lua: &mut Lua, args: &[Value]) -> Option<(Value, u32)> {
    mapped_at_once(lua, args, <[u8]>::make_ascii_lowercase)
}

fn upper_at_once(lua: &mut Lua, args: &[Value]) -> Option<(Value, u32)> {
    mapped_at_once(lua, args, <[u8]>::make_ascii_uppercase)
}

/// `rep` of something short: what [`rep`] does for it, the rest and the errors are left to it.
fn rep_at_once(lua: &mut Lua, args: &[Value]) -> Option<(Value, u32)> {
    let (&Value::Str(s), &Value::Int(n)) = (args.first()?, args.get(1)?) else {
        return None;
    };
    let s = lua.heap.str(s);
    let sep = match args.get(2) {
        None | Some(Value::Nil) => &[],
        Some(&Value::Str(sep)) => lua.heap.str(sep),
        _ => return None,
    };
    let n = usize::try_from(n)
        .ok()
        .filter(|&n| n > 0 && n <= SHORT_RESULT)?;
    let total = s
        .len()
        .checked_mul(n)?
        .checked_add(sep.len().checked_mul(n - 1)?)?;
    // The full function asks for the room of its buffer even if the string exists.
    if total > SHORT_RESULT || total == 0 || total > lua.heap.room() {
        return None;
    }
    let mut out = [0; SHORT_RESULT];
    // One piece and its separator, then twice as much each time: a copy per piece costs more than the pieces.
    let first = total.min(s.len());
    out[..first].copy_from_slice(&s[..first]);
    let mut made = total.min(s.len() + sep.len());
    out[first..made].copy_from_slice(&sep[..made - first]);
    while made < total {
        let more = made.min(total - made);
        out.copy_within(..more, made);
        made += more;
    }
    lua.intern_at_once(&out[..total]).map(|value| (value, 0))
}

fn reverse(lua: &mut Lua) -> Outcome {
    mapped(lua, |s, out| {
        out.iter_mut()
            .zip(s.iter().rev())
            .for_each(|(to, &c)| *to = c)
    })
}

fn lower(lua: &mut Lua) -> Outcome {
    mapped(lua, |s, out| {
        out.copy_from_slice(s);
        out.make_ascii_lowercase();
    })
}

fn upper(lua: &mut Lua) -> Outcome {
    mapped(lua, |s, out| {
        out.copy_from_slice(s);
        out.make_ascii_uppercase();
    })
}

fn rep(lua: &mut Lua) -> Outcome {
    let s = lua.check_bytes(1)?;
    let n = lua.check_integer(2)?;
    let sep = lua.opt_bytes(3, b"")?;
    if n <= 0 {
        return give_bytes(lua, b"");
    }
    let n = n as u64;
    let unit = (s.len() + sep.len()) as u64;
    if unit > MAX_SIZE / n {
        return Err(lua.error_from_host("resulting string too large"));
    }
    if unit == 0 {
        return give_bytes(lua, b"");
    }
    let total = (n * s.len() as u64 + (n - 1) * sep.len() as u64) as usize;
    let mut out = Buffer::new();
    out.reserve(lua, total)?;
    out.push(lua, &s)?;
    if n > 1 {
        out.push(lua, &sep)?;
        out.repeat_to(total);
    }
    out.finish(lua)?;
    Ok(Action::Return(1))
}

fn byte(lua: &mut Lua) -> Outcome {
    let s = lua.check_bytes(1)?;
    let first = lua.opt_integer(2, 1)?;
    let start = start_position(first, s.len());
    let end = end_position(lua, 3, first, s.len())?;
    if start > end {
        return Ok(Action::Return(0));
    }
    let n = end - start + 1;
    if n >= i32::MAX as usize {
        return Err(lua.error_from_host("string slice too long"));
    }
    if lua.stack_used() + n + 5 > MAX_STACK {
        return Err(lua.error_from_host("stack overflow (string slice too long)"));
    }
    lua.work_bytes(n);
    lua.reserve_values(n)
        .map_err(|_| lua.error_from_host("stack overflow (string slice too long)"))?;
    for &c in &s[start - 1..end] {
        lua.push(Value::Int(i64::from(c)))?;
    }
    Ok(Action::Return(n))
}

fn char_of(lua: &mut Lua) -> Outcome {
    let n = lua.top();
    lua.make_room(n, &[])?;
    let mut out = Vec::with_capacity(n);
    for i in 1..=n {
        let c = lua.check_integer(i)?;
        match u8::try_from(c) {
            Ok(c) => out.push(c),
            Err(_) => return Err(lua.arg_error(i, "value out of range")),
        }
    }
    give_bytes(lua, &out)
}

/// There are no binary chunks: no function can be dumped.
fn dump(lua: &mut Lua) -> Outcome {
    lua.check_type(1, Type::Function)?;
    Err(lua.error_from_host("unable to dump given function"))
}

// ---- metamethods: arithmetic on numeric strings ----

fn to_operand(lua: &Lua, index: usize) -> Option<Value> {
    match lua.arg(index) {
        v @ (Value::Int(_) | Value::Float(_)) => Some(v),
        v => lua.to_number(v),
    }
}

fn arithmetic(lua: &mut Lua, event: Event) -> Outcome {
    use crate::bytecode::ArithOp;
    use crate::vm::ops::{ArithError, arithmetic};
    if let (Some(a), Some(b)) = (to_operand(lua, 1), to_operand(lua, 2)) {
        let op = match event {
            Event::Add => ArithOp::Add,
            Event::Sub => ArithOp::Sub,
            Event::Mul => ArithOp::Mul,
            Event::Mod => ArithOp::Mod,
            Event::Pow => ArithOp::Pow,
            Event::Div => ArithOp::Div,
            Event::IDiv => ArithOp::IDiv,
            _ => ArithOp::Unm,
        };
        return match arithmetic(op, a, b) {
            Ok(value) => give(lua, value),
            Err(ArithError::ModByZero) => Err(lua.error("attempt to perform 'n%0'")),
            Err(_) => Err(lua.error("attempt to divide by zero")),
        };
    }
    // Back to the two original arguments; the second may have a metamethod of its own.
    lua.set_top(2)?;
    let other = lua.arg(2);
    let handler = match other {
        Value::Str(_) => Value::Nil,
        _ => lua.metamethod(other, event),
    };
    if handler.is_nil() {
        let (a, b) = (lua.arg(1).type_name(), other.type_name());
        let what = event.name();
        return Err(lua.error_from_host(format!("attempt to {what} a '{a}' with a '{b}'")));
    }
    let a = lua.arg(1);
    lua.push(handler)?;
    lua.push(a)?;
    lua.push(other)?;
    Ok(Action::Call {
        args: 2,
        results: Some(1),
        protect: ProtectedBy::Nothing,
        yieldable: false,
        then: Box::new(|_, _: CallStatus| Ok(Action::Return(1))),
    })
}

macro_rules! metamethods {
    ($(($name:ident, $key:literal, $event:ident)),*) => {
        $(fn $name(lua: &mut Lua) -> Outcome {
            arithmetic(lua, Event::$event)
        })*
        const METAMETHODS: &[(&str, LibFn)] = &[$(($key, $name)),*];
    };
}

metamethods!(
    (add, "__add", Add),
    (subtract, "__sub", Sub),
    (multiply, "__mul", Mul),
    (modulo, "__mod", Mod),
    (power, "__pow", Pow),
    (divide, "__div", Div),
    (integer_divide, "__idiv", IDiv),
    (negate, "__unm", Unm)
);

const FUNCTIONS: &[(&str, LibFn)] = &[
    ("byte", byte),
    ("char", char_of),
    ("dump", dump),
    ("find", pattern::find),
    ("format", format::format),
    ("gmatch", pattern::gmatch),
    ("gsub", pattern::gsub),
    ("len", str_len),
    ("lower", lower),
    ("match", pattern::str_match),
    ("rep", rep),
    ("reverse", reverse),
    ("sub", sub),
    ("upper", upper),
    ("pack", pack::pack),
    ("packsize", pack::packsize),
    ("unpack", pack::unpack),
];

pub(crate) fn open(lua: &mut Lua) -> Result<(), LuaError> {
    let library = register(lua, "string", FUNCTIONS)?;
    set_leaves(
        lua,
        library,
        &[("byte", byte_at_once), ("len", len_at_once)],
    )?;
    set_make_leaves(
        lua,
        library,
        &[
            ("lower", lower_at_once),
            ("rep", rep_at_once),
            ("upper", upper_at_once),
        ],
    )?;
    let part = lua.get_field(library, "sub")?;
    lua.shorten(part, |full| HostFn::Slice(full, sub_at_once));
    let metatable = lua.create_table(0, METAMETHODS.len() + 1)?;
    for &(name, f) in METAMETHODS {
        let function = lua.create_function(Vec::new(), f)?;
        lua.set_field(metatable, name, function)?;
    }
    lua.set_field(metatable, "__index", Value::Table(library))?;
    let any = lua.new_string("")?;
    lua.set_metatable(any, Some(metatable));
    Ok(())
}

/// Shares the bytes of a string: cheap, and valid while the heap changes.
pub(crate) fn shared(lua: &Lua, value: Value) -> Arc<[u8]> {
    match value {
        Value::Str(s) => lua.heap.shared_str(s),
        _ => Arc::from(&b""[..]),
    }
}
