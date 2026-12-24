//! The utf8 library (`lutf8lib.c`): the extended UTF-8 of up to six bytes, strict unless asked to be lax.

use std::sync::Arc;

use super::buffer::Buffer;
use super::{LibFn, register};
use crate::error::LuaError;
use crate::value::Value;
use crate::vm::thread::MAX_STACK;
use crate::vm::{Action, Lua};

type Outcome = Result<Action, LuaError>;

const INVALID: &str = "invalid UTF-8 code";

fn give(lua: &mut Lua, value: Value) -> Outcome {
    lua.push(value)?;
    Ok(Action::Return(1))
}

fn is_continuation(s: &[u8], i: usize) -> bool {
    s.get(i).is_some_and(|c| c & 0xc0 == 0x80)
}

/// The code point at `i` and the position after it.
fn decode(s: &[u8], i: usize, strict: bool) -> Option<(u32, usize)> {
    const LIMITS: [u32; 6] = [u32::MAX, 0x80, 0x800, 0x10000, 0x20_0000, 0x400_0000];
    let mut lead = u32::from(*s.get(i)?);
    let mut value = 0u32;
    let mut count = 0;
    if lead < 0x80 {
        value = lead;
    } else {
        while lead & 0x40 != 0 {
            count += 1;
            if !is_continuation(s, i + count) {
                return None;
            }
            value = (value << 6) | u32::from(s[i + count] & 0x3f);
            lead <<= 1;
        }
        if count > 5 {
            return None;
        }
        value |= (lead & 0x7f) << (count * 5);
        if value > 0x7fff_ffff || value < LIMITS[count] {
            return None;
        }
    }
    if strict && (value > 0x10ffff || (0xd800..=0xdfff).contains(&value)) {
        return None;
    }
    Some((value, i + count + 1))
}

/// The bytes of a code point, which may be up to 0x7FFFFFFF (`luaO_utf8esc`).
fn encode(mut x: u32, out: &mut Vec<u8>) {
    if x < 0x80 {
        return out.push(x as u8);
    }
    let mut bytes = [0u8; 6];
    let mut n = 0;
    let mut first_max = 0x3f;
    while x > first_max {
        bytes[n] = 0x80 | (x & 0x3f) as u8;
        n += 1;
        x >>= 6;
        first_max >>= 1;
    }
    out.push(((!first_max << 1) | x) as u8);
    out.extend(bytes[..n].iter().rev());
}

/// A position counted from the end when negative.
fn relative(pos: i64, len: usize) -> i64 {
    if pos >= 0 {
        pos
    } else if pos.unsigned_abs() > len as u64 {
        0
    } else {
        len as i64 + pos + 1
    }
}

fn length(lua: &mut Lua) -> Outcome {
    let s = lua.check_bytes(1)?;
    let len = s.len() as i64;
    let start = lua.opt_integer(2, 1)?;
    let mut start = relative(start, s.len());
    let end = lua.opt_integer(3, -1)?;
    let mut end = relative(end, s.len());
    let lax = lua.arg(4).truthy();
    if !(1 <= start && start - 1 <= len) {
        return Err(lua.arg_error(2, "initial position out of bounds"));
    }
    start -= 1;
    end = end.wrapping_sub(1);
    if end >= len {
        return Err(lua.arg_error(3, "final position out of bounds"));
    }
    let mut n = 0;
    let mut at = start;
    while at <= end {
        let Some((_, next)) = decode(&s, at as usize, !lax) else {
            lua.push(Value::Nil)?;
            lua.push(Value::Int(at + 1))?;
            return Ok(Action::Return(2));
        };
        at = next as i64;
        n += 1;
    }
    lua.work_bytes(s.len());
    give(lua, Value::Int(n))
}

fn codepoint(lua: &mut Lua) -> Outcome {
    let s = lua.check_bytes(1)?;
    let start = lua.opt_integer(2, 1)?;
    let start = relative(start, s.len());
    let end = lua.opt_integer(3, start)?;
    let end = relative(end, s.len());
    let lax = lua.arg(4).truthy();
    if start < 1 {
        return Err(lua.arg_error(2, "out of bounds"));
    }
    if end > s.len() as i64 {
        return Err(lua.arg_error(3, "out of bounds"));
    }
    if start > end {
        return Ok(Action::Return(0));
    }
    let wanted = (end - start) as u64 + 1;
    if wanted >= i32::MAX as u64 {
        return Err(lua.error_from_host("string slice too long"));
    }
    if lua.stack_used() + wanted as usize + 5 > MAX_STACK {
        return Err(lua.error_from_host("stack overflow (string slice too long)"));
    }
    lua.reserve_values(wanted as usize)
        .map_err(|_| lua.error_from_host("stack overflow (string slice too long)"))?;
    let mut n = 0;
    let mut at = start as usize - 1;
    while at < end as usize {
        let Some((code, next)) = decode(&s, at, !lax) else {
            return Err(lua.error_from_host(INVALID));
        };
        lua.push(Value::Int(i64::from(code)))?;
        at = next;
        n += 1;
    }
    lua.work_bytes(s.len());
    Ok(Action::Return(n))
}

fn char_of(lua: &mut Lua) -> Outcome {
    let n = lua.top();
    let mut out = Buffer::new();
    let mut bytes = Vec::new();
    for i in 1..=n {
        let code = lua.check_integer(i)?;
        if code as u64 > 0x7fff_ffff {
            return Err(lua.arg_error(i, "value out of range"));
        }
        bytes.clear();
        encode(code as u32, &mut bytes);
        out.push(lua, &bytes)?;
    }
    out.finish(lua)?;
    Ok(Action::Return(1))
}

fn offset(lua: &mut Lua) -> Outcome {
    let s = lua.check_bytes(1)?;
    let len = s.len() as i64;
    let mut n = lua.check_integer(2)?;
    let default = if n >= 0 { 1 } else { len + 1 };
    let start = lua.opt_integer(3, default)?;
    let start = relative(start, s.len());
    if !(1 <= start && start - 1 <= len) {
        return Err(lua.arg_error(3, "position out of bounds"));
    }
    let mut at = start as usize - 1;
    if n == 0 {
        while at > 0 && is_continuation(&s, at) {
            at -= 1;
        }
    } else {
        if is_continuation(&s, at) {
            return Err(lua.error_from_host("initial position is a continuation byte"));
        }
        if n < 0 {
            while n < 0 && at > 0 {
                loop {
                    at -= 1;
                    if !(at > 0 && is_continuation(&s, at)) {
                        break;
                    }
                }
                n += 1;
            }
        } else {
            n -= 1;
            while n > 0 && at < s.len() {
                loop {
                    at += 1;
                    if !is_continuation(&s, at) {
                        break;
                    }
                }
                n -= 1;
            }
        }
    }
    lua.work_bytes(s.len());
    let found = if n == 0 {
        Value::Int(at as i64 + 1)
    } else {
        Value::Nil
    };
    give(lua, found)
}

/// The iterator of `codes`: the string and the position of the previous character.
fn step(lua: &mut Lua, strict: bool) -> Outcome {
    let s: Arc<[u8]> = lua.check_bytes(1)?;
    let previous = match lua.to_number(lua.arg(2)) {
        Some(Value::Int(i)) => i,
        Some(Value::Float(f)) => crate::number::float_to_int(f).unwrap_or(0),
        _ => 0,
    };
    let mut n = previous as u64;
    if n < s.len() as u64 {
        while is_continuation(&s, n as usize) {
            n += 1;
        }
    }
    if n >= s.len() as u64 {
        return Ok(Action::Return(0));
    }
    match decode(&s, n as usize, strict) {
        Some((code, next)) if !is_continuation(&s, next) => {
            lua.push(Value::Int(n as i64 + 1))?;
            lua.push(Value::Int(i64::from(code)))?;
            Ok(Action::Return(2))
        }
        _ => Err(lua.error_from_host(INVALID)),
    }
}

fn step_strict(lua: &mut Lua) -> Outcome {
    step(lua, true)
}

fn step_lax(lua: &mut Lua) -> Outcome {
    step(lua, false)
}

/// Upvalues 1 and 2 are the strict and the lax iterator.
fn codes(lua: &mut Lua) -> Outcome {
    let lax = lua.arg(2).truthy();
    let s = lua.check_bytes(1)?;
    if is_continuation(&s, 0) {
        return Err(lua.arg_error(1, INVALID));
    }
    let iterator = lua.upvalue(if lax { 2 } else { 1 });
    let subject = lua.arg(1);
    lua.push(iterator)?;
    lua.push(subject)?;
    lua.push(Value::Int(0))?;
    Ok(Action::Return(3))
}

pub(crate) fn open(lua: &mut Lua) -> Result<(), LuaError> {
    let functions: [(&str, LibFn); 4] = [
        ("offset", offset),
        ("codepoint", codepoint),
        ("char", char_of),
        ("len", length),
    ];
    let library = register(lua, "utf8", &functions)?;
    let strict = lua.create_function(Vec::new(), step_strict)?;
    let lax = lua.create_function(Vec::new(), step_lax)?;
    let codes = lua.create_function(vec![strict, lax], codes)?;
    lua.set_field(library, "codes", codes)?;
    let pattern = lua.new_string(b"[\0-\x7f\xc2-\xfd][\x80-\xbf]*")?;
    lua.set_field(library, "charpattern", pattern)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_utf8() {
        for code in [0, 0x7f, 0x80, 0xd800, 0x10ffff, 0x20_0000, 0x7fff_ffff] {
            let mut bytes = Vec::new();
            encode(code, &mut bytes);
            assert_eq!(decode(&bytes, 0, false), Some((code, bytes.len())));
        }
        assert_eq!(decode(b"\xc0\x80", 0, false), None);
        assert_eq!(decode(b"\xed\xa0\x80", 0, true), None);
    }
}
