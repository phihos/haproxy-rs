//! `string.pack`, `packsize` and `unpack`, with the sizes and alignment of x86-64 (little endian, `long` of 8 bytes,
//! largest alignment 8).

use super::{Lua, give, start_position};
use crate::error::LuaError;
use crate::stdlib::buffer::Buffer;
use crate::value::Value;
use crate::vm::Action;
use crate::vm::thread::MAX_STACK;

type Outcome = Result<Action, LuaError>;

/// The largest integral size.
const MAX_INT_SIZE: usize = 16;
const MAX_ALIGN: usize = 8;
const MAX_SIZE: usize = i32::MAX as usize;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Int,
    Uint,
    Float,
    Double,
    Char,
    String,
    Zstr,
    Padding,
    Align,
    Nothing,
}

/// A format being read; C stops at its first NUL.
struct Options<'a> {
    text: &'a [u8],
    at: usize,
    little: bool,
    max_align: usize,
}

struct Item {
    kind: Kind,
    size: usize,
    /// Padding before it.
    fill: usize,
}

impl<'a> Options<'a> {
    fn new(format: &'a [u8]) -> Options<'a> {
        let end = format.iter().position(|&c| c == 0).unwrap_or(format.len());
        Options {
            text: &format[..end],
            at: 0,
            little: true,
            max_align: 1,
        }
    }

    fn peek(&self) -> u8 {
        self.text.get(self.at).copied().unwrap_or(0)
    }

    fn done(&self) -> bool {
        self.at >= self.text.len()
    }

    /// A decimal number, if one is there (`getnum`).
    fn number(&mut self) -> Option<usize> {
        if !self.peek().is_ascii_digit() {
            return None;
        }
        let mut n = 0;
        while self.peek().is_ascii_digit() {
            n = n * 10 + usize::from(self.peek() - b'0');
            self.at += 1;
            if n > (MAX_SIZE - 9) / 10 {
                break;
            }
        }
        Some(n)
    }

    fn limited(&mut self, lua: &mut Lua, default: usize) -> Result<usize, LuaError> {
        let size = self.number().unwrap_or(default);
        if size > MAX_INT_SIZE || size == 0 {
            return Err(lua.error_from_host(format!(
                "integral size ({size}) out of limits [1,{MAX_INT_SIZE}]"
            )));
        }
        Ok(size)
    }

    fn option(&mut self, lua: &mut Lua) -> Result<(Kind, usize), LuaError> {
        let c = self.peek();
        self.at += 1;
        Ok(match c {
            b'b' => (Kind::Int, 1),
            b'B' => (Kind::Uint, 1),
            b'h' => (Kind::Int, 2),
            b'H' => (Kind::Uint, 2),
            b'l' | b'j' => (Kind::Int, 8),
            b'L' | b'J' | b'T' => (Kind::Uint, 8),
            b'f' => (Kind::Float, 4),
            b'n' | b'd' => (Kind::Double, 8),
            b'i' => (Kind::Int, self.limited(lua, 4)?),
            b'I' => (Kind::Uint, self.limited(lua, 4)?),
            b's' => (Kind::String, self.limited(lua, 8)?),
            b'c' => match self.number() {
                Some(n) => (Kind::Char, n),
                None => return Err(lua.error_from_host("missing size for format option 'c'")),
            },
            b'z' => (Kind::Zstr, 0),
            b'x' => (Kind::Padding, 1),
            b'X' => (Kind::Align, 0),
            b' ' => (Kind::Nothing, 0),
            b'<' | b'=' => {
                self.little = true;
                (Kind::Nothing, 0)
            }
            b'>' => {
                self.little = false;
                (Kind::Nothing, 0)
            }
            b'!' => {
                self.max_align = self.limited(lua, MAX_ALIGN)?;
                (Kind::Nothing, 0)
            }
            _ => {
                let text = [b"invalid format option '".as_slice(), &[c], b"'"].concat();
                return Err(lua.error_from_host(text));
            }
        })
    }

    /// The next option and the padding it needs after `total` bytes (`getdetails`).
    fn item(&mut self, lua: &mut Lua, total: usize) -> Result<Item, LuaError> {
        let (kind, size) = self.option(lua)?;
        let mut align = size;
        if kind == Kind::Align {
            let next = if self.done() {
                None
            } else {
                Some(self.option(lua)?)
            };
            match next {
                Some((k, n)) if k != Kind::Char && n != 0 => align = n,
                _ => return Err(lua.arg_error(1, "invalid next option for option 'X'")),
            }
        }
        let mut fill = 0;
        if align > 1 && kind != Kind::Char {
            let align = align.min(self.max_align);
            if !align.is_power_of_two() && align != 0 {
                return Err(lua.arg_error(1, "format asks for alignment not power of 2"));
            }
            fill = (align - (total & (align - 1))) & (align - 1);
        }
        Ok(Item { kind, size, fill })
    }
}

fn push_integer(
    lua: &mut Lua,
    out: &mut Buffer,
    n: u64,
    little: bool,
    size: usize,
    negative: bool,
) -> Result<(), LuaError> {
    let mut bytes = [0u8; MAX_INT_SIZE];
    bytes[..8].copy_from_slice(&n.to_le_bytes());
    if negative {
        bytes[8..].fill(0xff);
    }
    let bytes = &mut bytes[..size];
    if !little {
        bytes.reverse();
    }
    out.push(lua, bytes)
}

fn push_ordered<const N: usize>(
    lua: &mut Lua,
    out: &mut Buffer,
    mut bytes: [u8; N],
    little: bool,
) -> Result<(), LuaError> {
    if !little {
        bytes.reverse();
    }
    out.push(lua, &bytes)
}

fn zeros(lua: &mut Lua, out: &mut Buffer, mut n: usize) -> Result<(), LuaError> {
    out.reserve(lua, n)?;
    while n > 0 {
        let chunk = n.min(64);
        out.push(lua, &[0; 64][..chunk])?;
        n -= chunk;
    }
    Ok(())
}

pub(super) fn pack(lua: &mut Lua) -> Outcome {
    let format = lua.check_bytes(1)?;
    let mut options = Options::new(&format);
    let mut out = Buffer::new();
    let mut arg = 1;
    let mut total = 0usize;
    // C marks the end of the arguments with a nil, so that a missing one is nil rather than no value.
    lua.push(Value::Nil)?;
    while !options.done() {
        let item = options.item(lua, total)?;
        let little = options.little;
        total = total.saturating_add(item.fill + item.size);
        zeros(lua, &mut out, item.fill)?;
        if matches!(item.kind, Kind::Padding | Kind::Align | Kind::Nothing) {
            if item.kind == Kind::Padding {
                out.push_byte(lua, 0)?;
            }
            continue;
        }
        arg += 1;
        match item.kind {
            Kind::Int => {
                let n = lua.check_integer(arg)?;
                if item.size < 8 {
                    let limit = 1i64 << (item.size * 8 - 1);
                    if !(-limit..limit).contains(&n) {
                        return Err(lua.arg_error(arg, "integer overflow"));
                    }
                }
                push_integer(lua, &mut out, n as u64, little, item.size, n < 0)?;
            }
            Kind::Uint => {
                let n = lua.check_integer(arg)?;
                if item.size < 8 && n as u64 >= 1u64 << (item.size * 8) {
                    return Err(lua.arg_error(arg, "unsigned overflow"));
                }
                push_integer(lua, &mut out, n as u64, little, item.size, false)?;
            }
            Kind::Float => {
                let f = lua.check_number(arg)? as f32;
                push_ordered(lua, &mut out, f.to_le_bytes(), little)?;
            }
            Kind::Double => {
                let f = lua.check_number(arg)?;
                push_ordered(lua, &mut out, f.to_le_bytes(), little)?;
            }
            Kind::Char => {
                let s = lua.check_bytes(arg)?;
                if s.len() > item.size {
                    return Err(lua.arg_error(arg, "string longer than given size"));
                }
                out.push(lua, &s)?;
                zeros(lua, &mut out, item.size - s.len())?;
            }
            Kind::String => {
                let s = lua.check_bytes(arg)?;
                if item.size < 8 && s.len() as u64 >= 1u64 << (item.size * 8) {
                    return Err(lua.arg_error(arg, "string length does not fit in given size"));
                }
                push_integer(lua, &mut out, s.len() as u64, little, item.size, false)?;
                out.push(lua, &s)?;
                total = total.saturating_add(s.len());
            }
            Kind::Zstr => {
                let s = lua.check_bytes(arg)?;
                if s.contains(&0) {
                    return Err(lua.arg_error(arg, "string contains zeros"));
                }
                out.push(lua, &s)?;
                out.push_byte(lua, 0)?;
                total = total.saturating_add(s.len() + 1);
            }
            Kind::Padding | Kind::Align | Kind::Nothing => {}
        }
    }
    out.finish(lua)?;
    Ok(Action::Return(1))
}

pub(super) fn packsize(lua: &mut Lua) -> Outcome {
    let format = lua.check_bytes(1)?;
    let mut options = Options::new(&format);
    let mut total = 0usize;
    while !options.done() {
        let item = options.item(lua, total)?;
        if matches!(item.kind, Kind::String | Kind::Zstr) {
            return Err(lua.arg_error(1, "variable-length format"));
        }
        let size = item.size + item.fill;
        if total > MAX_SIZE.saturating_sub(size) {
            return Err(lua.arg_error(1, "format result too large"));
        }
        total += size;
        lua.work(1);
    }
    give(lua, Value::Int(total as i64))
}

fn integer(lua: &mut Lua, data: &[u8], little: bool, signed: bool) -> Result<i64, LuaError> {
    let size = data.len();
    let at = |i: usize| data[if little { i } else { size - 1 - i }];
    let limit = size.min(8);
    let mut result = 0u64;
    for i in (0..limit).rev() {
        result = (result << 8) | u64::from(at(i));
    }
    if size < 8 {
        if signed {
            let mask = 1u64 << (size * 8 - 1);
            result = (result ^ mask).wrapping_sub(mask);
        }
    } else if size > 8 {
        let fill = if !signed || result as i64 >= 0 {
            0
        } else {
            0xff
        };
        if (limit..size).any(|i| at(i) != fill) {
            return Err(
                lua.error_from_host(format!("{size}-byte integer does not fit into Lua Integer"))
            );
        }
    }
    Ok(result as i64)
}

fn ordered<const N: usize>(data: &[u8], little: bool) -> [u8; N] {
    let mut bytes = [0; N];
    bytes.copy_from_slice(&data[..N]);
    if !little {
        bytes.reverse();
    }
    bytes
}

pub(super) fn unpack(lua: &mut Lua) -> Outcome {
    let format = lua.check_bytes(1)?;
    let data = lua.check_bytes(2)?;
    let init = lua.opt_integer(3, 1)?;
    let mut pos = start_position(init, data.len()) - 1;
    let length = data.len();
    if pos > length {
        return Err(lua.arg_error(3, "initial position out of string"));
    }
    let mut options = Options::new(&format);
    let mut n = 0;
    while !options.done() {
        let item = options.item(lua, pos)?;
        let little = options.little;
        if item.fill + item.size > length - pos {
            return Err(lua.arg_error(2, "data string too short"));
        }
        pos += item.fill;
        lua.work(1);
        if matches!(item.kind, Kind::Padding | Kind::Align | Kind::Nothing) {
            pos += item.size;
            continue;
        }
        if lua.stack_used() + 2 + 5 > MAX_STACK {
            return Err(lua.error_from_host("stack overflow (too many results)"));
        }
        n += 1;
        let bytes = &data[pos..pos + item.size];
        let value = match item.kind {
            Kind::Int | Kind::Uint => {
                Value::Int(integer(lua, bytes, little, item.kind == Kind::Int)?)
            }
            Kind::Float => Value::Float(f64::from(f32::from_le_bytes(ordered(bytes, little)))),
            Kind::Double => Value::Float(f64::from_le_bytes(ordered(bytes, little))),
            Kind::Char => lua.intern_collecting(bytes)?,
            Kind::String => {
                let len = integer(lua, bytes, little, false)? as u64;
                if len > (length - pos - item.size) as u64 {
                    return Err(lua.arg_error(2, "data string too short"));
                }
                let len = len as usize;
                let start = pos + item.size;
                pos += len;
                lua.intern_collecting(&data[start..start + len])?
            }
            Kind::Zstr => {
                let rest = &data[pos..];
                let Some(len) = rest.iter().position(|&c| c == 0) else {
                    return Err(lua.arg_error(2, "unfinished string for format 'z'"));
                };
                pos += len + 1;
                lua.intern_collecting(&rest[..len])?
            }
            Kind::Padding | Kind::Align | Kind::Nothing => Value::Nil,
        };
        lua.push(value)?;
        pos += item.size;
    }
    lua.push(Value::Int(pos as i64 + 1))?;
    Ok(Action::Return(n + 1))
}
