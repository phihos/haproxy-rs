//! The os library (`loslib.c`). Everything outside the process comes from the host's [`crate::System`].

use super::task::{self, Request, Task};
use super::{LibFn, file_result, register};
use crate::error::LuaError;
use crate::system::{Status, Tm, utc_time};
use crate::value::{Type, Value};
use crate::vm::{Action, Lua};

type Outcome = Result<Action, LuaError>;

fn give(lua: &mut Lua, value: Value) -> Outcome {
    lua.push(value)?;
    Ok(Action::Return(1))
}

fn give_bytes(lua: &mut Lua, bytes: &[u8]) -> Outcome {
    let value = lua.intern_collecting(bytes)?;
    give(lua, value)
}

/// A string as a C function sees it: up to the first NUL.
fn c_bytes(s: &[u8]) -> &[u8] {
    s.split(|&c| c == 0).next().unwrap_or_default()
}

/// What `os.execute` and closing a pipe return (`luaL_execresult`).
pub(super) fn exec_result(lua: &mut Lua, status: Result<Status, crate::SysError>) -> Outcome {
    let status = match status {
        Ok(status) => status,
        Err(error) => return file_result(lua, Err(error), None),
    };
    let (success, what, code) = match status {
        Status::Exited(code) => (code == 0, "exit", code),
        Status::Signaled(signal) => (false, "signal", signal),
    };
    lua.push(if success {
        Value::Bool(true)
    } else {
        Value::Nil
    })?;
    let what = lua.new_string(what)?;
    lua.push(what)?;
    lua.push(Value::Int(i64::from(code)))?;
    Ok(Action::Return(3))
}

fn execute(lua: &mut Lua) -> Outcome {
    if lua.arg(1).is_nil() {
        let shell = lua.system().execute(None) == Ok(Status::Exited(1));
        return give(lua, Value::Bool(shell));
    }
    let command = lua.check_bytes(1)?;
    let status = lua.system().execute(Some(c_bytes(&command)));
    exec_result(lua, status)
}

fn remove(lua: &mut Lua) -> Outcome {
    let name = lua.check_bytes(1)?;
    let result = lua.system().remove(c_bytes(&name));
    file_result(lua, result, Some(c_bytes(&name)))
}

fn rename(lua: &mut Lua) -> Outcome {
    let from = lua.check_bytes(1)?;
    let to = lua.check_bytes(2)?;
    let result = lua.system().rename(c_bytes(&from), c_bytes(&to));
    file_result(lua, result, None)
}

fn tmpname(lua: &mut Lua) -> Outcome {
    match lua.system().temporary_name() {
        Ok(name) => give_bytes(lua, &name),
        Err(_) => Err(lua.error_from_host("unable to generate a unique filename")),
    }
}

fn getenv(lua: &mut Lua) -> Outcome {
    let name = lua.check_bytes(1)?;
    match lua.system().getenv(c_bytes(&name)) {
        Some(value) => give_bytes(lua, &value),
        None => give(lua, Value::Nil),
    }
}

fn clock(lua: &mut Lua) -> Outcome {
    let seconds = lua.system().clock();
    give(lua, Value::Float(seconds))
}

fn check_time(lua: &mut Lua, index: usize) -> Result<i64, LuaError> {
    lua.check_integer(index)
}

fn difftime(lua: &mut Lua) -> Outcome {
    let t1 = check_time(lua, 1)?;
    let t2 = check_time(lua, 2)?;
    give(lua, Value::Float((i128::from(t1) - i128::from(t2)) as f64))
}

const CATEGORIES: [&str; 6] = ["all", "collate", "ctype", "monetary", "numeric", "time"];

/// `luaL_checkoption`.
pub(super) fn check_option(
    lua: &mut Lua,
    index: usize,
    default: Option<&str>,
    options: &[&str],
) -> Result<usize, LuaError> {
    let name = match default {
        Some(default) => lua.opt_bytes(index, default.as_bytes())?,
        None => lua.check_bytes(index)?,
    };
    let name = c_bytes(&name);
    match options.iter().position(|o| o.as_bytes() == name) {
        Some(i) => Ok(i),
        None => {
            let name = String::from_utf8_lossy(name).into_owned();
            Err(lua.arg_error(index, &format!("invalid option '{name}'")))
        }
    }
}

fn setlocale(lua: &mut Lua) -> Outcome {
    let locale = if lua.arg(1).is_nil() {
        None
    } else {
        Some(lua.check_bytes(1)?)
    };
    let category = check_option(lua, 2, Some("all"), &CATEGORIES)?;
    let locale = locale.as_deref().map(c_bytes);
    match lua.system().set_locale(CATEGORIES[category], locale) {
        Some(name) => give_bytes(lua, &name),
        None => give(lua, Value::Nil),
    }
}

fn exit(lua: &mut Lua) -> Outcome {
    let status = match lua.arg(1) {
        Value::Bool(success) => i64::from(!success),
        _ => lua.opt_integer(1, 0)?,
    };
    lua.system().exit(status as i32);
    Err(lua.error_from_host("'exit' is not supported"))
}

// ---- dates ----

/// The conversions `os.date` accepts: single letters, then those after `E` or `O`.
const ONE: &[u8] = b"aAbBcCdDeFgGhHIjmMnprRStTuUVwWxXyYzZ%";
const TWO: &[&[u8]] = &[
    b"Ec", b"EC", b"Ex", b"EX", b"Ey", b"EY", b"Od", b"Oe", b"OH", b"OI", b"Om", b"OM", b"OS",
    b"Ou", b"OU", b"OV", b"Ow", b"OW", b"Oy",
];

const DAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

/// The ISO 8601 week and the year it belongs to.
fn iso_week(tm: &Tm) -> (i64, i64) {
    let year = tm.year + 1900;
    // Days from the Monday of week 1 of a year to the day `yday` with week day `wday`.
    let days = |yday: i64, wday: i64| yday - (yday - wday + 4 + 7 * 53) % 7 + 3;
    let mut in_year = days(tm.yday, tm.wday);
    let mut of = year;
    if in_year < 0 {
        of -= 1;
        in_year = days(tm.yday + 365 + i64::from(is_leap(of)), tm.wday);
    } else {
        let next = days(tm.yday - 365 - i64::from(is_leap(year)), tm.wday);
        if next >= 0 {
            of += 1;
            in_year = next;
        }
    }
    (in_year / 7 + 1, of)
}

/// One conversion of `strftime` in the C locale; the letter of `E` and `O` forms decides.
fn conversion(out: &mut String, c: u8, tm: &Tm) {
    use std::fmt::Write;
    let year = tm.year + 1900;
    let day = DAYS[tm.wday.rem_euclid(7) as usize];
    let month = MONTHS[tm.month.rem_euclid(12) as usize];
    let hour12 = (tm.hour + 11) % 12 + 1;
    let compose = |out: &mut String, format: &[u8]| {
        let mut rest = format;
        while let Some((&c, tail)) = rest.split_first() {
            if c == b'%' && !tail.is_empty() {
                conversion(out, tail[0], tm);
                rest = &tail[1..];
            } else {
                out.push(char::from(c));
                rest = tail;
            }
        }
    };
    let _ = match c {
        b'a' => write!(out, "{}", &day[..3]),
        b'A' => write!(out, "{day}"),
        b'b' | b'h' => write!(out, "{}", &month[..3]),
        b'B' => write!(out, "{month}"),
        b'c' => {
            compose(out, b"%a %b %e %H:%M:%S %Y");
            Ok(())
        }
        b'C' => write!(out, "{:02}", year.div_euclid(100)),
        b'd' => write!(out, "{:02}", tm.mday),
        b'D' | b'x' => {
            compose(out, b"%m/%d/%y");
            Ok(())
        }
        b'e' => write!(out, "{:2}", tm.mday),
        b'F' => {
            compose(out, b"%Y-%m-%d");
            Ok(())
        }
        b'g' => write!(out, "{:02}", iso_week(tm).1.rem_euclid(100)),
        b'G' => write!(out, "{}", iso_week(tm).1),
        b'H' => write!(out, "{:02}", tm.hour),
        b'I' => write!(out, "{hour12:02}"),
        b'j' => write!(out, "{:03}", tm.yday + 1),
        b'm' => write!(out, "{:02}", tm.month + 1),
        b'M' => write!(out, "{:02}", tm.min),
        b'n' => writeln!(out),
        b'p' => write!(out, "{}", if tm.hour < 12 { "AM" } else { "PM" }),
        b'r' => {
            compose(out, b"%I:%M:%S %p");
            Ok(())
        }
        b'R' => {
            compose(out, b"%H:%M");
            Ok(())
        }
        b'S' => write!(out, "{:02}", tm.sec),
        b't' => write!(out, "\t"),
        b'T' | b'X' => {
            compose(out, b"%H:%M:%S");
            Ok(())
        }
        b'u' => write!(out, "{}", (tm.wday + 6) % 7 + 1),
        b'U' => write!(out, "{:02}", (tm.yday + 7 - tm.wday) / 7),
        b'V' => write!(out, "{:02}", iso_week(tm).0),
        b'w' => write!(out, "{}", tm.wday),
        b'W' => write!(out, "{:02}", (tm.yday + 7 - (tm.wday + 6) % 7) / 7),
        b'y' => write!(out, "{:02}", year.rem_euclid(100)),
        b'Y' => write!(out, "{year}"),
        b'z' => {
            let sign = if tm.offset < 0 { '-' } else { '+' };
            let minutes = tm.offset.unsigned_abs() / 60;
            write!(out, "{sign}{:02}{:02}", minutes / 60, minutes % 60)
        }
        b'Z' => write!(out, "{}", tm.zone),
        b'%' => write!(out, "%"),
        _ => Ok(()),
    };
}

fn set_fields(lua: &mut Lua, tm: &Tm) -> Result<Vec<(Value, Value)>, LuaError> {
    let fields = [
        ("year", tm.year + 1900),
        ("month", tm.month + 1),
        ("day", tm.mday),
        ("hour", tm.hour),
        ("min", tm.min),
        ("sec", tm.sec),
        ("yday", tm.yday + 1),
        ("wday", tm.wday + 1),
    ];
    let mut out = Vec::with_capacity(9);
    for (name, value) in fields {
        out.push((lua.new_string(name)?, Value::Int(value)));
    }
    if tm.isdst >= 0 {
        out.push((lua.new_string("isdst")?, Value::Bool(tm.isdst > 0)));
    }
    Ok(out)
}

const UNREPRESENTABLE_DATE: &str = "date result cannot be represented in this installation";

fn date(lua: &mut Lua) -> Outcome {
    let format = lua.opt_bytes(1, b"%c")?;
    let t = if lua.arg(2).is_nil() {
        lua.system().time()
    } else {
        check_time(lua, 2)?
    };
    let (utc, mut rest) = match format.strip_prefix(b"!") {
        Some(rest) => (true, rest),
        None => (false, &format[..]),
    };
    let tm = if utc {
        utc_time(t)
    } else {
        lua.system().local_time(t)
    };
    let Some(tm) = tm.filter(|tm| i32::try_from(tm.year).is_ok()) else {
        return Err(lua.error_from_host(UNREPRESENTABLE_DATE));
    };
    // `strcmp` stops at a NUL.
    if c_bytes(rest) == b"*t" {
        let table = lua.create_table(0, 9)?;
        for (key, value) in set_fields(lua, &tm)? {
            lua.raw_set(table, key, value)?;
        }
        return give(lua, Value::Table(table));
    }
    let mut out = super::buffer::Buffer::new();
    let mut text = String::new();
    while let Some((&c, tail)) = rest.split_first() {
        rest = tail;
        if c != b'%' {
            out.push_byte(lua, c)?;
            continue;
        }
        let length = if rest.first().is_some_and(|c| ONE.contains(c)) {
            1
        } else if rest.len() >= 2 && TWO.contains(&&rest[..2]) {
            2
        } else {
            let shown = crate::vm::debug::c_text(rest);
            return Err(lua.arg_error(1, &format!("invalid conversion specifier '%{shown}'")));
        };
        text.clear();
        conversion(&mut text, rest[length - 1], &tm);
        out.push(lua, text.as_bytes())?;
        rest = &rest[length..];
    }
    out.finish(lua)?;
    Ok(Action::Return(1))
}

/// The fields `os.time` reads, in order, with their default and what is taken off them.
const FIELDS: [(&str, Option<i64>, i64); 6] = [
    ("year", None, 1900),
    ("month", None, 1),
    ("day", None, 0),
    ("hour", Some(12), 0),
    ("min", Some(0), 0),
    ("sec", Some(0), 0),
];

/// `os.time(table)`: reads the fields, normalises them and writes them back.
struct Time {
    tm: Tm,
    read: usize,
    asked: bool,
    seconds: i64,
    write: std::collections::VecDeque<(Value, Value)>,
    normalised: bool,
}

impl Task for Time {
    fn step(&mut self, lua: &mut Lua, answer: Value) -> Result<Request, LuaError> {
        let table = lua.arg(1);
        if self.asked {
            self.asked = false;
            self.field(lua, answer)?;
            self.read += 1;
        }
        if self.read <= FIELDS.len() {
            let name = FIELDS.get(self.read).map_or("isdst", |f| f.0);
            let key = lua.new_string(name)?;
            self.asked = true;
            return Ok(Request::Get(table, key));
        }
        if !self.normalised {
            self.normalised = true;
            let Some((seconds, tm)) = lua.system().make_time(&self.tm) else {
                return Err(unrepresentable(lua));
            };
            self.seconds = seconds;
            // The strings stay on the stack for the collector.
            for (key, value) in set_fields(lua, &tm)? {
                lua.push(key)?;
                self.write.push_back((key, value));
            }
        }
        if let Some((key, value)) = self.write.pop_front() {
            return Ok(Request::Set(table, key, value));
        }
        if self.seconds == -1 {
            return Err(unrepresentable(lua));
        }
        lua.push(Value::Int(self.seconds))?;
        Ok(Request::Done(1))
    }
}

fn unrepresentable(lua: &mut Lua) -> LuaError {
    lua.error_from_host("time result cannot be represented in this installation")
}

impl Time {
    fn field(&mut self, lua: &mut Lua, value: Value) -> Result<(), LuaError> {
        let Some(&(name, default, delta)) = FIELDS.get(self.read) else {
            self.tm.isdst = match value {
                Value::Nil => -1,
                v => i64::from(v.truthy()),
            };
            return Ok(());
        };
        let number = match lua.to_number(value) {
            Some(Value::Int(i)) => Some(i),
            Some(Value::Float(f)) => crate::number::float_to_int(f),
            _ => None,
        };
        let result = match number {
            Some(n) => {
                let fits = if n >= 0 {
                    n - delta <= i64::from(i32::MAX)
                } else {
                    i64::from(i32::MIN) + delta <= n
                };
                if !fits {
                    return Err(lua.error_from_host(format!("field '{name}' is out-of-bound")));
                }
                n - delta
            }
            None if !value.is_nil() => {
                return Err(lua.error_from_host(format!("field '{name}' is not an integer")));
            }
            None => match default {
                Some(default) => default,
                None => {
                    return Err(
                        lua.error_from_host(format!("field '{name}' missing in date table"))
                    );
                }
            },
        };
        let slot = match self.read {
            0 => &mut self.tm.year,
            1 => &mut self.tm.month,
            2 => &mut self.tm.mday,
            3 => &mut self.tm.hour,
            4 => &mut self.tm.min,
            _ => &mut self.tm.sec,
        };
        *slot = result;
        Ok(())
    }
}

fn time(lua: &mut Lua) -> Outcome {
    if lua.arg(1).is_nil() {
        let now = lua.system().time();
        return give(lua, Value::Int(now));
    }
    lua.check_type(1, Type::Table)?;
    lua.set_top(1)?;
    task::run(
        lua,
        Time {
            tm: Tm::default(),
            read: 0,
            asked: false,
            seconds: 0,
            write: Default::default(),
            normalised: false,
        },
    )
}

pub(crate) fn open(lua: &mut Lua) -> Result<(), LuaError> {
    let functions: [(&str, LibFn); 11] = [
        ("clock", clock),
        ("date", date),
        ("difftime", difftime),
        ("execute", execute),
        ("exit", exit),
        ("getenv", getenv),
        ("remove", remove),
        ("rename", rename),
        ("setlocale", setlocale),
        ("time", time),
        ("tmpname", tmpname),
    ];
    register(lua, "os", &functions).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_weeks() {
        // 2021-01-03 is in week 53 of 2020, 2019-12-30 in week 1 of 2020.
        assert_eq!(iso_week(&utc_time(1_609_632_000).unwrap()), (53, 2020));
        assert_eq!(iso_week(&utc_time(1_577_664_000).unwrap()), (1, 2020));
    }
}
