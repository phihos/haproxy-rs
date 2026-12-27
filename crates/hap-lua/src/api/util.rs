//! The helpers of `core` which ask nothing of a stream: addresses (`hlua_parse_addr`, `hlua_match_addr`),
//! dates, the statistics of the process and `Regex`.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hap_core::ip::{parse_net4, parse_net6};
use hap_core::time::Tm;
use hap_sample::regex::{Captures, Regex};

use super::core::{Outcome, add, c_string, not_served};
use super::proxy::{class, returns, stat_table, world};
use super::{Platform, Shared, c_bytes};
use crate::error::LuaError;
use crate::value::{TableRef, Value};
use crate::vm::{Action, Lua};

/// An address and the network it is in.
#[derive(Clone, Copy)]
enum Network {
    V4(Ipv4Addr, Ipv4Addr),
    V6(Ipv6Addr, Ipv6Addr),
}

/// Names are asked of the system, as `PAT_MF_NO_DNS` does not keep C from it.
fn parse_addr(lua: &mut Lua, platform: &dyn Platform) -> Outcome {
    let text = c_string(lua, 1)?;
    let network = parse_net4(&text, |name| platform.resolve4(name))
        .map(|(address, mask)| Network::V4(address, mask))
        .or_else(|| {
            let (address, bits) = parse_net6(&text)?;
            let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            Some(Network::V6(address, Ipv6Addr::from(mask)))
        });
    let value = match network {
        Some(network) => lua.create_userdata(network, 0)?,
        None => Value::Nil,
    };
    returns(lua, value)
}

/// Whether two addresses agree on the bits both masks keep.
fn match_addr(lua: &mut Lua, _: &Shared) -> Outcome {
    let network = |lua: &Lua, index| lua.userdata::<Network>(lua.arg(index)).copied();
    let found = match (network(lua, 1), network(lua, 2)) {
        (Some(Network::V4(a, am)), Some(Network::V4(b, bm))) => {
            u32::from(a) & u32::from(bm) == u32::from(b) & u32::from(am)
        }
        (Some(Network::V6(a, am)), Some(Network::V6(b, bm))) => {
            u128::from(a) & u128::from(bm) == u128::from(b) & u128::from(am)
        }
        _ => false,
    };
    returns(lua, Value::Bool(found))
}

/// `hlua_parse_date`
fn date(lua: &mut Lua, parse: fn(&[u8]) -> Option<Tm>) -> Outcome {
    let text = lua.check_string(1)?;
    let time = parse(&text).map(|tm| hap_core::time::timegm(&tm));
    match time {
        // C's `(int)time`
        Some(time) if time != -1 => returns(lua, Value::Int(i64::from(time as i32))),
        _ => returns(lua, Value::Nil),
    }
}

fn http_date(lua: &mut Lua, _: &Shared) -> Outcome {
    date(lua, hap_core::time::parse_http_date)
}

fn imf_date(lua: &mut Lua, _: &Shared) -> Outcome {
    date(lua, hap_core::time::parse_imf_date)
}

fn rfc850_date(lua: &mut Lua, _: &Shared) -> Outcome {
    date(lua, hap_core::time::parse_rfc850_date)
}

fn asctime_date(lua: &mut Lua, _: &Shared) -> Outcome {
    date(lua, hap_core::time::parse_asctime_date)
}

fn get_info(lua: &mut Lua, data: &Shared) -> Outcome {
    let Some(columns) = world(data).info() else {
        return Err(lua.error_from_host(not_served("core.get_info at this point")));
    };
    let table = stat_table(lua, columns)?;
    returns(lua, Value::Table(table))
}

const REGEX: &str = "Regex";

/// `hlua_regex_comp`: `Regex.new(pattern, case_sensitive)`.
fn regex_new(lua: &mut Lua, _: &Shared) -> Outcome {
    let pattern = c_string(lua, 1)?;
    let Value::Bool(case) = lua.arg(2) else {
        return Err(lua.arg_error(2, "(null)"));
    };
    let regex = match Regex::new(&pattern, !case) {
        Ok(regex) if regex.unrunnable() => {
            return Err(lua.error_from_host(not_served("this regex")));
        }
        Ok(regex) => regex,
        Err(message) => {
            let message = lua.new_string(c_bytes(&message))?;
            lua.push(Value::Bool(false))?;
            lua.push(message)?;
            return Ok(Action::Return(2));
        }
    };
    let class = regex_class(lua)?;
    let object = lua.create_table(1, 0)?;
    lua.set_metatable(Value::Table(object), Some(class));
    let held = lua.create_userdata(regex, 0)?;
    lua.raw_set(object, Value::Int(0), held)?;
    lua.push(Value::Bool(true))?;
    lua.push(Value::Table(object))?;
    Ok(Action::Return(2))
}

fn regex_class(lua: &mut Lua) -> Result<TableRef, LuaError> {
    class(lua, REGEX, |lua, class| {
        let index = lua.create_table(0, 2)?;
        lua.set_field(class, "__index", Value::Table(index))?;
        for (name, matches) in [("exec", false), ("match", true)] {
            let function = lua.create_function(Vec::new(), move |lua| regex_run(lua, matches))?;
            lua.set_field(index, name, function)?;
        }
        let collect = lua.create_function(Vec::new(), regex_free)?;
        lua.set_field(class, "__gc", collect)?;
        Ok(())
    })
}

/// What stands for a regex which has been freed.
struct Freed;

/// `hlua_check_regex`: the userdata of the object in argument 1.
fn regex_held(lua: &mut Lua) -> Result<(TableRef, Value), LuaError> {
    let object = lua.arg(1);
    let class = regex_class(lua)?;
    if let Value::Table(table) = object
        && lua.metatable(object) == Some(class)
    {
        let held = lua.raw_get(table, Value::Int(0));
        if lua.userdata::<Regex>(held).is_some() || lua.userdata::<Freed>(held).is_some() {
            return Ok((table, held));
        }
    }
    Err(lua.arg_error(1, "(null)"))
}

/// `hlua_regex_free`
fn regex_free(lua: &mut Lua) -> Outcome {
    let (object, _) = regex_held(lua)?;
    let freed = lua.create_userdata(Freed, 0)?;
    lua.raw_set(object, Value::Int(0), freed)?;
    Ok(Action::Return(0))
}

/// `hlua_regex_exec` and `hlua_regex_match`.
fn regex_run(lua: &mut Lua, matches: bool) -> Outcome {
    let (_, held) = regex_held(lua)?;
    let text = lua.check_string(2)?;
    Ok(Action::Host(Box::new(move |lua, host| {
        if lua.userdata::<Regex>(held).is_none() {
            return returns(lua, Value::Bool(false));
        }
        // C copies the text into a buffer, which it has to fit.
        let fits = text.len() < host.bufsize();
        let regex = lua.userdata::<Regex>(held).filter(|_| fits);
        let found: Option<Captures> = if matches {
            regex.and_then(|r| r.captures(&text))
        } else {
            None
        };
        if !matches {
            let matched = regex.is_some_and(|r| r.is_match(&text));
            return returns(lua, Value::Bool(matched));
        }
        if !fits {
            return returns(lua, Value::Bool(false));
        }
        lua.push(Value::Bool(found.is_some()))?;
        let table = lua.create_table(0, 0)?;
        lua.push(Value::Table(table))?;
        // The first capture which did not match ends the list.
        let captures = found.iter().flatten().map_while(|c| *c);
        for ((start, end), number) in captures.zip(1..) {
            let part = lua.new_string(text.get(start..end).unwrap_or_default())?;
            lua.raw_set(table, Value::Int(number), part)?;
        }
        Ok(Action::Return(2))
    })))
}

/// `core.parse_addr`, which is the one function here to reach outside.
pub(super) fn open_resolving(lua: &mut Lua, platform: Arc<dyn Platform>) -> Result<(), LuaError> {
    let Value::Table(core) = lua.global("core")? else {
        return Ok(());
    };
    let function = lua.create_function(Vec::new(), move |lua| parse_addr(lua, &*platform))?;
    lua.set_field(core, "parse_addr", function)
}

/// Makes the global `Regex` and puts the functions into `core`.
pub(super) fn open(lua: &mut Lua, data: &Shared, core: TableRef) -> Result<(), LuaError> {
    let functions: [(&str, super::core::Method); 6] = [
        ("http_date", http_date),
        ("imf_date", imf_date),
        ("rfc850_date", rfc850_date),
        ("asctime_date", asctime_date),
        ("get_info", get_info),
        ("match_addr", match_addr),
    ];
    for (name, function) in functions {
        add(lua, data, core, name, function)?;
    }
    add(lua, data, core, "get_patref", super::patref::get_patref)?;
    // The global is a table with `new` whose metatable is the class of the objects.
    let global = lua.create_table(0, 1)?;
    lua.set_global(REGEX, Value::Table(global))?;
    add(lua, data, global, "new", regex_new)?;
    let class = regex_class(lua)?;
    lua.set_metatable(Value::Table(global), Some(class));
    Ok(())
}
