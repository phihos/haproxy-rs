//! The `Map` class (`hlua_map_new`, `_hlua_map_lookup`).

use std::sync::Arc;

use hap_sample::Data;
use hap_sample::pattern::{Map, Match};

use super::Shared;
use super::core::{Outcome, check_args};
use crate::error::LuaError;
use crate::value::{TableRef, Value};
use crate::vm::{Action, Lua};

/// `pat_match_names[]`, whose positions are the constants of the class.
const METHODS: [&str; 14] = [
    "found", "bool", "int", "ip", "bin", "len", "str", "beg", "sub", "dir", "dom", "end", "reg",
    "regm",
];

/// The methods a script's map can use, and the values it looks up.
fn method(number: i64) -> Option<Match> {
    let name = usize::try_from(number)
        .ok()
        .and_then(|at| METHODS.get(at))?;
    match *name {
        // C: `'new' doesn't support this match mode.`
        "found" | "bool" | "bin" | "len" | "regm" => None,
        name => Match::from_name(name.as_bytes()),
    }
}

fn new(lua: &mut Lua, _: &Shared, class: TableRef) -> Outcome {
    if !(1..=2).contains(&lua.top()) {
        return Err(lua.error_from_host("'new' needs at least 1 argument."));
    }
    let file = super::core::c_string(lua, 1)?;
    let number = if lua.top() >= 2 {
        let number = lua.check_integer(2)? as i32;
        if !(0..METHODS.len() as i32).contains(&number) {
            return Err(lua.error_from_host("'new' needs a valid match method."));
        }
        i64::from(number)
    } else {
        6
    };
    let Some(method) = method(number) else {
        return Err(lua.error_from_host("'new' doesn't support this match mode."));
    };
    let (script, line) = caller(lua);
    Ok(Action::Host(Box::new(move |lua, host| {
        let map = host
            .load_map(&file, method, (&script, line))
            .map_err(|e| lua.error_from_host([&b"'new': "[..], &e, b"."].concat()))?;
        let object = lua.create_table(1, 0)?;
        let data = lua.create_userdata(map, 0)?;
        lua.raw_set(object, Value::Int(0), data)?;
        lua.set_metatable(Value::Table(object), Some(class));
        lua.push(Value::Table(object))?;
        Ok(Action::Return(1))
    })))
}

/// The script and line which call, as `show map` names them; nothing and 0 without them.
fn caller(lua: &Lua) -> (String, u32) {
    let position = lua.position(1);
    let text = String::from_utf8_lossy(&position);
    text.strip_suffix(": ")
        .and_then(|at| at.rsplit_once(':'))
        .and_then(|(script, line)| Some((script.to_string(), line.parse().ok()?)))
        .unwrap_or_default()
}

fn check_map(lua: &mut Lua, class: TableRef) -> Result<Arc<Map>, LuaError> {
    let object = lua.arg(1);
    if let Value::Table(table) = object
        && lua.metatable(object) == Some(class)
    {
        let data = lua.raw_get(table, Value::Int(0));
        if let Some(map) = lua.userdata::<Arc<Map>>(data) {
            return Ok(map.clone());
        }
    }
    Err(lua.arg_error(1, "(null)"))
}

fn lookup(lua: &mut Lua, class: TableRef, or_empty: bool) -> Outcome {
    check_args(lua, 2, "lookup")?;
    let map = check_map(lua, class)?;
    let key = if map.index.method() == Match::Int {
        Data::Sint(lua.check_integer(2)?)
    } else {
        Data::Str(lua.check_string(2)?)
    };
    let mut wanted = key;
    let found = wanted
        .convert(map.index.method().expects())
        .then(|| map.index.find(&wanted))
        .flatten()
        .and_then(|entry| entry.data.clone());
    let value = match found {
        Some(data) => lua.new_string(data.bytes())?,
        None if or_empty => lua.new_string("")?,
        None => Value::Nil,
    };
    lua.push(value)?;
    Ok(Action::Return(1))
}

/// Makes the global `Map`, whose metatable is the class of the maps it creates.
pub(super) fn open(lua: &mut Lua, data: &Shared) -> Result<(), LuaError> {
    let map = lua.create_table(0, 2 * METHODS.len() + 1)?;
    lua.set_global("Map", Value::Table(map))?;
    for (at, name) in METHODS.iter().enumerate() {
        lua.set_field(map, name, Value::Int(at as i64))?;
        lua.set_field(map, &format!("_{name}"), Value::Int(at as i64))?;
    }
    let class = lua.create_table(0, 1)?;
    super::proxy::set_tostring(lua, class, "Map")?;
    lua.set_metatable(Value::Table(map), Some(class));
    let index = lua.create_table(0, 2)?;
    lua.set_field(class, "__index", Value::Table(index))?;
    let shared = data.clone();
    let constructor = lua.create_function(Vec::new(), move |lua| new(lua, &shared, class))?;
    lua.set_field(map, "new", constructor)?;
    for (name, or_empty) in [("lookup", false), ("slookup", true)] {
        let function = lua.create_function(Vec::new(), move |lua| lookup(lua, class, or_empty))?;
        lua.set_field(index, name, function)?;
    }
    Ok(())
}
