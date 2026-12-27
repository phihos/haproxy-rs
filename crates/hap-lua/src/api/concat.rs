//! `core.concat()`: a string built piece by piece.

use super::Shared;
use super::core::{Outcome, nothing};
use crate::error::LuaError;
use crate::value::{TableRef, Value};
use crate::vm::{Action, Lua};

/// The registry name of the class.
const CLASS: &str = "Concat";

fn class(lua: &mut Lua) -> Result<TableRef, LuaError> {
    let registry = lua.registry;
    if let Value::Table(class) = lua.get_field(registry, CLASS)? {
        return Ok(class);
    }
    let class = lua.create_table(0, 2)?;
    lua.set_field(registry, CLASS, Value::Table(class))?;
    let index = lua.create_table(0, 2)?;
    lua.set_field(class, "__index", Value::Table(index))?;
    let add = lua.create_function(Vec::new(), add)?;
    lua.set_field(index, "add", add)?;
    let dump = lua.create_function(Vec::new(), dump)?;
    lua.set_field(index, "dump", dump)?;
    let tostring = lua.create_function(Vec::new(), |lua| {
        let address = lua.address_text(lua.arg(1));
        let text = lua.new_string([b"Concat object: ", &address[..]].concat())?;
        lua.push(text)?;
        Ok(Action::Return(1))
    })?;
    lua.set_field(class, "__tostring", tostring)?;
    Ok(class)
}

/// The userdata which holds the text of the object in argument 1.
fn buffer(lua: &mut Lua) -> Result<Value, LuaError> {
    let object = lua.arg(1);
    let class = class(lua)?;
    if let Value::Table(table) = object
        && lua.metatable(object) == Some(class)
    {
        let buffer = lua.raw_get(table, Value::Int(1));
        if lua.userdata::<Vec<u8>>(buffer).is_some() {
            return Ok(buffer);
        }
    }
    Err(lua.arg_error(1, "(null)"))
}

fn add(lua: &mut Lua) -> Outcome {
    let buffer = buffer(lua)?;
    let text = lua.check_string(2)?;
    let have = lua.userdata::<Vec<u8>>(buffer).map_or(0, Vec::len);
    // Counted against the memory limit before it is kept.
    lua.resize_userdata(buffer, have + text.len())?;
    if let Some(content) = lua.userdata_mut::<Vec<u8>>(buffer) {
        content.extend_from_slice(&text);
    }
    nothing()
}

fn dump(lua: &mut Lua) -> Outcome {
    let buffer = buffer(lua)?;
    let text = lua.userdata::<Vec<u8>>(buffer).cloned().unwrap_or_default();
    let text = lua.new_string(text)?;
    lua.push(text)?;
    Ok(Action::Return(1))
}

pub(super) fn new(lua: &mut Lua, _: &Shared) -> Outcome {
    let class = class(lua)?;
    let object = lua.create_table(2, 0)?;
    // C's object has its sizes in the first userdata and the text in a second.
    let header = lua.create_userdata((), 0)?;
    lua.raw_set(object, Value::Int(0), header)?;
    let buffer = lua.create_userdata(Vec::<u8>::new(), 0)?;
    lua.raw_set(object, Value::Int(1), buffer)?;
    lua.set_metatable(Value::Table(object), Some(class));
    lua.push(Value::Table(object))?;
    Ok(Action::Return(1))
}
