//! `core.get_patref()`: a pattern file as a script changes it (`hlua_patref_*`).

use std::sync::Arc;

use hap_sample::pattern::{File, Listing, Parser, SetError, Text};

use super::Shared;
use super::core::{Outcome, c_string, check_args, nothing};
use super::proxy::{class, returns};
use crate::error::LuaError;
use crate::value::{TableRef, Value};
use crate::vm::{Action, Lua};

const CLASS: &str = "Patref";

/// What an object holds.
#[derive(Clone)]
struct Patref {
    file: Arc<File>,
    /// The generation `prepare` has given out, until it is committed (`HLUA_PATREF_FL_GEN`).
    prepared: Option<u32>,
    bufsize: usize,
}

impl Patref {
    /// The prepared generation if it can still be committed, else the one in use.
    fn generation(&self) -> u32 {
        match self.prepared {
            Some(generation) if self.file.may_commit(generation) => generation,
            _ => self.file.versions().0,
        }
    }

    /// `pat_ref_load`: appends an entry to `generation`.
    fn load(&self, generation: u32, key: &[u8], value: Option<&[u8]>) -> Result<(), Vec<u8>> {
        // Names are not looked up while serving.
        let resolve = |_: &[u8]| -> Option<std::net::Ipv4Addr> { None };
        let parser = Parser {
            bufsize: self.bufsize,
            resolve: &resolve,
            deferred: false,
        };
        self.file.add_to(generation, key, value, parser).map(drop)
    }
}

/// The object in argument 1, which every method is given.
fn object(lua: &mut Lua) -> Result<(Value, Patref), LuaError> {
    let object = lua.arg(1);
    let registry = lua.registry;
    let class = lua.get_field(registry, CLASS)?;
    if let (Value::Table(table), Value::Table(class)) = (object, class)
        && lua.metatable(object) == Some(class)
    {
        let held = lua.raw_get(table, Value::Int(0));
        if let Some(patref) = lua.userdata::<Patref>(held) {
            return Ok((held, patref.clone()));
        }
    }
    Err(lua.arg_error(1, "(null)"))
}

fn set_prepared(lua: &mut Lua, held: Value, prepared: Option<u32>) {
    if let Some(patref) = lua.userdata_mut::<Patref>(held) {
        patref.prepared = prepared;
    }
}

/// `hlua_error`: `nil` and the message, cut to its buffer.
fn failed(lua: &mut Lua, message: &[u8]) -> Outcome {
    let truncated = message.len() > 255;
    let message = &message[..message.len().min(255)];
    let message = lua.new_string(message)?;
    lua.push(Value::Nil)?;
    lua.push(message)?;
    if truncated {
        return Ok(Action::Host(Box::new(|_, host| {
            host.process_alert(b"hlua_error(): Error message was truncated.");
            Ok(Action::Return(2))
        })));
    }
    Ok(Action::Return(2))
}

fn done(lua: &mut Lua) -> Outcome {
    returns(lua, Value::Bool(true))
}

fn get_name(lua: &mut Lua) -> Outcome {
    let (_, patref) = object(lua)?;
    let name = lua.new_string(&patref.file.name)?;
    returns(lua, name)
}

fn is_map(lua: &mut Lua) -> Outcome {
    let (_, patref) = object(lua)?;
    returns(lua, Value::Bool(patref.file.is_map()))
}

fn prepare(lua: &mut Lua) -> Outcome {
    let (held, patref) = object(lua)?;
    set_prepared(lua, held, Some(patref.file.prepare()));
    nothing()
}

fn commit(lua: &mut Lua) -> Outcome {
    let (held, patref) = object(lua)?;
    let Some(generation) = patref.prepared else {
        return failed(lua, b"Nothing to do");
    };
    set_prepared(lua, held, None);
    if patref.file.commit_newer(generation).is_none() {
        return failed(lua, b"Commit failed");
    }
    done(lua)
}

fn giveup(lua: &mut Lua) -> Outcome {
    let (_, patref) = object(lua)?;
    // C leaves the object as prepared.
    if let Some(generation) = patref.prepared {
        drop(patref.file.give_up(generation));
    }
    nothing()
}

fn purge(lua: &mut Lua) -> Outcome {
    let (_, patref) = object(lua)?;
    drop(patref.file.purge_all());
    done(lua)
}

fn add_entry(lua: &mut Lua) -> Outcome {
    let (_, patref) = object(lua)?;
    let key = c_string(lua, 2)?;
    let value = if lua.top() == 3 {
        Some(c_string(lua, 3)?)
    } else {
        None
    };
    match patref.load(patref.generation(), &key, value.as_deref()) {
        Ok(()) => done(lua),
        Err(message) => failed(lua, &message),
    }
}

fn add_bulk(lua: &mut Lua) -> Outcome {
    let (_, patref) = object(lua)?;
    let Value::Table(entries) = lua.arg(2) else {
        return Err(lua.arg_error(2, "argument is expected to be a table"));
    };
    let generation = patref.generation();
    let mut after = Value::Nil;
    while let Some((key, value)) = lua.next_entry(entries, after)? {
        after = key;
        // C checks the types with `lua_type`, so numbers do not do. It names them by their places from the
        // top, which `luaL_argerror` takes one from in a method.
        let string = |lua: &mut Lua, value: Value, index: i64| match value {
            Value::Str(_) => Ok(c_bytes_of(lua, value)),
            other => {
                let got = other.type_of().name();
                Err(lua.error_from_host(format!(
                    "bad argument #{index} to 'add_bulk' (string expected, got {got})"
                )))
            }
        };
        let (key, value) = if patref.file.two_columns {
            let key = string(lua, key, -3)?;
            (key, Some(string(lua, value, -2)?))
        } else {
            (string(lua, value, -2)?, None)
        };
        if let Err(message) = patref.load(generation, &key, value.as_deref()) {
            return failed(lua, &message);
        }
    }
    done(lua)
}

fn c_bytes_of(lua: &Lua, value: Value) -> Vec<u8> {
    let bytes = lua.bytes(value).unwrap_or_default();
    super::c_bytes(bytes).to_vec()
}

fn del(lua: &mut Lua) -> Outcome {
    let (_, patref) = object(lua)?;
    let key = c_string(lua, 2)?;
    let found = patref.file.delete_key_in(patref.generation(), &key);
    returns(lua, Value::Bool(found))
}

fn set(lua: &mut Lua) -> Outcome {
    let (_, patref) = object(lua)?;
    let key = c_string(lua, 2)?;
    let value = c_string(lua, 3)?;
    let force = lua.top() == 4 && !matches!(lua.arg(4), Value::Nil | Value::Bool(false));
    let generation = patref.generation();
    let result = if force && patref.file.find_in(generation, &key).is_none() {
        patref.load(generation, &key, Some(&value))
    } else {
        patref
            .file
            .set_value_in(generation, &key, &value)
            .map_err(|e| match e {
                SetError::NotFound => b"entry not found".to_vec(),
                SetError::Value(message) => message,
            })
    };
    match result {
        Ok(()) => done(lua),
        Err(message) => failed(lua, &message),
    }
}

fn event_sub(lua: &mut Lua, data: &Shared) -> Outcome {
    let (_, patref) = object(lua)?;
    super::events::subscribe_patref(lua, data, patref.file)
}

fn index(lua: &mut Lua) -> Outcome {
    let (_, patref) = object(lua)?;
    let key = c_string(lua, 2)?;
    let value = match patref.file.find_in(patref.generation(), &key) {
        None => Value::Nil,
        // An ACL only says that the key is there.
        Some(None) => Value::Bool(true),
        Some(Some(value)) => lua.new_string(super::c_bytes(&value))?,
    };
    returns(lua, value)
}

/// `pairs`: the entries of the generation there is now, those added meanwhile included.
fn pairs(lua: &mut Lua) -> Outcome {
    let (_, patref) = object(lua)?;
    let at = (patref.file.clone(), Listing::new(patref.generation()));
    let at = lua.create_userdata(at, 0)?;
    let next = lua.create_function(vec![at], |lua| {
        let at = lua.upvalue(1);
        let mut found: Option<(Text, Option<Text>)> = None;
        if let Some((file, listing)) = lua.userdata_mut::<(Arc<File>, Listing)>(at) {
            let file = file.clone();
            file.list(listing, |_, line| {
                let first = found.is_none();
                if first {
                    found = Some((line.key.clone(), line.value.clone()));
                }
                first
            });
        }
        let Some((key, value)) = found else {
            return returns(lua, Value::Nil);
        };
        let key = lua.new_string(super::c_bytes(&key))?;
        lua.push(key)?;
        let Some(value) = value else {
            return Ok(Action::Return(1));
        };
        let value = lua.new_string(super::c_bytes(&value))?;
        lua.push(value)?;
        Ok(Action::Return(2))
    })?;
    returns(lua, next)
}

type Plain = fn(&mut Lua) -> Outcome;

fn set_function(
    lua: &mut Lua,
    table: TableRef,
    name: &str,
    function: Plain,
) -> Result<(), LuaError> {
    let value = lua.create_function(Vec::new(), function)?;
    lua.set_field(table, name, value)
}

/// A new object for `file`, whose methods are fields of its own, as C makes it.
fn make(lua: &mut Lua, data: &Shared, file: Arc<File>, bufsize: usize) -> Outcome {
    let class = class(lua, CLASS, |lua, class| {
        set_function(lua, class, "__index", index)?;
        set_function(lua, class, "__newindex", |_| nothing())?;
        // `hlua_patref_gc`: nothing to see.
        set_function(lua, class, "__gc", |lua| {
            object(lua)?;
            nothing()
        })?;
        set_function(lua, class, "__pairs", pairs)
    })?;
    let object = lua.create_table(1, 11)?;
    lua.set_metatable(Value::Table(object), Some(class));
    let held = Patref {
        file,
        prepared: None,
        bufsize,
    };
    let held = lua.create_userdata(held, 0)?;
    lua.raw_set(object, Value::Int(0), held)?;
    let methods: [(&str, Plain); 10] = [
        ("get_name", get_name),
        ("is_map", is_map),
        ("prepare", prepare),
        ("commit", commit),
        ("giveup", giveup),
        ("purge", purge),
        ("add", add_entry),
        ("add_bulk", add_bulk),
        ("del", del),
        ("set", set),
    ];
    for (name, method) in methods {
        let value = lua.create_function(Vec::new(), method)?;
        // Not through `__newindex`.
        let name = lua.new_string(name)?;
        lua.raw_set(object, name, value)?;
    }
    let shared = data.clone();
    let value = lua.create_function(Vec::new(), move |lua| event_sub(lua, &shared))?;
    let name = lua.new_string("event_sub")?;
    lua.raw_set(object, name, value)?;
    returns(lua, Value::Table(object))
}

pub(super) fn get_patref(lua: &mut Lua, data: &Shared) -> Outcome {
    check_args(lua, 1, "get_patref")?;
    let name = c_string(lua, 1)?;
    let data = data.clone();
    Ok(Action::Host(Box::new(move |lua, host| {
        let Some(file) = host.pattern_file(&name) else {
            let message = [
                &b"'get_patref': unknown pattern reference '"[..],
                &name,
                b"'",
            ]
            .concat();
            return Err(lua.error_from_host(message));
        };
        make(lua, &data, file, host.bufsize())
    })))
}
