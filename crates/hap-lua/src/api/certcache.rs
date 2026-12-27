//! The global `CertCache` (`hlua_ckch_set`).

use super::core::{Outcome, add};
use super::{Shared, lock};
use crate::error::LuaError;
use crate::value::Value;
use crate::vm::{Action, Lua};

/// What a `CertCache.set` asks for.
#[derive(Debug)]
pub struct CertificateUpdate {
    /// `None` without a `filename` which is a string.
    pub filename: Option<Vec<u8>>,
    /// The entries of the table in its order: the name and the payload, `None` where the value is neither
    /// a string nor a number.
    pub fields: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}

/// A string as C reads it, up to its first NUL.
const UNDER_LOCK: &[u8] = b"CertCache already under lock";

fn text(lua: &Lua, value: Value) -> Option<Vec<u8>> {
    match value {
        Value::Int(_) | Value::Float(_) => Some(lua.number_text(value).into_bytes()),
        other => lua.bytes(other).map(|b| super::c_bytes(b).to_vec()),
    }
}

fn set(lua: &mut Lua, data: &Shared) -> Outcome {
    // C looks at the last argument and reads the first.
    let last = match lua.top() {
        0 => Value::Nil,
        top => lua.arg(top),
    };
    let (Value::Table(last), Value::Table(table)) = (last, lua.arg(1)) else {
        return Err(lua.error_from_host("'CertCache.set' needs a table as argument"));
    };
    let running = lock(data).running.as_ref().map(|r| r.may_yield);
    if running == Some(false) {
        return Err(lua
            .error_from_host("Cannot use CertCache.set from a non-yield capable runtime context"));
    }
    let filename = match lua.get_field(last, "filename")? {
        name @ Value::Str(_) => text(lua, name),
        _ => None,
    };
    let mut update = CertificateUpdate {
        filename,
        fields: Vec::new(),
    };
    let mut after = Value::Nil;
    while let Some((key, value)) = lua.next_entry(table, after)? {
        after = key;
        // Keys which are no strings or numbers are passed over.
        if let Some(name) = text(lua, key) {
            let value = text(lua, value);
            update.fields.push((name, value));
        }
    }
    let waits = running.is_some();
    let data_of = data.clone();
    Ok(Action::Host(Box::new(move |lua, host| {
        if let Err(why) = host.set_certificate(&update) {
            // C says where it was called from for the lock alone (`luaL_error`, else `lua_error`).
            if why == UNDER_LOCK {
                return Err(lua.error_from_host(why));
            }
            return Err(match lua.intern_collecting(&why) {
                Ok(value) => lua.raise(value),
                Err(error) => error,
            });
        }
        if !waits {
            return Ok(Action::Return(0));
        }
        // C gives way once before it makes the contexts.
        if let Some(running) = &mut lock(&data_of).running {
            running.immediate = true;
        }
        Ok(Action::Yield {
            values: 0,
            then: Some(Box::new(|_, _| Ok(Action::Return(0)))),
        })
    })))
}

pub(super) fn open(lua: &mut Lua, data: &Shared) -> Result<(), LuaError> {
    let table = lua.create_table(0, 1)?;
    lua.set_global("CertCache", Value::Table(table))?;
    add(lua, data, table, "set", set)
}
