//! The libraries. Each is opened by one function taking the state; `lua-stdlib` adds its own the same way, with
//! [`register`].

mod base;
mod coroutine;

pub(crate) use base::open_base;
pub(crate) use coroutine::open_coroutine;

use crate::error::LuaError;
use crate::value::{TableRef, Value};
use crate::vm::{Action, Lua};

/// A library function.
pub type LibFn = fn(&mut Lua) -> Result<Action, LuaError>;

/// Puts `functions` into the table of library `name`, creating it as a global, or into the globals for `_G`.
pub fn register(
    lua: &mut Lua,
    name: &str,
    functions: &[(&str, LibFn)],
) -> Result<TableRef, LuaError> {
    let loaded = lua.loaded;
    let table = if name == "_G" {
        lua.globals()
    } else {
        match lua.get_field(loaded, name)? {
            Value::Table(t) => t,
            _ => {
                let t = lua.create_table(0, functions.len())?;
                lua.set_global(name, Value::Table(t))?;
                t
            }
        }
    };
    lua.set_field(loaded, name, Value::Table(table))?;
    for &(field, f) in functions {
        let function = lua.create_function(Vec::new(), f)?;
        lua.set_field(table, field, function)?;
    }
    Ok(table)
}
