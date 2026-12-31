//! The libraries. Each is opened by one function taking the state; `lua-stdlib` adds its own the same way, with
//! [`register`].

pub(crate) mod base;
pub(crate) mod buffer;
mod coroutine;
mod debug;
mod io;
mod load;
mod math;
mod os;
mod package;
mod string;
mod table;
mod task;
mod utf8;

pub(crate) use base::open_base;
pub(crate) use coroutine::open_coroutine;

use crate::error::LuaError;
use crate::system::SysError;
use crate::value::{TableRef, Value};
use crate::vm::{Action, HostFn, Leaf, Lua, MakeLeaf};

/// The libraries that are opened one by one (`tune.lua.openlibs`); base and coroutine are always there.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Library {
    Table,
    Io,
    Os,
    String,
    Math,
    Utf8,
    Package,
    Debug,
}

impl Library {
    /// All of them, in the order HAProxy opens them.
    pub const ALL: [Library; 8] = [
        Library::Table,
        Library::Io,
        Library::Os,
        Library::String,
        Library::Math,
        Library::Utf8,
        Library::Package,
        Library::Debug,
    ];

    /// The name of its table, as `tune.lua.openlibs` writes it.
    pub fn name(self) -> &'static str {
        match self {
            Library::Table => "table",
            Library::Io => "io",
            Library::Os => "os",
            Library::String => "string",
            Library::Math => "math",
            Library::Utf8 => "utf8",
            Library::Package => "package",
            Library::Debug => "debug",
        }
    }
}

impl Lua {
    /// Opens a library. Those that reach outside the process take what [`Lua::set_system`] gave before.
    pub fn open(&mut self, library: Library) -> Result<(), LuaError> {
        match library {
            Library::Table => table::open(self),
            Library::Io => io::open(self),
            Library::Os => os::open(self),
            Library::String => string::open(self),
            Library::Math => math::open(self),
            Library::Utf8 => utf8::open(self),
            Library::Package => package::open(self),
            Library::Debug => debug::open(self),
        }
    }

    /// Opens every library (`luaL_openlibs`).
    pub fn open_all(&mut self) -> Result<(), LuaError> {
        Library::ALL.into_iter().try_for_each(|l| self.open(l))
    }
}

/// `true`, or `nil`, the message and the number of a failed call (`luaL_fileresult`).
fn file_result(
    lua: &mut Lua,
    result: Result<(), SysError>,
    name: Option<&[u8]>,
) -> Result<Action, LuaError> {
    let Err(error) = result else {
        lua.push(Value::Bool(true))?;
        return Ok(Action::Return(1));
    };
    let mut message = Vec::new();
    if let Some(name) = name {
        message.extend_from_slice(name);
        message.extend_from_slice(b": ");
    }
    message.extend_from_slice(error.message.as_bytes());
    lua.push(Value::Nil)?;
    let message = lua.intern_collecting(&message)?;
    lua.push(message)?;
    lua.push(Value::Int(i64::from(error.errno)))?;
    Ok(Action::Return(3))
}

/// A library function.
pub type LibFn = fn(&mut Lua) -> Result<Action, LuaError>;

/// Gives functions of `library` their short way (see [`Leaf`]).
pub(crate) fn set_leaves(
    lua: &mut Lua,
    library: TableRef,
    leaves: &[(&str, Leaf)],
) -> Result<(), LuaError> {
    for &(name, leaf) in leaves {
        let function = lua.get_field(library, name)?;
        lua.shorten(function, |full| HostFn::Leaf(full, leaf));
    }
    Ok(())
}

/// The same for the functions which make a short string (see [`MakeLeaf`]).
pub(crate) fn set_make_leaves(
    lua: &mut Lua,
    library: TableRef,
    leaves: &[(&str, MakeLeaf)],
) -> Result<(), LuaError> {
    for &(name, leaf) in leaves {
        let function = lua.get_field(library, name)?;
        lua.shorten(function, |full| HostFn::Make(full, leaf));
    }
    Ok(())
}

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
        let function = lua.create_library_function(f)?;
        lua.set_field(table, field, function)?;
    }
    Ok(table)
}
