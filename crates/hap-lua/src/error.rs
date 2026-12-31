//! Errors as they travel through the VM and reach the host.

use crate::value::Value;

/// The status codes of the C API.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ErrorKind {
    /// `LUA_ERRRUN`, including errors raised by `error()`.
    Runtime,
    /// `LUA_ERRMEM`: the memory limit was hit.
    Memory,
    /// `LUA_ERRERR`: the message handler failed.
    Handler,
    /// `LUA_ERRSYNTAX`, from [`crate::Lua::load`].
    Syntax,
    /// A host function panicked: the coroutine is dead and no `pcall` of the script sees it.
    Panic,
}

/// An error raised in Lua. The value is usually the message string; it is valid until the next call into the state.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LuaError {
    pub value: Value,
    pub kind: ErrorKind,
}

impl LuaError {
    pub fn runtime(value: Value) -> LuaError {
        LuaError {
            value,
            kind: ErrorKind::Runtime,
        }
    }
}
