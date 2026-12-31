//! Lua 5.4, as liblua behaves: the language, the standard libraries, and the API a host needs. It does no I/O of its
//! own.
//!
//! # Design
//!
//! *No host recursion.* Call frames are data on a coroutine, and a function implemented by the host says what it wants
//! next ([`Action`]) instead of calling back itself. So a script can be suspended from inside a host function, a
//! metamethod, an iterator or `pcall`, resumed later, or stopped after a number of instructions ([`Lua::set_hook`]).
//!
//! *No `unsafe`.* Objects live in one arena per type and values hold indices (see the `heap` module). Every access
//! costs a bounds and occupancy check, which C pointers do not; a stale handle held by host code reads as nil or as
//! another object, never as freed memory. Collection is stop-the-world mark and sweep, run between instructions when
//! the size in use has doubled, so finalizers run at other moments than in C and `collectgarbage("count")` gives
//! other numbers. A [`Lua`] is `Send`.
//!
//! *Libraries* are opened one by one with [`Lua::open`]; more are added with [`register`]. `os`, `io` and `package`
//! reach the outside through the host's [`System`].

pub mod api;
mod bytecode;
mod compiler;
mod error;
mod gc;
mod heap;
mod intern;
mod host;
mod number;
mod stdlib;
mod system;
mod table;
mod value;
mod vm;

pub use error::{ErrorKind, LuaError};
pub use number::{float_to_string, format_g, str_to_number};
pub use stdlib::{LibFn, Library, register};
pub use system::{Buffering, File, Status, SysError, System, Tm, utc_seconds, utc_time};
pub use value::{FuncRef, StrRef, TableRef, ThreadRef, Type, UserDataRef, Value};
pub use vm::debug::{FrameInfo, FrameType};
pub use vm::{
    Action, CallStatus, Continuation, Hook, HostCall, HostFn, HostStep, Lua, ProtectedBy, Ref,
    Resume,
};
