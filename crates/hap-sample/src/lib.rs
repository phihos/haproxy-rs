//! Samples, expressions, ACLs, patterns and maps, variables and log-format.
//!
//! Everything a rule needs: typed values and their casts, the argument lists of
//! keywords, the registries of fetches and converters with the places each may
//! be used at, expression parsing and evaluation, ACL conditions and log-format
//! strings. Nothing here does I/O: reading files, resolving names and the
//! stream that evaluates an expression are the caller's, behind [`ParseEnv`]
//! and [`Context`].

// every check function has the signature that may replace the list
#![allow(clippy::ptr_arg)]

pub mod acl;
pub mod args;
mod context;
mod conv;
pub use conv::cut_start;
pub use conv::date_converted;
pub mod expr;
mod fetch;
mod late;
pub mod logformat;
pub mod pattern;
pub mod place;
pub mod regex;
pub mod registry;
mod sample;
mod strftime;
pub mod table;
pub mod vars;

pub use context::{
    Addresses, Buffer, Condition, ConnInfo, ConnectionError, Context, Direction, Entity, LocalTime,
    Measure, Mux, MuxKind, Names, ProxyValue, ServerValue,
};
pub use conv::{forwarded, mjson_find, mjson_string};
pub use expr::{Expr, Own, ParseEnv};
pub use fetch::basic_credentials;
pub use fetch::{TooShort, find_cookie as find_rdp_cookie};
pub use late::{BadRegex, LateArg, Objects, Proxy};
pub use registry::Keywords;
pub use sample::{Cast, Data, Meth, Sample, SmpType, flag, opt};
