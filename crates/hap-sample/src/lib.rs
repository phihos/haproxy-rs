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
pub mod expr;
mod fetch;
pub mod logformat;
pub mod pattern;
pub mod place;
pub mod regex;
pub mod registry;
mod sample;
mod strftime;
pub mod vars;

pub use context::{Addresses, Context, Direction, LocalTime, Names};
pub use expr::{Expr, ParseEnv};
pub use sample::{Data, Meth, Sample, SmpType, flag, opt};
