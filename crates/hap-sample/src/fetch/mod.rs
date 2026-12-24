//! Fetches.

mod auth;
mod basic;
mod body;
mod cookie;
mod http;
mod payload;
mod process;
mod proxies;
mod stream;
mod txn;
mod vars;

use crate::registry::Fetch;

pub use payload::{TooShort, find_cookie};
pub(crate) use proxies::CONVERTERS as PROXY_CONVERTERS;

pub(crate) const TABLES: &[&[Fetch]] = &[
    basic::TABLE,
    stream::TABLE,
    http::TABLE,
    cookie::TABLE,
    body::TABLE,
    auth::TABLE,
    txn::TABLE,
    payload::TABLE,
    payload::HELLO_TABLE,
    process::TABLE,
    vars::TABLE,
    proxies::TABLE,
];
