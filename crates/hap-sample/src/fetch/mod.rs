//! Fetches.

mod auth;
mod basic;
mod body;
mod cookie;
mod http;
mod payload;
mod process;
mod stream;
mod txn;
mod vars;

use crate::registry::Fetch;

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
];
