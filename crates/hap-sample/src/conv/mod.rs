//! Converters.

mod control;
mod crypto;
mod http;
mod json;
mod map;
mod math;
mod packet;
mod protocols;
mod string;
mod table;
mod time;
mod tr;
mod var;

use crate::registry::Conv;

pub(crate) use control::condition_of;
pub(crate) use http::check_date_unit;

pub(crate) const TABLES: &[&[Conv]] = &[
    string::TABLE,
    tr::TABLE,
    math::TABLE,
    time::TABLE,
    json::TABLE,
    http::TABLE,
    control::TABLE,
    map::TABLE,
    var::TABLE,
    crate::fetch::PROXY_CONVERTERS,
    crypto::TABLE,
    crypto::LATER,
    packet::LATER,
    protocols::LATER,
    table::LATER,
];

/// An argument as C's string functions see it: up to a NUL.
fn c_str(text: &[u8]) -> &[u8] {
    text.split(|&c| c == 0).next().unwrap_or_default()
}

/// An argument as a message shows it.
fn shown(text: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(c_str(text))
}
