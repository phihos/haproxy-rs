//! Converters.

mod control;
mod crypto;
mod fix;
pub mod forwarded;
mod http;
mod json;
pub use json::{find as mjson_find, string_at as mjson_string};
mod map;
mod math;
mod mqtt;
mod net_helper;
mod protobuf;
mod string;
pub use string::cut_start;
mod table;
mod time;
pub use time::converted as date_converted;
mod tr;
mod var;

use crate::registry::Conv;

pub(crate) use http::check_date_unit;
pub(crate) use string::variable_arg;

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
    fix::TABLE,
    forwarded::TABLE,
    mqtt::TABLE,
    net_helper::TABLE,
    protobuf::TABLE,
    table::TABLE,
];

/// An argument as C's string functions see it: up to a NUL.
pub(crate) fn c_str(text: &[u8]) -> &[u8] {
    text.split(|&c| c == 0).next().unwrap_or_default()
}
