//! Converters.

mod control;
mod http;
mod json;
mod map;
mod math;
mod string;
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
];
