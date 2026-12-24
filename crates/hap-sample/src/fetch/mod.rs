//! Fetches.

mod basic;
mod http;
mod stream;

use crate::registry::Fetch;

pub(crate) const TABLES: &[&[Fetch]] = &[basic::TABLE, stream::TABLE, http::TABLE];
