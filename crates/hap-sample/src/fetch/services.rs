//! Fetches of FastCGI and SPOE. Declared only:
//! `served.rs` has them.
//! C: fcgi-app.c, flt_spoe.c

use crate::args::NONE;
use crate::place::use_ as U;
use crate::registry::{Fetch, later_fetch as fetch};
use crate::sample::SmpType as T;

#[rustfmt::skip]
pub(super) const LATER: &[Fetch] = &[
    // src/fcgi-app.c
    fetch("fcgi.docroot", NONE, None, T::Str, U::HRQHV),
    fetch("fcgi.index", NONE, None, T::Str, U::HRQHV),
    // src/flt_spoe.c
    fetch("spoe.engine-id", NONE, None, T::Str, U::INTRN),
];
