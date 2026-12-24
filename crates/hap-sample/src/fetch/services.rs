//! Fetches of the cache, compression, FastCGI and SPOE. Declared only:
//! `served.rs` has them.
//! C: cache.c, flt_http_comp.c, fcgi-app.c, flt_spoe.c

use crate::args::NONE;
use crate::place::use_ as U;
use crate::registry::{Fetch, later_fetch as fetch};
use crate::sample::SmpType as T;

#[rustfmt::skip]
pub(super) const LATER: &[Fetch] = &[
    // src/cache.c
    fetch("res.cache_hit", NONE, None, T::Bool, U::HRSHP),
    fetch("res.cache_name", NONE, None, T::Str, U::HRSHP),
    // src/fcgi-app.c
    fetch("fcgi.docroot", NONE, None, T::Str, U::HRQHV),
    fetch("fcgi.index", NONE, None, T::Str, U::HRQHV),
    // src/flt_http_comp.c
    fetch("res.comp", NONE, None, T::Bool, U::HRSHP),
    fetch("res.comp_algo", NONE, None, T::Str, U::HRSHP),
    // src/flt_spoe.c
    fetch("spoe.engine-id", NONE, None, T::Str, U::INTRN),
];
