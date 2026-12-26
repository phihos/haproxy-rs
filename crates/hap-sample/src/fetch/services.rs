//! Fetches of FastCGI applications and SPOE; that of SPOE is declared only:
//! `served.rs` has it.
//! C: fcgi-app.c, flt_spoe.c

use crate::args::{Arg, NONE};
use crate::context::Context;
use crate::place::use_ as U;
use crate::registry::{Fetch, later_fetch, new_fetch};
use crate::sample::{Sample, SmpType as T, flag};

#[rustfmt::skip]
pub(super) const LATER: &[Fetch] = &[
    // src/fcgi-app.c
    new_fetch("fcgi.docroot", NONE, None, T::Str, U::HRQHV, docroot),
    new_fetch("fcgi.index", NONE, None, T::Str, U::HRQHV, index),
    // src/flt_spoe.c
    later_fetch("spoe.engine-id", NONE, None, T::Str, U::INTRN),
];

fn setting(smp: &mut Sample, value: &[u8]) -> bool {
    smp.set_str(value.to_vec());
    smp.flags = flag::CONST;
    true
}

fn docroot(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    ctx.fcgi_app()
        .map(|(docroot, _)| docroot.to_vec())
        .is_some_and(|docroot| setting(smp, &docroot))
}

fn index(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    ctx.fcgi_app()
        .filter(|(_, index)| !index.is_empty())
        .map(|(_, index)| index.to_vec())
        .is_some_and(|index| setting(smp, &index))
}
