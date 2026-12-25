//! The `ssl-f-use` keyword, which [`crate::bind`] reads and loads.

use super::keywords::{Line, Outcome, Table, alert};
use crate::bind::parse_f_use;

/// The keywords of this module.
pub(super) const KEYWORDS: Table = &[("ssl-f-use", ssl_f_use)];

/// Any section takes the line; those of a `backend` or `defaults` section
/// wait for the next frontend, as C's list does.
fn ssl_f_use(line: &mut Line) -> Outcome {
    let found = parse_f_use(line.context, line.statement).map_err(|why| alert(&[&why]))?;
    line.context.proxies.f_use.push(found);
    Ok(())
}
