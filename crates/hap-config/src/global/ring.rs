//! `tune.ring.queues`
//! C: ring.c: cfg_parse_tune_ring_queues()

use hap_core::msg;
use hap_core::number::strtol;

use super::{KeywordResult, alert, too_many};
use crate::parse::{Context, Statement};

/// The queues a ring can have (`RING_WAIT_QUEUES`).
const MAX_QUEUES: i64 = 16;

/// How many queues writers to a ring wait in. It tunes how threads contend,
/// which nothing shows.
pub(super) fn queues(_: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let value = statement.arg(1);
    // `strl2irc()`: digits with an optional sign, nothing else.
    let (number, used) = strtol(value, 10);
    let digits = value
        .first()
        .is_none_or(|&c| c.is_ascii_digit() || c == b'-');
    if value.is_empty() || !digits || used != value.len() || !(0..=MAX_QUEUES).contains(&number) {
        let tail = msg!("' expects a number between 0 and {} but got '", MAX_QUEUES);
        return Err(alert(&[
            b"'",
            statement.arg(0),
            tail.as_slice(),
            value,
            b"'.",
        ]));
    }
    Ok(())
}
