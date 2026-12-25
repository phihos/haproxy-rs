//! How long stopping takes.
//! C: proxy.c

use hap_core::msg;
use hap_core::units::{TimeError, TimeUnit, parse_time};

use super::{KeywordResult, alert};
use crate::parse::{Context, Statement};

/// The time of `grace` and its like, in milliseconds. Further words are
/// ignored.
fn delay(context: &mut Context, statement: &Statement) -> Result<u32, super::KeywordError> {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[b"'", keyword, b"' expects <time> as argument.\n"]));
    }
    let parsed = parse_time(value, TimeUnit::Millis);
    if let Some(warning) = parsed.warning {
        let warning = warning.strip_suffix(b"\n").unwrap_or(&warning);
        context.diag.warning(warning);
    }
    parsed.value.map_err(|error| {
        let (kind, limit) = match error {
            TimeError::Overflow => ("overflow", "(maximum value is 2147483647 ms or ~24.8 days)"),
            TimeError::Underflow => ("underflow", "(minimum non-null value is 1 ms)"),
            TimeError::Invalid(at) => {
                return alert(&[
                    b"unexpected character '",
                    &[value.get(at).copied().unwrap_or(0)],
                    b"' in argument to <",
                    keyword,
                    b">.\n",
                ]);
            }
        };
        alert(&[
            &msg!("timer {} in argument '", kind),
            value,
            b"' to '",
            keyword,
            b"' ",
            limit.as_bytes(),
        ])
    })
}

pub(super) fn grace(context: &mut Context, statement: &Statement) -> KeywordResult {
    context.global.grace_ms = delay(context, statement)?;
    Ok(())
}

pub(super) fn hard_stop_after(context: &mut Context, statement: &Statement) -> KeywordResult {
    context.global.hard_stop_after_ms = delay(context, statement)?;
    Ok(())
}

pub(super) fn close_spread_time(context: &mut Context, statement: &Statement) -> KeywordResult {
    if statement.arg(1) == b"infinite" {
        context.global.active_close = false;
        context.global.close_spread_ms = 0;
        return Ok(());
    }
    context.global.close_spread_ms = delay(context, statement)?;
    context.global.active_close = true;
    Ok(())
}
