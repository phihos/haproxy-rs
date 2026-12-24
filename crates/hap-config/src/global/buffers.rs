//! The extra buffer sizes and the limits on buffers.
//! C: dynbuf.c

use hap_core::number::atol;

use super::tune::parse_size;
use super::{KeywordResult, alert, too_many};
use crate::parse::{Context, Statement};

/// `tune.buffers.limit` and `tune.buffers.reserve`.
pub(super) fn count(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    let Ok(number) = u32::try_from(atol(value) as i32) else {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects a non-negative number but got '",
            value,
            b"'.",
        ]));
    };
    if keyword == b"tune.buffers.limit" {
        // A limit below 3 cannot work.
        context.global.no_effect.buffer_limit = if number == 0 { 0 } else { number.max(3) };
    } else {
        context.global.no_effect.reserved_buffers = number;
    }
    Ok(())
}

/// `tune.bufsize.large` and `tune.bufsize.small`.
pub(super) fn size(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[b"'", keyword, b"' expects an integer argument.\n"]));
    }
    let size = parse_size(keyword, value)?;
    if size == 0 {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects a positive integer argument.\n",
        ]));
    }
    if keyword == b"tune.bufsize.large" {
        context.global.tune.bufsize_large = size;
    } else {
        context.global.tune.bufsize_small = size;
    }
    Ok(())
}
