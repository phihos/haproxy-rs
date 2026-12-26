//! Keywords about mechanisms of C that this implementation replaces: the
//! poller, the scheduler, the watchdog, memory pools and zero-copy paths. They
//! are validated as C does.
//! C: applet.c, mux_h1.c, fd.c, ev_epoll.c, task.c, twork.c, wdt.c, pool.c,
//! event_hdl.c

use hap_core::msg;
use hap_core::number::{atol, strtol};
use hap_core::units::{TimeError, TimeUnit, parse_time};

use super::settings::EpollEvents;
use super::{KeywordError, KeywordResult, alert, too_many};
use crate::parse::{Context, Statement};

/// `on` or `off`, and nothing else.
pub(super) fn switch(statement: &Statement, tell_got: bool) -> Result<bool, KeywordError> {
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    match value {
        b"on" => Ok(true),
        b"off" => Ok(false),
        _ if tell_got => Err(alert(&[
            b"'",
            keyword,
            b"' expects either 'on' or 'off' but got '",
            value,
            b"'.",
        ])),
        _ => Err(alert(&[b"'", keyword, b"' expects 'on' or 'off'."])),
    }
}

/// `tune.applet.zero-copy-forwarding` and the `zero-copy` keywords of the
/// multiplexers.
pub(super) fn zero_copy(context: &mut Context, statement: &Statement) -> KeywordResult {
    let on = switch(statement, false)?;
    let no_effect = &mut context.global.no_effect;
    match statement.arg(0) {
        b"tune.h1.zero-copy-fwd-recv" => no_effect.h1_zero_copy_recv = on,
        b"tune.h1.zero-copy-fwd-send" => no_effect.h1_zero_copy_send = on,
        b"tune.h2.zero-copy-fwd-send" => no_effect.h2_zero_copy_send = on,
        b"tune.pt.zero-copy-forwarding" => no_effect.pt_zero_copy = on,
        _ => no_effect.applet_zero_copy = on,
    }
    Ok(())
}

pub(super) fn edge_triggered(context: &mut Context, statement: &Statement) -> KeywordResult {
    context.global.no_effect.edge_triggered = switch(statement, true)?;
    Ok(())
}

pub(super) fn low_latency(context: &mut Context, statement: &Statement) -> KeywordResult {
    context.global.no_effect.low_latency = switch(statement, true)?;
    Ok(())
}

/// `tune.epoll.mask-events <event>,...`
pub(super) fn epoll_mask(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let mask = &mut context.global.no_effect.epoll_mask_events;
    *mask = EpollEvents::default();
    let mut rest = statement.arg(1);
    while !rest.is_empty() {
        let (event, next) = match rest.iter().position(|&c| c == b',') {
            Some(comma) => (&rest[..comma], &rest[comma + 1..]),
            None => (rest, &rest[rest.len()..]),
        };
        match event {
            b"err" => mask.error = true,
            b"hup" => mask.hangup = true,
            b"rdhup" => mask.read_hangup = true,
            _ => {
                return Err(alert(&[
                    b"'",
                    statement.arg(0),
                    b"' expects a comma-delimited list of 'err', 'hup' and 'rdhup' but got '",
                    event,
                    b"'.",
                ]));
            }
        }
        rest = next;
    }
    if *mask != EpollEvents::default() {
        context.not_served(statement.arg(0));
    }
    Ok(())
}

pub(super) fn remote_work_budget(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let value = statement.arg(1);
    let (number, used) = strtol(value, 0);
    let budget = i32::try_from(number)
        .ok()
        .filter(|&n| n > 0 && used == value.len());
    let Some(budget) = budget else {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' expects a positive integer but got '",
            value,
            b"'.",
        ]));
    };
    context.global.no_effect.remote_work_budget = Some(budget.unsigned_abs());
    Ok(())
}

/// `warn-blocked-traffic-after <time>`: further words are ignored.
pub(super) fn warn_blocked(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects <time> as argument between 1 and 1000 ms.\n",
        ]));
    }
    let parsed = parse_time(value, TimeUnit::Millis);
    let range = |kind: &str, limit: &str| {
        alert(&[
            &msg!("timer {} in argument '", kind),
            value,
            b"' to '",
            keyword,
            b"' ",
            limit.as_bytes(),
        ])
    };
    let delay = parsed
        .value(|w| context.diag.warning(w))
        .map_err(|error| match error {
            TimeError::Overflow => range("overflow", "(maximum value is 1000 ms)"),
            TimeError::Underflow => range("underflow", "(minimum value is 1 ms)"),
            TimeError::Invalid(at) => alert(&[
                b"unexpected character '",
                &[value.get(at).copied().unwrap_or(0)],
                b"' in argument to <",
                keyword,
                b">.\n",
            ]),
        })?;
    if !(1..=1000).contains(&delay) {
        return Err(range(
            "out of range",
            "(value must be between 1 and 1000 ms)",
        ));
    }
    context.global.no_effect.warn_blocked_ms = delay;
    Ok(())
}

pub(super) fn fail_alloc(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let rate = u8::try_from(atol(statement.arg(1)) as i32).ok();
    let Some(rate) = rate.filter(|&r| r <= 100) else {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' expects a numeric value between 0 and 100.",
        ]));
    };
    context.global.no_effect.fail_alloc_rate = rate;
    Ok(())
}

pub(super) fn hot_size(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let size = atol(statement.arg(1));
    let Some(size) = u64::try_from(size).ok().filter(|&s| s > 0) else {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' expects a strictly positive value.",
        ]));
    };
    context.global.no_effect.pool_hot_size = Some(size);
    Ok(())
}

pub(super) fn no_memory_trimming(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 0)?;
    context.global.no_effect.no_memory_trimming = true;
    Ok(())
}

pub(super) fn max_events_at_once(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let value = statement.arg(1);
    let events = u16::try_from(atol(value) as i32).ok();
    let Some(events) = events.filter(|e| (1..=10000).contains(e) && !value.is_empty()) else {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' expects an integer argument between 1 and 10000.",
        ]));
    };
    context.global.no_effect.max_events_at_once = events;
    Ok(())
}
