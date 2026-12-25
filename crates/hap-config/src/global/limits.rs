//! Process-wide limits and rates.

use hap_core::msg;
use hap_core::number::{atol, strtol};
use hap_core::units::TimeError;

use super::tune::time;
use super::{KeywordError, KeywordResult, alert, repeated, too_many};
use crate::parse::{Context, Statement};
use crate::text::{c_str, cat};

/// `maxconn`, `ulimit-n` and the like: one integer, given once.
pub(super) fn limit(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    let global = &mut context.global;
    let slot = match keyword {
        b"maxconn" => &mut global.max_conn,
        b"maxconnrate" => &mut global.max_conn_rate,
        b"maxsessrate" => &mut global.max_sess_rate,
        b"maxsslrate" => &mut global.max_ssl_rate,
        b"maxpipes" => &mut global.max_pipes,
        b"fd-hard-limit" => &mut global.fd_hard_limit,
        _ => &mut global.ulimit_n,
    };
    if *slot != 0 {
        return repeated(context, statement);
    }
    if value.is_empty() {
        return Err(alert(&[b"'", keyword, b"' expects an integer argument."]));
    }
    let (number, used) = strtol(value, 10);
    *slot = number as i32;
    // Only `maxconn` insists on a whole number.
    if keyword == b"maxconn" && used != value.len() {
        return Err(alert(&[
            b"cannot parse '",
            keyword,
            b"' value '",
            value,
            b"', an integer is expected.",
        ]));
    }
    Ok(())
}

/// `maxcomprate`, `maxzlibmem` and `maxcompcpuusage`.
pub(super) fn compression(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    let expects = |what: &str| {
        alert(&[
            b"'",
            keyword,
            b"' expects an integer argument",
            what.as_bytes(),
        ])
    };
    let number = atol(value);
    match keyword {
        b"maxcomprate" => {
            if value.is_empty() {
                return Err(expects(" in kb/s."));
            }
            context.global.max_comp_rate = (number as i32).wrapping_mul(1024);
        }
        b"maxzlibmem" => {
            if value.is_empty() {
                return Err(expects("."));
            }
            context.global.max_zlib_mem = number.wrapping_mul(1024 * 1024);
        }
        _ => {
            let idle = 100i32.wrapping_sub(number as i32) as u32;
            match u8::try_from(idle).ok().filter(|&i| i <= 100) {
                Some(idle) if !value.is_empty() => context.global.comp_min_idle = idle,
                _ => return Err(expects(" between 0 and 100.")),
            }
        }
    }
    Ok(())
}

pub(super) fn privileged_ports(context: &mut Context, statement: &Statement) -> KeywordResult {
    // C takes further words without complaint.
    let keyword = statement.arg(0);
    let reject = match statement.arg(1) {
        b"on" => true,
        b"off" => false,
        _ => return Err(alert(&[b"'", keyword, b"' expects either 'on' or 'off'."])),
    };
    let allowed = if keyword.ends_with(b".tcp") {
        &mut context.global.privileged_ports_tcp
    } else {
        &mut context.global.privileged_ports_quic
    };
    *allowed = !reject;
    Ok(())
}

pub(super) fn spread_checks(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if context.global.spread_checks != 0 {
        return repeated(context, statement);
    }
    if value.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects an integer argument (0..50).",
        ]));
    }
    let percent = atol(value) as i32;
    context.global.spread_checks = percent;
    if !(0..=50).contains(&percent) {
        return Err(alert(&[
            b"'",
            keyword,
            b"' needs a positive value in range 0..50.",
        ]));
    }
    Ok(())
}

pub(super) fn max_spread_checks(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects an integer argument (0..50).",
        ]));
    }
    let delay = time(context, value).map_err(|error| {
        let (kind, limit) = match error {
            TimeError::Overflow => ("overflow", "maximum value is 2147483647 ms (~24.8 days)."),
            TimeError::Underflow => ("underflow", "minimum non-null value is 1 ms."),
            TimeError::Invalid(at) => {
                let c = [value.get(at).copied().unwrap_or(0)];
                let message = cat(&[
                    b"unsupported character '",
                    &c,
                    b"' in '",
                    keyword,
                    b"' (wants an integer delay).",
                ]);
                return KeywordError::Alert(c_str(&message).to_vec());
            }
        };
        alert(&[
            &msg!("timer {} in argument <", kind),
            value,
            b"> to <",
            keyword,
            b">, ",
            limit.as_bytes(),
        ])
    })?;
    context.global.max_spread_checks_ms = delay;
    Ok(())
}

/// `tune.stick-counters <number>`
pub(super) fn stick_counters(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    let (counters, used) = strtol(value, 10);
    if used != value.len() {
        return Err(alert(&[keyword, b": '", value, b"' is an invalid number"]));
    }
    let counters = counters as i32;
    if !(0..=100).contains(&counters) {
        let tail = msg!(
            ": the number of stick-counters must be between 1 and 100 (was {})",
            counters
        );
        return Err(alert(&[keyword, tail.as_slice()]));
    }
    context.global.stick_counters = counters as u32;
    Ok(())
}
