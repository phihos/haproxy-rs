//! The `tune.*` keywords of the core.

use std::num::{NonZeroI32, NonZeroI64};

use hap_core::number::{atol, strtol};
use hap_core::units::{TimeError, TimeUnit, parse_size_u32, parse_time};

use super::settings::Takeover;
use super::{KeywordError, KeywordResult, alert, too_many, warning};
use crate::parse::{Context, Statement};
use crate::text::{c_str, cat, os_error};

/// A time in milliseconds. The warning about trailing characters is emitted
/// here, whatever becomes of the value.
pub(crate) fn time(context: &mut Context, text: &[u8]) -> Result<u32, TimeError> {
    let parsed = parse_time(text, TimeUnit::Millis);
    if let Some(warning) = parsed.warning {
        let warning = warning.strip_suffix(b"\n").unwrap_or(&warning);
        context.diag.warning(warning);
    }
    parsed.value
}

fn integer_expected(keyword: &[u8], period: &str) -> KeywordError {
    alert(&[
        b"'",
        keyword,
        b"' expects an integer argument",
        period.as_bytes(),
    ])
}

fn already(keyword: &[u8]) -> KeywordError {
    warning(&[b"'", keyword, b"' already specified. Continuing."])
}

/// The only argument of a `tune` keyword, which must be there.
fn argument<'s>(statement: &'s Statement, period: &str) -> Result<&'s [u8], KeywordError> {
    too_many(statement, 1)?;
    match statement.arg(1) {
        [] => Err(integer_expected(statement.arg(0), period)),
        value => Ok(value),
    }
}

/// `parse_size_err()` of a 32-bit size.
pub(super) fn parse_size(keyword: &[u8], text: &[u8]) -> Result<u32, KeywordError> {
    parse_size_u32(text).map_err(|at| {
        alert(&[
            b"unexpected '",
            text.get(at..).unwrap_or_default(),
            b"' after size passed to '",
            keyword,
            b"'",
        ])
    })
}

/// `tune.cli.max-payload-size`
pub(super) fn cli_max_payload_size(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    too_many(statement, 1)?;
    let value = statement.arg(1);
    if value.is_empty() {
        return Err(alert(&[b"'", keyword, b"' expects a size argument."]));
    }
    context.global.tune.cli_max_payload_size = Some(parse_size(keyword, value)?);
    Ok(())
}

/// The settings are read by parts of proxies as they are parsed.
fn changed_late(context: &Context, keyword: &[u8]) -> KeywordResult {
    if !context.after_other_section {
        return Ok(());
    }
    Err(warning(&[
        b"Changing '",
        keyword,
        b"' after a non-global section will lead to runtime failures particularly in HTTP. As a \
          general rule, only change this setting once and in the very first global section.",
    ]))
}

pub(super) fn bufsize(context: &mut Context, statement: &Statement) -> KeywordResult {
    const WORD: u32 = 16;
    const MAX: u32 = i32::MAX as u32 - WORD;
    let keyword = statement.arg(0);
    let value = argument(statement, "")?;
    let size = parse_size(keyword, value)?;
    if size > MAX {
        let max = format!("' expects a size in bytes from 0 to {MAX}.");
        return Err(alert(&[b"'", keyword, max.as_bytes()]));
    }
    let size = size.next_multiple_of(WORD);
    if size == 0 {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects a positive integer argument.",
        ]));
    }
    let old = std::mem::replace(&mut context.global.tune.bufsize, size);
    if !context.after_other_section {
        return Ok(());
    }
    let (start, end): (&[u8], &[u8]) = if size < old {
        (
            b"Shrinking '",
            b"' after a non-global section will lead to runtime failures particularly in HTTP.",
        )
    } else {
        (
            b"Changing '",
            b"' after a non-global section will not affect parts that were already parsed with \
              the earlier value.",
        )
    };
    Err(warning(&[
        start,
        keyword,
        end,
        b" As a general rule, only change this setting once and in the very first global section.",
    ]))
}

pub(super) fn max_rewrite(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    let value = atol(argument(statement, ".")?) as i32;
    context.global.tune.max_rewrite = value;
    if value < 0 {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects a positive integer argument.",
        ]));
    }
    changed_late(context, keyword)
}

pub(super) fn max_headers(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    let value = atol(argument(statement, ".")?) as i32;
    let Some(value) = u16::try_from(value)
        .ok()
        .filter(|v| (1..=32767).contains(v))
    else {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects a numeric value between 1 and 32767",
        ]));
    };
    context.global.tune.max_http_headers = value;
    changed_late(context, keyword)
}

pub(super) fn runqueue_depth(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    if context.global.no_effect.runqueue_depth.is_some() {
        return Err(already(statement.arg(0)));
    }
    let value = atol(argument(statement, ".")?) as i32;
    context.global.no_effect.runqueue_depth = NonZeroI32::new(value);
    Ok(())
}

pub(super) fn max_poll_events(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    too_many(statement, 1)?;
    if context.global.no_effect.max_poll_events.is_some() {
        return Err(already(keyword));
    }
    let value = atol(argument(statement, ".")?);
    if value > 1_000_000 {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects an integer value lower than or equal to 1000000.",
        ]));
    }
    context.global.no_effect.max_poll_events = NonZeroI32::new(value as i32);
    Ok(())
}

pub(super) fn max_accept(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    too_many(statement, 1)?;
    if context.global.tune.max_accept.is_some() {
        return Err(already(keyword));
    }
    let value = atol(argument(statement, "")?);
    if value > i64::from(i32::MAX) {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects -1 or an integer from 0 to INT_MAX.",
        ]));
    }
    context.global.tune.max_accept = NonZeroI64::new(value);
    Ok(())
}

/// `tune.max-rules-at-once` and `tune.pattern.cache-size`.
pub(super) fn count(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    too_many(statement, 1)?;
    let wrong = || alert(&[b"'", keyword, b"' expects a positive numeric value"]);
    let value = statement.arg(1);
    if value.is_empty() {
        return Err(wrong());
    }
    let value = atol(value) as i32;
    let positive = u32::try_from(value).map_err(|_| wrong());
    if keyword == b"tune.max-rules-at-once" {
        context.global.tune.max_rules_at_once = value;
        positive?;
    } else {
        context.global.tune.pattern_cache_size = positive?;
    }
    Ok(())
}

/// `tune.recv_enough` and `tune.pipesize`.
pub(super) fn size(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    let size = parse_size(keyword, argument(statement, ".")?)?;
    if keyword == b"tune.pipesize" {
        context.global.tune.pipe_size = size;
    } else if size > i32::MAX as u32 {
        let max = format!("' expects a size in bytes from 0 to {}.", i32::MAX);
        return Err(alert(&[b"'", keyword, max.as_bytes()]));
    } else {
        context.global.no_effect.recv_enough = size;
    }
    Ok(())
}

/// Buffer sizes of sockets, which are given once.
pub(super) fn socket_size(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    too_many(statement, 1)?;
    let tune = &mut context.global.tune;
    let slot = match keyword {
        b"tune.rcvbuf.client" => &mut tune.client_rcvbuf,
        b"tune.rcvbuf.server" => &mut tune.server_rcvbuf,
        b"tune.sndbuf.client" => &mut tune.client_sndbuf,
        b"tune.sndbuf.server" => &mut tune.server_sndbuf,
        b"tune.notsent-lowat.client" => &mut tune.client_notsent_lowat,
        _ => &mut tune.server_notsent_lowat,
    };
    if *slot != 0 {
        return Err(already(keyword));
    }
    *slot = parse_size(keyword, argument(statement, ".")?)?;
    Ok(())
}

/// `tune.http.cookielen` and `tune.http.logurilen`.
pub(super) fn http_length(context: &mut Context, statement: &Statement) -> KeywordResult {
    let value = atol(argument(statement, ".")?).wrapping_add(1) as i32;
    let tune = &mut context.global.tune;
    if statement.arg(0) == b"tune.http.cookielen" {
        tune.cookie_len = NonZeroI32::new(value);
    } else {
        tune.requri_len = NonZeroI32::new(value);
    }
    Ok(())
}

pub(super) fn comp_res_ring(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.tune.comp_res_ring = match statement.arg(1) {
        b"on" => true,
        b"off" => false,
        _ => {
            return Err(alert(&[
                b"'",
                statement.arg(0),
                b"' expects 'on' or 'off'.",
            ]));
        }
    };
    Ok(())
}

pub(super) fn comp_max_level(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let level = atol(statement.arg(1)) as i32;
    match u8::try_from(level).ok().filter(|l| (1..=9).contains(l)) {
        Some(level) => context.global.tune.comp_max_level = level,
        None => {
            return Err(alert(&[
                b"'",
                statement.arg(0),
                b"' expects a numeric value between 1 and 9",
            ]));
        }
    }
    Ok(())
}

pub(super) fn idle_timer(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    too_many(statement, 1)?;
    let range = || {
        alert(&[
            b"'",
            keyword,
            b"' expects a timer value between 0 and 65535 ms.",
        ])
    };
    if value.is_empty() {
        return Err(range());
    }
    let idle = time(context, value).map_err(|error| time_error(error, keyword, value))?;
    if idle > 65535 {
        return Err(range());
    }
    context.global.tune.idle_timer_ms = idle;
    Ok(())
}

/// A time, with the messages of the keywords that quote the argument.
pub(super) fn quoted_time(
    context: &mut Context,
    keyword: &[u8],
    value: &[u8],
) -> Result<u32, KeywordError> {
    time(context, value).map_err(|error| {
        let (kind, limit) = match error {
            TimeError::Overflow => ("overflow", "maximum value is 2147483647 ms or ~24.8 days"),
            TimeError::Underflow => ("underflow", "minimum non-null value is 1 ms"),
            TimeError::Invalid(at) => {
                let c = [value.get(at).copied().unwrap_or(0)];
                let message = cat(&[b"unexpected character '", &c, b"' in '", keyword, b"'"]);
                return KeywordError::Alert(c_str(&message).to_vec());
            }
        };
        alert(&[
            format!("timer {kind} in argument '").as_bytes(),
            value,
            b"' to '",
            keyword,
            format!("' ({limit})").as_bytes(),
        ])
    })
}

/// The messages of the keywords that name the argument between brackets.
pub(super) fn time_error(error: TimeError, keyword: &[u8], value: &[u8]) -> KeywordError {
    let (kind, limit): (&str, &str) = match error {
        TimeError::Overflow => ("overflow", "maximum value is 65535 ms."),
        TimeError::Underflow => ("underflow", "minimum non-null value is 1 ms."),
        TimeError::Invalid(at) => {
            let c = [value.get(at).copied().unwrap_or(0)];
            let message = cat(&[
                b"unexpected character '",
                &c,
                b"' in argument to <",
                keyword,
                b">.",
            ]);
            return KeywordError::Alert(c_str(&message).to_vec());
        }
    };
    alert(&[
        format!("timer {kind} in argument <").as_bytes(),
        value,
        b"> to <",
        keyword,
        b">, ",
        limit.as_bytes(),
    ])
}

pub(super) fn defaults_purge(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let keyword = statement.arg(0);
    let purge = &mut context.global.tune.purge_defaults;
    let mut rest = statement.arg(1);
    match rest {
        b"all" => (purge.proxies, purge.servers) = (true, true),
        b"none" => (purge.proxies, purge.servers) = (false, false),
        _ => loop {
            let (token, next) = match rest.iter().position(|&c| c == b',') {
                Some(comma) => (&rest[..comma], &rest[comma + 1..]),
                None => (rest, &rest[rest.len()..]),
            };
            rest = next;
            match token {
                b"proxies" => purge.proxies = true,
                b"servers" => purge.servers = true,
                b"all" | b"none" => {
                    return Err(alert(&[
                        b"'",
                        keyword,
                        b"' value '",
                        token,
                        b"' is exclusive.",
                    ]));
                }
                _ => {
                    return Err(alert(&[
                        b"'",
                        keyword,
                        b"' unknown directive '",
                        token,
                        b"'.",
                    ]));
                }
            }
            if rest.is_empty() {
                break;
            }
        },
    }
    Ok(())
}

pub(super) fn streams_elasticity(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let value = statement.arg(1);
    let (percent, used) = strtol(value, 10);
    let percent_as_int = percent as i32;
    context.global.tune.streams_elasticity = i64::from(percent_as_int);
    if value.is_empty() || used != value.len() || (percent_as_int != 0 && percent_as_int < 100) {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' expects 0 or a positive percentage value of 100 or above",
        ]));
    }
    Ok(())
}

pub(super) fn takeover(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    too_many(statement, 1)?;
    context.warning(&[
        b": '",
        keyword,
        b"' is deprecated and will be removed in version 3.7. Please use 'tune.idle-pool.shared",
    ]);
    let expects = |got: &[&[u8]]| {
        let start = [b"'", keyword, b"' expects 'none', 'restricted', or 'full'"];
        KeywordError::Alert([start.concat(), got.concat()].concat())
    };
    context.global.tune.idle_takeover = Some(match value {
        b"" => return Err(expects(&[])),
        b"none" => Takeover::None,
        b"restricted" => Takeover::Restricted,
        b"full" => Takeover::Full,
        _ => return Err(expects(&[b", got '", value, b"'"])),
    });
    Ok(())
}

/// `on` or `off`.
fn switch(statement: &Statement) -> Result<bool, KeywordError> {
    match statement.arg(1) {
        b"on" => Ok(true),
        b"off" => Ok(false),
        _ => Err(alert(&[
            b"'",
            statement.arg(0),
            b"' expects 'on' or 'off'.",
        ])),
    }
}

pub(super) fn h2_frontend(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.tune.h2_frontend = switch(statement)?;
    Ok(())
}

pub(super) fn glitch_cpu_usage(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let value = statement.arg(1);
    let idle = 100i32.wrapping_sub(atol(value) as i32) as u32;
    match u8::try_from(idle).ok().filter(|&i| i <= 100) {
        Some(idle) if !value.is_empty() => context.global.tune.glitch_kill_max_idle = idle,
        _ => {
            return Err(alert(&[
                b"'",
                statement.arg(0),
                b"' expects a numeric value between 0 and 100",
            ]));
        }
    }
    Ok(())
}

pub(super) fn fd_tables(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.no_effect.fd_tables_per_thread_group = match statement.arg(1) {
        b"per-thread-group" => true,
        b"shared" => false,
        value => {
            return Err(alert(&[
                b"'",
                statement.arg(0),
                b"' expects 'shared' or 'per-thread-group', got '",
                value,
                b"'",
            ]));
        }
    };
    Ok(())
}

/// `tune.disable-fast-forward` and `tune.disable-zero-copy-forwarding`.
pub(super) fn forwarding(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 0)?;
    if statement.arg(0) == b"tune.disable-fast-forward" {
        context.global.tune.fast_forward = false;
        context.facts.switches.disabled.push("FAST-FORWARD");
    } else {
        context.global.tune.zero_copy_forwarding = false;
    }
    Ok(())
}

pub(super) fn disable_elf_symbols(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 0)?;
    context.global.no_effect.disable_elf_symbols = true;
    Ok(())
}

pub(super) fn debug_file_directory(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let directory = statement.arg(1);
    if directory.is_empty() {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' expects a directory path.",
        ]));
    }
    let directories = &mut context.global.no_effect.debug_file_directories;
    directories.push(directory.to_vec());
    Ok(())
}

/// `tune.renice.runtime` and `tune.renice.startup`. The latter applies at once.
pub(super) fn renice(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    let (number, used) = strtol(value, 10);
    let niceness = number as i32;
    if used != value.len() || !(-20..=19).contains(&niceness) {
        return Err(alert(&[
            b"'",
            keyword,
            b"' only supports values between -20 and 19 inclusive (was given ",
            value,
            b")",
        ]));
    }
    if keyword == b"tune.renice.runtime" {
        context.global.tune.renice_runtime = Some(niceness);
        return Ok(());
    }
    context.global.tune.renice_startup = Some(niceness);
    // C: `getpriority()` returning -1 is taken for a failure, and the message
    // carries whatever an earlier call left in `errno`: start-up leaves
    // EINVAL, a look-up of a name nothing.
    let mut left = if context.global.tune.looked_up_names {
        "Success".to_owned()
    } else {
        os_error(&std::io::Error::from_raw_os_error(22))
    };
    if let Err(error) = context.system.set_niceness(niceness) {
        left = os_error(&error);
        let message = format!(
            "couldn't set the startup nice value to {niceness}: {}",
            os_error(&error)
        );
        context.diag.warning(message);
    }
    // What the process has now is restored after start-up, unless
    // `tune.renice.runtime` says otherwise.
    match context.system.niceness() {
        Ok(now) => {
            context.global.tune.renice_runtime.get_or_insert(now);
        }
        Err(_) => {
            let message = format!("couldn't get the runtime nice value: {left}");
            context.diag.warning(message);
        }
    }
    Ok(())
}
