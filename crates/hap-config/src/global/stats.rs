//! `stats socket`, `stats timeout`, `stats maxconn` and
//! `stats calculate-max-counters`.

use hap_core::number::atol;
use hap_core::units::TimeError;

use super::{KeywordError, KeywordResult, alert, bind, tune::time};
use crate::parse::{Context, Statement};
use crate::text::{c_str, cat};

pub(super) fn stats(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (keyword, sub, value) = (statement.arg(0), statement.arg(1), statement.arg(2));
    match sub {
        b"socket" => {
            if value.is_empty() {
                return Err(alert(&[
                    b"'",
                    keyword,
                    b" ",
                    sub,
                    b"' in global section expects an address or a path to a UNIX socket",
                ]));
            }
            let line = bind::parse_socket(context, statement).map_err(KeywordError::Alert)?;
            context.global.stats.sockets.push(line);
            context.global.stats.frontend = true;
        }
        b"timeout" => {
            let timeout = time(context, value).map_err(|error| {
                let what = match error {
                    TimeError::Overflow => {
                        return alert(&[
                            b"timer overflow in argument '",
                            value,
                            b"' to 'stats timeout' (maximum value is 2147483647 ms or ~24.8 days)",
                        ]);
                    }
                    TimeError::Underflow => {
                        return alert(&[
                            b"timer underflow in argument '",
                            value,
                            b"' to 'stats timeout' (minimum non-null value is 1 ms)",
                        ]);
                    }
                    TimeError::Invalid(at) => at,
                };
                let c = [value.get(what).copied().unwrap_or(0)];
                // A NUL character ends C's message.
                let message = cat(&[b"'stats timeout' : unexpected character '", &c, b"'"]);
                KeywordError::Alert(c_str(&message).to_vec())
            })?;
            if timeout == 0 {
                return Err(alert(&[b"'stats timeout' expects a positive value"]));
            }
            context.global.stats.client_timeout_ms = timeout;
            context.global.stats.frontend = true;
        }
        b"maxconn" => {
            let maxconn = atol(value) as i32;
            if maxconn <= 0 {
                return Err(alert(&[b"'stats maxconn' expects a positive value"]));
            }
            context.global.stats.max_conn = maxconn;
            context.global.stats.frontend = true;
        }
        b"calculate-max-counters" => {
            context.global.stats.calculate_max_counters = if value.eq_ignore_ascii_case(b"on") {
                // `on` does not undo an earlier `off`.
                context.global.stats.calculate_max_counters
            } else if value.eq_ignore_ascii_case(b"off") {
                false
            } else {
                return Err(alert(&[
                    b"'calculate-max-counters' only supports 'on' and 'off', received '",
                    value,
                    b"'",
                ]));
            };
        }
        b"bind-process" => {
            return Err(alert(&[b"'stats bind-process' is not supported anymore."]));
        }
        _ => {
            return Err(alert(&[
                b"'",
                keyword,
                b"' only supports 'socket', 'maxconn', 'bind-process', 'calculate-max-counters'  \
                  and 'timeout' (got '",
                sub,
                b"')",
            ]));
        }
    }
    Ok(())
}
