//! Listeners, datagram sockets, idle server connections and the PROXY
//! protocol.
//! C: listener.c, dgram.c, server.c, connection.c

use hap_core::number::atol;
use hap_core::units::parse_size_u32;

use super::settings::{ListenerQueue, Shards, Takeover};
use super::{KeywordError, KeywordResult, alert, too_many};
use crate::parse::{Context, Statement};
use crate::text::cat;

pub(super) fn default_shards(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.tune.default_shards = match statement.arg(1) {
        b"by-thread" => Shards::ByThread,
        b"by-group" => Shards::ByGroup,
        b"by-process" => Shards::ByProcess,
        value => {
            return Err(alert(&[
                b"'",
                statement.arg(0),
                b"' expects either 'by-process', 'by-group', or 'by-thread' but got '",
                value,
                b"'.",
            ]));
        }
    };
    Ok(())
}

pub(super) fn multi_queue(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.no_effect.listener_queue = match statement.arg(1) {
        b"on" => ListenerQueue::On,
        b"fair" => ListenerQueue::Fair,
        b"off" => ListenerQueue::Off,
        value => {
            return Err(alert(&[
                b"'",
                statement.arg(0),
                b"' expects either 'on', 'fair', or 'off' but got '",
                value,
                b"'.",
            ]));
        }
    };
    Ok(())
}

/// `tune.rcvbuf.frontend` and the other buffers of datagram sockets. C puts
/// the location into these messages a second time.
pub(super) fn datagram_buffer(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    too_many(statement, 1)?;
    let at = |context: &Context, separator: &str, rest: &[&[u8]]| {
        let location = context.located(&[separator.as_bytes()]);
        cat(&[&location, &cat(rest)])
    };
    let tune = &context.global.tune;
    let current = match keyword {
        b"tune.rcvbuf.frontend" => tune.frontend_rcvbuf,
        b"tune.rcvbuf.backend" => tune.backend_rcvbuf,
        b"tune.sndbuf.frontend" => tune.frontend_sndbuf,
        _ => tune.backend_sndbuf,
    };
    if current != 0 {
        return Err(KeywordError::Warning(at(
            context,
            " : ",
            &[b"ignoring '", keyword, b"' which was already specified.\n"],
        )));
    }
    let value = statement.arg(1);
    let size = parse_size_u32(value).map_err(|end| {
        let rest = value.get(end..).unwrap_or_default();
        KeywordError::Alert(at(
            context,
            ": ",
            &[
                b"unexpected '",
                rest,
                b"' after size passed to '",
                keyword,
                b"'",
            ],
        ))
    })?;
    if value.is_empty() || size == 0 {
        return Err(KeywordError::Alert(at(
            context,
            " : ",
            &[
                b"'",
                keyword,
                b"' expects a strictly positive integer argument.\n",
            ],
        )));
    }
    let tune = &mut context.global.tune;
    let slot = match keyword {
        b"tune.rcvbuf.frontend" => &mut tune.frontend_rcvbuf,
        b"tune.rcvbuf.backend" => &mut tune.backend_rcvbuf,
        b"tune.sndbuf.frontend" => &mut tune.frontend_sndbuf,
        _ => &mut tune.backend_sndbuf,
    };
    *slot = size;
    Ok(())
}

pub(super) fn idle_pool_shared(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (shared, takeover) = match statement.arg(1) {
        b"full" => (true, Takeover::Full),
        b"on" => (true, Takeover::Restricted),
        b"off" => (false, Takeover::None),
        value => {
            return Err(alert(&[
                b"'",
                statement.arg(0),
                b"' expects 'full', 'on' or 'off' but got '",
                value,
                b"'.",
            ]));
        }
    };
    context.global.tune.idle_pool_shared = shared;
    context.global.tune.idle_takeover = Some(takeover);
    Ok(())
}

/// `tune.pool-high-fd-ratio` and `tune.pool-low-fd-ratio`.
pub(super) fn pool_fd_ratio(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    let ratio = Some(value)
        .filter(|v| !v.is_empty())
        .and_then(|v| u8::try_from(atol(v) as i32).ok())
        .filter(|&r| r <= 100);
    let Some(ratio) = ratio else {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects an integer argument between 0 and 100.",
        ]));
    };
    if keyword == b"tune.pool-high-fd-ratio" {
        context.global.tune.pool_high_fd_ratio = ratio;
    } else {
        context.global.tune.pool_low_fd_ratio = ratio;
    }
    Ok(())
}

pub(super) fn pp2_never_send_local(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 0)?;
    context.global.pp2_never_send_local = true;
    Ok(())
}
