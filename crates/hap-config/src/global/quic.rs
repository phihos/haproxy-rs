//! `tune.quic.*`. The values are those the QUIC transport is to use; nothing
//! serves them yet.

use hap_core::number::{atol, is_space};
use hap_core::units::parse_size_u32;
use hap_core::units::parse_size_u64;

use super::internals::switch;
use super::tune::quoted_time;
use super::{KeywordError, KeywordResult, alert, too_many};
use crate::parse::{Context, Statement};
use crate::text::{c_str, cat};

/// What exists for connections of both sides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicSide {
    /// Milliseconds.
    pub initial_rtt_ms: u32,
    pub max_frame_loss: u32,
    /// Bytes.
    pub max_window: u64,
    /// Percent.
    pub reorder_ratio: u32,
    pub cubic_min_losses: u32,
    pub hystart: bool,
    pub max_idle_timeout_ms: u32,
    /// 0 is no limit.
    pub glitches_threshold: u32,
    /// Percent of the connection's flow control one stream may have.
    pub stream_data_ratio: u32,
    pub max_concurrent_streams: u32,
    /// Bytes; 0 is the default.
    pub stream_rxbuf: u32,
    pub pacing: bool,
    pub udp_gso: bool,
}

impl Default for QuicSide {
    fn default() -> Self {
        Self {
            initial_rtt_ms: 333,
            max_frame_loss: 10,
            max_window: 491_520,
            reorder_ratio: 50,
            cubic_min_losses: 0,
            hystart: false,
            max_idle_timeout_ms: 30_000,
            glitches_threshold: 0,
            stream_data_ratio: 90,
            max_concurrent_streams: 100,
            stream_rxbuf: 0,
            pacing: true,
            udp_gso: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicTune {
    pub fe: QuicSide,
    pub be: QuicSide,
    /// Handshakes under way above which clients must prove their address.
    pub retry_threshold: u32,
    /// Streams a frontend connection may use in all; 0 is no limit.
    pub max_total_streams: u32,
    pub sock_per_conn: bool,
    /// `tune.quic.listen`
    pub listen: bool,
    /// `tune.quic.interop fe`
    pub interop: bool,
    /// Bytes in flight of all connections; 0 is no limit.
    pub mem_tx_max: u64,
    pub stateless_reset_rate: u32,
}

impl Default for QuicTune {
    fn default() -> Self {
        Self {
            fe: QuicSide::default(),
            be: QuicSide::default(),
            retry_threshold: 100,
            max_total_streams: 0,
            sock_per_conn: true,
            listen: true,
            interop: false,
            mem_tx_max: 0,
            stateless_reset_rate: 1000,
        }
    }
}

/// The side a keyword is about: `tune.quic.be.`, `tune.quic.fe.`.
fn side<'c>(context: &'c mut Context, keyword: &[u8]) -> &'c mut QuicSide {
    let quic = &mut context.global.quic;
    if keyword.starts_with(b"tune.quic.be.") {
        &mut quic.be
    } else {
        &mut quic.fe
    }
}

/// The part of the name after the side.
fn setting(keyword: &[u8]) -> &[u8] {
    let rest = keyword.strip_prefix(b"tune.quic.").unwrap_or(keyword);
    rest.strip_prefix(b"fe.")
        .or_else(|| rest.strip_prefix(b"be."))
        .unwrap_or(rest)
}

/// `max-idle-timeout` and `cc.initial-rtt`.
pub(super) fn time(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let keyword = statement.arg(0);
    let millis = quoted_time(context, keyword, statement.arg(1))?;
    if setting(keyword) == b"max-idle-timeout" {
        side(context, keyword).max_idle_timeout_ms = millis;
    } else if (1..=86_400_000).contains(&millis) {
        side(context, keyword).initial_rtt_ms = millis;
    } else {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects a time between 1ms and 24h.",
        ]));
    }
    Ok(())
}

/// `strtoul()` with base 0: the value and the bytes used, `None` if there are
/// no digits or too many.
fn strtoul(text: &[u8]) -> Option<(u64, usize)> {
    let at = |i: usize| text.get(i).copied().unwrap_or(0);
    let mut i = 0;
    while is_space(at(i)) {
        i += 1;
    }
    let negative = at(i) == b'-';
    if matches!(at(i), b'+' | b'-') {
        i += 1;
    }
    let mut base = 10;
    if at(i) == b'0' {
        base = 8;
        if at(i + 1).eq_ignore_ascii_case(&b'x') && at(i + 2).is_ascii_hexdigit() {
            base = 16;
            i += 2;
        }
    }
    let start = i;
    let mut value: u64 = 0;
    while let Some(digit) = char::from(at(i)).to_digit(base) {
        value = value
            .checked_mul(u64::from(base))?
            .checked_add(u64::from(digit))?;
        i += 1;
    }
    let value = if negative {
        value.wrapping_neg()
    } else {
        value
    };
    (i != start).then_some((value, i))
}

/// The congestion window of `cc.max-win-size`, from 10k to 4g.
fn window(keyword: &[u8], text: &[u8]) -> Result<u64, KeywordError> {
    let Some((mut size, mut end)) = strtoul(text) else {
        return Err(alert(&[
            b"'",
            keyword,
            b"' : could not parse congestion window value",
        ]));
    };
    let shift = match text.get(end) {
        Some(b'k') => 10,
        Some(b'm') => 20,
        Some(b'g') => 30,
        _ => 0,
    };
    if shift != 0 {
        size <<= shift;
        end += 1;
    }
    if !(10240..=4 << 30).contains(&size) {
        return Err(alert(&[
            b"'",
            keyword,
            b"' : should be between 10k and 4g",
        ]));
    }
    if end != text.len() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' : expects an integer value with an optional suffix 'k', 'm' or 'g'",
        ]));
    }
    Ok(size)
}

fn size_error(keyword: &[u8], value: &[u8], at: usize) -> KeywordError {
    let character = [value.get(at).copied().unwrap_or(0)];
    let message = cat(&[
        b"'",
        keyword,
        b"': unexpected character '",
        &character,
        b"' in size argument '",
        value,
        b"'.",
    ]);
    KeywordError::Alert(c_str(&message).to_vec())
}

/// The settings with a positive integer. All go through `atoi()` first, so
/// negative values are very large ones.
pub(super) fn number(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    let number = atol(value) as u32;
    if number == 0 {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects a positive integer.",
        ]));
    }
    match setting(keyword) {
        b"mem.tx-max" => {
            context.global.quic.mem_tx_max =
                parse_size_u64(value).map_err(|at| size_error(keyword, value, at))?;
        }
        b"cc.cubic-min-losses" => side(context, keyword).cubic_min_losses = number - 1,
        b"cc.max-frame-loss" => side(context, keyword).max_frame_loss = number,
        b"cc.max-win-size" => side(context, keyword).max_window = window(keyword, value)?,
        b"cc.reorder-ratio" => side(context, keyword).reorder_ratio = number,
        b"sec.glitches-threshold" => side(context, keyword).glitches_threshold = number,
        b"sec.retry-threshold" => context.global.quic.retry_threshold = number,
        b"sec.stateless-reset-rate" => context.global.quic.stateless_reset_rate = number,
        b"stream.data-ratio" => {
            if number > 100 {
                return Err(alert(&[
                    b"'",
                    keyword,
                    b"' expects an integer argument between 1 and 100.",
                ]));
            }
            side(context, keyword).stream_data_ratio = number;
        }
        b"stream.max-concurrent" => side(context, keyword).max_concurrent_streams = number,
        b"stream.max-total" => context.global.quic.max_total_streams = number,
        // `stream.rxbuf`
        _ => {
            side(context, keyword).stream_rxbuf =
                parse_size_u32(value).map_err(|at| size_error(keyword, value, at))?;
        }
    }
    Ok(())
}

/// The `on` or `off` settings.
pub(super) fn on_off(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    let on = switch(statement, false)?;
    match setting(keyword) {
        b"listen" => context.global.quic.listen = on,
        b"zero-copy-fwd-send" => context.global.no_effect.quic_zero_copy_send = on,
        b"cc.hystart" => side(context, keyword).hystart = on,
        b"tx.pacing" => side(context, keyword).pacing = on,
        // `tx.udp-gso`
        _ => side(context, keyword).udp_gso = on,
    }
    Ok(())
}

pub(super) fn sock_per_conn(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.quic.sock_per_conn = match statement.arg(1) {
        b"default-on" => true,
        b"force-off" => false,
        value => {
            return Err(alert(&[
                b"'",
                statement.arg(0),
                b"' expects either 'default-on' or 'force-off' but got '",
                value,
                b"'.",
            ]));
        }
    };
    Ok(())
}

pub(super) fn interop(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let keyword = statement.arg(0);
    if !context.global.experimental_allowed {
        return Err(alert(&[
            b"'",
            keyword,
            b"' is experimental, must be allowed via a global 'expose-experimental-directives'.",
        ]));
    }
    context.global.experimental_used = true;
    context.global.quic.interop = match statement.arg(1) {
        b"fe" => true,
        b"off" => false,
        _ => return Err(alert(&[b"'", keyword, b"' expects 'fe' or 'off'."])),
    };
    Ok(())
}
