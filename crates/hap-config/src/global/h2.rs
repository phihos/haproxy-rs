//! `tune.h2.*`: what HTTP/2 connections are set up with. Those of the server
//! side (`tune.h2.be.*`) are not served yet.

use hap_core::number::{parse_i32, parse_u32};
use hap_core::units::parse_size_u32;

use super::{KeywordResult, alert, too_many};
use crate::parse::{Context, Statement};
use crate::text::{c_str, cat};

/// `tune.h2.log-errors`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum H2LogErrors {
    None,
    Connection,
    #[default]
    Stream,
}

/// The run queue length above which frontends announce fewer streams.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum RqLoad {
    #[default]
    Ignore,
    /// `tune.runqueue-depth`
    Auto,
    Limit(u32),
}

/// What differs between the two sides of a connection.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct H2Side {
    /// 0 takes [`H2Tune::initial_window_size`].
    pub initial_window_size: u32,
    /// 0 is no limit.
    pub glitches_threshold: u32,
    /// Bytes of all receive buffers of a connection; 0 is the default.
    pub rxbuf: u32,
    /// 0 is no limit.
    pub max_frames_at_once: u32,
    /// 0 takes [`H2Tune::max_concurrent_streams`].
    pub max_concurrent_streams: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2Tune {
    /// The HPACK decoder's table.
    pub header_table_size: u32,
    /// 0 is the buffer size less the overhead of the message, at least 16384.
    pub initial_window_size: u32,
    pub max_concurrent_streams: u32,
    /// 0 is not set.
    pub max_frame_size: u32,
    pub log_errors: H2LogErrors,
    pub fe: H2Side,
    pub be: H2Side,
    /// 0 is no limit.
    pub fe_max_rst_at_once: u32,
    /// 0 is no limit.
    pub fe_max_total_streams: u32,
    /// The fewest streams `rq-load` lowers the limit to.
    pub fe_min_concurrent_streams: u32,
    pub fe_rq_load: RqLoad,
}

impl Default for H2Tune {
    fn default() -> Self {
        Self {
            header_table_size: 4096,
            initial_window_size: 0,
            max_concurrent_streams: 100,
            max_frame_size: 0,
            log_errors: H2LogErrors::default(),
            fe: H2Side::default(),
            be: H2Side::default(),
            fe_max_rst_at_once: 0,
            fe_max_total_streams: 0,
            fe_min_concurrent_streams: 1,
            fe_rq_load: RqLoad::default(),
        }
    }
}

/// The side a keyword is about: `tune.h2.be.`, `tune.h2.fe.`.
fn side<'c>(context: &'c mut Context, keyword: &[u8]) -> &'c mut H2Side {
    let h2 = &mut context.global.h2;
    if keyword.starts_with(b"tune.h2.be.") {
        &mut h2.be
    } else {
        &mut h2.fe
    }
}

fn positive_expected(keyword: &[u8]) -> super::KeywordError {
    alert(&[b"'", keyword, b"' expects a positive numeric value."])
}

/// The only argument as a number that is not negative (`str2irc()`).
fn not_negative(statement: &Statement) -> Result<u32, super::KeywordError> {
    too_many(statement, 1)?;
    parse_i32(statement.arg(1))
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| positive_expected(statement.arg(0)))
}

/// The only argument as an unsigned number (`str2uirc()`).
fn unsigned(statement: &Statement) -> Result<u32, super::KeywordError> {
    too_many(statement, 1)?;
    parse_u32(statement.arg(1)).ok_or_else(|| positive_expected(statement.arg(0)))
}

pub(super) fn glitches_threshold(context: &mut Context, statement: &Statement) -> KeywordResult {
    let value = not_negative(statement)?;
    side(context, statement.arg(0)).glitches_threshold = value;
    Ok(())
}

pub(super) fn initial_window_size(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    let value = not_negative(statement)?;
    if keyword == b"tune.h2.initial-window-size" {
        context.global.h2.initial_window_size = value;
    } else {
        side(context, keyword).initial_window_size = value;
    }
    Ok(())
}

pub(super) fn max_frames_at_once(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    let value = unsigned(statement)?;
    if keyword == b"tune.h2.fe.max-rst-at-once" {
        context.global.h2.fe_max_rst_at_once = value;
    } else {
        side(context, keyword).max_frames_at_once = value;
    }
    Ok(())
}

pub(super) fn max_total_streams(context: &mut Context, statement: &Statement) -> KeywordResult {
    context.global.h2.fe_max_total_streams = unsigned(statement)?;
    Ok(())
}

/// The frontend keyword takes `rq-load` and `min` after the number.
pub(super) fn max_concurrent_streams(
    context: &mut Context,
    statement: &Statement,
) -> KeywordResult {
    let keyword = statement.arg(0);
    let fe = keyword == b"tune.h2.fe.max-concurrent-streams";
    if !fe {
        too_many(statement, 1)?;
    }
    let value = parse_u32(statement.arg(1)).ok_or_else(|| positive_expected(keyword))?;
    if keyword == b"tune.h2.max-concurrent-streams" {
        context.global.h2.max_concurrent_streams = value;
        return Ok(());
    }
    side(context, keyword).max_concurrent_streams = value;
    if !fe {
        return Ok(());
    }
    let h2 = &mut context.global.h2;
    let mut at = 2;
    while !statement.arg(at).is_empty() {
        let argument = statement.arg(at + 1);
        let positive = parse_u32(argument).filter(|&n| n != 0);
        match statement.arg(at) {
            b"rq-load" => {
                h2.fe_rq_load = match argument {
                    b"ignore" => RqLoad::Ignore,
                    b"auto" => RqLoad::Auto,
                    _ => RqLoad::Limit(positive.ok_or_else(|| {
                        alert(&[
                            b"'",
                            keyword,
                            b"' expects a strictly positive run-queue length, or 'auto' or \
                              'ignore'.",
                        ])
                    })?),
                };
            }
            b"min" => {
                h2.fe_min_concurrent_streams = positive.ok_or_else(|| {
                    alert(&[
                        b"'",
                        keyword,
                        b"' expects a strictly positive minimum number of streams'.",
                    ])
                })?;
                if h2.fe_min_concurrent_streams > value {
                    let numbers = format!(
                        "' minimum number of streams ({}) cannot be higher than the maximum \
                         ({value})'.",
                        h2.fe_min_concurrent_streams
                    );
                    return Err(alert(&[b"'", keyword, numbers.as_bytes()]));
                }
            }
            word => {
                return Err(alert(&[
                    b"'",
                    keyword,
                    b"' only supports 'rq-load' or 'min' after the numeric value, but found '",
                    word,
                    b"'.",
                ]));
            }
        }
        at += 2;
    }
    // The load of the run queue is not measured.
    if h2.fe_rq_load != RqLoad::Ignore {
        context.not_served(b"tune.h2.fe.max-concurrent-streams rq-load");
    }
    Ok(())
}

/// The only argument of the keyword, within `range`.
fn within(
    statement: &Statement,
    range: std::ops::RangeInclusive<i32>,
) -> Result<u32, super::KeywordError> {
    too_many(statement, 1)?;
    parse_i32(statement.arg(1))
        .filter(|v| range.contains(v))
        .map(i32::unsigned_abs)
        .ok_or_else(|| {
            let range = format!(
                "' expects a numeric value between {} and {}.",
                range.start(),
                range.end()
            );
            alert(&[b"'", statement.arg(0), range.as_bytes()])
        })
}

pub(super) fn header_table_size(context: &mut Context, statement: &Statement) -> KeywordResult {
    context.global.h2.header_table_size = within(statement, 4096..=65536)?;
    Ok(())
}

pub(super) fn max_frame_size(context: &mut Context, statement: &Statement) -> KeywordResult {
    context.global.h2.max_frame_size = within(statement, 16384..=16_777_215)?;
    Ok(())
}

pub(super) fn log_errors(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.h2.log_errors = match statement.arg(1) {
        b"none" => H2LogErrors::None,
        b"connection" => H2LogErrors::Connection,
        b"stream" => H2LogErrors::Stream,
        _ => {
            return Err(alert(&[
                b"'",
                statement.arg(0),
                b"' expects 'none', 'connection', or 'stream'",
            ]));
        }
    };
    Ok(())
}

pub(super) fn rxbuf(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    let size = parse_size_u32(value).map_err(|at| {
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
        // Without an argument the character is NUL, which ends C's string.
        super::KeywordError::Alert(c_str(&message).to_vec())
    })?;
    side(context, keyword).rxbuf = size;
    Ok(())
}
