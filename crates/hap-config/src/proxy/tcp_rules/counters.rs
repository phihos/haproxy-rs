//! The actions on the stick counters, of HTTP and TCP rule sets alike.
//! C: stick_table.c: parse_inc_gpc() and its siblings, http_act.c:
//! parse_http_track_sc(), tcp_rules.c, cfgparse.c: cfg_parse_track_sc_num()

use hap_core::number::{read_uint, strtol};
use hap_sample::Expr;
use hap_sample::expr::ArgContext;
use hap_sample::place::{source_names, val};

use crate::parse::Context;
use crate::proxy::Proxy;
use crate::proxy::http_rules::actions::{Args, Parsed};
use crate::proxy::http_rules::{Action, Gpc, IntValue, RuleSet};
use crate::proxy::keywords::{Failure, alert};
use crate::proxy::sample::with_env;

/// Elements an array of counters or tags has at most.
const MAX_ELEMENTS: u64 = 100;

/// The counter number after `track-sc` (`cfg_parse_track_sc_num()`).
fn counter(context: &Context, digits: &[u8]) -> Result<u32, Vec<u8>> {
    let (number, used) = read_uint(digits);
    if used != digits.len() {
        return Err([b"Wrong track-sc number '", digits, b"'"].concat());
    }
    let counters = context.global.stick_counters;
    if number >= counters {
        let message = if counters == 0 {
            format!(
                "{number} track-sc number not usable, stick-counters are disabled by tune.stick-counters"
            )
        } else {
            format!(
                "{number} track-sc number exceeding {} (tune.stick-counters-1) value",
                counters - 1
            )
        };
        return Err(message.into_bytes());
    }
    Ok(number)
}

fn unavailable(name: &[u8], expr: &Expr) -> Vec<u8> {
    let tail = format!(
        "' extracts information from '{}', none of which is available here",
        source_names(expr.fetch.use_bits)
    );
    [b"fetch method '", name, tail.as_bytes()].concat()
}

/// `http-request track-sc<n> <key> [table <table>]`
pub(crate) fn track(a: &mut Args) -> Parsed {
    let number = counter(a.context, a.action().get(8..).unwrap_or_default())?;
    let places = a.set.places(a.proxy.caps);
    let key = a.expression_at(places, None)?;
    let mut table = None;
    if a.peek(0) == b"table" {
        a.at += 1;
        if a.peek(0).is_empty() {
            return Err(b"missing table name".to_vec());
        }
        table = Some(a.peek(0).to_vec());
        a.at += 1;
    }
    Ok(Action::TrackSc {
        counter: number,
        key,
        table,
    })
}

/// `tcp-request ... track-sc<n> <key> [table <table>]`
pub(super) fn track_tcp(
    context: &mut Context,
    proxy: &mut Proxy,
    set: RuleSet,
    head: &[u8],
    words: &[&[u8]],
    at: &mut usize,
) -> Result<Action, Failure> {
    let word = |i: usize| words.get(i).copied().unwrap_or_default();
    let action = word(0);
    let message = |tail: &[u8]| alert(&[b"'", head, b" ", action, b"' : ", tail]);
    let number =
        counter(context, action.get(8..).unwrap_or_default()).map_err(|error| message(&error))?;
    let mut next = 1;
    let key = with_env(context, proxy, ArgContext::Trk, |env| {
        Expr::parse(words, &mut next, env)
    })
    .map_err(|error| message(error.as_bytes()))?;
    if key.fetch.places() & set.places(proxy.caps) == 0 {
        let used = word(next.saturating_sub(1));
        return Err(message(&unavailable(used, &key)));
    }
    let mut table = None;
    if word(next) == b"table" {
        // Unlike in HTTP rules a missing name is taken as an empty one.
        table = Some(word(next + 1).to_vec());
        next += 2;
    }
    *at = next;
    Ok(Action::TrackSc {
        counter: number,
        key: Box::new(key),
        table,
    })
}

/// An element number at the start of `text`: digits only, below the limit.
/// Returns it and what follows.
fn element(text: &[u8]) -> Option<(u32, &[u8])> {
    if !text.first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let used = text.iter().take_while(|c| c.is_ascii_digit()).count();
    let value = text[..used].iter().try_fold(0u64, |v, c| {
        v.checked_mul(10)?.checked_add(u64::from(c - b'0'))
    })?;
    (value < MAX_ELEMENTS).then(|| (value as u32, &text[used..]))
}

/// The counter number that `text` starts with, which `)` must follow.
fn closed_number(text: &[u8]) -> Option<i32> {
    let (value, used) = strtol(text, 10);
    (text.get(used) == Some(&b')')).then_some(value as i32)
}

fn in_range(a: &Args, number: i32) -> Option<u32> {
    u32::try_from(number)
        .ok()
        .filter(|&n| n < a.context.global.stick_counters)
}

fn max_id(a: &Args) -> i64 {
    i64::from(a.context.global.stick_counters) - 1
}

fn quoted(head: &str, word: &[u8], tail: &str) -> Vec<u8> {
    [head.as_bytes(), b"'", word, b"'", tail.as_bytes()].concat()
}

fn disabled(a: &Args) -> Result<(), Vec<u8>> {
    if a.context.global.stick_counters == 0 {
        return Err(quoted(
            "Cannot use ",
            a.action(),
            ", stick-counters are disabled via tune.stick-counters",
        ));
    }
    Ok(())
}

/// `sc-inc-gpc(<gpc>,<sc>)`, `sc-inc-gpc0[(<sc>)]` and `sc-inc-gpc1[(<sc>)]`
pub(crate) fn inc_gpc(a: &mut Args) -> Parsed {
    disabled(a)?;
    let action = a.action();
    let rest = action.get("sc-inc-gpc".len()..).unwrap_or_default();
    let invalid = || {
        quoted(
            "invalid gpc ID ",
            action,
            ". Expects sc-inc-gpc(<GPC ID>,<Track ID>)",
        )
    };
    let (counter, gpc) = match rest.split_first() {
        Some((b'(', rest)) => {
            let parsed = element(rest).and_then(|(i, rest)| Some((i, rest.strip_prefix(b",")?)));
            let Some((index, rest)) = parsed else {
                return Err(quoted(
                    "Missing or invalid gpc ID ",
                    action,
                    ". Expects sc-inc-gpc(<GPC ID>,<Track ID>) with <GPC ID> between 0 and 99",
                ));
            };
            let Some(number) = closed_number(rest) else {
                return Err(quoted(
                    "invalid stick table track ID ",
                    action,
                    ". Expects sc-inc-gpc(<GPC ID>,<Track ID>)",
                ));
            };
            let Some(counter) = in_range(a, number) else {
                let tail = format!(
                    ". The max allowed ID is {} (tune.stick-counters)",
                    max_id(a)
                );
                return Err(quoted("invalid stick table track ID ", action, &tail));
            };
            (counter, Gpc::Element(index))
        }
        Some((&which @ (b'0' | b'1'), rest)) => {
            let counter = if rest.is_empty() {
                0
            } else {
                let expects = || {
                    [
                        &b"invalid stick table track ID. Expects "[..],
                        action,
                        b"(<Track ID>)",
                    ]
                    .concat()
                };
                let number = rest.strip_prefix(b"(").and_then(closed_number);
                let number = number.ok_or_else(expects)?;
                in_range(a, number).ok_or_else(|| {
                    format!(
                        "invalid stick table track ID. The max allowed ID is {} \
                         (tune.stick-counters)",
                        max_id(a)
                    )
                    .into_bytes()
                })?
            };
            let gpc = if which == b'1' { Gpc::Gpc1 } else { Gpc::Gpc0 };
            (counter, gpc)
        }
        _ => return Err(invalid()),
    };
    Ok(Action::ScIncGpc { counter, gpc })
}

/// Where the value of `sc-set-gpt` and `sc-add-gpc` may come from, which does
/// not depend on what the proxy can do.
fn value_places(set: RuleSet) -> u32 {
    match set {
        RuleSet::TcpConnection | RuleSet::QuicInitial => val::FE_CON_ACC,
        RuleSet::TcpSession => val::FE_SES_ACC,
        RuleSet::TcpContent => val::FE_REQ_CNT,
        RuleSet::TcpResponse => val::BE_RES_CNT,
        RuleSet::Request => val::FE_HRQ_HDR,
        RuleSet::Response | RuleSet::AfterResponse => val::BE_HRS_HDR,
    }
}

/// A number, which may be nothing at all, or else an expression.
fn value(a: &mut Args) -> Result<IntValue, Vec<u8>> {
    let word = a.peek(0);
    let (number, used) = strtol(word, 10);
    if used == word.len() {
        a.at += 1;
        return Ok(IntValue::Constant(number as u32));
    }
    let places = value_places(a.set);
    a.expression_at(places, None).map(IntValue::Expression)
}

/// `sc-set-gpt(<gpt>,<sc>) <value>` and `sc-set-gpt0[(<sc>)] <value>`
pub(crate) fn set_gpt(a: &mut Args) -> Parsed {
    disabled(a)?;
    let action = a.action();
    let rest = action.get("sc-set-gpt".len()..).unwrap_or_default();
    let (counter, index) = match rest.split_first() {
        Some((b'(', rest)) => {
            let parsed = element(rest).and_then(|(i, rest)| Some((i, rest.strip_prefix(b",")?)));
            let Some((index, rest)) = parsed else {
                return Err(quoted(
                    "Missing or invalid gpt ID ",
                    action,
                    ". Expects sc-set-gpt(<GPT ID>,<Track ID>) with <GPT ID> between 0 and 99",
                ));
            };
            let Some(number) = closed_number(rest) else {
                return Err(quoted(
                    "invalid stick table track ID ",
                    action,
                    ". Expects sc-set-gpt(<GPT ID>,<Track ID>)",
                ));
            };
            let Some(counter) = in_range(a, number) else {
                let tail = format!(". The max allowed ID is {}", max_id(a));
                return Err(quoted("invalid stick table track ID ", action, &tail));
            };
            (counter, Some(index))
        }
        Some((b'0', rest)) => {
            let counter = if rest.is_empty() {
                0
            } else {
                let number = rest.strip_prefix(b"(").and_then(closed_number);
                let Some(number) = number else {
                    return Err(quoted(
                        "invalid stick table track ID ",
                        action,
                        ". Expects sc-set-gpt0(<Track ID>)",
                    ));
                };
                in_range(a, number).ok_or_else(|| {
                    let tail = format!(". The max allowed ID is {}", max_id(a));
                    quoted("invalid stick table track ID ", action, &tail)
                })?
            };
            (counter, None)
        }
        _ => {
            return Err(quoted(
                "invalid gpt ID ",
                action,
                ". Expects sc-set-gpt(<GPT ID>,<Track ID>)",
            ));
        }
    };
    let value = value(a)?;
    Ok(Action::ScSetGpt {
        counter,
        index,
        value,
    })
}

/// `sc-add-gpc(<gpc>,<sc>) <value>`
pub(crate) fn add_gpc(a: &mut Args) -> Parsed {
    let action = a.action();
    let Some(rest) = action
        .get("sc-add-gpc".len()..)
        .and_then(|r| r.strip_prefix(b"("))
    else {
        return Err(quoted(
            "Missing or invalid arguments for ",
            action,
            ". Expects sc-add-gpc(<GPC ID>,<Track ID>)",
        ));
    };
    let parsed = element(rest).and_then(|(i, rest)| Some((i, rest.strip_prefix(b",")?)));
    let Some((index, rest)) = parsed else {
        return Err([
            &b"Missing or invalid gpc ID. Expects "[..],
            action,
            b"(<GPC ID>,<Track ID>) with <GPC ID> between 0 and 99",
        ]
        .concat());
    };
    let Some(number) = closed_number(rest) else {
        return Err([
            &b"invalid stick table track ID '"[..],
            rest,
            b"'. Expects ",
            action,
            b"(<GPC ID>,<Track ID>)",
        ]
        .concat());
    };
    let Some(counter) = in_range(a, number) else {
        let tail = format!(
            ". The max allowed ID is {} (tune.stick-counters)",
            max_id(a)
        );
        return Err(quoted("invalid stick table track ID ", action, &tail));
    };
    let value = value(a)?;
    Ok(Action::ScAddGpc {
        counter,
        index,
        value,
    })
}
