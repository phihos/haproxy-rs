//! The actions about timeouts, marks, addresses and the like.
//! C: http_act.c, tcp_act.c, action.c, log.c: do_log_parse_act()

use hap_core::msg;
use hap_core::number::strtol;
use hap_core::units::{TimeError, parse_size_u32};
use hap_sample::place::{source_names, val};

use super::actions::{Args, Parsed};
use super::{Action, AddressPart, Delay, IntValue, Normalizer, RuleSet, TimeoutKind};
use crate::filters::cache;
use crate::global::time;
use crate::proxy::Caps;

/// `auth [realm <realm>]`
pub(super) fn auth(a: &mut Args) -> Parsed {
    let mut realm = None;
    if a.peek(0) == b"realm" {
        a.at += 1;
        if a.peek(0).is_empty() {
            return Err(b"missing realm value.\n".to_vec());
        }
        realm = Some(a.peek(0).to_vec());
        a.at += 1;
    }
    Ok(Action::Auth { realm })
}

/// The message about a bad character. The NUL at the end of a word ends C's
/// message too.
fn unexpected(text: &[u8], at: usize, tail: &[u8]) -> Vec<u8> {
    match text.get(at..=at) {
        None => b"unexpected character '".to_vec(),
        Some(c) => [b"unexpected character '", c, b"'", tail].concat(),
    }
}

/// A time or an expression, for `pause` and `set-timeout`. `rule` names them
/// in messages and `zero` refuses the value 0.
fn delay(a: &mut Args, rule: &[u8], zero: &[u8]) -> Result<Delay, Vec<u8>> {
    let text = a.peek(0);
    let range = |what: &str, limit: &str| {
        [
            &msg!("timer {} in argument '", what),
            text,
            b"' to rule ",
            rule,
            &msg!(" ({})", limit),
        ]
        .concat()
    };
    match time(a.context, text) {
        Err(TimeError::Overflow) => Err(range(
            "overflow",
            "maximum value is 2147483647 ms or ~24.8 days",
        )),
        Err(TimeError::Underflow) => Err(range("underflow", "minimum value is 1 ms")),
        Err(TimeError::Invalid(at)) => match a.expression() {
            Ok(expr) => Ok(Delay::Expression(expr)),
            Err(_) => Err(unexpected(text, at, &[b" in rule ", rule].concat())),
        },
        Ok(0) => Err(zero.to_vec()),
        Ok(value) => {
            a.at += 1;
            Ok(Delay::Millis(value))
        }
    }
}

/// `pause <time>|<expression>`
pub(super) fn pause(a: &mut Args) -> Parsed {
    delay(a, b"'pause'", b"null value is not valid for a 'pause' rule").map(Action::Pause)
}

/// `set-timeout <name> <time>|<expression>`
pub(super) fn set_timeout(a: &mut Args) -> Parsed {
    let (name, value) = (a.peek(0), a.peek(1));
    if name.is_empty() || value.is_empty() {
        return Err(b"expects exactly 2 arguments".to_vec());
    }
    let (kind, needs) = match name {
        b"connect" => (TimeoutKind::Connect, Caps::BE),
        b"server" => (TimeoutKind::Server, Caps::BE),
        b"queue" => (TimeoutKind::Queue, Caps::BE),
        b"tarpit" => (TimeoutKind::Tarpit, Caps::LISTEN),
        b"tunnel" => (TimeoutKind::Tunnel, Caps::BE),
        b"client" => (TimeoutKind::Client, Caps::FE),
        _ => {
            return Err([
                b"'set-timeout' rule supports \
                  'client'/'connect'/'queue'/'server'/'tarpit'/'tunnel' (got '",
                name,
                b"')",
            ]
            .concat());
        }
    };
    if !a.proxy.caps.intersects(needs) {
        let side: &[u8] = if needs == Caps::BE {
            b"' has no backend capability"
        } else {
            b"' has no frontend capability"
        };
        return Err([b"'", &a.proxy.name[..], side].concat());
    }
    let rule = [b"'set-timeout ", name, b"'"].concat();
    let zero = [b"null value is not valid for a ", &rule[..], b" rule"].concat();
    let after = a.at + 2;
    a.at += 1;
    let value = delay(a, &rule, &zero)?;
    a.at = after;
    Ok(Action::SetTimeout { kind, value })
}

/// `strict-mode on|off`
pub(super) fn strict_mode(a: &mut Args) -> Parsed {
    let word = a.peek(0);
    let on = if word.is_empty() {
        return Err(b"expects exactly 1 arguments".to_vec());
    } else if word.eq_ignore_ascii_case(b"on") {
        true
    } else if word.eq_ignore_ascii_case(b"off") {
        false
    } else {
        return Err([
            b"Unexpected value '",
            word,
            b"'. Only 'on' and 'off' are supported",
        ]
        .concat());
    };
    a.at += 1;
    Ok(Action::StrictMode(on))
}

/// `set-status <status> [reason <text>]`
pub(super) fn set_status(a: &mut Args) -> Parsed {
    let word = a.peek(0);
    if word.is_empty() {
        return Err(
            b"expects 1 argument: <status>; or 3 arguments: <status> reason <fmt>".to_vec(),
        );
    }
    let (status, used) = strtol(word, 10);
    if used != word.len() || !(100..=999).contains(&status) {
        return Err(b"expects an integer status code between 100 and 999".to_vec());
    }
    a.at += 1;
    let mut reason = None;
    if a.peek(0) == b"reason" && !a.ends(1) {
        reason = Some(a.peek(1).to_vec());
        a.at += 2;
    }
    Ok(Action::SetStatus {
        status: status as u16,
        reason,
    })
}

/// `normalize-uri <normalizer>`
pub(super) fn normalize_uri(a: &mut Args) -> Parsed {
    let name = a.peek(0);
    if name.is_empty() {
        return Err(b"missing argument <normalizer>".to_vec());
    }
    a.at += 1;
    // The option a normalizer may take.
    let option = |a: &mut Args, wanted: &[u8]| -> Result<bool, Vec<u8>> {
        if a.peek(0) == wanted {
            a.at += 1;
            Ok(true)
        } else if a.ends(0) {
            Ok(false)
        } else {
            Err([
                b"unknown argument '",
                a.peek(0),
                b"' for '",
                name,
                b"' normalizer",
            ]
            .concat())
        }
    };
    let normalizer = match name {
        b"path-merge-slashes" => Normalizer::PathMergeSlashes,
        b"path-strip-dot" => Normalizer::PathStripDot,
        b"path-strip-dotdot" => Normalizer::PathStripDotDot {
            full: option(a, b"full")?,
        },
        b"query-sort-by-name" => Normalizer::QuerySortByName,
        b"percent-to-uppercase" => Normalizer::PercentToUppercase {
            strict: option(a, b"strict")?,
        },
        b"percent-decode-unreserved" => Normalizer::PercentDecodeUnreserved {
            strict: option(a, b"strict")?,
        },
        b"fragment-strip" => Normalizer::FragmentStrip,
        b"fragment-encode" => Normalizer::FragmentEncode,
        _ => return Err([b"unknown normalizer '", name, b"'"].concat()),
    };
    Ok(Action::NormalizeUri(normalizer))
}

/// `wait-for-body time <time> [at-least <size>] [use-large-buffer] [no-fail]`
pub(super) fn wait_for_body(a: &mut Args) -> Parsed {
    const EXPECTS: &[u8] = b"expects time <time> [ at-least <bytes> ] [use-large-buffer] [no-fail]";
    if a.peek(0).is_empty() {
        return Err(EXPECTS.to_vec());
    }
    let (mut wait, mut at_least) = (None, 0);
    let (mut large_buffer, mut no_fail) = (false, false);
    loop {
        let keyword = a.peek(0);
        let value = a.peek(1);
        let missing = || Err([b"missing argument for '", keyword, b"'"].concat());
        match keyword {
            b"time" => {
                if value.is_empty() {
                    return missing();
                }
                wait = Some(time(a.context, value).map_err(|error| match error {
                    TimeError::Overflow => {
                        b"time overflow (maximum value is 2147483647 ms or ~24.8 days)".to_vec()
                    }
                    TimeError::Underflow => {
                        b"time underflow (minimum non-null value is 1 ms)".to_vec()
                    }
                    TimeError::Invalid(at) => unexpected(value, at, b""),
                })?);
                a.at += 1;
            }
            b"at-least" => {
                if value.is_empty() {
                    return missing();
                }
                at_least = parse_size_u32(value).map_err(|at| unexpected(value, at, b""))?;
                a.at += 1;
            }
            b"use-large-buffer" => large_buffer = true,
            b"no-fail" => no_fail = true,
            _ => break,
        }
        a.at += 1;
    }
    let Some(time) = wait else {
        return Err(EXPECTS.to_vec());
    };
    Ok(Action::WaitForBody {
        time,
        at_least,
        large_buffer,
        no_fail,
    })
}

/// `do-log [profile <name>] [to <loggers>]`
pub(super) fn do_log(a: &mut Args) -> Parsed {
    let (mut profile, mut loggers) = (None, None);
    loop {
        let (target, expects) = match a.peek(0) {
            b"profile" => (&mut profile, "'profile' expects argument."),
            b"to" => (
                &mut loggers,
                "'to' expects comma separated list of loggers section names.",
            ),
            _ => break,
        };
        if a.peek(1).is_empty() {
            let tail = msg!("': {}", expects);
            return Err([b"action '", a.action(), tail.as_slice()].concat());
        }
        *target = Some(a.peek(1).to_vec());
        a.at += 2;
    }
    let origin = match a.set {
        RuleSet::Request => "http-req",
        RuleSet::Response => "http-res",
        RuleSet::AfterResponse => "http-after-res",
        RuleSet::TcpConnection => "tcp-req-conn",
        RuleSet::TcpSession => "tcp-req-sess",
        RuleSet::TcpContent => "tcp-req-cont",
        RuleSet::TcpResponse | RuleSet::QuicInitial => "tcp-res-cont",
    };
    Ok(Action::DoLog {
        origin,
        profile,
        loggers,
        place: (a.context.file.to_vec(), a.context.line),
    })
}

/// Where the expressions of the actions on connections are looked for, in
/// every rule set.
pub(crate) fn request_headers(a: &Args) -> u32 {
    let mut places = 0;
    if a.proxy.caps.contains(Caps::FE) {
        places |= val::FE_HRQ_HDR;
    }
    if a.proxy.caps.contains(Caps::BE) {
        places |= val::BE_HRQ_HDR;
    }
    places
}

/// `set-src`, `set-src-port`, `set-dst` and `set-dst-port`
pub(super) fn set_address(a: &mut Args) -> Parsed {
    let places = request_headers(a);
    let value = a.expression_at(places, None)?;
    let part = match a.action() {
        b"set-src" => AddressPart::Source,
        b"set-src-port" => AddressPart::SourcePort,
        b"set-dst" => AddressPart::Destination,
        _ => AddressPart::DestinationPort,
    };
    Ok(Action::SetAddress { part, value })
}

/// A number as `strtoul()` reads it, or else an expression.
fn number_or_expression(a: &mut Args) -> Result<IntValue, Vec<u8>> {
    let word = a.peek(0);
    if word.is_empty() {
        return Err(b"expects an argument".to_vec());
    }
    let (value, used) = strtol(word, 0);
    if used == word.len() {
        a.at += 1;
        return Ok(IntValue::Constant(value as u32));
    }
    let places = request_headers(a);
    let action = a.action();
    a.expression_at(places, Some(action))
        .map(IntValue::Expression)
}

/// `set-fc-mark`, `set-bc-mark` and `set-mark`
pub(super) fn set_mark(a: &mut Args) -> Parsed {
    let value = number_or_expression(a)?;
    a.context.global.net_admin_needed = true;
    Ok(Action::SetMark {
        server: a.action() == b"set-bc-mark",
        value,
    })
}

/// `set-fc-tos`, `set-bc-tos` and `set-tos`
pub(super) fn set_tos(a: &mut Args) -> Parsed {
    let value = number_or_expression(a)?;
    Ok(Action::SetTos {
        server: a.action() == b"set-bc-tos",
        value,
    })
}

/// `do-ocsp-request status-var <var> [reason-var <var>]`, in any order and as
/// often as wanted; the last of each counts.
pub(super) fn do_ocsp_request(a: &mut Args) -> Parsed {
    let complaint = |word: &[u8]| {
        [
            b"Can't parse '",
            word,
            b"'. Expects 'status-var <varname> [reason-var <varname>]'.",
        ]
        .concat()
    };
    let (mut status_var, mut reason_var) = (None, None);
    loop {
        let slot = match a.peek(0) {
            b"status-var" => &mut status_var,
            b"reason-var" => &mut reason_var,
            _ => break,
        };
        let value = a.peek(1);
        if value.is_empty() {
            return Err(complaint(b""));
        }
        *slot = Some(value.to_vec());
        a.at += 2;
    }
    let Some(status_var) = status_var else {
        return Err(complaint(a.peek(0)));
    };
    a.context.not_served(b"do-ocsp-request");
    Ok(Action::DoOcspRequest {
        status_var,
        reason_var,
    })
}

/// `send-spoe-group <engine-id> <group-id>`
pub(super) fn send_spoe_group(a: &mut Args) -> Parsed {
    let (engine, group) = (a.peek(0), a.peek(1));
    if engine.is_empty() || group.is_empty() || !a.ends(2) {
        return Err(b"expects 2 arguments: <engine-id> <group-id>".to_vec());
    }
    a.at += 2;
    // C: check_send_spoe_group(), by the rule's set rather than the proxy.
    let places = match a.set {
        RuleSet::TcpContent => val::FE_REQ_CNT,
        RuleSet::TcpResponse => val::BE_RES_CNT,
        RuleSet::Request => val::FE_HRQ_HDR,
        _ => val::BE_HRS_HDR,
    };
    a.context.not_served(b"send-spoe-group");
    Ok(Action::SendSpoeGroup {
        engine: engine.to_vec(),
        group: group.to_vec(),
        places,
    })
}

/// `silent-drop [rst-ttl <ttl>]`
pub(super) fn silent_drop(a: &mut Args) -> Parsed {
    let mut rst_ttl = 0;
    if a.peek(0) == b"rst-ttl" {
        let word = a.peek(1);
        if word.is_empty() {
            return Err(b"missing rst-ttl value\n".to_vec());
        }
        let (value, used) = strtol(word, 0);
        if used != word.len() {
            let rest = word.get(used..).unwrap_or_default();
            return Err([
                b"invalid character starting at '",
                rest,
                b"' (value 1-255 expected)\n",
            ]
            .concat());
        }
        rst_ttl = u8::try_from(value as u32)
            .ok()
            .filter(|&ttl| ttl != 0)
            .ok_or_else(|| b"valid rst-ttl values are [1-255]\n".to_vec())?;
        a.at += 2;
    }
    Ok(Action::SilentDrop { rst_ttl })
}

/// The cache a `cache-use` or `cache-store` rule names, which it declares a
/// filter for (`parse_cache_rule()`).
fn cache_name(a: &mut Args) -> Result<Vec<u8>, Vec<u8>> {
    let name = a.peek(0);
    if matches!(name, b"" | b"if" | b"unless") {
        return Err(b"expects a cache name".to_vec());
    }
    a.at += 1;
    cache::declare(a.proxy, name, a.context.file, a.context.line);
    Ok(name.to_vec())
}

pub(super) fn cache_use(a: &mut Args) -> Parsed {
    let cache = cache_name(a)?;
    let no_early_hints = a.peek(0) == b"no-early-hints";
    a.at += usize::from(no_early_hints);
    Ok(Action::CacheUse {
        cache,
        no_early_hints,
    })
}

pub(super) fn cache_store(a: &mut Args) -> Parsed {
    Ok(Action::CacheStore(cache_name(a)?))
}

/// `do-resolve(<variable>,<resolvers>[,<family>]) <expression>`
/// C: resolvers.c: resolv_parse_do_resolve()
pub(super) fn do_resolve(a: &mut Args) -> Parsed {
    const EXPECTS: &[u8] = b". Expects 'do-resolve(<varname>,<resolvers>[,<options>]) <expr>'. \
        Available options are 'ipv4' and 'ipv6'";
    let cannot = |word: &[u8], why: &[u8]| {
        let colon: &[u8] = if why.is_empty() { b"" } else { b": " };
        [b"Can't parse '", word, b"'", colon, why, EXPECTS].concat()
    };
    let Some((variable, resolvers, prefer_ipv4)) = resolve_arguments(a.action()) else {
        return Err(cannot(a.action(), b""));
    };
    let word = a.peek(0);
    let name = a.expression().map_err(|why| cannot(word, &why))?;
    // The same places for the rules of `tcp-request content`.
    if name.fetch.places() & RuleSet::Request.places(a.proxy.caps) == 0 {
        let last = a.word(a.at.saturating_sub(1));
        let tail = msg!(
            "' extracts information from '{}', none of which is available here",
            source_names(name.fetch.use_bits)
        );
        return Err([b"fetch method '", last, tail.as_slice()].concat());
    }
    Ok(Action::DoResolve {
        variable,
        resolvers,
        prefer_ipv4,
        name,
    })
}

/// The variable, the section and whether IPv4 is preferred, from
/// `do-resolve(...)`. Whatever follows the closing parenthesis is ignored.
fn resolve_arguments(action: &[u8]) -> Option<(Vec<u8>, Vec<u8>, bool)> {
    let open = action.iter().position(|&c| c == b'(')?;
    let rest = &action[open + 1..];
    let comma = rest.iter().position(|&c| c == b',')?;
    let (variable, mut rest) = (&rest[..comma], &rest[comma + 1..]);
    // The next comma, or else the next closing parenthesis.
    let end = |text: &[u8]| {
        let comma = text.iter().position(|&c| c == b',');
        comma.or_else(|| text.iter().position(|&c| c == b')'))
    };
    let mut at = end(rest)?;
    let resolvers = &rest[..at];
    let mut prefer_ipv4 = false;
    while rest.get(at) != Some(&b')') {
        rest = &rest[at + 1..];
        at = end(rest)?;
        // C compares the length of the option only, so prefixes will do.
        let option = &rest[..at];
        prefer_ipv4 = match option {
            _ if b"ipv4".starts_with(option) => true,
            _ if b"ipv6".starts_with(option) => false,
            _ => return None,
        };
    }
    Some((variable.to_vec(), resolvers.to_vec(), prefer_ipv4))
}
