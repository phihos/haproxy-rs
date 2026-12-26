//! `tcp-request`, `tcp-response` and `quic-initial`.
//! C: tcp_rules.c, cfgparse-quic.c: quic_parse_quic_initial()

pub(crate) mod counters;
pub(crate) mod names;
pub(crate) mod stream;

#[cfg(test)]
mod tests;

use hap_core::msg;
use hap_core::number::atol;
use hap_core::units::TimeError;
use hap_sample::acl::Condition;
use hap_sample::expr::{ArgContext, Expr};
use hap_sample::place::{place_name, source_names, val};

use super::http_rules::actions::{self, Args};
use super::http_rules::names::{self as action_names, Names};
use super::http_rules::{Action, CaptureSlot, HttpRule, RuleSet, Service, misplaced_http_request};
use super::keywords::{Failure, Line, Outcome, Table, alert, warning};
use super::sample::with_env;
use super::switching::condition;
use super::{Caps, Mode, Proxy};
use crate::global::time;
use crate::parse::Context;
use crate::proxy::http_rules::lua_names;

/// The keywords of this module.
pub(super) const KEYWORDS: Table = &[
    ("tcp-request", request),
    ("tcp-response", response),
    ("quic-initial", quic_initial),
];

/// The TCP and QUIC rules of a proxy.
#[derive(Debug, Default, Clone)]
pub struct TcpRules {
    /// `tcp-request connection`
    pub connection: Vec<HttpRule>,
    /// `tcp-request session`
    pub session: Vec<HttpRule>,
    /// `tcp-request content`
    pub content: Vec<HttpRule>,
    /// `tcp-response content`
    pub response: Vec<HttpRule>,
    pub quic_initial: Vec<HttpRule>,
    /// Milliseconds; 0 does not wait.
    pub request_inspect_delay: u32,
    pub response_inspect_delay: u32,
}

/// The words which are no registered actions, for suggestions.
const REQUEST_EXTRA: &[&str] = &[
    "accept",
    "reject",
    "capture",
    "track-sc",
    "expect-proxy",
    "expect-netscaler-cip",
];
const RESPONSE_EXTRA: &[&str] = &["accept", "reject", "close"];

fn kind_and_name(proxy: &Proxy) -> Vec<u8> {
    [proxy.type_name().as_bytes(), b" '", &proxy.name, b"'"].concat()
}

fn anonymous_defaults(proxy: &Proxy) -> bool {
    proxy.caps.contains(Caps::DEF) && proxy.name.is_empty()
}

/// `tcp-request inspect-delay|connection|session|content ...`
fn request(line: &mut Line) -> Outcome {
    let (first, what) = (line.statement.arg(0), line.statement.arg(1));
    let defaults = line.proxy.caps.contains(Caps::DEF);
    let place = if defaults {
        b"defaults section".to_vec()
    } else {
        kind_and_name(line.proxy)
    };
    if what.is_empty() {
        return Err(alert(&[b"missing argument for '", first, b"' in ", &place]));
    }
    let set = match what {
        b"inspect-delay" => {
            if anonymous_defaults(line.proxy) {
                return Err(alert(&[
                    first,
                    b" ",
                    what,
                    b" is not allowed in anonymous 'defaults' sections",
                ]));
            }
            return inspect_delay(line, false);
        }
        b"content" => RuleSet::TcpContent,
        b"connection" => RuleSet::TcpConnection,
        b"session" => RuleSet::TcpSession,
        _ => {
            return Err(alert(&[
                b"'",
                first,
                b"' expects 'inspect-delay', 'connection', or 'content' in ",
                &place,
                b" (got '",
                what,
                b"')",
            ]));
        }
    };
    if set != RuleSet::TcpContent && !line.proxy.caps.contains(Caps::FE) {
        return Err(alert(&[
            first,
            b" ",
            what,
            b" is not allowed because ",
            // The one message which does not quote the name.
            line.proxy.type_name().as_bytes(),
            b" ",
            &line.proxy.name,
            b" is not a frontend",
        ]));
    }
    if anonymous_defaults(line.proxy) {
        return Err(alert(&[
            first,
            b" ",
            what,
            b" is not allowed in anonymous 'defaults' sections",
        ]));
    }
    rule(line, set)
}

/// `tcp-response inspect-delay|content ...`
fn response(line: &mut Line) -> Outcome {
    let (first, what) = (line.statement.arg(0), line.statement.arg(1));
    if what.is_empty() {
        return Err(alert(&[
            b"missing argument for '",
            first,
            b"' in ",
            &kind_and_name(line.proxy),
        ]));
    }
    let only_backends = || {
        alert(&[
            first,
            b" ",
            what,
            b" is only allowed in 'backend' sections or 'defaults' section with a name",
        ])
    };
    let misplaced = anonymous_defaults(line.proxy) || !line.proxy.caps.contains(Caps::BE);
    match what {
        b"inspect-delay" if misplaced => Err(only_backends()),
        b"inspect-delay" => inspect_delay(line, true),
        b"content" if misplaced => Err(only_backends()),
        b"content" => rule(line, RuleSet::TcpResponse),
        _ => Err(alert(&[
            b"'",
            first,
            b"' expects 'inspect-delay' or 'content' in ",
            &kind_and_name(line.proxy),
            b" (got '",
            what,
            b"')",
        ])),
    }
}

/// `inspect-delay <time>`
fn inspect_delay(line: &mut Line, response: bool) -> Outcome {
    let (first, what, text) = (
        line.statement.arg(0),
        line.statement.arg(1),
        line.statement.arg(2),
    );
    let bad = |why: Vec<u8>, proxy: &Proxy| {
        alert(&[
            b"'",
            first,
            b" ",
            what,
            b"' expects a positive delay in milliseconds, in ",
            &kind_and_name(proxy),
            &why,
        ])
    };
    if text.is_empty() {
        return Err(bad(Vec::new(), line.proxy));
    }
    let value = time(line.context, text).map_err(|error| {
        let why = match error {
            TimeError::Overflow => [
                b" (timer overflow in '",
                text,
                b"', maximum value is 2147483647 ms or ~24.8 days)",
            ]
            .concat(),
            TimeError::Underflow => [
                b" (timer underflow in '",
                text,
                b"', minimum non-null value is 1 ms)",
            ]
            .concat(),
            TimeError::Invalid(at) => [
                b" (unexpected character '",
                text.get(at..=at).unwrap_or_default(),
                b"')",
            ]
            .concat(),
        };
        bad(why, line.proxy)
    })?;
    let rules = &mut line.proxy.tcp;
    let delay = if response {
        &mut rules.response_inspect_delay
    } else {
        &mut rules.request_inspect_delay
    };
    if *delay != 0 {
        return Err(warning(&[
            b"ignoring ",
            first,
            b" ",
            what,
            b" (was already defined) in ",
            &kind_and_name(line.proxy),
        ]));
    }
    *delay = value;
    Ok(())
}

/// `acl_cond_conflicts()` and `acl_cond_kw_conflicts()`: what to say about a
/// condition that cannot work at `places`, for the line `name`.
fn conflicts(condition: &Condition, places: u32, name: &[u8]) -> Option<Vec<u8>> {
    let place = place_name(places);
    let quoted =
        |head: &[u8], middle: &[u8], tail: String| Some([head, middle, tail.as_bytes()].concat());
    if let Some(acl) = condition.conflict(places) {
        if acl.name.is_empty() {
            let keyword = acl.exprs().first().map_or("", |e| e.keyword);
            let tail = format!(
                "' because it uses keyword '{keyword}' which is incompatible with '{place}'"
            );
            quoted(b"anonymous acl will never match in '", name, tail)
        } else {
            let tail =
                format!("' because it only involves keywords that are incompatible with '{place}'");
            let head = [b"acl '", &acl.name[..], b"' will never match in '"].concat();
            quoted(&head, name, tail)
        }
    } else {
        let (acl, keyword) = condition.keyword_conflict(places)?;
        let tail = format!("'{keyword}' which is incompatible with '{place}'");
        if acl.name.is_empty() {
            quoted(b"anonymous acl involves keyword ", b"", tail)
        } else {
            let head = [b"acl '", &acl.name[..], b"' involves keyword "].concat();
            quoted(&head, b"", tail)
        }
    }
}

/// Says that a rule of `words` runs before the rules of `earlier`, if there
/// are any.
fn placed_after(context: &mut Context, words: &[&[u8]], rules: &[HttpRule], earlier: &str) -> bool {
    if rules.is_empty() {
        return false;
    }
    let article = if earlier.starts_with("http-") {
        "an"
    } else {
        "a"
    };
    let tail =
        format!("' rule placed after {article} '{earlier}' rule will still be processed before.");
    context.warning(&[b" : a '", &words.join(&b' '), tail.as_bytes()]);
    true
}

/// `warnif_misplaced_tcp_req_cont()` and its siblings: says the first of the
/// later rule sets which already has rules.
fn misplaced(context: &mut Context, proxy: &Proxy, set: RuleSet, words: &[&[u8]]) {
    let rules = &proxy.tcp;
    match set {
        RuleSet::TcpResponse => {
            placed_after(context, words, &proxy.http_response, "http-response");
            return;
        }
        RuleSet::QuicInitial
            if placed_after(context, words, &rules.connection, "tcp-request connection") =>
        {
            return;
        }
        _ => {}
    }
    let early = matches!(set, RuleSet::QuicInitial | RuleSet::TcpConnection);
    if early && placed_after(context, words, &rules.session, "tcp-request session") {
        return;
    }
    let before_content = early || set == RuleSet::TcpSession;
    if before_content && placed_after(context, words, &rules.content, "tcp-request content") {
        return;
    }
    if !proxy.monitor.fail.is_empty() {
        let tail = b"' rule placed after a 'monitor fail' rule will still be processed before.";
        context.warning(&[b" : a '", &words.join(&b' '), tail]);
        return;
    }
    if !placed_after(context, words, &proxy.http_request, "http-request") {
        misplaced_http_request(context, proxy, words);
    }
}

/// One rule of `tcp-request` or `tcp-response`.
fn rule(line: &mut Line, set: RuleSet) -> Outcome {
    let statement = line.statement;
    let words: Vec<&[u8]> = statement.args_from(2).collect();
    let rule = parse(line.context, line.proxy, set, statement, &words)?;
    let keyword = [statement.arg(0), b" ", statement.arg(1)].concat();
    let places = set.places(line.proxy.caps);
    let conflict = rule
        .condition
        .as_ref()
        .and_then(|c| conflicts(c, places, &keyword));
    misplaced(
        line.context,
        line.proxy,
        set,
        &[statement.arg(0), statement.arg(1)],
    );
    set.rules(line.proxy).push(rule);
    conflict.map_or(Ok(()), |message| Err(Failure::Warning(message)))
}

/// `tcp_parse_request_rule()` and `tcp_parse_response_rule()`
fn parse(
    context: &mut Context,
    proxy: &mut Proxy,
    set: RuleSet,
    statement: &crate::parse::Statement,
    words: &[&[u8]],
) -> Result<HttpRule, Failure> {
    let response = set == RuleSet::TcpResponse;
    let word = |i: usize| words.get(i).copied().unwrap_or_default();
    let action = word(0);
    let head = [statement.arg(0), b" ", statement.arg(1)].concat();
    let not_allowed = |proxy: &Proxy| {
        alert(&[
            b"'",
            action,
            b" ",
            word(1),
            b"' is not allowed in '",
            &head,
            b"' rules in ",
            &kind_and_name(proxy),
        ])
    };

    let mut at = 1;
    let (action_parsed, name) = match action {
        b"accept" => (Action::Allow, "accept"),
        b"reject" => (Action::Reject, "reject"),
        b"close" if response => (Action::Close, "close"),
        b"capture" if !response => {
            let captured = capture(context, proxy, set, &head, words, &mut at)?;
            (captured, "capture")
        }
        b"expect-proxy" | b"expect-netscaler-cip" if !response => {
            if word(1) != b"layer4" {
                return Err(alert(&[
                    b"'",
                    &head,
                    b" ",
                    action,
                    b"' only supports 'layer4' in ",
                    &kind_and_name(proxy),
                    b" (got '",
                    word(1),
                    b"')",
                ]));
            }
            if set != RuleSet::TcpConnection {
                return Err(not_allowed(proxy));
            }
            at = 2;
            if action == b"expect-proxy" {
                (Action::ExpectProxy, "expect-proxy")
            } else {
                (Action::ExpectNetscalerCip, "expect-netscaler-cip")
            }
        }
        _ if !response && action.starts_with(b"track-sc") => {
            let tracked = counters::track_tcp(context, proxy, set, &head, words, &mut at)?;
            (tracked, "track-sc")
        }
        _ => {
            let table = set.actions();
            let lua = actions::lua_keyword(context, set, action);
            let found = action_names::lookup(table, action);
            let registered = found.and_then(|n| Some((n, actions::keyword(n)?)));
            let Some((name, keyword)) = lua.map(|kind| ("lua.", kind)).or(registered) else {
                let counters = context.global.stick_counters;
                let lua = lua_names(context, set);
                return Err(unknown(proxy, set, table, &head, action, counters, &lua));
            };
            let mut args = Args {
                context: &mut *context,
                proxy: &mut *proxy,
                set,
                words,
                at: 1,
                warning: None,
                condition: None,
            };
            let parsed = (keyword.parse)(&mut args);
            at = args.at;
            // The parser's message is the whole message; where the reference
            // has none it says nothing.
            let parsed = parsed.map_err(|error| {
                if error == b"(null)" {
                    Failure::Reported
                } else {
                    Failure::Alert(error)
                }
            })?;
            (parsed, name)
        }
    };

    let built = condition_of(context, proxy, statement, words, at)?;
    if !is_served(&action_parsed) {
        let served = [&head[..], b" ", name.as_bytes()].concat();
        context.not_served(&served);
    }
    Ok(HttpRule {
        action: action_parsed,
        condition: built,
        file: context.file.to_vec(),
        line: context.line,
    })
}

/// Whether the runtime does what the action of a `tcp-request` or
/// `tcp-response` rule says.
fn is_served(action: &Action) -> bool {
    matches!(
        action,
        Action::Allow
            | Action::Reject
            | Action::Close
            | Action::AttachSrv { .. }
            | Action::ExpectProxy
            | Action::ExpectNetscalerCip
            | Action::SetVar { .. }
            | Action::UnsetVar(_)
            | Action::SetVarsFromMap { .. }
            | Action::SetAddress { .. }
            | Action::SetRetries(_)
            | Action::SetMark { .. }
            | Action::SetTos { .. }
            | Action::SetLogLevel(_)
            | Action::SetNice(_)
            | Action::DoLog { .. }
            | Action::DoResolve { .. }
            | Action::SetPriorityClass(_)
            | Action::SetPriorityOffset(_)
            | Action::TrackSc { .. }
            | Action::ScIncGpc { .. }
            | Action::ScAddGpc { .. }
            | Action::ScSetGpt { .. }
            | Action::SilentDrop { .. }
            | Action::Capture { .. }
            | Action::SwitchToHttp { .. }
            | Action::Lua { .. }
            | Action::SetBandwidthLimit(_)
            | Action::SendSpoeGroup { .. }
            | Action::UseService(Service::Lua(_))
    ) && !matches!(action, Action::SwitchToHttp { proto: Some(p) } if p == b"qmux")
}

/// The condition which may end a rule at word `at`.
fn condition_of(
    context: &mut Context,
    proxy: &mut Proxy,
    statement: &crate::parse::Statement,
    words: &[&[u8]],
    at: usize,
) -> Result<Option<Condition>, Failure> {
    let next = words.get(at).copied().unwrap_or_default();
    // The first three words of the line, whatever they are.
    let start = [statement.arg(0), statement.arg(1), statement.arg(2)].join(&b' ');
    if matches!(next, b"if" | b"unless") {
        let rest = words.get(at..).unwrap_or_default();
        return condition(context, proxy, rest).map(Some).map_err(|error| {
            alert(&[
                b"'",
                &start,
                b"' : error detected in ",
                &kind_and_name(proxy),
                b" while parsing '",
                next,
                b"' condition : ",
                error.as_slice(),
            ])
        });
    }
    if !next.is_empty() {
        return Err(alert(&[
            b"'",
            &start,
            b"' only accepts 'if' or 'unless', in ",
            &kind_and_name(proxy),
            b" (got '",
            next,
            b"')",
        ]));
    }
    Ok(None)
}

/// The message about a word that is no action.
fn unknown(
    proxy: &Proxy,
    set: RuleSet,
    table: Names,
    head: &[u8],
    word: &[u8],
    counters: u32,
    lua: &[Vec<u8>],
) -> Failure {
    let response = set == RuleSet::TcpResponse;
    let (own, extra) = if response {
        (b"'accept', 'close', 'reject', ".to_vec(), RESPONSE_EXTRA)
    } else {
        let own = msg!(
            "'accept', 'reject', 'capture', 'expect-proxy', 'expect-netscaler-cip', \
             'track-sc0' ... 'track-sc{}', ",
            i64::from(counters) - 1
        );
        (own, REQUEST_EXTRA)
    };
    let mut list = action_names::list(table);
    let mut others: Vec<&str> = extra.to_vec();
    for name in lua {
        list.extend(msg!(", '{}'", name));
        others.extend(std::str::from_utf8(name));
    }
    let expects = msg!("' expects {}{} in ", own, list);
    let suggestion = action_names::suggestion(table, &others, word);
    let end: &[u8] = if response { b"" } else { b"\n" };
    alert(&[
        b"'",
        head,
        &expects,
        &kind_and_name(proxy),
        b" (got '",
        word,
        b"').",
        &suggestion,
        end,
    ])
}

/// `capture <expression> len <length>`
fn capture(
    context: &mut Context,
    proxy: &mut Proxy,
    set: RuleSet,
    head: &[u8],
    words: &[&[u8]],
    at: &mut usize,
) -> Result<Action, Failure> {
    let word = |i: usize| words.get(i).copied().unwrap_or_default();
    let message = |tail: &[u8]| alert(&[b"'", head, b" capture' : ", tail]);
    if !proxy.caps.contains(Caps::FE) {
        return Err(alert(&[
            b"'",
            head,
            b" capture' : proxy '",
            &proxy.name,
            b"' has no frontend capability",
        ]));
    }
    if set != RuleSet::TcpContent {
        return Err(alert(&[
            b"'capture ",
            word(1),
            b"' is not allowed in '",
            head,
            b"' rules in ",
            &kind_and_name(proxy),
        ]));
    }
    let mut next = 1;
    let expr = with_env(context, proxy, ArgContext::Cap, |env| {
        Expr::parse(words, &mut next, env)
    })
    .map_err(|error| message(error.as_slice()))?;
    if expr.fetch.places() & set.places(proxy.caps) == 0 {
        let tail = format!(
            "' extracts information from '{}', none of which is available here",
            source_names(expr.fetch.use_bits)
        );
        let used = word(next.saturating_sub(1));
        return Err(message(
            &[b"fetch method '", used, tail.as_bytes()].concat(),
        ));
    }
    let mut length = 0;
    if word(next) == b"len" {
        next += 1;
        length = atol(word(next)) as i32;
        if length <= 0 {
            return Err(message(b"length must be > 0"));
        }
        next += 1;
    }
    if length <= 0 {
        return Err(message(b"a positive 'len' argument is mandatory"));
    }
    *at = next;
    let index = proxy.request_captures;
    proxy.request_captures += 1;
    Ok(Action::Capture {
        expr: Box::new(expr),
        slot: CaptureSlot::New {
            index,
            length: length as u32,
        },
    })
}

/// `quic-initial <action> [{if|unless} <condition>]`
fn quic_initial(line: &mut Line) -> Outcome {
    let statement = line.statement;
    let first = statement.arg(0);
    if anonymous_defaults(line.proxy) {
        return Err(alert(&[
            first,
            b" is not allowed in anonymous 'defaults' sections",
        ]));
    }
    let refused = |why: &str| {
        alert(&[
            b"'",
            first,
            b"' : proxy '",
            &line.proxy.name,
            b"' ",
            why.as_bytes(),
        ])
    };
    if !line.proxy.caps.contains(Caps::FE) {
        return Err(refused("has no frontend capability"));
    }
    if line.proxy.mode != Mode::Http {
        return Err(refused("does not use HTTP mode"));
    }

    let words: Vec<&[u8]> = statement.args_from(1).collect();
    let action = statement.arg(1);
    let table = RuleSet::QuicInitial.actions();
    let mut at = 1;
    let (action_parsed, name) = match action_names::lookup(table, action) {
        Some(name @ "accept") => (Action::Allow, name),
        Some(name @ "reject") => (Action::Reject, name),
        Some(name @ "dgram-drop") => (Action::DropDatagram, name),
        Some(name @ "send-retry") => (Action::SendRetry, name),
        Some(name) => {
            let keyword = actions::keyword(name);
            let mut args = Args {
                context: &mut *line.context,
                proxy: &mut *line.proxy,
                set: RuleSet::QuicInitial,
                words: &words,
                at: 1,
                warning: None,
                condition: None,
            };
            // Only `do-log` is left, which every name in the table has.
            let parsed = keyword.map_or(Ok(Action::Allow), |k| (k.parse)(&mut args));
            at = args.at;
            (parsed.map_err(Failure::Alert)?, name)
        }
        None => {
            let missing = if action.is_empty() {
                " (missing argument)"
            } else {
                ""
            };
            let expects = msg!(
                "'quic-initial' expects {}, but got '",
                action_names::list(table)
            );
            let tail = msg!(
                "'{}.{}",
                missing,
                action_names::suggestion(table, &[], action)
            );
            return Err(alert(&[&expects, action, &tail]));
        }
    };
    let built = condition_of(line.context, line.proxy, statement, &words, at)?;
    let conflict = built
        .as_ref()
        .and_then(|c| conflicts(c, val::FE_CON_ACC, first));
    misplaced(line.context, line.proxy, RuleSet::QuicInitial, &[first]);
    line.proxy.tcp.quic_initial.push(HttpRule {
        action: action_parsed,
        condition: built,
        file: line.context.file.to_vec(),
        line: line.context.line,
    });
    let served = [first, b" ", name.as_bytes()].concat();
    line.context.not_served(&served);
    conflict.map_or(Ok(()), |message| Err(Failure::Warning(message)))
}
