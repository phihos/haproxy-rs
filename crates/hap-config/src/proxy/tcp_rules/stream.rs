//! The actions about the stream, its queueing and its service, which HTTP and
//! TCP rule sets share.
//! C: stream.c, queue.c, tcp_act.c: tcp_parse_attach_srv()

use hap_core::number::{atol, strtol};

use crate::proxy::Caps;
use crate::proxy::Mode;
use crate::proxy::http_rules::actions::{Args, Parsed};
use crate::proxy::http_rules::misc::request_headers;
use crate::proxy::http_rules::{Action, IntValue, RuleSet, Service};

/// The names of `log_levels`, the most severe first.
const LOG_LEVELS: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];

/// The multiplexers `switch-mode http proto` knows by name.
const MUXES: [&[u8]; 7] = [b"fcgi", b"h1", b"h2", b"none", b"quic", b"qmux", b"spop"];

fn quoted(word: &[u8], tail: &str) -> Vec<u8> {
    [b"'", word, b"'", tail.as_bytes()].concat()
}

/// `set-retries <number>|<expression>`
pub(crate) fn set_retries(a: &mut Args) -> Parsed {
    let word = a.peek(0);
    if word.is_empty() {
        return Err(
            b"expects exactly 1 argument (an expression or an integer between 1 and 100)".to_vec(),
        );
    }
    if !a.proxy.caps.contains(Caps::BE) {
        return Err(quoted(
            a.first_word(),
            " only available in backend or listen section",
        ));
    }
    if a.proxy.caps.contains(Caps::DEF) {
        return Err(quoted(
            a.first_word(),
            " is not allowed in 'defaults' sections",
        ));
    }
    let (value, used) = strtol(word, 0);
    let value = if used == word.len() {
        if !(0..=100).contains(&value) {
            return Err(b"expects an expression or an integer between 1 and 100".to_vec());
        }
        a.at += 1;
        IntValue::Constant(value as u32)
    } else {
        let places = request_headers(a);
        IntValue::Expression(a.expression_at(places, None)?)
    };
    Ok(Action::SetRetries(value))
}

/// `set-log-level <level>|silent`
pub(crate) fn set_log_level(a: &mut Args) -> Parsed {
    let word = a.peek(0);
    let level = if word == b"silent" {
        None
    } else {
        let found = LOG_LEVELS.iter().position(|l| l.as_bytes() == word);
        let Some(level) = found else {
            return Err(b"expects exactly 1 argument (log level name or 'silent')".to_vec());
        };
        Some(level as u8)
    };
    a.at += 1;
    Ok(Action::SetLogLevel(level))
}

/// `set-nice <value>`
pub(crate) fn set_nice(a: &mut Args) -> Parsed {
    let word = a.peek(0);
    if word.is_empty() {
        return Err(b"expects exactly 1 argument (integer value)".to_vec());
    }
    let nice = (atol(word) as i32).clamp(-1024, 1024);
    a.at += 1;
    Ok(Action::SetNice(nice))
}

/// `switch-mode http [proto <name>]`
pub(crate) fn switch_mode(a: &mut Args) -> Parsed {
    let head = [a.first_word(), b" ", a.action()].concat();
    let message = |tail: &[u8]| [b"'", &head[..], tail].concat();
    let mode = a.peek(0);
    if mode.is_empty() {
        return Err(message(b"' expects a mode as argument."));
    }
    if !a.proxy.caps.contains(Caps::FE) {
        let kind = a.proxy.type_name().as_bytes();
        let tail = [
            b"' not allowed because ",
            kind,
            b" '",
            &a.proxy.name,
            b"' has no frontend capability",
        ];
        return Err(message(&tail.concat()));
    }
    if mode != b"http" {
        let tail = [b"' expects a valid mode (got '", mode, b"')."].concat();
        return Err(message(&tail));
    }
    let mut proto = None;
    if a.peek(1) == b"proto" {
        let name = a.peek(2);
        if name.is_empty() {
            return Err(message(b"': 'proto' expects a protocol as argument."));
        }
        if !MUXES.contains(&name) {
            let tail = [
                b"': 'proto' expects a valid MUX protocol, if specified (got '",
                name,
                b"')",
            ];
            return Err(message(&tail.concat()));
        }
        proto = Some(name.to_vec());
        a.at += 2;
    }
    a.at += 1;
    Ok(Action::SwitchToHttp { proto })
}

/// `use-service <name>`
pub(crate) fn use_service(a: &mut Args) -> Parsed {
    let name = a.peek(0);
    if name.is_empty() {
        return Err(quoted(a.first_word(), " expects a service name."));
    }
    let lua = name.strip_prefix(b"lua.").and_then(|name| {
        let http = a.context.lua.as_ref()?.service(name)?;
        Some((name.to_vec(), http))
    });
    if let Some((name, http)) = lua {
        a.at += 1;
        if http && a.set != RuleSet::Request {
            return Err(b"HTTP applets are forbidden from 'tcp-request' rulesets".to_vec());
        }
        if !http && a.proxy.mode == Mode::Http {
            return Err(b"Lua TCP services cannot be used on HTTP proxies".to_vec());
        }
        return Ok(Action::UseService(Service::Lua(name)));
    }
    if name != b"prometheus-exporter" {
        // The second word of the line: the service in an HTTP rule.
        let second = match a.set {
            RuleSet::TcpContent => &b"content"[..],
            _ => name,
        };
        return Err(quoted(second, " unknown service name."));
    }
    a.at += 1;
    if a.set != RuleSet::Request {
        return Err(
            b"Prometheus exporter service only available on 'http-request' rulesets".to_vec(),
        );
    }
    Ok(Action::UseService(Service::PrometheusExporter))
}

/// `set-priority-class <expression>` and `set-priority-offset <expression>`
pub(crate) fn set_priority(a: &mut Args) -> Parsed {
    let places = request_headers(a);
    let name = a.first_word();
    let value = a.expression_at(places, Some(name))?;
    Ok(if a.action() == b"set-priority-class" {
        Action::SetPriorityClass(value)
    } else {
        Action::SetPriorityOffset(value)
    })
}

/// `attach-srv <backend>/<server> [name <expression>]`
pub(crate) fn attach_server(a: &mut Args) -> Parsed {
    if !a.context.global.experimental_allowed {
        return Err(quoted(
            a.action(),
            " action is experimental, must be allowed via a global \
             'expose-experimental-directives'",
        ));
    }
    a.context.global.experimental_used = true;
    let server = a.peek(0).to_vec();
    a.at += 1;
    let mut name = None;
    if a.peek(0) == b"name" {
        if a.peek(1).is_empty() {
            return Err(b"missing name value".to_vec());
        }
        a.at += 1;
        name = Some(a.expression()?);
    }
    Ok(Action::AttachSrv { server, name })
}
