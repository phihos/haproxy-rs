//! The keywords of a section that set one value.

use hap_core::number::atol;
use hap_core::units::TimeError;

use super::keywords::{Failure, Line, Outcome, Table, alert, warning};
use super::{Balance, Caps, Mode, Timeouts};
use crate::global::time;

/// The keywords of this module.
pub(super) const KEYWORDS: Table = &[
    ("timeout", timeout),
    ("clitimeout", timeout),
    ("contimeout", timeout),
    ("srvtimeout", timeout),
    ("appsession", removed),
    ("backlog", limit),
    ("balance", balance),
    ("bind-process", removed),
    ("block", removed),
    ("cliexp", removed),
    ("description", description),
    ("disabled", enabled),
    ("dispatch", removed),
    ("enabled", enabled),
    ("grace", removed),
    ("id", id),
    ("maxconn", limit),
    ("mode", mode),
    ("monitor-net", removed),
    ("redisp", removed),
    ("redispatch", removed),
    ("reqadd", removed),
    ("reqallow", removed),
    ("reqdel", removed),
    ("reqdeny", removed),
    ("reqiallow", removed),
    ("reqidel", removed),
    ("reqideny", removed),
    ("reqipass", removed),
    ("reqirep", removed),
    ("reqitarpit", removed),
    ("reqpass", removed),
    ("reqrep", removed),
    ("reqtarpit", removed),
    ("retries", retries),
    ("rspadd", removed),
    ("rspdel", removed),
    ("rspdeny", removed),
    ("rspidel", removed),
    ("rspideny", removed),
    ("rspirep", removed),
    ("rsprep", removed),
    ("srvexp", removed),
    ("transparent", removed),
];

/// `mode`
pub(super) fn mode(line: &mut Line) -> Outcome {
    line.at_most(1)?;
    let value = line.arg(1);
    let mode = match value {
        b"http" => Mode::Http,
        b"tcp" => Mode::Tcp,
        b"log" => Mode::Log,
        b"spop" => Mode::Spop,
        b"health" => {
            return Err(alert(&[
                b"'mode health' doesn't exist anymore. Please use 'http-request return status \
                  200' instead.",
            ]));
        }
        _ => return Err(alert(&[b"unknown proxy mode '", value, b"'."])),
    };
    if matches!(mode, Mode::Log | Mode::Spop) && !line.proxy.caps.contains(Caps::BE) {
        return Err(alert(&[
            b"mode ",
            mode.name().as_bytes(),
            b" is only applicable on proxies with backend capability.",
        ]));
    }
    // Log and SPOP backends have checks of their own, which we do not have.
    if matches!(mode, Mode::Log | Mode::Spop) {
        return Err(alert(&[b"unknown proxy mode '", value, b"'."]));
    }
    line.proxy.mode = mode;
    line.proxy.explicit_mode |= line.proxy.caps.contains(Caps::DEF);
    Ok(())
}

/// `maxconn` and `backlog`
pub(super) fn limit(line: &mut Line) -> Outcome {
    line.at_most(1)?;
    let (keyword, value) = (line.statement.arg(0), line.statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[b"'", keyword, b"' expects an integer argument."]));
    }
    let number = atol(value) as u32;
    if keyword == b"maxconn" {
        line.warn_without(Caps::FE, " Maybe you want 'fullconn' instead ?");
        line.proxy.max_conn = number;
    } else {
        line.warn_without(Caps::FE, "");
        line.proxy.backlog = number;
    }
    Ok(())
}

/// `retries`
pub(super) fn retries(line: &mut Line) -> Outcome {
    line.warn_without(Caps::BE, "");
    line.at_most(1)?;
    let value = line.arg(1);
    if value.is_empty() {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' expects an integer argument (dispatch counts for one).",
        ]));
    }
    line.proxy.retries = atol(value) as i32;
    Ok(())
}

/// `balance`
pub(super) fn balance(line: &mut Line) -> Outcome {
    line.warn_without(Caps::BE, "");
    line.proxy.balance = match line.arg(1) {
        b"" => Balance::Random,
        b"roundrobin" => Balance::RoundRobin,
        _ => {
            return Err(alert(&[
                b"balance only supports 'roundrobin', 'static-rr', 'leastconn', 'source', 'uri', \
                  'url_param', 'hash', 'hdr(name)', 'rdp-cookie(name)', 'log-hash' and 'sticky' \
                  options.",
            ]));
        }
    };
    Ok(())
}

/// `disabled` and `enabled`
pub(super) fn enabled(line: &mut Line) -> Outcome {
    line.at_most(0)?;
    line.proxy.disabled = line.arg(0) == b"disabled";
    Ok(())
}

/// `description`
pub(super) fn description(line: &mut Line) -> Outcome {
    if line.proxy.caps.contains(Caps::DEF) {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' not allowed in 'defaults' section.",
        ]));
    }
    if line.arg(1).is_empty() {
        return Err(alert(&[b"'", line.arg(0), b"' expects a string argument."]));
    }
    let words: Vec<&[u8]> = line.statement.args_from(1).collect();
    line.proxy.description = Some(words.join(&b' '));
    Ok(())
}

/// `id`
pub(super) fn id(line: &mut Line) -> Outcome {
    if line.proxy.caps.contains(Caps::DEF) {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' not allowed in 'defaults' section.",
        ]));
    }
    line.at_most(1)?;
    let value = line.statement.arg(1);
    if value.is_empty() {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' expects an integer argument.",
        ]));
    }
    let number = atol(value) as i32;
    let Some(number) = u32::try_from(number).ok().filter(|&n| n > 0) else {
        line.proxy.uuid = 0;
        return Err(alert(&[b"custom id has to be > 0."]));
    };
    // C indexes the proxy by the number it has now, so a second `id` line
    // meets the first one whatever it says.
    let again = line.proxy.uuid != 0;
    line.proxy.uuid = number;
    let others = &line.context.proxies.list;
    let own = again.then_some(&*line.proxy);
    let other = others.iter().find(|p| p.uuid == number).or(own);
    if let Some(other) = other {
        let at = format!(
            " (declared at {}:{}).",
            String::from_utf8_lossy(&other.file),
            other.line,
        );
        return Err(alert(&[
            line.proxy.type_name().as_bytes(),
            b" ",
            &line.proxy.name,
            b" reuses same custom id as ",
            other.type_name().as_bytes(),
            b" ",
            &other.name,
            at.as_bytes(),
        ]));
    }
    Ok(())
}

/// `timeout <what> <time>`
pub(super) fn timeout(line: &mut Line) -> Outcome {
    let first = usize::from(line.arg(0) == b"timeout");
    let (what, value) = (line.statement.arg(first), line.statement.arg(first + 1));
    const FE: Caps = Caps::FE;
    const BE: Caps = Caps::BE;
    const BOTH: Caps = Caps::LISTEN;
    let caps = match what {
        b"client" | b"client-hs" | b"client-fin" => Some(FE),
        b"tarpit" | b"http-keep-alive" | b"http-request" => Some(BOTH),
        b"server" | b"connect" | b"check" | b"queue" | b"tunnel" | b"server-fin" => Some(BE),
        _ => None,
    };
    let caps = match what {
        _ if caps.is_some() => caps.unwrap_or(BOTH),
        b"clitimeout" | b"srvtimeout" | b"contimeout" => {
            let instead: &[u8] = match what {
                b"clitimeout" => b"client",
                b"srvtimeout" => b"server",
                _ => b"connect",
            };
            return Err(alert(&[
                b"the '",
                what,
                b"' directive is not supported anymore since HAProxy 2.1. Use 'timeout ",
                instead,
                b"'.",
            ]));
        }
        _ => {
            return Err(alert(&[
                b"'timeout' supports 'client', 'server', 'connect', 'check', 'queue', \
                  'handshake', 'http-keep-alive', 'http-request', 'tunnel', 'tarpit', \
                  'client-fin' and 'server-fin' (got '",
                what,
                b"')",
            ]));
        }
    };
    if value.is_empty() {
        return Err(alert(&[
            b"'timeout ",
            what,
            b"' expects an integer value (in milliseconds)",
        ]));
    }
    let parsed = time(line.context, value);
    let timeout = match parsed {
        Ok(timeout) => timeout,
        Err(TimeError::Overflow) => {
            return Err(alert(&[
                b"timer overflow in argument '",
                value,
                b"' to 'timeout ",
                what,
                b"' (maximum value is 2147483647 ms or ~24.8 days)",
            ]));
        }
        Err(TimeError::Underflow) => {
            return Err(alert(&[
                b"timer underflow in argument '",
                value,
                b"' to 'timeout ",
                what,
                b"' (minimum non-null value is 1 ms)",
            ]));
        }
        Err(TimeError::Invalid(at)) => {
            let c = value.get(at..=at).unwrap_or_default();
            return Err(alert(&[
                b"unexpected character '",
                c,
                b"' in 'timeout ",
                what,
                b"'",
            ]));
        }
    };

    // Half-closed connections do not have a time of their own yet.
    if matches!(what, b"client-fin" | b"server-fin") {
        line.context.not_served(&[b"timeout ", what].concat());
    }

    // The last complaint wins, and the value is taken all the same.
    let proxy_name = line.proxy.name.clone();
    let kind = line.proxy.caps.type_name();
    let mut outcome = Ok(());
    // `warn_if_lower()`: a number without a unit below 100.
    if value.iter().all(u8::is_ascii_digit) && timeout > 0 && timeout < 100 {
        let number = timeout.to_string();
        outcome = Err(warning(&[
            b"'timeout ",
            what,
            b" ",
            number.as_bytes(),
            b"' in ",
            kind.as_bytes(),
            b" '",
            &proxy_name,
            b"' is suspiciously small for a value in milliseconds. Please use an explicit unit \
              ('",
            number.as_bytes(),
            b"ms') if that was the intent.",
        ]));
    }
    let slot = slot_of(&mut line.proxy.timeouts, what);
    let previous = std::mem::replace(slot, timeout);
    if !line.proxy.caps.intersects(caps) {
        let missing: &[u8] = if caps.intersects(BE) {
            b"backend"
        } else {
            b"frontend"
        };
        outcome = Err(warning(&[
            b"'timeout ",
            what,
            b"' will be ignored because ",
            kind.as_bytes(),
            b" '",
            &proxy_name,
            b"' has no ",
            missing,
            b" capability",
        ]));
    } else if line
        .inherited
        .is_some_and(|d| previous != *slot_of(&mut d.clone(), what))
    {
        outcome = Err(warning(&[
            b"overwriting 'timeout ",
            what,
            b"' which was already specified",
        ]));
    }
    let extra = line.arg(first + 2);
    if !extra.is_empty() {
        return Err(alert(&[
            b"'timeout ",
            what,
            b"' : unexpected extra argument '",
            extra,
            b"' after value '",
            line.arg(first + 1),
            b"'.",
        ]));
    }
    outcome
}

/// The setting `timeout what` changes.
fn slot_of<'a>(timeouts: &'a mut Timeouts, what: &[u8]) -> &'a mut u32 {
    match what {
        b"client" => &mut timeouts.client,
        b"tarpit" => &mut timeouts.tarpit,
        b"client-hs" => &mut timeouts.client_hs,
        b"http-keep-alive" => &mut timeouts.http_keep_alive,
        b"http-request" => &mut timeouts.http_request,
        b"server" => &mut timeouts.server,
        b"connect" => &mut timeouts.connect,
        b"check" => &mut timeouts.check,
        b"queue" => &mut timeouts.queue,
        b"tunnel" => &mut timeouts.tunnel,
        b"client-fin" => &mut timeouts.client_fin,
        _ => &mut timeouts.server_fin,
    }
}

/// The keywords that existed once.
pub(super) fn removed(line: &mut Line) -> Outcome {
    let (keyword, argument) = (line.arg(0), line.arg(1));
    // These two repeat what they were given.
    match keyword {
        b"monitor-net" => {
            return Err(alert(&[
                b"the '",
                keyword,
                b"' keyword is not supported anymore. Please use 'http-request return status 200 \
                  if { src ",
                argument,
                b" }' instead.",
            ]));
        }
        b"dispatch" => {
            return Err(alert(&[
                b"the '",
                keyword,
                b"' keyword is not supported anymore since HAProxy 3.5. The modern way to do the \
                  same is to create a server with the same address, and possibly to assign any \
                  extra server a weight of zero if any:\n    server dispatch ",
                argument,
            ]));
        }
        _ => {}
    }
    let (version, hint): (&str, Option<&str>) = match keyword {
        b"appsession" => ("1.6", None),
        b"bind-process" => ("2.7", None),
        b"block" => (
            "2.1",
            Some("Use 'http-request deny' which uses the exact same syntax."),
        ),
        b"cliexp" | b"reqrep" => (
            "2.1",
            Some(
                "Use 'http-request replace-path', 'http-request replace-uri' or 'http-request \
                 replace-header' instead.",
            ),
        ),
        b"grace" => ("2.5", None),
        b"redisp" | b"redispatch" => ("2.1", Some("Use 'option redispatch'.")),
        b"reqipass" | b"reqpass" => ("2.1", None),
        b"reqadd" => ("2.1", Some("Use 'http-request add-header' instead.")),
        b"reqallow" | b"reqiallow" => ("2.1", Some("Use 'http-request allow' instead.")),
        b"reqdel" | b"reqidel" => ("2.1", Some("Use 'http-request del-header' instead.")),
        b"reqdeny" | b"reqideny" => ("2.1", Some("Use 'http-request deny' instead.")),
        b"reqirep" => ("2.1", Some("Use 'http-request replace-header' instead.")),
        b"reqitarpit" | b"reqtarpit" => ("2.1", Some("Use 'http-request tarpit' instead.")),
        b"rspadd" => ("2.1", Some("Use 'http-response add-header' instead.")),
        b"rspdel" | b"rspidel" => ("2.1", Some("Use 'http-response del-header' instead.")),
        b"rspdeny" | b"rspideny" => ("2.1", Some("Use 'http-response deny' instead.")),
        b"rspirep" | b"rsprep" | b"srvexp" => {
            ("2.1", Some("Use 'http-response replace-header' instead."))
        }
        b"transparent" => (
            "3.5",
            Some("The modern way to do the same is to create a server with address 0.0.0.0."),
        ),
        _ => ("2.5", None),
    };
    let mut message = format!("' keyword is not supported anymore since HAProxy {version}.");
    if let Some(hint) = hint {
        message.push(' ');
        message.push_str(hint);
    }
    Err(Failure::Alert(
        [b"the '", keyword, message.as_bytes()].concat(),
    ))
}
