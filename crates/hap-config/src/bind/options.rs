//! The options of `bind` lines that are about the socket and the listener.
//! C: listener.c, cfgparse-tcp.c, cfgparse-unix.c, cli.c: bind keywords

use hap_core::msg;
use hap_core::number::{atol, strtol};
use hap_core::units::{TimeError, TimeUnit, parse_time};
use hap_tls::store::Report;

use super::{AccessLevel, BindLine, BindShards, Error, Options, SeverityOutput, required};
use crate::global::MAX_THREADS;
use crate::proxy::server::MUXES;
use crate::sections::namespaces::opens;
use hap_core::netns::Netns;

pub(super) fn level(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    bind.level = match required(word, value, "level")? {
        b"user" => AccessLevel::User,
        b"operator" => AccessLevel::Operator,
        b"admin" => AccessLevel::Admin,
        _ => {
            return Err([
                b"'",
                word,
                b"' only supports 'user', 'operator', and 'admin' (got '",
                value,
                b"')",
            ]
            .concat()
            .into());
        }
    };
    Ok(())
}

pub(super) fn expose_fd(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    if required(word, value, "fd type")? != b"listeners" {
        return Err([
            b"'",
            word,
            b"' only supports 'listeners' (got '",
            value,
            b"')",
        ]
        .concat()
        .into());
    }
    bind.expose_listeners = true;
    Ok(())
}

pub(super) fn severity_output(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    bind.severity_output = match required(word, value, "severity format")? {
        b"none" => SeverityOutput::None,
        b"number" => SeverityOutput::Number,
        b"string" => SeverityOutput::String,
        _ => {
            return Err([
                b"'",
                word,
                b"' only supports 'none', 'number', and 'string' (got '",
                value,
                b"')",
            ]
            .concat()
            .into());
        }
    };
    Ok(())
}

/// The options without value.
pub(super) fn switch(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    _: &[u8],
) -> Result<(), Error> {
    let slot = match word.split(|&c| c == b'(').next().unwrap_or_default() {
        b"accept-proxy" => &mut bind.accept_proxy,
        b"defer-accept" => &mut bind.defer_accept,
        b"tfo" => &mut bind.tfo,
        b"transparent" => &mut bind.transparent,
        b"v4v6" => &mut bind.v4v6,
        _ => &mut bind.v6only,
    };
    *slot = true;
    Ok(())
}

/// `backlog` and `maxconn`
pub(super) fn count(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let number = atol(required(word, value, "value")?) as i32;
    let is_backlog = word.starts_with(b"backlog");
    let Ok(number) = u32::try_from(number) else {
        let bound = if is_backlog { "> 0" } else { ">= 0" };
        let tail = msg!("' : invalid value {}, must be {}", number, bound);
        return Err([b"'", word, tail.as_slice()].concat().into());
    };
    if is_backlog {
        bind.backlog = number;
    } else {
        bind.max_conn = number;
    }
    Ok(())
}

pub(super) fn netscaler_cip(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let number = atol(required(word, value, "value")?) as u32;
    if number == 0 {
        return Err([b"'", word, b"' : invalid value 0, must be >= 0"]
            .concat()
            .into());
    }
    bind.netscaler_cip = Some(number);
    Ok(())
}

pub(super) fn id(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    if bind.sockets() != 1 {
        return Err([b"'", word, b"' can only be used with a single socket"]
            .concat()
            .into());
    }
    if value.is_empty() {
        return Err([b"'", word, b"' : expects an integer argument"]
            .concat()
            .into());
    }
    let (number, used) = strtol(value, 10);
    if used != value.len() {
        return Err([
            b"'",
            word,
            b"' : expects an integer argument, found '",
            value,
            b"'",
        ]
        .concat()
        .into());
    }
    let Some(number) = u32::try_from(number as i32).ok().filter(|&n| n > 0) else {
        return Err([b"'", word, b"' : custom id has to be > 0"].concat().into());
    };
    // C changes the socket's id in place before it looks the new one up, and so
    // finds the socket itself when the line has given it an id already.
    let own = Some(&*bind).filter(|b| b.id.is_some());
    let taken = || options.others.iter().find(|b| b.id == Some(number));
    if let Some(other) = own.or_else(taken) {
        let head = msg!("' : custom id {} already used at ", number);
        let at = msg!(":{} ('bind ", other.line);
        let message = [
            b"'",
            word,
            head.as_slice(),
            &other.file,
            at.as_slice(),
            &other.argument,
            b"')",
        ]
        .concat();
        // The socket keeps the number it was changed to.
        bind.id = bind.id.map(|_| number);
        return Err(message.into());
    }
    bind.id = Some(number);
    Ok(())
}

pub(super) fn name(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    bind.name = Some(required(word, value, "name")?.to_vec());
    Ok(())
}

pub(super) fn interface(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    bind.interface = Some(required(word, value, "interface name")?.to_vec());
    Ok(())
}

pub(super) fn mss(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let mss = atol(required(word, value, "MSS value")?) as i32;
    if mss == 0 || mss.unsigned_abs() > 65535 {
        return Err([
            b"'",
            word,
            b"' : expects an MSS with and absolute value between 1 and 65535",
        ]
        .concat()
        .into());
    }
    bind.mss = mss;
    Ok(())
}

pub(super) fn tcp_ut(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let value = required(word, value, "TCP User Timeout value")?;
    let parsed = parse_time(value, TimeUnit::Millis);
    bind.tcp_user_timeout = parsed
        .value(|message| {
            options.notes.push(Report {
                alert: false,
                message,
            })
        })
        .map_err(|error| {
            let limit = match error {
                TimeError::Overflow => {
                    "' (maximum value is 2147483647 ms or ~24.8 days)".to_string()
                }
                TimeError::Underflow => "' (minimum non-null value is 1 ms)".to_string(),
                TimeError::Invalid(_) => {
                    return [b"'", word, b"' : expects a positive delay in milliseconds"].concat();
                }
            };
            let kind: &[u8] = if error == TimeError::Overflow {
                b"overflow"
            } else {
                b"underflow"
            };
            [
                b"timer ",
                kind,
                b" in argument '",
                value,
                b"' to '",
                word,
                limit.as_bytes(),
            ]
            .concat()
        })?;
    Ok(())
}

pub(super) fn mode(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let (mode, used) = strtol(value, 8);
    bind.mode = mode as u32;
    if value.is_empty() || used != value.len() {
        return Err([
            b"'",
            word,
            b"' : missing or invalid mode '",
            value,
            b"' (octal integer expected)",
        ]
        .concat()
        .into());
    }
    Ok(())
}

/// A numeric id, where -1 means none.
fn owner(value: &[u8]) -> Option<u32> {
    Some(atol(value) as u32).filter(|&v| v != u32::MAX)
}

pub(super) fn uid(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    bind.uid = owner(required(word, value, "value")?);
    Ok(())
}

pub(super) fn gid(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    bind.gid = owner(required(word, value, "value")?);
    Ok(())
}

pub(super) fn user(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let value = required(word, value, "user name")?;
    let uid = options.system.user_id(value).map_err(|_| {
        Error::Fatal([b"'", word, b"' : unknown user name '", value, b"'"].concat())
    })?;
    bind.uid = Some(uid);
    Ok(())
}

pub(super) fn group(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let value = required(word, value, "group name")?;
    let gid = options.system.group_id(value).map_err(|_| {
        Error::Fatal([b"'", word, b"' : unknown group name '", value, b"'"].concat())
    })?;
    bind.gid = Some(gid);
    Ok(())
}

pub(super) fn guid_prefix(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    if value.is_empty() {
        return Err([b"'", word, b"' : expects an argument"].concat().into());
    }
    bind.guid_prefix = Some(value.to_vec());
    Ok(())
}

pub(super) fn http_hardening(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    if value.is_empty() {
        return Err([b"'", word, b"' : expects a profile name as argument"]
            .concat()
            .into());
    }
    bind.hardening = if value == b"auto" {
        None
    } else {
        Some(options.hardening.lookup(value).ok_or_else(|| {
            Error::Fatal(
                [
                    b"'",
                    word,
                    b"' : unknown http-hardening profile '",
                    value,
                    b"' (it must be declared before)",
                ]
                .concat(),
            )
        })?)
    };
    Ok(())
}

pub(super) fn idle_ping(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    if value.is_empty() {
        return Err([b"'", word, b"' expects an argument."].concat().into());
    }
    let parsed = parse_time(value, TimeUnit::Millis);
    bind.idle_ping = parsed
        .value(|message| {
            options.notes.push(Report {
                alert: false,
                message,
            })
        })
        .map_err(|error| {
            let (kind, limit): (&[u8], &str) = match error {
                TimeError::Overflow => (b"overflow", "maximum value is 2147483647 ms (~24.8 days)"),
                TimeError::Underflow => (b"underflow", "minimum non-null value is 1 ms"),
                TimeError::Invalid(at) => {
                    let bad = value.get(at..=at).unwrap_or_default();
                    return Error::Fatal(
                        [
                            b"unexpected character '",
                            bad,
                            b"' in '",
                            word,
                            b"' argument on bind line.",
                        ]
                        .concat(),
                    );
                }
            };
            let tail = msg!("> on bind line, {}.", limit);
            Error::Fatal(
                [
                    b"timer ",
                    kind,
                    b" in argument <",
                    value,
                    b"> to <",
                    word,
                    tail.as_slice(),
                ]
                .concat(),
            )
        })?;
    Ok(())
}

pub(super) fn label(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    bind.label = Some(required(word, value, "label")?.to_vec());
    Ok(())
}

pub(super) fn nbconn(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    if !options.experimental_allowed {
        return Err([
            b"'",
            word,
            b"' is experimental, must be allowed via a global 'expose-experimental-directives'",
        ]
        .concat()
        .into());
    }
    options.experimental_used = true;
    if !bind.reverse() {
        return Err([b"'", word, b"' : only valid for reverse HTTP listeners."]
            .concat()
            .into());
    }
    if value.is_empty() {
        return Err([b"'", word, b"' : missing value."].concat().into());
    }
    let number = atol(value) as i32;
    let Some(number) = u32::try_from(number).ok().filter(|&n| n > 0) else {
        let tail = msg!("' : invalid value {}, must be > 0.", number);
        return Err([b"'", word, tail.as_slice()].concat().into());
    };
    bind.nbconn = number;
    Ok(())
}

pub(super) fn nice(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let number = atol(required(word, value, "value")?) as i32;
    if !(-1024..=1024).contains(&number) {
        let tail = msg!("' : invalid value {}, allowed range is -1024..1024", number);
        return Err([b"'", word, tail.as_slice()].concat().into());
    }
    bind.nice = number;
    Ok(())
}

pub(super) fn process(
    _: &mut Options,
    _: &mut BindLine,
    _: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    Err([
        b"'process ",
        value,
        b"' on 'bind' lines is not supported anymore, please use 'thread' instead.",
    ]
    .concat()
    .into())
}

/// `get_mux_proto()`. Whether it suits the line is checked with the proxy.
pub(super) fn proto(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    required(word, value, "value")?;
    bind.mux = MUXES.iter().find(|m| m.name.as_bytes() == value);
    let Some(mux) = bind.mux else {
        return Err([b"'", word, b"' :  unknown MUX protocol '", value, b"'"]
            .concat()
            .into());
    };
    if mux.experimental {
        if !options.experimental_allowed {
            return Err([
                b"'",
                word,
                b"' : '",
                value,
                b"' protocol is experimental, must be allowed via a global \
                  'expose-experimental-directives'.",
            ]
            .concat()
            .into());
        }
        options.experimental_used = true;
    }
    Ok(())
}

pub(super) fn shards(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    bind.shards = match required(word, value, "value")? {
        b"by-thread" => BindShards::ByThread,
        b"by-group" => BindShards::ByGroup,
        _ => {
            let number = atol(value) as i32;
            if !(1..=MAX_THREADS as i32).contains(&number) {
                let tail = msg!(
                    "' : invalid value {}, allowed range is 1..{} or 'by-thread'",
                    number,
                    MAX_THREADS
                );
                return Err([b"'", word, tail.as_slice()].concat().into());
            }
            BindShards::Count(number as u32)
        }
    };
    bind.shards_given = true;
    Ok(())
}

/// Several `thread` options add up.
pub(super) fn thread(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    bind.threads.add(value)?;
    if bind.reverse() && bind.threads.groups() >= 2 {
        return Err([
            b"'",
            word,
            b"' : reverse HTTP bind cannot span multiple thread groups.",
        ]
        .concat()
        .into());
    }
    Ok(())
}

pub(super) fn cc(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let what = "TCP congestion control algorithm";
    bind.cc = Some(required(word, value, what)?.to_vec());
    Ok(())
}

/// `TCP_MD5SIG_MAXKEYLEN`
const MD5_KEY: usize = 80;

pub(super) fn tcp_md5sig(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let value = required(word, value, "TCP MD5 signature password")?;
    bind.tcp_md5sig = None;
    if value.len() > MD5_KEY {
        let tail = msg!(
            "' : password too long (at most {} characters expected)",
            MD5_KEY
        );
        return Err(Error::Alert([b"'", word, tail.as_slice()].concat()));
    }
    bind.tcp_md5sig = Some(value.to_vec());
    Ok(())
}

pub(super) fn tcp_ss(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let number = if value.first().is_some_and(u8::is_ascii_digit) {
        atol(value) as i32
    } else {
        -1
    };
    let Some(number) = u8::try_from(number).ok().filter(|&n| n <= 2) else {
        return Err([
            b"'",
            word,
            b"' : TCP Save SYN option expects an integer argument from 0 to 2",
        ]
        .concat()
        .into());
    };
    bind.tcp_ss = number;
    Ok(())
}

/// `netns_store_insert()` opens the namespace's file.
pub(super) fn namespace(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let value = required(word, value, "namespace id")?;
    let netns = match options.netns(value) {
        Some(netns) => netns,
        None => {
            let path = [b"/var/run/netns/", value].concat();
            if !opens(crate::tls::read(options.system, &path)) {
                options.alert(&[b"Cannot open namespace '", value, b"'."]);
                return Err(Error::Unexplained);
            }
            let netns = Netns::new(value);
            options.opened.push(netns.clone());
            netns
        }
    };
    bind.namespace = Some(netns);
    Ok(())
}
