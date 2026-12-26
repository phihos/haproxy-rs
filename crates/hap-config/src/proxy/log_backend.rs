//! What is checked of a backend with `mode log` once its servers are
//! complete.
//! C: log.c: postcheck_log_backend()

use hap_core::addr::SockType;
use hap_core::msg;
use hap_sample::expr::{ArgContext, Expr};
use hap_sample::{Cast, SmpType};

use super::sample::Surroundings;
use super::{Balance, Caps, Mode, Proxy, SampleState};
use crate::certificates;
use crate::diag::{Diagnostics, ErrorCode};
use crate::global::{Global, System};
use crate::sections::ring::RING_LEAST;

/// Drops what such a backend cannot use, says so, and refuses what it cannot
/// do. A fatal result ends the start.
pub(super) fn post_check(
    proxy: &mut Proxy,
    global: &Global,
    system: &dyn System,
    state: &mut SampleState,
    diag: &mut Diagnostics,
    known: &mut certificates::Known,
) -> ErrorCode {
    if proxy.caps.contains(Caps::INT)
        || !proxy.caps.contains(Caps::BE)
        || proxy.mode != Mode::Log
        || proxy.disabled
    {
        return ErrorCode::empty();
    }
    let mut status = ignore(proxy, diag);
    let kind = proxy.type_name();
    let name = proxy.name.clone();
    let shown = &name;
    if !matches!(
        proxy.balance,
        Balance::RoundRobin | Balance::Random { .. } | Balance::Sticky | Balance::LogHash(_)
    ) {
        diag.alert(msg!(
            "in {} '{}': \"balance\" only supports 'roundrobin', 'random', 'sticky' and \
             'log-hash'.",
            kind,
            shown
        ));
        return status | ErrorCode::ALERT_FATAL;
    }
    let why = log_hash(proxy, global, system, state, diag, known)
        .or_else(|| rings(proxy, diag))
        .or_else(|| mixed(proxy));
    if let Some(why) = why {
        let head = [b"log backend '", &name[..], b"': failed to initialize: "].concat();
        diag.alert([&head[..], &why, b"."].concat());
        status |= ErrorCode::ALERT_FATAL;
    }
    status
}

fn ignore(proxy: &mut Proxy, diag: &mut Diagnostics) -> ErrorCode {
    let kind = proxy.type_name();
    let name = proxy.name.to_vec();
    let mut status = ErrorCode::empty();
    let mut say = |start: &str, pronoun: &str| {
        diag.warning(msg!(
            "Cannot {} with 'mode log' in {} '{}'. {} will be ignored.",
            start,
            kind,
            name,
            pronoun
        ));
        status = ErrorCode::WARN;
    };
    let tcp = &mut proxy.tcp;
    if !tcp.content.is_empty() || !tcp.connection.is_empty() || !tcp.session.is_empty() {
        say("use tcp-request rules", "They");
        tcp.content.clear();
        tcp.connection.clear();
        tcp.session.clear();
    }
    if !tcp.response.is_empty() {
        say("use tcp-response rules", "They");
        tcp.response.clear();
    }
    if proxy.table.take().is_some() {
        say("use stick table", "It");
    }
    if !proxy.stick_rules.is_empty() || !proxy.store_response_rules.is_empty() {
        say("use sticking rules", "They");
        proxy.stick_rules.clear();
        proxy.store_response_rules.clear();
    }
    if proxy.connections.server_name_header.take().is_some() {
        say("set \"http-send-name-header\"", "It");
    }
    if proxy.persistence.dynamic_cookie_key.take().is_some() {
        say("set \"dynamic-cookie-key\"", "It");
    }
    if !proxy.server_rules.is_empty() {
        say("use \"use-server\" rules", "They");
        proxy.server_rules.clear();
    }
    if proxy.log_steps().is_some() {
        say("use \"log-steps\"", "It");
    }
    status
}

/// `balance log-hash`: the converters must take a string and give bytes.
fn log_hash(
    proxy: &mut Proxy,
    global: &Global,
    system: &dyn System,
    state: &mut SampleState,
    diag: &mut Diagnostics,
    known: &mut certificates::Known,
) -> Option<Vec<u8>> {
    let Balance::LogHash(converters) = &proxy.balance else {
        return None;
    };
    // Only the map-based method is there.
    if proxy.hashing.kind.is_some_and(|h| h.consistent) {
        return Some(b"unsupported hash method (from \"hash-type\")".to_vec());
    }
    // The converters follow a fetch of a string, in place of the message.
    let text = [b"str(dummy),", &converters[..]].concat();
    let file = proxy.file.clone();
    let surroundings = Surroundings {
        system,
        bufsize: global.tune.bufsize as usize,
        deprecated_allowed: global.deprecated_allowed,
        file: &file,
        line: proxy.line,
    };
    let parsed = surroundings.run_loading(known, state, diag, proxy, ArgContext::Usrv, |env| {
        env.no_late_arguments = true;
        Expr::parse(&[&text], &mut 0, env)
    });
    let about = " (from converter list argument in \"balance log-hash\")";
    match parsed {
        Err(error) => Some([error.as_slice(), about.as_bytes()].concat()),
        Ok(expr) if expr.output_type().cast_to(SmpType::Bin) == Cast::No => Some(
            b"invalid output type at the end of converter list for \"balance log-hash\" \
              directive"
                .to_vec(),
        ),
        Ok(expr) => {
            proxy.balance_expr = Some(expr);
            None
        }
    }
}

/// The ring of a server reached by a stream has to hold its header and
/// something.
fn rings(proxy: &Proxy, diag: &mut Diagnostics) -> Option<Vec<u8>> {
    let server = proxy.servers.iter().find(|s| {
        s.address.transport == SockType::Stream && (1..RING_LEAST).contains(&s.settings.log_bufsize)
    })?;
    diag.alert(
        [
            b"unable to create a new sink buffer for server '",
            &proxy.name[..],
            b"/",
            &server.name[..],
            b"'.",
        ]
        .concat(),
    );
    let head = b"error when creating sink from '";
    Some([head, &server.name[..], b"' log server"].concat())
}

/// The servers of one backend are all reached by datagrams or all by streams.
fn mixed(proxy: &Proxy) -> Option<Vec<u8>> {
    let first = proxy.servers.first()?.address.transport;
    let other = proxy
        .servers
        .iter()
        .find(|s| s.address.transport != first)?;
    let tail = b"' srv's network type differs from previous server";
    Some(
        [
            b"cannot mix server types within a log backend, '",
            &other.name[..],
            tail,
        ]
        .concat(),
    )
}
