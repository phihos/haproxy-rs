//! Persistence as the analysers of a stream apply it, in C's order: the rules
//! when the backend is chosen, then `use-server`, the cookies and the RDP
//! cookie, and the cookies again for the response.
//! C: stream.c: process_switching_rules, process_server_rules; backend.c:
//! tcp_persist_rdp_cookie; http_ana.c

use std::net::IpAddr;

use hap_config::proxy::options::Flags;
use hap_config::proxy::persistence::{CookieFlags, PersistAction};
use hap_config::proxy::{Proxy, ServerTarget};
use hap_core::addr::Address;
use hap_core::number::strtol;
use hap_http::chars::is_lws;
use hap_sample::{Context, opt};

use super::request::{Found, Seen};
use super::response::{Change, Insert};
use super::{ServerCookie, request, response};
use crate::runtime::counters::epoch_seconds;
use crate::server::state::Operational;
use crate::stream::{Stream, options};

/// What replaces a response.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Spoiled {
    /// No room for a header: `500`.
    Rewrite,
    /// `option checkcache`: `502`.
    Cacheable,
}

/// The `force-persist` and `ignore-persist` rules of the backend: the first
/// which holds decides.
pub(crate) fn rules(stream: &mut Stream<'_>) {
    let shared = stream.shared.clone();
    for rule in &shared.proxies[stream.backend].persistence.rules {
        let action = rule.action;
        if action == PersistAction::BackendSwitch {
            continue;
        }
        if rule
            .condition
            .holds(opt::DIR_REQ | opt::FINAL, stream as &mut dyn Context)
            != Some(true)
        {
            continue;
        }
        match action {
            PersistAction::Force => stream.persist.force = true,
            _ => stream.persist.ignore = true,
        }
        break;
    }
}

/// Whether a `force-be-switch` rule of `frontend` holds, which lets it use a
/// backend which is disabled or not published.
pub(crate) fn forces_backend(stream: &mut Stream<'_>, frontend: &Proxy) -> bool {
    frontend
        .persistence
        .rules
        .iter()
        .filter(|rule| rule.action == PersistAction::BackendSwitch)
        .any(|rule| {
            rule.condition
                .holds(opt::DIR_REQ | opt::FINAL, stream as &mut dyn Context)
                == Some(true)
        })
}

/// Sends the stream to `server`, which the request names.
pub(crate) fn assign(stream: &mut Stream<'_>, server: usize) {
    stream.server = Some(server);
    stream.persist.direct = true;
    stream.persist.assigned = true;
}

/// Whether a request may go to `server` because it names it.
pub(crate) fn reachable(stream: &Stream<'_>, server: usize) -> bool {
    let backend = &stream.shared.proxies[stream.backend];
    let state = &stream.shared.states[stream.backend];
    state.servers[server].settings().operational != Operational::Stopped
        || backend.options.on.contains(Flags::PERSIST)
        || stream.persist.force
}

/// `use-server`
pub(crate) fn use_server(stream: &mut Stream<'_>) {
    if stream.persist.assigned {
        return;
    }
    let shared = stream.shared.clone();
    let backend = &shared.proxies[stream.backend];
    for rule in &backend.server_rules {
        if rule
            .condition
            .holds(opt::DIR_REQ | opt::FINAL, stream as &mut dyn Context)
            != Some(true)
        {
            continue;
        }
        let server = match &rule.target {
            ServerTarget::Server(server) => *server,
            ServerTarget::Dynamic(format) => {
                let name = format.render(stream, shared.global.tune.bufsize as usize);
                // A name of no server ends the rules.
                match backend.servers.live().find(|(_, s)| s.name == name) {
                    Some((server, _)) => server,
                    None => break,
                }
            }
            ServerTarget::Name(_) => continue,
        };
        // Of a server which is down the next rule is looked at.
        if reachable(stream, server) {
            assign(stream, server);
            break;
        }
    }
}

/// `strtoul()` with base 10.
fn number(text: &[u8]) -> (u64, &[u8]) {
    // Ports and addresses are cut to their width, so what overflows does not
    // matter beyond not matching.
    let (value, used) = strtol(text, 10);
    (value as u64, &text[used..])
}

/// The address and port of an RDP cookie, `<ip>.<port>.`, both numbers in
/// network byte order.
fn rdp_destination(value: &[u8]) -> Option<(IpAddr, u16)> {
    let (address, rest) = number(value);
    let (port, rest) = number(rest.strip_prefix(b".")?);
    rest.strip_prefix(b".")?;
    let address = IpAddr::from((address as u32).to_ne_bytes());
    Some((address, u16::from_be(port as u16)))
}

/// `persist rdp-cookie`: the server whose address the client's cookie gives.
pub(crate) fn rdp_cookie(stream: &mut Stream<'_>) {
    let shared = stream.shared.clone();
    let backend = &shared.proxies[stream.backend];
    if !backend.persistence.rdp || stream.persist.assigned {
        return;
    }
    let value = balance_request(stream, &backend.persistence.rdp_cookie);
    let Some((address, port)) = value
        .filter(|value| !value.is_empty())
        .and_then(|value| rdp_destination(&value))
    else {
        return;
    };
    let state = &shared.states[stream.backend];
    let found = state.servers.live().find(|(_, server)| {
        let settings = server.settings();
        matches!(settings.address, Address::V4(ip) if IpAddr::V4(ip) == address)
            && settings.port == port
            && (settings.operational != Operational::Stopped
                || backend.options.on.contains(Flags::PERSIST))
    });
    if let Some((server, _)) = found {
        assign(stream, server);
    }
}

fn balance_request(stream: &mut Stream<'_>, name: &[u8]) -> Option<Vec<u8>> {
    crate::balance::Request::rdp_cookie(stream, name)
}

/// Where the value without the blanks around it starts, and its length.
fn trimmed(value: &[u8]) -> (usize, usize) {
    let start = value.iter().take_while(|&&c| is_lws(c)).count();
    let length = value[start..]
        .iter()
        .rposition(|&c| !is_lws(c))
        .map_or(0, |last| last + 1);
    (start, length)
}

/// Reads the `Cookie` headers of the request, which may name the server, and
/// takes out of them what the server is not to see.
pub(crate) fn request_cookies(stream: &mut Stream<'_>) {
    let shared = stream.shared.clone();
    let backend = &shared.proxies[stream.backend];
    let frontend = &shared.proxies[stream.session.frontend];
    let cookie = &backend.persistence.cookie;
    let capture = frontend.captures.cookie.as_ref();
    if cookie.name.is_empty() && capture.is_none() {
        return;
    }
    let state = &shared.states[stream.backend];
    let force = stream.persist.force;
    let insists = backend.options.on.contains(Flags::PERSIST) || force;
    let lookup = |value: &[u8]| {
        let mut found = Found::None;
        for (at, server) in state.servers.live() {
            if state.cookies.of(at).as_deref() != Some(value) {
                continue;
            }
            let up = server.settings().operational != Operational::Stopped;
            if up || insists {
                return Found::Use { server: at, up };
            }
            found = Found::Down;
        }
        found
    };
    let rules = request::Rules {
        name: &cookie.name,
        flags: cookie.flags,
        max_idle: cookie.max_idle,
        max_life: cookie.max_life,
        capture: capture.map(|(name, length)| (name.as_slice(), *length)),
        ignore: stream.persist.ignore,
        lookup: &lookup,
        now: epoch_seconds() as i64,
    };
    let mut seen = Seen {
        state: stream.persist.client,
        assigned: stream.persist.assigned,
        server: None,
        last_date: stream.persist.last_date,
        first_date: stream.persist.first_date,
        captured: stream.captured.take_client_cookie(),
    };
    let mut after = None;
    while let Some(mut at) = stream.request.find_header(b"cookie", after.as_ref(), true) {
        let Some(field) = stream.request.header(&at) else {
            break;
        };
        let mut text = field.value.to_vec();
        let (start, length) = trimmed(&text);
        match rules.header(&mut seen, &mut text, start, length) {
            Some(0) => {
                stream.request.remove_header_value(&mut at);
            }
            Some(left) => {
                text.truncate(left);
                // It only gets shorter, for which there is room.
                let _ = stream.request.replace_header_value(&mut at, &text, false);
            }
            None => {}
        }
        after = Some(at);
    }
    stream.persist.client = seen.state;
    stream.persist.last_date = seen.last_date;
    stream.persist.first_date = seen.first_date;
    stream.captured.set_client_cookie(seen.captured);
    if let Some(server) = seen.server {
        assign(stream, server);
    }
}

/// Goes through the `Set-Cookie` headers. True if there is one.
fn set_cookies(stream: &mut Stream<'_>) -> bool {
    let shared = stream.shared.clone();
    let backend = &shared.proxies[stream.backend];
    let frontend = &shared.proxies[stream.session.frontend];
    let name = &backend.persistence.cookie.name[..];
    let capture = frontend
        .captures
        .cookie
        .as_ref()
        .map(|(name, length)| (name.as_slice(), *length));
    let server = stream.server.filter(|_| stream.service_name.is_none());
    let cookie = server.and_then(|server| shared.states[stream.backend].cookies.of(server));
    let rules = response::Rules {
        name,
        flags: backend.persistence.cookie.flags,
        capture,
        ignore: stream.persist.ignore,
        direct: stream.persist.direct,
        server: server.map(|_| cookie.as_deref()),
    };
    let mut present = false;
    let mut after = None;
    let mut captured = stream.captured.take_server_cookie();
    while let Some(mut at) = stream
        .response
        .find_header(b"set-cookie", after.as_ref(), true)
    {
        present = true;
        if name.is_empty() && capture.is_none() {
            break;
        }
        let Some(field) = stream.response.header(&at) else {
            break;
        };
        let mut text = field.value.to_vec();
        let (start, length) = trimmed(&text);
        let scanned = rules.header(&mut captured, &mut text, start, length);
        if let Some(left) = scanned.shortened {
            text.truncate(left);
            let _ = stream.response.replace_header_value(&mut at, &text, false);
        }
        match scanned.change {
            Change::None => {}
            Change::Found => stream.persist.server = ServerCookie::Found,
            Change::Delete => {
                stream.response.remove_header_value(&mut at);
                stream.persist.server = ServerCookie::Deleted;
            }
            Change::Replace(new) => {
                stream.persist.server = ServerCookie::Found;
                if stream
                    .response
                    .replace_header_value(&mut at, &new, false)
                    .is_err()
                {
                    stream.front(|c| c.failed_rewrites += 1);
                    stream.back(|c| c.failed_rewrites += 1);
                    break;
                }
                stream.persist.server = ServerCookie::Replaced;
            }
        }
        after = Some(at);
    }
    stream.captured.set_server_cookie(captured);
    present
}

/// Whether the response needs the server's cookie inserted.
fn wants_cookie(stream: &Stream<'_>) -> bool {
    let cookie = &stream.shared.proxies[stream.backend].persistence.cookie;
    let persist = &stream.persist;
    let now = epoch_seconds() as i64;
    let flags = cookie.flags;
    flags.contains(CookieFlags::INSERT)
        && !(flags.contains(CookieFlags::PRESERVE) && matches!(persist.server, ServerCookie::Found))
        && (!persist.direct
            // Its date of last use is to be renewed, or removed.
            || (cookie.max_idle != 0 || persist.last_date != 0)
                && (persist.last_date == 0 || i64::from(persist.last_date) < now)
            || cookie.max_life != 0 && persist.first_date == 0
            || cookie.max_life == 0 && persist.first_date != 0)
        && (!flags.contains(CookieFlags::POSTONLY) || persist.post)
        && !persist.ignore
}

/// What the backend does to the cookies of a response, after its rules: the
/// server's, the one it inserts, and `option checkcache`.
/// C: http_ana.c: http_process_res_common
pub(crate) fn response_cookies(stream: &mut Stream<'_>) -> Result<(), Spoiled> {
    let shared = stream.shared.clone();
    let backend = &shared.proxies[stream.backend];
    let status = stream.response.status_line().map(|line| line.status);
    if status.is_some_and(|status| status < 200 && status != 101) {
        return Ok(());
    }
    let cookie = &backend.persistence.cookie;
    let check = backend.options.on.contains(Flags::CHECKCACHE);
    let frontend = &shared.proxies[stream.session.frontend];
    let present = (!cookie.name.is_empty() || frontend.captures.cookie.is_some() || check)
        && set_cookies(stream);
    // What the response's headers allow is noted in the transaction, which
    // the cache looks at after this.
    let no_cache = cookie.flags.contains(CookieFlags::NOCACHE);
    if (check || no_cache)
        && let Some(status) = status
    {
        stream.cache.check_response(&stream.response, status);
    }
    let server = stream.server.filter(|_| stream.service_name.is_none());
    if let Some(server) = server
        && !cookie.name.is_empty()
        && wants_cookie(stream)
    {
        let value = shared.states[stream.backend].cookies.of(server);
        let insert = Insert {
            name: &cookie.name,
            cookie: value.as_deref(),
            flags: cookie.flags,
            domain: cookie.domain.as_deref(),
            attributes: cookie.attributes.as_deref(),
            max_idle: cookie.max_idle,
            max_life: cookie.max_life,
            first_date: stream.persist.first_date,
            now: epoch_seconds() as i64,
        }
        .value();
        stream
            .response
            .add_header(b"set-cookie", &insert, false)
            .map_err(|_| Spoiled::Rewrite)?;
        stream.persist.server = if value.is_some() && stream.persist.direct {
            ServerCookie::Updated
        } else {
            ServerCookie::Inserted
        };
        // HTTP/1.0 caches store cookies with what they are on.
        if no_cache && stream.cache.keep_private() {
            stream
                .response
                .add_header(b"cache-control", b"private", false)
                .map_err(|_| Spoiled::Rewrite)?;
        }
    }
    if check && present && stream.cache.storable() {
        options::report_blocked(stream);
        return Err(Spoiled::Cacheable);
    }
    Ok(())
}
