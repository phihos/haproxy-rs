//! What the `option` lines of a proxy, and the keywords next to them, do to a
//! request and its response: the addresses told to the server, the header
//! names it may see, `option checkcache`, the server's name, the limits of
//! the client's connections, and the variables the process starts with.
//! C: http_ana.c, http_ext.c, session.c, proto_tcp.c, vars.c

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::Duration;

use hap_config::proxy::Proxy;
use hap_config::proxy::http_rules::VarValue;
use hap_config::proxy::options::{AddressHeader, Flags, Network, RestrictNames};
use hap_core::ip::format_ip;
use hap_http::message::{Message, NameMatch};
use hap_http::method::Method;
use hap_net::KeepAlive;
use hap_sample::logformat::LogContext;
use hap_sample::vars::{Scope, VarDesc, VarLimits, VarScopes, cond};
use hap_sample::{Context, LocalTime, Measure, Names, Sample, opt};

use super::Stream;
use crate::runtime::Shared;
use crate::session::Session;

mod forwarded;

/// Whether `except` leaves `address` alone (`ipcmp2net`).
fn excluded(except: Option<Network>, address: IpAddr) -> bool {
    match (except, address) {
        (Some(Network::V4(network, mask)), IpAddr::V4(address)) => {
            u32::from(address) & u32::from(mask) == u32::from(network)
        }
        (Some(Network::V6(network, mask)), IpAddr::V6(address)) => {
            u128::from(address) & u128::from(mask) == u128::from(network)
        }
        _ => false,
    }
}

/// The header name and the value `option forwardfor` or `originalto` of the
/// frontend and of the backend add for `address`. The backend's name wins, and
/// either `except` holds back.
fn address_value<'a>(
    frontend: Option<&'a AddressHeader>,
    backend: Option<&'a AddressHeader>,
    address: Option<SocketAddr>,
) -> Option<(&'a [u8], Vec<u8>)> {
    let name = &backend.or(frontend)?.name;
    // A UNIX socket has no address to tell.
    let address = address?.ip();
    if [frontend, backend]
        .iter()
        .flatten()
        .any(|header| excluded(header.except, address))
    {
        return None;
    }
    Some((name, format_ip(address).into_bytes()))
}

/// `option forwarded`, `forwardfor` and `originalto`, on the request as the
/// rules left it. An error if a header does not fit.
/// C: http_ext.c: http_handle_xff_header(), http_handle_xot_header()
pub(super) fn add_addresses(stream: &mut Stream<'_>) -> Result<(), ()> {
    forwarded::add(stream)?;
    let shared = stream.shared.clone();
    let frontend = &shared.proxies[stream.session.frontend].options;
    let backend = &shared.proxies[stream.backend].options;
    let (fe, be) = (frontend.forwardfor.as_ref(), backend.forwardfor.as_ref());
    if let Some((name, value)) = address_value(fe, be, stream.client.source) {
        // `if-none` of both sides, or of the only one, leaves a header the
        // client sent.
        let only_if_none = [fe, be].iter().flatten().all(|header| header.if_none);
        if !(only_if_none && stream.request.find_header(name, None, false).is_some()) {
            stream
                .request
                .add_header(name, &value, true)
                .map_err(|_| ())?;
        }
    }
    let (fe, be) = (frontend.originalto.as_ref(), backend.originalto.as_ref());
    if let Some((name, value)) = address_value(fe, be, stream.client.destination) {
        stream
            .request
            .add_header(name, &value, true)
            .map_err(|_| ())?;
    }
    Ok(())
}

/// `option http-restrict-req-hdr-names` of `proxy`: the header names outside
/// of letters, digits and `-` are removed, or an error says to refuse the
/// request.
/// C: http_ana.c: http_req_restrict_header_names()
pub(super) fn restrict_names(stream: &mut Stream<'_>, proxy: &Proxy) -> Result<(), ()> {
    let restrict = match proxy.options.restrict_names {
        Some(RestrictNames::Reject) => RestrictNames::Reject,
        Some(RestrictNames::Delete) => RestrictNames::Delete,
        Some(RestrictNames::Preserve) | None => return Ok(()),
    };
    let odd = |name: &[u8]| !name.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-');
    let mut after = None;
    while let Some(mut at) =
        stream
            .request
            .find_header_matching(NameMatch::Matching(&odd), after.as_ref(), true)
    {
        if restrict == RestrictNames::Reject {
            return Err(());
        }
        stream.request.remove_header_value(&mut at);
        after = Some(at);
    }
    Ok(())
}

/// Whether a response to `method` may be stored by a cache unless it says so.
pub(super) fn cacheable_method(method: Method) -> bool {
    matches!(
        method,
        Method::Get | Method::Head | Method::Options | Method::Trace
    )
}

/// Whether `option checkcache` blocks the response: a cookie which a shared
/// cache could store.
/// C: http_ana.c: http_check_response_for_cacheability()
fn cacheable_cookie(response: &Message, method_cacheable: bool, sent: Option<u16>) -> bool {
    let Some(status) = response.status_line().map(|line| line.status) else {
        return false;
    };
    // Interim responses are not stored, and nothing of a tunnel is.
    if status < 200 || response.find_header(b"set-cookie", None, true).is_none() {
        return false;
    }
    // C looks at the first one only.
    if response
        .find_header(b"pragma", None, true)
        .is_some_and(|at| response.header_value(&at).eq_ignore_ascii_case(b"no-cache"))
    {
        return false;
    }
    // By method and the status the server sent (`txn->flags`), until a
    // `public` says otherwise.
    let by_default = method_cacheable
        && matches!(
            sent,
            Some(200 | 203 | 204 | 206 | 300 | 301 | 404 | 405 | 410 | 414 | 501)
        );
    let (mut cacheable, mut cookie) = (by_default, by_default);
    let (mut fresh, mut null_max_age, mut shared_max_age) = (false, false, false);
    let (mut forbidden, mut cookie_forbidden) = (false, false);
    let mut after = None;
    while let Some(at) = response.find_header(b"cache-control", after.as_ref(), false) {
        let value = response.header_value(&at);
        let is = |word: &str| value.eq_ignore_ascii_case(word.as_bytes());
        let starts = |word: &str| {
            value
                .get(..word.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(word.as_bytes()))
        };
        if is("public") {
            (cacheable, cookie) = (true, true);
        } else if is("max-age=0") {
            null_max_age = true;
        } else if is("no-cache=\"set-cookie\"") {
            cookie_forbidden = true;
        } else if is("private")
            || starts("private=")
            || is("no-cache")
            || starts("no-cache=")
            || is("no-store")
            || starts("no-store=")
            || is("s-maxage=0")
        {
            forbidden = true;
        } else if starts("s-maxage") {
            (fresh, shared_max_age) = (true, true);
        } else if starts("max-age") {
            fresh = true;
        }
        after = Some(at);
    }
    if null_max_age && !shared_max_age || forbidden {
        (cacheable, cookie) = (false, false);
    }
    cookie &= !cookie_forbidden;
    let has = |name: &[u8]| response.find_header(name, None, false).is_some();
    fresh = fresh || has(b"expires");
    if !fresh && !has(b"etag") && !has(b"last-modified") {
        cacheable = false;
    }
    cacheable && cookie
}

/// `option checkcache`: whether the response has to be replaced by a `502`,
/// which is then said.
pub(super) fn blocks_response(stream: &Stream<'_>) -> bool {
    let shared = &stream.shared;
    let backend = &shared.proxies[stream.backend];
    if !backend.options.on.contains(Flags::CHECKCACHE)
        || !cacheable_cookie(
            &stream.response,
            stream.cacheable_method,
            stream.record.server_status,
        )
    {
        return false;
    }
    let server = stream
        .server
        .map_or(&b"<dispatch>"[..], |at| &backend.servers[at].name);
    let message = format!(
        "Blocking cacheable cookie in response from instance {}, server {}.",
        String::from_utf8_lossy(&backend.name),
        String::from_utf8_lossy(server),
    );
    eprintln!("[ALERT]    ({}) : {message}", std::process::id());
    crate::log::proxy_event(shared, backend, 1, &message);
    true
}

/// The header `http-send-name-header` of the backend adds for the server the
/// stream is connected to, as it goes on the wire.
/// C: mux_h1.c: h1_make_eoh()
pub(super) fn server_name_header(stream: &Stream<'_>) -> Option<Vec<u8>> {
    let backend = &stream.shared.proxies[stream.backend];
    let name = backend.connections.server_name_header.as_deref()?;
    let server = &backend.servers[stream.server?];
    let mut line = Vec::new();
    let case_map = backend
        .options
        .on
        .contains(Flags::H1_CASE_ADJUST_BOGUS_SERVER)
        .then_some(&*stream.shared.case_map);
    hap_http::h1::serialize::header(name, &server.name, case_map, &mut line);
    Some(line)
}

/// The keep-alive probes of the client connections of `frontend`
/// (`option clitcpka`).
pub(crate) fn client_keep_alive(frontend: &Proxy) -> Option<KeepAlive> {
    let set = &frontend.connections.client_keep_alive;
    frontend
        .options
        .on
        .contains(Flags::CLITCPKA)
        .then_some(KeepAlive {
            count: set.count,
            idle: set.idle,
            interval: set.interval,
        })
}

/// The same of the connections to the servers of `backend` (`option
/// srvtcpka`).
pub(super) fn server_keep_alive(backend: &Proxy) -> Option<KeepAlive> {
    let set = &backend.connections.server_keep_alive;
    backend
        .options
        .on
        .contains(Flags::SRVTCPKA)
        .then_some(KeepAlive {
            count: set.count,
            idle: set.idle,
            interval: set.interval,
        })
}

/// How long `rate-limit sessions` of the frontend `proxy` keeps connections
/// waiting, if it has its sessions of this second. Sessions count, not
/// connections: one which a `tcp-request` rule refuses uses up nothing. No
/// time at all while the last ones taken have yet to say which they are.
/// C: listener.c: listener_accept(), session.c: session_count_new()
pub(crate) fn session_rate_wait(shared: &Shared, proxy: usize) -> Option<Duration> {
    let limit = shared.proxies[proxy].connections.session_rate_limit;
    if limit == 0 {
        return None;
    }
    let now = shared.clock.now();
    let rate = shared.states[proxy].front.lock().session_rate.now;
    let arriving = shared.states[proxy].arriving.load(Ordering::Acquire);
    match rate.remain(now, limit.into()) {
        0 => Some(Duration::from_millis(u64::from(1000 / limit).max(1))),
        left if left <= arriving.into() => Some(Duration::ZERO),
        _ => None,
    }
}

/// The `name` of the `bind` line which accepted the session.
pub(crate) fn listener_name<'a>(shared: &'a Shared, session: &Session) -> &'a [u8] {
    match shared.listeners[session.socket].owner {
        crate::Owner::Frontend { proxy, bind } => shared.proxies[proxy].binds[bind]
            .name
            .as_deref()
            .unwrap_or_default(),
        crate::Owner::Cli { .. } => &[],
    }
}

/// What the expressions of `set-var` in `global` see: no connection, only the
/// process.
struct Start<'a>(&'a Shared);

impl LogContext for Start<'_> {}

impl Context for Start<'_> {
    fn bufsize(&self) -> usize {
        self.0.global.tune.bufsize as usize
    }

    /// C's stand-in proxy is called `CFG`.
    fn names(&self) -> Names<'_> {
        let cfg = Some((&b"CFG"[..], 0));
        Names {
            frontend: cfg,
            backend: cfg,
            server: None,
            listener: None,
        }
    }

    fn local_time(&self, seconds: i64) -> LocalTime {
        (self.0.local_time)(seconds)
    }

    fn random(&mut self) -> u32 {
        crate::runtime::random()
    }

    fn env_var(&self, name: &[u8]) -> Option<&[u8]> {
        self.0.env.get(name)
    }

    fn hostname(&self) -> &[u8] {
        &self.0.hostname
    }

    fn measure(&self, what: Measure) -> Option<i64> {
        (what == Measure::Connections).then_some(0)
    }

    fn with_vars(&mut self, f: &mut dyn FnMut(&mut VarScopes<'_>, &VarLimits)) {
        let mut scopes = VarScopes {
            proc: &mut self.0.proc_vars.lock(),
            sess: None,
            txn: None,
            reqres: None,
        };
        f(&mut scopes, &self.0.var_limits);
    }
}

/// The `proc` variables a process starts with: the `set-var` lines of
/// `global` run in order, a value which there is not leaving the variable
/// without one.
/// C: vars.c: parse_store(), action_store()
pub(crate) fn start_variables(shared: &Shared) {
    let create = |var: &VarDesc| {
        Start(shared).with_vars(&mut |scopes, limits| {
            scopes.set(var, None, cond::CREATEONLY | cond::PERMANENT, limits);
        });
    };
    for set in &shared.global.variables {
        debug_assert_eq!(set.var.scope, Scope::Proc);
        create(&set.var);
        let mut start = Start(shared);
        let data = match &set.value {
            VarValue::Format(format) => {
                let size = start.bufsize();
                Some(hap_sample::Data::Str(format.render(&mut start, size)))
            }
            VarValue::Expression(expr) => {
                let mut sample = Sample::new(opt::DIR_REQ | opt::FINAL);
                expr.process(&mut sample, &mut start).then_some(sample.data)
            }
        };
        if let Some(data) = data {
            start.with_vars(&mut |scopes, limits| {
                scopes.set(&set.var, Some(&data), set.conditions, limits);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use hap_http::message::{Block, LineFlags, StatusLine};

    use super::*;

    fn header(name: &[u8], except: Option<Network>) -> AddressHeader {
        AddressHeader {
            name: name.to_vec(),
            except,
            if_none: false,
        }
    }

    #[test]
    fn the_backend_names_the_header_and_either_except_holds_it_back() {
        let net = Network::V4(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(255, 0, 0, 0));
        let fe = header(b"x-fe", Some(net));
        let be = header(b"x-be", None);
        let inside = Some(SocketAddr::from(([10, 1, 2, 3], 1)));
        let outside = Some(SocketAddr::from(([11, 1, 2, 3], 1)));
        assert_eq!(address_value(Some(&fe), Some(&be), inside), None);
        assert_eq!(
            address_value(Some(&fe), Some(&be), outside),
            Some((&b"x-be"[..], b"11.1.2.3".to_vec()))
        );
        assert_eq!(address_value(Some(&fe), Some(&be), None), None);
        // Another family is never in the network, and glibc writes the old
        // IPv4-compatible form.
        let old = Some(SocketAddr::from((Ipv6Addr::from(0x0102_0304_u128), 1)));
        assert_eq!(
            address_value(Some(&fe), None, old),
            Some((&b"x-fe"[..], b"::1.2.3.4".to_vec()))
        );
    }

    fn response(headers: &[(&str, &str)]) -> Message {
        let mut message = Message::new(16384);
        let status = StatusLine {
            flags: LineFlags(LineFlags::IS_RESP),
            status: 200,
            version: b"HTTP/1.1".to_vec(),
            code: b"200".to_vec(),
            reason: b"OK".to_vec(),
        };
        message.push(Block::Response(status)).expect("room");
        for (name, value) in headers {
            message
                .add_header(name.as_bytes(), value.as_bytes(), false)
                .expect("room");
        }
        message
    }

    #[test]
    fn which_cookies_a_cache_could_store() {
        let stored = |headers: &[(&str, &str)], method: bool| {
            let mut all = vec![("set-cookie", "a=1")];
            all.extend_from_slice(headers);
            cacheable_cookie(&response(&all), method, Some(200))
        };
        let fresh = ("cache-control", "max-age=60");
        assert!(stored(&[fresh], true));
        assert!(!stored(&[], true));
        assert!(!stored(&[fresh], false));
        assert!(stored(&[fresh, ("cache-control", "public")], false));
        assert!(!stored(&[("cache-control", "public")], true));
        for forbidding in [
            "private",
            "no-store",
            "max-age=0",
            "no-cache=\"set-cookie\"",
        ] {
            let directive = ("cache-control", forbidding);
            assert!(!stored(&[directive, ("etag", "x")], true), "{forbidding}");
        }
        assert!(!stored(&[fresh, ("pragma", "no-cache")], true));
        let without = response(&[fresh]);
        assert!(!cacheable_cookie(&without, true, Some(200)));
    }
}
