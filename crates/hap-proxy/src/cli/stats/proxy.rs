//! `show stat`: one line for each frontend, listener, server and backend.
//! C: stats-proxy.c

use std::sync::atomic::Ordering;

use hap_config::proxy::options::Flags;
use hap_config::proxy::server::Observe;
use hap_config::proxy::{Balance, Caps, Mode, Proxy};
use hap_core::addr::Address;
use hap_core::ip::format_ip;

use super::columns::{self, BE, FE, LI, PROXY, SV, px};
use super::{
    AVERAGE, COUNTER, DURATION, Field, Form, Format, GAUGE, MAXIMUM, OUTPUT, RATE, Row, Selection,
    Tags, Value,
};
use crate::Owner;
use crate::checks::health::CheckState;
use crate::runtime::counters::{Backend, Frontend, epoch_seconds};
use crate::runtime::{ProxyState, Shared, Status};
use crate::server::state::{self, Operational, Settings, warming_weight};

const KEY: Tags = *b"KGP";
const KEY_OF_SERVICE: Tags = *b"KGS";
const NAME: Tags = *b"KNS";
const SETTING: Tags = *b"CGS";
const LIMIT: Tags = *b"CLP";
const STATUS: Tags = *b"SGP";

/// `STATS_TYPE_*`
const TYPE_FE: i32 = 0;
const TYPE_BE: i32 = 1;
const TYPE_SV: i32 = 2;
const TYPE_SO: i32 = 3;

/// The groups of columns which protocols register, in that order: who has
/// values in them.
const EXTRA: [(&[columns::Extra], u8); 5] = [
    (columns::H2, FE | BE),
    (columns::SSL, FE | LI | BE | SV),
    (columns::H3, FE | BE),
    (columns::QUIC, FE | BE),
    (columns::H1, FE | BE),
];

fn extra_columns() -> impl Iterator<Item = &'static columns::Extra> {
    EXTRA.iter().flat_map(|(group, _)| group.iter())
}

fn name_and_description(at: usize) -> (&'static str, &'static str) {
    match PROXY.get(at) {
        Some(column) => (column.name, column.description),
        None => extra_columns()
            .nth(at - PROXY.len())
            .map_or(("", ""), |c| (c.0, c.1)),
    }
}

/// One line: a value or nothing for each column.
struct Line {
    fields: Vec<Option<Field>>,
    /// `STATS_TYPE_*`, the proxy's number and the object's.
    kind: i32,
    proxy: u32,
    id: u32,
}

impl Line {
    fn new(proxy: &Proxy, kind: i32, id: u32) -> Line {
        let extra: usize = EXTRA.iter().map(|(group, _)| group.len()).sum();
        let mut line = Line {
            fields: vec![None; PROXY.len() + extra],
            kind,
            proxy: proxy.uuid,
            id,
        };
        line.set(px::PXNAME, Field::str(NAME, proxy.name.clone()));
        line.set(px::MODE, Field::str(SETTING, proxy.mode.name()));
        line.set(px::PID, Field::u32(KEY, 1));
        line.set(px::IID, Field::u32(KEY_OF_SERVICE, proxy.uuid.into()));
        line.set(px::SID, Field::u32(KEY_OF_SERVICE, id.into()));
        line.set(px::TYPE, Field::u32(SETTING, kind as u64));
        line
    }

    fn set(&mut self, at: usize, field: Field) {
        self.fields[at] = Some(field);
    }

    /// The columns which are counters, where `object` has them and `value`
    /// knows them.
    fn counters(&mut self, object: u8, value: impl Fn(usize) -> Option<Field>) {
        for (at, column) in PROXY.iter().enumerate() {
            if column.counted & object != 0 {
                self.fields[at] = value(at);
            }
        }
    }

    /// The handshakes made and failed among the columns of TLS.
    fn handshakes(&mut self, sessions: u64, reused: u64, failed: u64) {
        let mut at = PROXY.len();
        for (group, _) in EXTRA {
            for &(name, _, _) in group {
                let value = match name {
                    "ssl_sess" => Some(sessions),
                    "ssl_reused_sess" => Some(reused),
                    "ssl_failed_handshake" => Some(failed),
                    _ => None,
                };
                if let Some(value) = value {
                    self.fields[at] = count(value);
                }
                at += 1;
            }
        }
    }

    /// What HTTP/2 has counted for a frontend.
    fn http2(&mut self, c: &Frontend) {
        // They are the first group.
        for (at, (value, &(_, _, gauge))) in c.h2.iter().zip(columns::H2).enumerate() {
            let tags = if gauge { GAUGE } else { COUNTER };
            self.fields[PROXY.len() + at] = Some(Field::u64(tags, *value));
        }
    }

    /// The protocols' columns, which count nothing but the handshakes.
    fn protocols(&mut self, object: u8) {
        let mut at = PROXY.len();
        for (group, objects) in EXTRA {
            for &(_, _, gauge) in group {
                if objects & object != 0 {
                    let tags = if gauge { GAUGE } else { COUNTER };
                    self.fields[at] = Some(Field::u64(tags, 0));
                }
                at += 1;
            }
        }
    }
}

fn count(value: u64) -> Option<Field> {
    Some(Field::u64(COUNTER, value))
}

fn current_rate(value: u64) -> Option<Field> {
    Some(Field::u32(RATE, value))
}

/// The columns about HTTP are empty elsewhere (`stcol_hide`).
fn about_http(at: usize) -> bool {
    matches!(
        at,
        px::HRSP_1XX
            | px::HRSP_2XX
            | px::HRSP_3XX
            | px::HRSP_4XX
            | px::HRSP_5XX
            | px::HRSP_OTHER
            | px::REQ_TOT
            | px::INTERCEPTED
            | px::CACHE_LOOKUPS
            | px::CACHE_HITS
            | px::CACHE_HINT_HITS
    )
}

/// The counter columns of a frontend or a listener.
fn front_counter(at: usize, c: &Frontend, now: u64, http: bool) -> Option<Field> {
    if !http && about_http(at) {
        return None;
    }
    match at {
        px::STOT => count(c.sessions),
        px::BIN | px::REQ_IN => count(c.bytes.req_in),
        px::BOUT | px::RES_IN => count(c.bytes.res_in),
        px::REQ_OUT => count(c.bytes.req_out),
        px::RES_OUT => count(c.bytes.res_out),
        px::DREQ => count(c.denied_requests),
        px::DRESP => count(c.denied_responses),
        px::DCON => count(c.denied_connections),
        px::DSES => count(c.denied_sessions),
        px::EREQ => count(c.failed_requests),
        px::RATE => current_rate(c.session_rate.now.read(now)),
        px::REQ_RATE => current_rate(c.request_rate.now.read(now)),
        px::CONN_RATE => current_rate(c.conn_rate.now.read(now)),
        px::CONN_TOT => count(c.connections),
        px::INTERCEPTED => count(c.intercepted),
        px::CACHE_LOOKUPS => count(c.cache_lookups),
        px::CACHE_HITS => count(c.cache_hits),
        px::CACHE_HINT_HITS => count(c.cache_hint_hits),
        px::HRSP_1XX..=px::HRSP_5XX => count(c.responses[at - px::HRSP_1XX + 1]),
        px::HRSP_OTHER => count(c.responses[0]),
        px::REQ_TOT => count(c.requests.iter().sum()),
        px::WREW => count(c.failed_rewrites),
        px::EINT => count(c.internal_errors),
        px::H1SESS => count(c.h1_sessions),
        px::H2SESS => count(c.h2_sessions),
        px::COMP_IN => count(c.compressed_in),
        px::COMP_OUT => count(c.compressed_out),
        px::COMP_BYP => count(c.bypassed),
        px::COMP_RSP => count(c.compressed_responses),
        px::REQ_OTHER => count(c.requests[0]),
        px::H1REQ => count(c.requests[1]),
        px::H2REQ => count(c.requests[2]),
        px::H3REQ => count(c.requests[3]),
        // Nothing does the rest yet.
        _ => count(0),
    }
}

/// The counter columns of a backend or a server.
fn back_counter(at: usize, c: &Backend, now: u64, http: bool) -> Option<Field> {
    if !http && about_http(at) {
        return None;
    }
    let age = |since: u64| {
        if since == 0 {
            0
        } else {
            epoch_seconds().saturating_sub(since)
        }
    };
    match at {
        px::STOT => count(c.sessions),
        px::BIN | px::REQ_IN => count(c.bytes.req_in),
        px::BOUT | px::RES_IN => count(c.bytes.res_in),
        px::REQ_OUT => count(c.bytes.req_out),
        px::RES_OUT => count(c.bytes.res_out),
        px::DREQ => count(c.denied_requests),
        px::DRESP => count(c.denied_responses),
        px::ECON => count(c.failed_connections),
        px::ERESP => count(c.failed_responses),
        px::WRETR => count(c.retries),
        px::WREDIS => count(c.redispatches),
        px::CHKDOWN => count(c.down_transitions),
        px::LASTCHG => Some(Field::u32(*b"MAP", age(c.last_change))),
        px::LBTOT => count(c.balanced),
        px::RATE => current_rate(c.session_rate.now.read(now)),
        px::HRSP_1XX..=px::HRSP_5XX => count(c.responses[at - px::HRSP_1XX + 1]),
        px::HRSP_OTHER => count(c.responses[0]),
        px::REQ_TOT => count(c.requests),
        px::CACHE_LOOKUPS => count(c.cache_lookups),
        px::CACHE_HITS => count(c.cache_hits),
        px::CACHE_HINT_HITS => count(c.cache_hint_hits),
        px::CLI_ABRT => count(c.client_aborts),
        px::SRV_ABRT => count(c.server_aborts),
        px::LASTSESS => Some(Field {
            tags: *b"MAP",
            value: Value::S32(match c.last_session {
                0 => -1,
                since => age(since) as i32,
            }),
        }),
        px::WREW => count(c.failed_rewrites),
        px::CONNECT => count(c.connects),
        px::REUSE => count(c.reuses),
        px::EINT => count(c.internal_errors),
        px::COMP_IN => count(c.compressed_in),
        px::COMP_OUT => count(c.compressed_out),
        px::COMP_BYP => count(c.bypassed),
        px::COMP_RSP => count(c.compressed_responses),
        px::CHKFAIL => count(c.failed_checks),
        px::HANAFAIL => count(c.failed_hana),
        _ => count(0),
    }
}

/// `backend_lb_algo_str`
fn algorithm(balance: &Balance) -> &'static str {
    match balance {
        Balance::RoundRobin => "roundrobin",
        Balance::StaticRr => "static-rr",
        Balance::First => "first",
        Balance::LeastConn => "leastconn",
        Balance::Source => "source",
        Balance::Uri { .. } => "uri",
        Balance::UrlParam(_) => "url_param",
        Balance::Header { .. } => "hdr",
        Balance::RdpCookie(_) => "rdp-cookie",
        Balance::Hash(_) => "hash",
        _ => "unknown",
    }
}

fn frontend_status(state: &ProxyState) -> &'static str {
    match state.status() {
        Status::Open => "OPEN",
        Status::Paused => "PAUSED",
        Status::Stopped => "STOP",
    }
}

fn frontend_line(shared: &Shared, at: usize, now: u64) -> Line {
    let proxy = &shared.proxies[at];
    let state = &shared.states[at];
    let c = *state.front.lock();
    let mut line = Line::new(proxy, TYPE_FE, 0);
    let http = proxy.mode == Mode::Http;
    line.counters(FE, |column| front_counter(column, &c, now, http));
    // The total of requests is shown for a `mode tcp` frontend too, unlike for
    // its listeners (`me_generate_field`).
    if !http && let Some(total) = count(c.requests.iter().sum()) {
        line.set(px::REQ_TOT, total);
    }
    let current = state.connections.load(Ordering::Relaxed);
    line.set(px::SVNAME, Field::str(NAME, "FRONTEND"));
    line.set(px::SCUR, Field::u32(GAUGE, current.into()));
    line.set(px::SMAX, Field::u32(MAXIMUM, c.max_connections));
    line.set(
        px::SLIM,
        Field::u32(LIMIT, shared.frontend_limit(at).into()),
    );
    line.set(px::STATUS, Field::str(STATUS, frontend_status(state)));
    let limit = proxy.connections.session_rate_limit;
    line.set(px::RATE_LIM, Field::u32(LIMIT, limit.into()));
    line.set(px::RATE_MAX, Field::u32(MAXIMUM, c.session_rate.max));
    line.set(px::REQ_RATE_MAX, Field::u32(MAXIMUM, c.request_rate.max));
    line.set(px::CONN_RATE_MAX, Field::u32(MAXIMUM, c.conn_rate.max));
    let other = c.sessions.saturating_sub(c.h1_sessions + c.h2_sessions);
    line.set(px::SESS_OTHER, Field::u64(COUNTER, other));
    line.protocols(FE);
    line.handshakes(
        c.ssl_sessions,
        c.ssl_reused_sessions,
        c.ssl_failed_handshakes,
    );
    line.http2(&c);
    line
}

/// `get_host_port` and `addr_to_str`
fn address_text(address: &Address, port: u16) -> Option<String> {
    match address {
        Address::V4(ip) => Some(format!("{}:{port}", format_ip((*ip).into()))),
        Address::V6(ip) => Some(format!("[{}]:{port}", format_ip((*ip).into()))),
        Address::Unix(_) | Address::Abns(_) | Address::Abnsz(_) => Some("unix".to_string()),
        _ => None,
    }
}

fn listener_line(shared: &Shared, at: usize, listener: usize, now: u64, legends: bool) -> Line {
    let proxy = &shared.proxies[at];
    let state = &shared.listeners[listener];
    let c = *state.counters.lock();
    let mut line = Line::new(proxy, TYPE_SO, state.number);
    let http = proxy.mode == Mode::Http;
    line.counters(LI, |column| front_counter(column, &c, now, http));
    let bind = match state.owner {
        Owner::Frontend { bind, .. } => Some(&proxy.binds[bind]),
        Owner::Cli { .. } => None,
    };
    let name = bind.and_then(|b| b.name.clone());
    let name = name.unwrap_or_else(|| format!("sock-{}", state.number).into_bytes());
    line.set(px::SVNAME, Field::str(NAME, name));
    let current = state.connections.load(Ordering::Relaxed);
    line.set(px::SCUR, Field::u32(GAUGE, current.into()));
    line.set(px::SMAX, Field::u32(MAXIMUM, c.max_connections));
    line.set(px::SLIM, Field::u32(LIMIT, state.max_connections.into()));
    let limit = state.max_connections;
    // A listener which is paused or stopped still says it is open.
    let status = if limit != 0 && current >= limit {
        "FULL"
    } else {
        "OPEN"
    };
    line.set(px::STATUS, Field::str(STATUS, status));
    let address = &state.endpoint.address;
    if legends && let Some(text) = address_text(address, state.endpoint.port) {
        line.set(px::ADDR, Field::str(SETTING, text));
    }
    let protocol = match address {
        Address::V4(_) => "tcpv4",
        Address::V6(_) => "tcpv6",
        Address::Sockpair(_) => "sockpair",
        Address::Abns(_) => "abns_stream",
        Address::Abnsz(_) => "abnsz_stream",
        _ => "unix_stream",
    };
    line.set(px::PROTO, Field::str(STATUS, protocol));
    line.protocols(LI);
    line.handshakes(
        c.ssl_sessions,
        c.ssl_reused_sessions,
        c.ssl_failed_handshakes,
    );
    line
}

/// The status of a server (`srv_hlt_st`). `check` is that of the server at
/// the end of its tracking chain, `via` names the one it tracks.
fn server_status(settings: &Settings, check: &CheckState, via: Option<&str>) -> String {
    if settings.inherited_maint {
        return format!("MAINT (via {})", via.unwrap_or_default());
    }
    if settings.maint {
        return "MAINT".to_string();
    }
    let full = check.health == check.rise + check.fall - 1;
    let going = |what: &str, now: i32, of: i32| format!("{what} {now}/{of}");
    let up = check.health - check.rise + 1;
    match settings.operational {
        Operational::Running => {
            let falling = check.enabled && check.health < check.rise + check.fall - 1;
            match (settings.drain, falling) {
                (true, true) => going("DRAIN", up, check.fall),
                (true, false) => "DRAIN".to_string(),
                (false, true) => going("UP", up, check.fall),
                (false, false) if check.enabled => "UP".to_string(),
                (false, false) => "no check".to_string(),
            }
        }
        Operational::Stopping if !check.enabled && via.is_none() || full => "NOLB".to_string(),
        Operational::Stopping => going("NOLB", up, check.fall),
        Operational::Stopped if check.enabled && check.health != 0 => {
            going("DOWN", check.health, check.rise)
        }
        Operational::Stopped => "DOWN".to_string(),
    }
}

/// The server at the end of the tracking chain of the one at `server`.
fn followed_to_the_end(shared: &Shared, mut at: (usize, usize)) -> (usize, usize) {
    while let Some(next) = shared.proxies[at.0].servers[at.1].tracked {
        at = next;
    }
    at
}

/// The columns about the health check of a server.
fn check_columns(shared: &Shared, at: usize, server: usize, line: &mut Line) {
    let own = shared.states[at].servers[server].health.snapshot();
    let end = followed_to_the_end(shared, (at, server));
    let reference = shared.states[end.0].servers[end.1].health.snapshot();
    if shared.proxies[end.0].servers[end.1].settings.observe == Observe::None {
        line.fields[px::HANAFAIL] = None;
    }
    if !own.enabled {
        line.fields[px::CHKFAIL] = None;
        line.fields[px::CHKDOWN] = None;
        return;
    }
    let run = &shared.states[at].servers[server];
    let settings = run.settings();
    let mut down = settings.down_time;
    let since = run.counters.lock().last_change;
    if settings.operational == Operational::Stopped {
        down += epoch_seconds().saturating_sub(since);
    }
    line.set(px::DOWNTIME, Field::u32(COUNTER, down));
    if own.paused {
        return;
    }
    let output = |text: &[u8]| Field::str(OUTPUT, text.to_vec());
    let info = own.status.info();
    let status = if own.in_progress {
        format!("* {info}")
    } else {
        info.to_string()
    };
    line.set(px::CHECK_STATUS, output(status.as_bytes()));
    if own.status.has_code() {
        line.set(px::CHECK_CODE, Field::u32(OUTPUT, own.code.max(0) as u64));
    }
    if !matches!(own.status, crate::checks::status::Status::Initializing) {
        let duration = own.duration.max(0) as u64;
        line.set(px::CHECK_DURATION, Field::u64(DURATION, duration));
    }
    line.set(px::CHECK_DESC, output(own.status.description().as_bytes()));
    line.set(px::LAST_CHK, output(&own.description));
    let limit = |value: i32| Field::u32(SETTING, value.max(0) as u64);
    line.set(px::CHECK_RISE, limit(reference.rise));
    line.set(px::CHECK_FALL, limit(reference.fall));
    line.set(px::CHECK_HEALTH, limit(reference.health));
}

/// The times of requests and their highest, after `samples` of them.
fn times(line: &mut Line, c: &Backend, samples: u64) {
    let averages = c.times.average(samples);
    for (column, value) in [px::QTIME, px::CTIME, px::RTIME, px::TTIME]
        .into_iter()
        .zip(averages)
    {
        line.set(column, Field::u32(AVERAGE, value));
    }
    for (column, value) in [px::QT_MAX, px::CT_MAX, px::RT_MAX, px::TT_MAX]
        .into_iter()
        .zip(c.times.max)
    {
        line.set(column, Field::u32(MAXIMUM, value));
    }
}

fn server_line(shared: &Shared, at: usize, server: usize, now: u64, legends: bool) -> Line {
    let proxy = &shared.proxies[at];
    let config = &proxy.servers[server];
    let run = &shared.states[at].servers[server];
    let c = *run.counters.lock();
    let settings = run.settings();
    let mut line = Line::new(proxy, TYPE_SV, config.id);
    let http = proxy.mode == Mode::Http;
    line.counters(SV, |column| back_counter(column, &c, now, http));
    check_columns(shared, at, server, &mut line);
    if let Some((p, s)) = config.tracked {
        let followed = &shared.proxies[p];
        let name = [&followed.name[..], b"/", &followed.servers[s].name].concat();
        line.set(px::TRACKED, Field::str(NAME, name));
    }
    if let Some(warming) = settings.warming.filter(|_| !settings.drain) {
        let balancer = &shared.states[at].balancer;
        let dynamic = balancer.takes_any_weight();
        let part = warming_weight(settings.weight, warming, false).filter(|_| dynamic);
        let percent = match (part, settings.weight) {
            (Some(part), weight @ 1..) => (100 * u64::from(part)).div_ceil(16 * u64::from(weight)),
            _ => 100,
        };
        line.set(px::THROTTLE, Field::u32(AVERAGE, percent));
    }
    line.set(px::SVNAME, Field::str(NAME, config.name.clone()));
    let gauge = |value: u32| Field::u32(GAUGE, value.into());
    line.set(
        px::QCUR,
        gauge(shared.states[at].balancer.load().queued(server)),
    );
    line.set(px::QMAX, Field::u32(MAXIMUM, c.max_queued.into()));
    line.set(px::SCUR, gauge(run.current.load(Ordering::Relaxed)));
    line.set(px::SMAX, Field::u32(MAXIMUM, c.max_sessions));
    if settings.max_conn != 0 {
        line.set(px::SLIM, Field::u32(LIMIT, settings.max_conn.into()));
    }
    let via = config.tracked.map(|(p, s)| {
        let followed = &shared.proxies[p];
        format!(
            "{}/{}",
            String::from_utf8_lossy(&followed.name),
            String::from_utf8_lossy(&followed.servers[s].name)
        )
    });
    let end = followed_to_the_end(shared, (at, server));
    let reference = shared.states[end.0].servers[end.1].health.snapshot();
    let status = server_status(&settings, &reference, via.as_deref());
    line.set(px::STATUS, Field::str(STATUS, status));
    let balancer = &shared.states[at].balancer;
    let weight = balancer.weight(server, settings.weight);
    line.set(px::WEIGHT, Field::u32(AVERAGE, weight.into()));
    line.set(px::UWEIGHT, Field::u32(AVERAGE, settings.weight.into()));
    let backup = config.settings.backup;
    line.set(px::ACT, Field::u32(STATUS, (!backup).into()));
    line.set(px::BCK, Field::u32(STATUS, backup.into()));
    if config.settings.max_queue != 0 {
        let limit = config.settings.max_queue as u64;
        line.set(px::QLIMIT, Field::u32(SETTING, limit));
    }
    line.set(px::SRID, Field::u32(COUNTER, 0));
    line.set(px::RATE_MAX, Field::u32(MAXIMUM, c.session_rate.max));
    let samples = if http { c.requests } else { c.balanced };
    times(&mut line, &c, samples);
    if legends {
        if let Some(text) = address_text(&settings.address, settings.port) {
            line.set(px::ADDR, Field::str(SETTING, text));
        }
        if let Some(cookie) = &config.settings.cookie {
            line.set(px::COOKIE, Field::str(NAME, cookie.clone()));
        }
    }
    if config.settings.pool_max_conn != -1 {
        let limit = config.settings.pool_max_conn as u64;
        line.set(px::SRV_ILIM, Field::u32(LIMIT, limit));
    }
    let connections = run.idle.counts();
    for (column, value) in [
        (px::SRV_ICUR, connections.shared()),
        (px::IDLE_CONN_CUR, connections.idle),
        (px::SAFE_CONN_CUR, connections.safe),
        (px::USED_CONN_CUR, connections.used),
        (px::NEED_CONN_EST, connections.need),
        (px::PRIV_IDLE_CUR, connections.private),
    ] {
        line.set(column, gauge(value));
    }
    line.protocols(SV);
    line.handshakes(
        c.ssl_sessions,
        c.ssl_reused_sessions,
        c.ssl_failed_handshakes,
    );
    line
}

/// How many servers are up and how many there are (`(2/3)`).
fn servers_up(state: &ProxyState) -> (usize, usize) {
    let up = state
        .servers
        .iter()
        .filter(|s| s.settings().operational != Operational::Stopped)
        .count();
    (up, state.servers.len())
}

fn backend_line(shared: &Shared, at: usize, now: u64, selection: &Selection) -> Line {
    let proxy = &shared.proxies[at];
    let state = &shared.states[at];
    let c = *state.back.lock();
    let mut line = Line::new(proxy, TYPE_BE, 0);
    let http = proxy.mode == Mode::Http;
    line.counters(BE, |column| back_counter(column, &c, now, http));
    let totals = state::totals(proxy, state);
    line.set(px::SVNAME, Field::str(NAME, "BACKEND"));
    let gauge = |value: u32| Field::u32(GAUGE, value.into());
    line.set(px::QCUR, gauge(state.balancer.load().backend_queued()));
    line.set(px::QMAX, Field::u32(MAXIMUM, c.max_queued.into()));
    line.set(px::SCUR, gauge(state.current.load(Ordering::Relaxed)));
    line.set(px::SMAX, Field::u32(MAXIMUM, c.max_connections));
    line.set(px::SLIM, Field::u32(LIMIT, state.full_conn.into()));
    // C keeps an `int`, and the sums of `sticky` can go below none.
    let serving = totals.weight as i32 > 0 || proxy.servers.is_empty();
    let mut status = if serving { "UP" } else { "DOWN" }.to_string();
    if proxy.unpublished {
        status.push_str(" (UNPUB)");
    }
    if selection.hide_maintenance || selection.hide_down {
        let (up, all) = servers_up(state);
        status.push_str(&format!(" ({up}/{all})"));
    }
    line.set(px::STATUS, Field::str(STATUS, status));
    // Deprecated, and always nothing.
    for column in [
        px::AGG_SRV_CHECK_STATUS,
        px::AGG_SRV_STATUS,
        px::AGG_CHECK_STATUS,
    ] {
        line.set(column, gauge(0));
    }
    line.set(px::WEIGHT, Field::u32(AVERAGE, totals.weight));
    line.set(px::UWEIGHT, Field::u32(AVERAGE, totals.user_weight));
    line.set(px::ACT, gauge(totals.active));
    line.set(px::BCK, gauge(totals.backup));
    if !proxy.servers.is_empty() {
        let mut down = *state.down_time.lock();
        if totals.weight == 0 {
            down += epoch_seconds().saturating_sub(c.last_change);
        }
        line.set(px::DOWNTIME, Field::u32(COUNTER, down));
    }
    line.set(px::RATE_MAX, Field::u32(GAUGE, c.session_rate.max));
    if selection.legends {
        let cookie = &proxy.persistence.cookie.name;
        if !cookie.is_empty() {
            line.set(px::COOKIE, Field::str(NAME, cookie.clone()));
        }
        line.set(px::ALGO, Field::str(SETTING, algorithm(&proxy.balance)));
    }
    let samples = if http { c.requests } else { c.balanced };
    times(&mut line, &c, samples);
    line.protocols(BE);
    line.handshakes(
        c.ssl_sessions,
        c.ssl_reused_sessions,
        c.ssl_failed_handshakes,
    );
    line
}

/// The lines of one proxy, in order.
fn lines(shared: &Shared, at: usize, selection: &Selection) -> Vec<Line> {
    let proxy = &shared.proxies[at];
    let state = &shared.states[at];
    let now = shared.clock.now();
    let (kinds, only) = match selection.bound {
        Some((_, kinds, id)) => (kinds, id),
        None => (-1, -1),
    };
    let wanted = |kind: i32| kinds & (1 << kind) != 0;
    let picked = |id: u32| only == -1 || id as i32 == only;
    let mut lines = Vec::new();
    if proxy.caps.contains(Caps::FE) && wanted(TYPE_FE) {
        lines.push(frontend_line(shared, at, now));
    }
    if wanted(TYPE_SO) && proxy.options.on.contains(Flags::SOCKET_STATS) {
        for (number, listener) in shared.listeners.iter().enumerate() {
            let own = matches!(listener.owner, Owner::Frontend { proxy, .. } if proxy == at);
            if own && picked(listener.number) {
                let legends = selection.legends;
                lines.push(listener_line(shared, at, number, now, legends));
            }
        }
    }
    if wanted(TYPE_SV) {
        for (number, server) in proxy.servers.iter().enumerate() {
            let settings = state.servers[number].settings();
            let down = settings.operational == Operational::Stopped;
            if !picked(server.id)
                || selection.hide_maintenance && settings.maint
                || selection.hide_down && (settings.maint || down)
            {
                continue;
            }
            lines.push(server_line(shared, at, number, now, selection.legends));
        }
    }
    if proxy.caps.contains(Caps::BE) && wanted(TYPE_BE) {
        lines.push(backend_line(shared, at, now, selection));
    }
    lines
}

fn write_line(out: &mut Vec<u8>, line: &Line, form: Form, size: usize) {
    let letter = match line.kind {
        TYPE_FE => 'F',
        TYPE_BE => 'B',
        TYPE_SO => 'L',
        _ => 'S',
    };
    let present = line
        .fields
        .iter()
        .enumerate()
        .filter_map(|(at, field)| Some((at, field.as_ref()?)));
    let mut row = Row::new(size);
    let mut piece = Vec::new();
    match form.format {
        Format::Plain => {
            for (at, field) in line.fields.iter().enumerate() {
                if let Some(field) = field {
                    piece.clear();
                    field.raw(&mut piece);
                    row.append(&piece);
                }
                if !row.end(b",") || at + 1 == PROXY.len() && !row.end(b"-,") {
                    return;
                }
            }
            let _ = row.end(b"\n");
            out.extend(row.data);
        }
        Format::Typed => {
            for (at, field) in present {
                let (name, description) = name_and_description(at);
                let (proxy, id) = (line.proxy, line.id);
                row.append(format!("{letter}.{proxy}.{id}.{at}.{name}.1:").as_bytes());
                piece.clear();
                let shared = PROXY.get(at).is_some_and(|c| c.shared);
                field.typed_tags(&mut piece, shared);
                row.append(&piece);
                piece.clear();
                field.typed(&mut piece);
                row.append(&piece);
                if form.descriptions {
                    row.append(format!(":\"{description}\"").as_bytes());
                }
                if !row.end(b"\n") {
                    return;
                }
            }
            out.extend(row.data);
        }
        Format::Json => {
            let kind = match line.kind {
                TYPE_FE => "Frontend",
                TYPE_BE => "Backend",
                TYPE_SO => "Listener",
                _ => "Server",
            };
            out.push(b'[');
            let mut first = true;
            for (at, field) in present {
                if !std::mem::take(&mut first) {
                    out.push(b',');
                }
                let (name, _) = name_and_description(at);
                out.extend_from_slice(
                    format!(
                        "{{\"objType\":\"{kind}\",\"proxyId\":{},\"id\":{},\"field\":{{\"pos\":{at},\
                         \"name\":\"{name}\"}},\"processNum\":1,",
                        line.proxy, line.id
                    )
                    .as_bytes(),
                );
                field.json(out);
                out.push(b'}');
            }
            out.push(b']');
        }
    }
}

/// `# name,name,...`
fn header(
    names: impl Iterator<Item = &'static str>,
    separator_after: usize,
    size: usize,
) -> Vec<u8> {
    let mut row = Row::new(size);
    row.append(b"# ");
    for (at, name) in names.enumerate() {
        row.append(format!("{name},").as_bytes());
        if at + 1 == separator_after {
            row.append(b"-,");
        }
    }
    row.append(b"\n");
    row.data
}

pub(super) fn dump(shared: &Shared, selection: &Selection, form: Form) -> Vec<u8> {
    let mut out = match form.format {
        Format::Plain => {
            let proxy = PROXY.iter().map(|c| c.name);
            let names = proxy.chain(extra_columns().map(|c| c.0));
            header(names, PROXY.len(), shared.global.tune.bufsize as usize)
        }
        Format::Json => b"[".to_vec(),
        Format::Typed => Vec::new(),
    };
    let mut started = false;
    for (at, proxy) in shared.proxies.iter().enumerate() {
        let other = selection
            .bound
            .is_some_and(|(id, _, _)| id != -1 && proxy.uuid as i32 != id);
        if proxy.disabled || proxy.uuid == 0 || other {
            continue;
        }
        for line in lines(shared, at, selection) {
            if form.format == Format::Json && started {
                out.push(b',');
            }
            started = true;
            write_line(&mut out, &line, form, shared.global.tune.bufsize as usize);
        }
    }
    if form.format == Format::Json {
        out.extend_from_slice(b"]\n");
    }
    out
}

/// The statistics of name servers, of which there are none.
pub(super) fn no_resolvers(form: Form, size: usize) -> Vec<u8> {
    match form.format {
        Format::Plain => header(RESOLVER_COLUMNS.into_iter(), 0, size),
        Format::Json => b"[]\n".to_vec(),
        Format::Typed => Vec::new(),
    }
}

const RESOLVER_COLUMNS: [&str; 18] = [
    "id",
    "pid",
    "sent",
    "send_error",
    "valid",
    "update",
    "cname",
    "cname_error",
    "any_err",
    "nx",
    "timeout",
    "refused",
    "other",
    "invalid",
    "too_big",
    "truncated",
    "tcp_fallback",
    "outdated",
];
