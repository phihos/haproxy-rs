//! `show stat`: one line for each frontend, listener, server and backend.
//! C: stats-proxy.c

use hap_core::msg;
use std::sync::atomic::Ordering;

use hap_config::proxy::options::Flags;
use hap_config::proxy::server::Observe;
use hap_config::proxy::{Balance, Caps, Mode, Proxy};
use hap_core::addr::Address;
use hap_core::ip::format_ip;

use super::columns::{self, BE, FE, LI, PROXY, SV, px};
use super::{
    AVERAGE, COUNTER, Chunk, DURATION, Field, Form, Format, GAUGE, MAXIMUM, OUTPUT, RATE,
    Selection, Tags, Value,
};
use crate::Owner;
use crate::checks::health::CheckState;
use crate::listener;
use crate::runtime::counters::{Backend, Frontend, H1, epoch_seconds};
use crate::runtime::{ProxyState, Shared, Status};
use crate::server::state::{self, Operational, Settings};

const KEY: Tags = *b"KGP";
const KEY_OF_SERVICE: Tags = *b"KGS";
const NAME: Tags = *b"KNS";
/// A name which the configuration gives to a part of a service.
const CONFIG_NAME: Tags = *b"CNS";
const SETTING: Tags = *b"CGS";
const LIMIT: Tags = *b"CLP";
const STATUS: Tags = *b"SGP";

/// `STATS_TYPE_*`
pub(crate) const TYPE_FE: i32 = 0;
pub(crate) const TYPE_BE: i32 = 1;
pub(crate) const TYPE_SV: i32 = 2;
pub(crate) const TYPE_SO: i32 = 3;

/// The groups of columns which protocols register, in that order: who has
/// values in them, and the name of the group.
pub(crate) const EXTRA: [(&[columns::Extra], u8, &str); 5] = [
    (columns::H2, FE | BE, "h2"),
    (columns::SSL, FE | LI | BE | SV, "ssl"),
    (columns::H3, FE | BE, "h3"),
    (columns::QUIC, FE | BE, "quic"),
    (columns::H1, FE | BE, "h1"),
];

fn extra_columns() -> impl Iterator<Item = &'static columns::Extra> {
    EXTRA.iter().flat_map(|(group, ..)| group.iter())
}

fn name_and_description(at: usize) -> (&'static str, &'static str) {
    match PROXY.get(at) {
        Some(column) => (column.name, column.description),
        None => extra_columns()
            .nth(at - PROXY.len())
            .map_or(("", ""), |c| (c.0, c.1)),
    }
}

mod cells {
    use super::Field;

    /// The values of a line: one for each column, or for the one column which is wanted. Nothing
    /// else can write them, so that no column can be written past the one.
    pub(super) struct Cells {
        fields: Vec<Option<Field>>,
        only: Option<usize>,
    }

    impl Cells {
        pub(super) fn new(columns: usize, only: Option<usize>) -> Cells {
            let fields = vec![None; only.map_or(columns, |_| 1)];
            Cells { fields, only }
        }

        /// The one column which is wanted.
        pub(super) fn only(&self) -> Option<usize> {
            self.only
        }

        pub(super) fn put(&mut self, at: usize, field: Option<Field>) {
            match self.only {
                None => self.fields[at] = field,
                Some(only) if only == at => self.fields[0] = field,
                Some(_) => {}
            }
        }

        pub(super) fn get(&self, at: usize) -> Option<&Field> {
            match self.only {
                None => self.fields.get(at)?.as_ref(),
                Some(only) => self.fields[0].as_ref().filter(|_| only == at),
            }
        }

        /// All of them, in the order of the columns.
        pub(super) fn all(&self) -> &[Option<Field>] {
            &self.fields
        }

        /// The value of a line which was asked for one column.
        pub(super) fn into_one(mut self) -> Option<Field> {
            self.fields.pop().flatten()
        }
    }
}

/// One line: a value or nothing for each column.
pub(crate) struct Line {
    /// With one column wanted, nothing else is worked out.
    fields: cells::Cells,
    /// `STATS_TYPE_*`, the proxy's number and the object's.
    pub(crate) kind: i32,
    proxy: u32,
    id: u32,
    /// `stats calculate-max-counters`.
    maxima: bool,
}

/// The columns which stay 0 with `calculate-max-counters off`: those which C
/// raises with `COUNTERS_UPDATE_MAX`. `qmax` goes on.
pub(crate) fn is_maximum(column: usize) -> bool {
    let peaks = [px::SMAX, px::RATE_MAX, px::REQ_RATE_MAX, px::CONN_RATE_MAX];
    peaks.contains(&column) || (px::QT_MAX..=px::TT_MAX).contains(&column)
}

impl Line {
    fn new(shared: &Shared, proxy: &Proxy, kind: i32, id: u32, only: Option<usize>) -> Line {
        let extra: usize = EXTRA.iter().map(|(group, ..)| group.len()).sum();
        let mut line = Line {
            fields: cells::Cells::new(PROXY.len() + extra, only),
            kind,
            proxy: proxy.uuid,
            id,
            maxima: shared.global.stats.calculate_max_counters,
        };
        // What allocates is not made to be thrown away.
        if line.wants(px::PXNAME) {
            line.set(px::PXNAME, Field::str(NAME, proxy.name.clone()));
        }
        if line.wants(px::MODE) {
            line.set(px::MODE, Field::str(SETTING, proxy.mode.name()));
        }
        line.set(px::PID, Field::u32(KEY, 1));
        line.set(px::IID, Field::u32(KEY_OF_SERVICE, proxy.uuid.into()));
        line.set(px::SID, Field::u32(KEY_OF_SERVICE, id.into()));
        line.set(px::TYPE, Field::u32(SETTING, kind as u64));
        line
    }

    fn set(&mut self, at: usize, field: Field) {
        self.put(at, Some(field));
    }

    fn put(&mut self, at: usize, mut field: Option<Field>) {
        if !self.maxima
            && is_maximum(at)
            && let Some(field) = &mut field
        {
            field.value = Value::U32(0);
        }
        self.fields.put(at, field);
    }

    fn wants(&self, at: usize) -> bool {
        self.fields.only().is_none_or(|only| only == at)
    }

    /// Whether a counter of the protocols is wanted, which follow the proxies' columns.
    fn wants_extra(&self) -> bool {
        self.fields.only().is_none_or(|only| only >= PROXY.len())
    }

    fn get(&self, at: usize) -> Option<&Field> {
        self.fields.get(at)
    }

    /// Whether the line has a value in column `at`.
    pub(crate) fn has(&self, at: usize) -> bool {
        self.get(at).is_some()
    }

    /// The number in column `at`, 0 without one.
    pub(crate) fn number(&self, at: usize) -> u64 {
        match self.get(at).map(|f| &f.value) {
            Some(Value::S32(v)) => *v as u64,
            Some(Value::U32(v)) => u64::from(*v),
            Some(Value::U64(v)) => *v,
            Some(Value::Float(v)) => *v as u64,
            Some(Value::Str(_)) | None => 0,
        }
    }

    /// The text in column `at`, empty without one.
    pub(crate) fn text(&self, at: usize) -> &[u8] {
        match self.get(at).map(|f| &f.value) {
            Some(Value::Str(v)) => v,
            _ => b"",
        }
    }

    /// The columns which are counters, where `object` has them and `value`
    /// knows them.
    fn counters(&mut self, object: u8, value: impl Fn(usize) -> Option<Field>) {
        let range = match self.fields.only() {
            Some(only) => only..(only + 1).min(PROXY.len()),
            None => 0..PROXY.len(),
        };
        for at in range {
            if PROXY[at].counted & object != 0 {
                self.put(at, value(at));
            }
        }
    }

    /// The handshakes made and failed among the columns of TLS.
    fn handshakes(&mut self, sessions: u64, reused: u64, failed: u64) {
        let mut at = PROXY.len();
        for (group, ..) in EXTRA {
            for &(name, _, _) in group {
                let value = match name {
                    "ssl_sess" => Some(sessions),
                    "ssl_reused_sess" => Some(reused),
                    "ssl_failed_handshake" => Some(failed),
                    _ => None,
                };
                if let Some(value) = value {
                    self.put(at, count(value));
                }
                at += 1;
            }
        }
    }

    /// The stapling among them, of a frontend or a listener.
    fn stapled(&mut self, stapled: u64, failed: u64) {
        if !self.wants_extra() {
            return;
        }
        let mut at = PROXY.len();
        for (group, ..) in EXTRA {
            for &(name, _, _) in group {
                match name {
                    "ssl_ocsp_staple" => self.put(at, count(stapled)),
                    "ssl_failed_ocsp_staple" => self.put(at, count(failed)),
                    _ => {}
                }
                at += 1;
            }
        }
    }

    /// What HTTP/3 and QUIC have counted for a frontend or a backend.
    fn quic(&mut self, totals: &crate::quic::Totals) {
        if !self.wants_extra() {
            return;
        }
        let h3 = totals.h3().collect::<Vec<_>>();
        let quic = totals.quic();
        let mut at = PROXY.len();
        for (group, _, name) in EXTRA {
            let values: &[u64] = match name {
                "h3" => &h3,
                "quic" => &quic,
                _ => &[],
            };
            for (place, &(_, _, gauge)) in group.iter().enumerate() {
                if let Some(&value) = values.get(place) {
                    let tags = if gauge { GAUGE } else { COUNTER };
                    self.put(at + place, Some(Field::u64(tags, value)));
                }
            }
            at += group.len();
        }
    }

    /// What HTTP/2 has counted for a frontend or a backend.
    fn http2(&mut self, counted: &[u64]) {
        // They are the first group.
        for (at, (value, &(_, _, gauge))) in counted.iter().zip(columns::H2).enumerate() {
            let tags = if gauge { GAUGE } else { COUNTER };
            self.put(PROXY.len() + at, Some(Field::u64(tags, *value)));
        }
    }

    /// What HTTP/1 has counted for a frontend or a backend, `spliced` being
    /// what it has received and sent through pipes. Its group is the last.
    fn http1(&mut self, counted: &H1, spliced: [u64; 2]) {
        if !self.wants_extra() {
            return;
        }
        let extra: usize = EXTRA.iter().map(|(group, ..)| group.len()).sum();
        let first = PROXY.len() + extra - columns::H1.len();
        let values = counted.values().into_iter().chain(spliced);
        for (at, (value, &(_, _, gauge))) in values.zip(columns::H1).enumerate() {
            let tags = if gauge { GAUGE } else { COUNTER };
            self.put(first + at, Some(Field::u64(tags, value)));
        }
    }

    /// The protocols' columns, which count nothing but the handshakes.
    fn protocols(&mut self, object: u8) {
        let mut at = PROXY.len();
        for (group, objects, _) in EXTRA {
            for &(_, _, gauge) in group {
                if objects & object != 0 {
                    let tags = if gauge { GAUGE } else { COUNTER };
                    self.put(at, Some(Field::u64(tags, 0)));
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

/// The sum as C's, which wraps: a `stats-file` can say anything.
fn wrapping_sum(values: &[u64]) -> u64 {
    values.iter().fold(0, |sum, &value| sum.wrapping_add(value))
}

/// Whether column `at` is a counter of the frontend or of the backend side.
pub(crate) fn in_file(at: usize, backend: bool) -> bool {
    let side = if backend { BE | SV } else { LI | FE };
    PROXY.get(at).is_some_and(|c| c.counted & side != 0)
}

/// The values of a `stats-file` line of a frontend or a listener, each with
/// its comma (`me_generate_field` with `stat_file`).
pub(crate) fn file_front(out: &mut Vec<u8>, c: &Frontend, now: u64) {
    for at in (0..PROXY.len()).filter(|&at| in_file(at, false)) {
        let field = match at {
            // `req_tot` has no place of its own on this side in C, which reads
            // the first counter there.
            px::REQ_TOT => count(c.server_aborts),
            _ => front_counter(at, c, now, true),
        };
        if let Some(field) = field {
            field.raw(out);
            out.push(b',');
        }
    }
}

/// The same of a backend or a server.
pub(crate) fn file_back(out: &mut Vec<u8>, c: &Backend, now: u64) {
    for at in (0..PROXY.len()).filter(|&at| in_file(at, true)) {
        let field = match at {
            // Never is 0 here, and -1 in `show stat`.
            px::LASTSESS if c.last_session == 0 => Some(Field::u32(COUNTER, 0)),
            _ => back_counter(at, c, now, true),
        };
        if let Some(field) = field {
            field.raw(out);
            out.push(b',');
        }
    }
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
        px::REQ_TOT => count(wrapping_sum(&c.requests)),
        px::WREW => count(c.failed_rewrites),
        px::EINT => count(c.internal_errors),
        px::H1SESS => count(c.h1_sessions),
        px::H2SESS => count(c.h2_sessions),
        px::H3SESS => count(c.h3_sessions),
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
    // C subtracts 32 bits from 32, which a `stats-file` shows.
    let age = |since: u64| {
        if since == 0 {
            0
        } else {
            u64::from((epoch_seconds() as u32).wrapping_sub(since as u32))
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
        px::LASTCHG => {
            let since = c.loaded_change.unwrap_or(c.last_change);
            Some(Field::u32(*b"MAP", age(since)))
        }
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

/// The soft stop flags every proxy as stopped (`PR_FL_STOPPED`).
fn frontend_status(shared: &Shared, state: &ProxyState) -> &'static str {
    match state.status() {
        _ if shared.stops_proxies() => "STOP",
        Status::Open => "OPEN",
        Status::Paused => "PAUSED",
        Status::Stopped => "STOP",
    }
}

fn frontend_line(shared: &Shared, at: usize, now: u64, only: Option<usize>) -> Line {
    let proxy = &shared.proxies[at];
    let state = &shared.states[at];
    let c = *state.front.lock();
    let mut line = Line::new(shared, proxy, TYPE_FE, 0, only);
    let http = proxy.mode == Mode::Http;
    line.counters(FE, |column| front_counter(column, &c, now, http));
    // The total of requests is shown for a `mode tcp` frontend too, unlike for
    // its listeners (`me_generate_field`).
    if !http && let Some(total) = count(wrapping_sum(&c.requests)) {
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
    line.set(
        px::STATUS,
        Field::str(STATUS, frontend_status(shared, state)),
    );
    let limit = proxy.connections.session_rate_limit;
    line.set(px::RATE_LIM, Field::u32(LIMIT, limit.into()));
    line.set(px::RATE_MAX, Field::u32(MAXIMUM, c.session_rate.max));
    line.set(px::REQ_RATE_MAX, Field::u32(MAXIMUM, c.request_rate.max));
    line.set(px::CONN_RATE_MAX, Field::u32(MAXIMUM, c.conn_rate.max));
    // C takes the others from the total and calls what goes below zero none.
    let https = wrapping_sum(&[c.h1_sessions, c.h2_sessions, c.h3_sessions]);
    let other = c.sessions.wrapping_sub(https);
    let other = if other.cast_signed() < 0 { 0 } else { other };
    line.set(px::SESS_OTHER, Field::u64(COUNTER, other));
    line.protocols(FE);
    line.handshakes(
        c.ssl_sessions,
        c.ssl_reused_sessions,
        c.ssl_failed_handshakes,
    );
    line.stapled(c.ssl_ocsp_staple, c.ssl_failed_ocsp_staple);
    line.http2(&c.h2);
    line.quic(&shared.quic.totals(at, false));
    line.http1(&state.h1_front, c.spliced);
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

fn listener_line(
    shared: &Shared,
    at: usize,
    listener: usize,
    now: u64,
    legends: bool,
    only: Option<usize>,
) -> Line {
    let proxy = &shared.proxies[at];
    let state = &shared.listeners[listener];
    let c = *state.counters.lock();
    let mut line = Line::new(shared, proxy, TYPE_SO, state.number, only);
    let http = proxy.mode == Mode::Http;
    line.counters(LI, |column| front_counter(column, &c, now, http));
    let bind = match state.owner {
        Owner::Frontend { bind, .. } => Some(&proxy.binds[bind]),
        Owner::Cli { .. } | Owner::Forward { .. } | Owner::Peers { .. } => None,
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
    let waits = listener::waits(shared, listener);
    let status = if limit != 0 && current >= limit {
        "FULL"
    } else if waits {
        "WAITING"
    } else {
        "OPEN"
    };
    line.set(px::STATUS, Field::str(STATUS, status));
    let address = &state.endpoint.address;
    if legends && let Some(text) = address_text(address, state.endpoint.port) {
        line.set(px::ADDR, Field::str(SETTING, text));
    }
    let protocol = match address {
        Address::Rhttp => "rev",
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
    line.stapled(c.ssl_ocsp_staple, c.ssl_failed_ocsp_staple);
    line
}

/// The status of a server (`srv_hlt_st`). `check` and `agent` are those of
/// the server at the end of its tracking chain, `via` names the one it
/// tracks. `stopped` is whether that one at the end of the chain is down,
/// which decides what the two numbers are.
fn server_status(
    settings: &Settings,
    check: &CheckState,
    agent: &CheckState,
    via: Option<&[u8]>,
    stopped: bool,
) -> Vec<u8> {
    if settings.resolve_maint {
        return "MAINT (resolution)".into();
    }
    if settings.inherited_maint {
        return msg!("MAINT (via {})", via.unwrap_or_default());
    }
    if settings.maint {
        return "MAINT".into();
    }
    let full = check.health == check.rise + check.fall - 1;
    let going = |what: &str| {
        let (now, of) = if stopped {
            (check.health, check.rise)
        } else {
            (check.health - check.rise + 1, check.fall)
        };
        format!("{what} {now}/{of}")
    };
    let text = match settings.operational {
        Operational::Running => {
            let falling = check.enabled && check.health < check.rise + check.fall - 1;
            match (settings.drain, falling) {
                (true, _) if agent.enabled => "DRAIN (agent)".to_string(),
                (true, true) => going("DRAIN"),
                (true, false) => "DRAIN".to_string(),
                (false, true) => going("UP"),
                (false, false) if check.enabled => "UP".to_string(),
                (false, false) => "no check".to_string(),
            }
        }
        Operational::Stopping if !check.enabled && via.is_none() || full => "NOLB".to_string(),
        Operational::Stopping => going("NOLB"),
        Operational::Stopped if agent.enabled && agent.health == 0 => "DOWN (agent)".to_string(),
        Operational::Stopped if check.enabled && check.health == 0 => "DOWN".to_string(),
        Operational::Stopped if check.enabled || agent.enabled => going("DOWN"),
        Operational::Stopped => "DOWN".to_string(),
    };
    text.into()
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
    let checked = [px::CHKFAIL, px::CHKDOWN, px::HANAFAIL, px::DOWNTIME];
    let shown = line.fields.only().is_none_or(|only| {
        checked.contains(&only)
            || (px::CHECK_STATUS..=px::CHECK_DURATION).contains(&only)
            || (px::LAST_CHK..=px::AGENT_HEALTH).contains(&only)
    });
    if !shown {
        return;
    }
    let own = shared.states[at].servers[server].health.snapshot();
    let end = followed_to_the_end(shared, (at, server));
    let reference = shared.states[end.0].servers[end.1].health.snapshot();
    if shared.proxies[end.0].servers[end.1].settings.observe == Observe::None {
        line.put(px::HANAFAIL, None);
    }
    agent_columns(shared, at, server, line);
    if !own.enabled {
        line.put(px::CHKFAIL, None);
        line.put(px::CHKDOWN, None);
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
        // C writes its `short`, so -1 shows as a large number.
        line.set(
            px::CHECK_CODE,
            Field::u32(OUTPUT, u64::from(own.code as u32)),
        );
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

/// The columns about the agent check of a server, which only it has.
fn agent_columns(shared: &Shared, at: usize, server: usize, line: &mut Line) {
    let agent = shared.states[at].servers[server].agent.snapshot();
    if !agent.enabled || agent.paused {
        return;
    }
    let output = |text: &[u8]| Field::str(OUTPUT, text.to_vec());
    let info = agent.status.info();
    let status = if agent.in_progress {
        format!("* {info}")
    } else {
        info.to_string()
    };
    line.set(px::AGENT_STATUS, output(status.as_bytes()));
    if agent.status.has_code() {
        line.set(
            px::AGENT_CODE,
            Field::u32(OUTPUT, u64::from(agent.code as u32)),
        );
    }
    let duration = agent.duration.max(0) as u64;
    line.set(px::AGENT_DURATION, Field::u64(DURATION, duration));
    let description = agent.status.description().as_bytes();
    line.set(px::AGENT_DESC, output(description));
    line.set(px::LAST_AGT, output(&agent.description));
    let limit = |value: i32| Field::u32(SETTING, value.max(0) as u64);
    line.set(px::AGENT_RISE, limit(agent.rise));
    line.set(px::AGENT_FALL, limit(agent.fall));
    line.set(px::AGENT_HEALTH, limit(agent.health));
}

/// The times of requests and their highest, after `samples` of them.
fn times(line: &mut Line, c: &Backend, samples: u64) {
    if !line.fields.only().is_none_or(|only| {
        (px::QTIME..=px::TTIME).contains(&only) || (px::QT_MAX..=px::TT_MAX).contains(&only)
    }) {
        return;
    }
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

fn server_line(
    shared: &Shared,
    at: usize,
    server: usize,
    now: u64,
    legends: bool,
    only: Option<usize>,
) -> Line {
    let proxy = &shared.proxies[at];
    let config = &proxy.servers[server];
    let run = &shared.states[at].servers[server];
    let c = *run.counters.lock();
    let settings = run.settings();
    let mut line = Line::new(shared, proxy, TYPE_SV, config.id, only);
    let http = proxy.mode == Mode::Http;
    line.counters(SV, |column| back_counter(column, &c, now, http));
    check_columns(shared, at, server, &mut line);
    if let Some((p, s)) = config.tracked
        && line.wants(px::TRACKED)
    {
        let followed = &shared.proxies[p];
        let name = [&followed.name[..], b"/", &followed.servers[s].name].concat();
        line.set(px::TRACKED, Field::str(CONFIG_NAME, name));
    }
    // `server_is_draining()`: no weight is draining too.
    let draining = settings.drain || settings.weight == 0;
    if settings.warming.is_some() && !draining && line.wants(px::THROTTLE) {
        let balancer = &shared.states[at].balancer;
        let part = balancer
            .warming_part(server)
            .or_else(|| balancer.kept_part(server));
        // `server_throttle_rate`
        let percent = match (part, u64::from(settings.weight)) {
            (Some(part), weight @ 1..) => (100 * u64::from(part) + 15) / (16 * weight),
            _ => 100,
        };
        line.set(px::THROTTLE, Field::u32(AVERAGE, percent));
    }
    if line.wants(px::SVNAME) {
        line.set(px::SVNAME, Field::str(NAME, config.name.to_vec()));
    }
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
    if line.wants(px::STATUS) {
        let via = config.tracked.map(|(p, s)| {
            let followed = &shared.proxies[p];
            msg!("{}/{}", followed.name, followed.servers[s].name)
        });
        let end = followed_to_the_end(shared, (at, server));
        let reference = shared.states[end.0].servers[end.1].health.snapshot();
        let agent = shared.states[end.0].servers[end.1].agent.snapshot();
        let followed = shared.states[end.0].servers[end.1].settings();
        let stopped = followed.operational == Operational::Stopped;
        let status = server_status(&settings, &reference, &agent, via.as_deref(), stopped);
        line.set(px::STATUS, Field::str(STATUS, status));
    }
    if line.wants(px::WEIGHT) {
        let balancer = &shared.states[at].balancer;
        let weight = balancer.weight(server, settings.weight);
        line.set(px::WEIGHT, Field::u32(AVERAGE, weight.into()));
    }
    line.set(px::UWEIGHT, Field::u32(AVERAGE, settings.weight.into()));
    let backup = config.settings.backup;
    line.set(px::ACT, Field::u32(STATUS, (!backup).into()));
    line.set(px::BCK, Field::u32(STATUS, backup.into()));
    if config.settings.max_queue != 0 {
        let limit = config.settings.max_queue as u64;
        line.set(px::QLIMIT, Field::u32(SETTING, limit));
    }
    line.set(
        px::SRID,
        Field::u32(COUNTER, run.revision.load(Ordering::Relaxed).into()),
    );
    line.set(px::RATE_MAX, Field::u32(MAXIMUM, c.session_rate.max));
    let samples = if http { c.requests } else { c.balanced };
    times(&mut line, &c, samples);
    if legends {
        if let Some(text) = address_text(&settings.address, settings.port) {
            line.set(px::ADDR, Field::str(SETTING, text));
        }
        if let Some(cookie) = shared.states[at].cookies.of(server) {
            line.set(px::COOKIE, Field::str(CONFIG_NAME, cookie.to_vec()));
        }
    }
    if config.settings.pool_max_conn != -1 {
        let limit = config.settings.pool_max_conn as u64;
        line.set(px::SRV_ILIM, Field::u32(LIMIT, limit));
    }
    let idle = [
        px::SRV_ICUR,
        px::IDLE_CONN_CUR,
        px::SAFE_CONN_CUR,
        px::USED_CONN_CUR,
        px::NEED_CONN_EST,
        px::PRIV_IDLE_CUR,
    ];
    if line.fields.only().is_none_or(|only| idle.contains(&only)) {
        let connections = run.idle.counts();
        let values = [
            connections.shared(),
            connections.idle,
            connections.safe,
            connections.used,
            connections.need,
            connections.private,
        ];
        for (column, value) in idle.into_iter().zip(values) {
            line.set(column, gauge(value));
        }
    }
    if line.wants_extra() {
        line.protocols(SV);
        line.handshakes(
            c.ssl_sessions,
            c.ssl_reused_sessions,
            c.ssl_failed_handshakes,
        );
    }
    line
}

/// How many servers are up and how many there are (`(2/3)`).
fn servers_up(state: &ProxyState) -> (usize, usize) {
    let (mut up, mut all) = (0, 0);
    for (_, server) in state.servers.live() {
        up += usize::from(server.settings().operational != Operational::Stopped);
        all += 1;
    }
    (up, all)
}

fn backend_line(
    shared: &Shared,
    at: usize,
    now: u64,
    selection: &Selection,
    only: Option<usize>,
) -> Line {
    let proxy = &shared.proxies[at];
    let state = &shared.states[at];
    let c = *state.back.lock();
    let mut line = Line::new(shared, proxy, TYPE_BE, 0, only);
    let http = proxy.mode == Mode::Http;
    line.counters(BE, |column| back_counter(column, &c, now, http));
    // Counting the servers is left to the columns which say what of them.
    let counted = only.is_none_or(|only| {
        [
            px::STATUS,
            px::WEIGHT,
            px::UWEIGHT,
            px::ACT,
            px::BCK,
            px::DOWNTIME,
        ]
        .contains(&only)
    });
    let totals = if counted {
        state::totals(proxy, state)
    } else {
        state::Totals::default()
    };
    if line.wants(px::SVNAME) {
        line.set(px::SVNAME, Field::str(NAME, "BACKEND"));
    }
    let gauge = |value: u32| Field::u32(GAUGE, value.into());
    line.set(px::QCUR, gauge(state.balancer.load().backend_queued()));
    line.set(px::QMAX, Field::u32(MAXIMUM, c.max_queued.into()));
    line.set(px::SCUR, gauge(state.current.load(Ordering::Relaxed)));
    line.set(px::SMAX, Field::u32(MAXIMUM, c.max_connections));
    line.set(px::SLIM, Field::u32(LIMIT, state.full_conn.into()));
    // C keeps an `int`, and the sums of `sticky` can go below none.
    let serving = totals.weight as i32 > 0 || !proxy.servers.any_live();
    if line.wants(px::STATUS) {
        let mut status = if serving { "UP" } else { "DOWN" }.to_string();
        if state.unpublished.load(Ordering::Relaxed) {
            status.push_str(" (UNPUB)");
        }
        if selection.hide_maintenance || selection.hide_down {
            let (up, all) = servers_up(state);
            status.push_str(&format!(" ({up}/{all})"));
        }
        line.set(px::STATUS, Field::str(STATUS, status));
    }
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
    if proxy.servers.any_live() {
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
            line.set(px::COOKIE, Field::str(CONFIG_NAME, cookie.clone()));
        }
        line.set(px::ALGO, Field::str(SETTING, algorithm(&proxy.balance)));
    }
    let samples = if http { c.requests } else { c.balanced };
    times(&mut line, &c, samples);
    if line.wants_extra() {
        line.protocols(BE);
        line.handshakes(
            c.ssl_sessions,
            c.ssl_reused_sessions,
            c.ssl_failed_handshakes,
        );
        line.http2(&c.h2);
        line.quic(&shared.quic.totals(at, true));
        line.http1(&state.h1_back, c.spliced);
    }
    line
}

/// The next line of the proxy at `at`, from the place `cursor` says, which
/// starts at 0: the frontend's, the listeners', the servers' and the
/// backend's. `None` once there is no more. What is shown of a server is
/// looked at only when its turn has come.
pub(crate) fn next_line(
    shared: &Shared,
    at: usize,
    selection: &Selection,
    cursor: &mut usize,
) -> Option<Line> {
    let proxy = &shared.proxies[at];
    let state = &shared.states[at];
    let now = shared.clock.now();
    let (kinds, only) = match selection.bound {
        Some((_, kinds, id)) => (kinds, id),
        None => (-1, -1),
    };
    let wanted = |kind: i32| kinds & (1 << kind) != 0;
    let picked = |id: u32| only == -1 || id as i32 == only;
    let listeners = match wanted(TYPE_SO) && proxy.options.on.contains(Flags::SOCKET_STATS) {
        true => shared.listeners.len(),
        false => 0,
    };
    let servers = if wanted(TYPE_SV) {
        proxy.servers.len()
    } else {
        0
    };
    loop {
        let step = *cursor;
        *cursor += 1;
        if step == 0 {
            if proxy.caps.contains(Caps::FE) && wanted(TYPE_FE) {
                return Some(frontend_line(shared, at, now, None));
            }
        } else if step <= listeners {
            let listener = &shared.listeners[step - 1];
            let own = matches!(listener.owner, Owner::Frontend { proxy, .. } if proxy == at);
            if own && picked(listener.number) {
                let legends = selection.legends;
                return Some(listener_line(shared, at, step - 1, now, legends, None));
            }
        } else if step <= listeners + servers {
            // On to the next which is there.
            let next = proxy.servers.live_from(step - 1 - listeners).next();
            let Some((number, configured)) = next.filter(|&(n, _)| n < servers) else {
                *cursor = listeners + servers + 1;
                continue;
            };
            *cursor = listeners + number + 2;
            let settings = state.servers[number].settings();
            let hidden = selection.hide_maintenance && settings.maint
                || selection.hide_down && hidden_down(shared, at, number, &settings);
            if picked(configured.id) && !hidden {
                return Some(server_line(
                    shared,
                    at,
                    number,
                    now,
                    selection.legends,
                    None,
                ));
            }
        } else if step == listeners + servers + 1 {
            if proxy.caps.contains(Caps::BE) && wanted(TYPE_BE) {
                return Some(backend_line(shared, at, now, selection, None));
            }
        } else {
            return None;
        }
    }
}

/// Whether `up` leaves the server out: in maintenance, or down and not about
/// to change. What a tracking server follows decides that.
fn hidden_down(shared: &Shared, at: usize, server: usize, settings: &Settings) -> bool {
    if settings.maint {
        return true;
    }
    if settings.operational != Operational::Stopped {
        return false;
    }
    let end = followed_to_the_end(shared, (at, server));
    let run = &shared.states[end.0].servers[end.1];
    let check = run.health.snapshot();
    let agent = run.agent.snapshot();
    !(check.enabled || agent.enabled)
        || agent.enabled && agent.health == 0
        || check.enabled && check.health == 0
}

/// The columns, apart from those of counters, which `stats_fill_*_line` of C writes for each kind of line.
/// What it does not write stays in the buffer which `get_stats` of the scripts reads.
const FRONTEND_WRITES: &[usize] = &[0, 1, 4, 5, 6, 17, 26, 27, 28, 32, 34, 35, 47, 75, 78, 104];
const LISTENER_WRITES: &[usize] = &[0, 1, 4, 5, 6, 17, 26, 27, 28, 32, 73, 75, 112];
const SERVER_WRITES: &[usize] = &[
    0, 1, 2, 3, 4, 5, 6, 17, 18, 19, 20, 24, 25, 26, 27, 28, 29, 31, 32, 35, 36, 37, 38, 56, 57,
    58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 88, 89, 90, 91, 92, 93,
    95, 96, 97, 98, 99, 103, 113,
];
const BACKEND_WRITES: &[usize] = &[
    0, 1, 2, 3, 4, 5, 6, 17, 18, 19, 20, 24, 26, 27, 28, 32, 35, 58, 59, 60, 61, 74, 75, 76, 90,
    91, 92, 93, 99, 100, 101, 102,
];

/// What filling `line` puts into the buffer of a script: a number or a text, or nothing, which is also what
/// a floating point number gives (`hlua_fcn_pushfield`).
pub(crate) fn written(line: &Line) -> impl Iterator<Item = (usize, Option<Named>)> {
    let writes = match line.kind {
        TYPE_FE => FRONTEND_WRITES,
        TYPE_BE => BACKEND_WRITES,
        TYPE_SO => LISTENER_WRITES,
        _ => SERVER_WRITES,
    };
    let columns = PROXY.iter().zip(line.fields.all()).enumerate();
    columns
        .filter(move |(at, (column, _))| column.counted != 0 || writes.contains(at))
        .map(|(at, (_, field))| {
            let value = field.as_ref().and_then(|field| match &field.value {
                Value::S32(v) => Some(Named::Number((*v).into())),
                Value::U32(v) => Some(Named::Number((*v).into())),
                Value::U64(v) => Some(Named::Number((*v).into())),
                Value::Str(v) => Some(Named::Text(v.clone())),
                Value::Float(_) => None,
            });
            (at, value)
        })
}

#[derive(Clone)]
pub(crate) enum Named {
    Number(i128),
    Text(Vec<u8>),
}

/// The line of a frontend, backend, server or listener as `get_stats` of a script wants it.
pub(crate) fn line_of(shared: &Shared, at: usize, object: Object) -> Line {
    let now = shared.clock.now();
    match object {
        Object::Proxy if shared.proxies[at].caps.contains(Caps::BE) => {
            let selection = Selection {
                bound: None,
                hide_maintenance: false,
                hide_down: false,
                legends: true,
            };
            backend_line(shared, at, now, &selection, None)
        }
        Object::Proxy => frontend_line(shared, at, now, None),
        Object::Server(number) => server_line(shared, at, number, now, true, None),
        Object::Listener(number) => listener_line(shared, at, number, now, true, None),
    }
}

/// What one column of a line says, worked out alone: the exporter asks column by column
/// (`stats_fill_*_line` with an index).
pub(crate) fn column(shared: &Shared, at: usize, object: Side, column: usize) -> Option<Field> {
    let now = shared.clock.now();
    let selection = Selection {
        bound: None,
        hide_maintenance: false,
        hide_down: false,
        legends: false,
    };
    let only = Some(column);
    let line = match object {
        Side::Frontend => frontend_line(shared, at, now, only),
        Side::Backend => backend_line(shared, at, now, &selection, only),
        Side::Server(number) => server_line(shared, at, number, now, false, only),
        Side::Listener(number) => listener_line(shared, at, number, now, false, only),
    };
    line.fields.into_one()
}

/// Which line of a proxy.
#[derive(Clone, Copy)]
pub(crate) enum Side {
    Frontend,
    Backend,
    Server(usize),
    /// Its place among the listeners.
    Listener(usize),
}

#[derive(Clone, Copy)]
pub(crate) enum Object {
    Proxy,
    Server(usize),
    /// Its place among the listeners.
    Listener(usize),
}

/// Where the lines of a dump stand.
#[derive(Default)]
pub(crate) struct Writing {
    /// The field of the line from which the next call goes on, for a JSON
    /// line which did not fit in one chunk.
    pub(crate) field: usize,
    /// A line has been sent, which JSON separates the next one from.
    pub(crate) listed: bool,
}

/// Puts the line in `chunk`. False leaves what fitted of a line there, to be
/// sent with what comes next (`stats_dump_one_line`).
pub(crate) fn write_line(
    chunk: &mut Chunk,
    line: &Line,
    format: Format,
    descriptions: bool,
    writing: &mut Writing,
) -> bool {
    match format {
        Format::Plain => csv_line(chunk, line),
        Format::Typed => typed_line(chunk, line, descriptions),
        Format::Json => json_line(chunk, line, writing),
    }
}

fn present(line: &Line) -> impl Iterator<Item = (usize, &Field)> {
    line.fields
        .all()
        .iter()
        .enumerate()
        .filter_map(|(at, field)| Some((at, field.as_ref()?)))
}

fn csv_line(chunk: &mut Chunk, line: &Line) -> bool {
    let mut piece = Vec::new();
    for (at, field) in line.fields.all().iter().enumerate() {
        if let Some(field) = field {
            chunk.value(field, &mut piece);
        }
        if !chunk.append(b",") || at + 1 == PROXY.len() && !chunk.append(b"-,") {
            return false;
        }
    }
    chunk.append(b"\n");
    true
}

fn typed_line(chunk: &mut Chunk, line: &Line, descriptions: bool) -> bool {
    let letter = match line.kind {
        TYPE_FE => 'F',
        TYPE_BE => 'B',
        TYPE_SO => 'L',
        _ => 'S',
    };
    let mut piece = Vec::new();
    for (at, field) in present(line) {
        let (name, description) = name_and_description(at);
        let (proxy, id) = (line.proxy, line.id);
        chunk.append(format!("{letter}.{proxy}.{id}.{at}.{name}.1:").as_bytes());
        piece.clear();
        let shared = PROXY.get(at).is_some_and(|c| c.shared);
        field.typed_tags(&mut piece, shared);
        chunk.append(&piece);
        piece.clear();
        field.typed(&mut piece);
        chunk.append(&piece);
        if descriptions {
            chunk.append(format!(":\"{description}\"").as_bytes());
        }
        if !chunk.append(b"\n") {
            return false;
        }
    }
    true
}

/// `stats_dump_fields_json`
fn json_line(chunk: &mut Chunk, line: &Line, writing: &mut Writing) -> bool {
    let kind = match line.kind {
        TYPE_FE => "Frontend",
        TYPE_BE => "Backend",
        TYPE_SO => "Listener",
        _ => "Server",
    };
    let mut started = writing.field != 0;
    if !started && (writing.listed && !chunk.append(b",") || !chunk.append(b"[")) {
        return false;
    }
    // How far it holds whole fields.
    let mut ready = 0;
    let mut piece = Vec::new();
    let mut add = |chunk: &mut Chunk, write: &dyn Fn(&mut Vec<u8>)| {
        piece.clear();
        write(&mut piece);
        chunk.append(&piece)
    };
    let from = writing.field;
    let mut full = false;
    for (at, field) in present(line).skip_while(|&(at, _)| at < from) {
        writing.field = at;
        if started && !chunk.append(b",") {
            full = true;
            break;
        }
        started = true;
        let (name, _) = name_and_description(at);
        let head = format!(
            "{{\"objType\":\"{kind}\",\"proxyId\":{},\"id\":{},\"field\":{{\"pos\":{at},\
             \"name\":\"{name}\"}},\"processNum\":1,",
            line.proxy, line.id
        );
        if !(chunk.append(head.as_bytes())
            && add(chunk, &|out| field.json_tags(out))
            && add(chunk, &|out| field.json_value(out))
            && chunk.append(b"}"))
        {
            full = true;
            break;
        }
        ready = chunk.data.len();
    }
    if !full {
        writing.field = line.fields.all().len();
        if chunk.append(b"]") {
            writing.field = 0;
            return true;
        }
    }
    if ready == 0 {
        chunk.data.clear();
        if writing.listed {
            chunk.append(b",");
        }
        chunk.append(b"{\"errorStr\":\"output buffer too short\"}");
        writing.field = 0;
        return false;
    }
    chunk.data.truncate(ready);
    true
}

/// `# name,name,...`
fn header(chunk: &mut Chunk, names: impl Iterator<Item = &'static str>, separator_after: usize) {
    chunk.append(b"# ");
    for (at, name) in names.enumerate() {
        chunk.append(format!("{name},").as_bytes());
        if at + 1 == separator_after {
            chunk.append(b"-,");
        }
    }
    chunk.append(b"\n");
}

/// What comes before the first line.
pub(crate) fn prologue(chunk: &mut Chunk, format: Format) {
    match format {
        Format::Plain => {
            let proxy = PROXY.iter().map(|c| c.name);
            let names = proxy.chain(extra_columns().map(|c| c.0));
            header(chunk, names, PROXY.len());
        }
        Format::Json => {
            chunk.append(b"[");
        }
        Format::Typed => {}
    }
}

/// `show stat` of the proxies, a buffer of lines at a time, so that others get
/// their turn between (`stats_dump_stat_to_buffer`). Each line says what there
/// is when its turn comes.
pub(super) struct Rows {
    selection: Selection,
    form: Form,
    chunk: Chunk,
    writing: Writing,
    started: bool,
    /// The number of the proxy it is at, and the cursor of [`next_line`] in
    /// it: `None` if it has not begun.
    at: usize,
    cursor: Option<usize>,
}

impl Rows {
    pub(super) fn new(shared: &Shared, selection: Selection, form: Form) -> Rows {
        Rows {
            selection,
            form,
            chunk: Chunk::new(shared.global.tune.bufsize as usize),
            writing: Writing::default(),
            started: false,
            at: 0,
            cursor: None,
        }
    }

    /// Appends the next part; false once there is no more.
    pub(super) fn part(&mut self, shared: &Shared, out: &mut Vec<u8>) -> bool {
        let size = shared.global.tune.bufsize as usize;
        if !std::mem::replace(&mut self.started, true) {
            prologue(&mut self.chunk, self.form.format);
            out.append(&mut self.chunk.data);
        }
        while out.len() < size {
            if self.at >= shared.proxies.len() {
                if self.form.format == Format::Json {
                    self.chunk.append(b"]\n");
                    out.append(&mut self.chunk.data);
                }
                return false;
            }
            // One which is deleted meanwhile is left, however far it got.
            let proxy = &shared.proxies[self.at];
            let shown = !(shared.proxies.is_removed(self.at)
                || proxy.disabled
                || proxy.uuid == 0
                || proxy.caps.contains(Caps::INT));
            if !shown {
                self.cursor = None;
                self.at += 1;
                continue;
            }
            let cursor = match self.cursor {
                Some(cursor) => cursor,
                None => {
                    self.chunk.data.clear();
                    let other = self
                        .selection
                        .bound
                        .is_some_and(|(id, _, _)| id != -1 && proxy.uuid as i32 != id);
                    if other {
                        self.at += 1;
                        continue;
                    }
                    0
                }
            };
            let mut after = cursor;
            let Some(line) = next_line(shared, self.at, &self.selection, &mut after) else {
                self.cursor = None;
                self.at += 1;
                continue;
            };
            self.cursor = Some(after);
            if write_line(
                &mut self.chunk,
                &line,
                self.form.format,
                self.form.descriptions,
                &mut self.writing,
            ) {
                out.append(&mut self.chunk.data);
                self.writing.listed = true;
                if self.writing.field != 0 {
                    self.cursor = Some(cursor);
                }
            }
        }
        true
    }
}

/// The statistics of the name servers.
pub(super) fn resolvers(shared: &Shared, form: Form) -> Vec<u8> {
    let size = shared.global.tune.bufsize as usize;
    let lines = shared.resolvers.counters();
    let mut head = Chunk::new(size);
    match form.format {
        Format::Plain => header(&mut head, RESOLVER_COLUMNS.iter().map(|c| c.0), 0),
        Format::Json => {
            head.append(b"[");
        }
        Format::Typed => {}
    }
    let mut out = head.data;
    for line in lines {
        let names = [&line.nameserver[..], &line.section];
        let texts = names.map(|text| Field::str(*b"CGP", text));
        let numbers = line.values.map(|value| Field::u64(GAUGE, value));
        let fields = texts.into_iter().chain(numbers).zip(RESOLVER_COLUMNS);
        let mut row = Chunk::new(size);
        let mut piece = Vec::new();
        if form.format == Format::Json {
            // Unlike the rows of proxies these follow each other with nothing
            // in between.
            out.push(b'[');
        }
        for (at, (field, (name, description))) in fields.enumerate() {
            piece.clear();
            match form.format {
                Format::Plain => {
                    field.raw(&mut piece);
                    piece.push(b',');
                    row.append(&piece);
                }
                Format::Typed => {
                    row.append(format!("N.{at}.{name}:").as_bytes());
                    field.typed_tags(&mut piece, false);
                    row.append(&piece);
                    piece.clear();
                    field.typed(&mut piece);
                    row.append(&piece);
                    if form.descriptions {
                        row.append(format!(":\"{description}\"").as_bytes());
                    }
                    if !row.append(b"\n") {
                        break;
                    }
                }
                Format::Json => {
                    if at != 0 {
                        out.push(b',');
                    }
                    let field_of = format!("{{\"field\":{{\"pos\":{at},\"name\":\"{name}\"}},");
                    out.extend_from_slice(field_of.as_bytes());
                    field.json_tags(&mut out);
                    field.json_value(&mut out);
                    out.push(b'}');
                }
            }
        }
        match form.format {
            Format::Plain => {
                row.append(b"\n");
            }
            Format::Typed => {}
            Format::Json => out.push(b']'),
        }
        out.extend_from_slice(&row.data);
    }
    if form.format == Format::Json {
        out.extend_from_slice(b"]\n");
    }
    out
}

/// Name and description.
const RESOLVER_COLUMNS: [(&str, &str); 18] = [
    ("id", "ID"),
    ("pid", "Parent ID"),
    ("sent", "Sent"),
    ("send_error", "Send error"),
    ("valid", "Valid"),
    ("update", "Update"),
    ("cname", "CNAME"),
    ("cname_error", "CNAME error"),
    ("any_err", "Any errors"),
    ("nx", "NX"),
    ("timeout", "Timeout"),
    ("refused", "Refused"),
    ("other", "Other"),
    ("invalid", "Invalid"),
    ("too_big", "Too big"),
    ("truncated", "Truncated"),
    ("tcp_fallback", "TCP fallback"),
    ("outdated", "Outdated"),
];
