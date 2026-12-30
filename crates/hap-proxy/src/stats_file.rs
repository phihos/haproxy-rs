//! `stats-file`: the counters of what has a GUID, written by `dump
//! stats-file` and put back at the start.
//! C: stats-file.c, stats.c: cli_io_handler_dump_stat_file()

use std::collections::HashMap;

use hap_config::global::StatsSection;
use hap_config::proxy::Caps;
use hap_config::proxy::options::Flags;

use crate::Owner;
use crate::cli::stats::columns::{PROXY, px};
use crate::cli::stats::proxy::{file_back, file_front, in_file};
use crate::runtime::Shared;
use crate::runtime::counters::{Backend, Frontend, epoch_seconds};

/// `#fe guid,` or `#be guid,` and the names of the side's counters.
fn header(out: &mut Vec<u8>, backend: bool) {
    let start: &[u8] = if backend { b"#be guid," } else { b"#fe guid," };
    out.extend_from_slice(start);
    let columns = PROXY.iter().enumerate();
    for (_, column) in columns.filter(|&(at, _)| in_file(at, backend)) {
        out.extend_from_slice(column.name.as_bytes());
        out.push(b',');
    }
    out.push(b'\n');
}

fn line(out: &mut Vec<u8>, guid: &[u8], values: impl FnOnce(&mut Vec<u8>)) {
    out.extend_from_slice(guid);
    out.push(b',');
    values(out);
    out.push(b'\n');
}

/// The listeners `proxy` counts for, each with its place among all.
fn listeners_of(shared: &Shared, proxy: usize) -> impl Iterator<Item = usize> {
    let counted = shared.proxies[proxy]
        .options
        .on
        .contains(Flags::SOCKET_STATS);
    let own = move |&at: &usize| matches!(shared.listeners[at].owner, Owner::Frontend { proxy: p, .. } if p == proxy);
    (0..shared.listeners.len())
        .filter(move |_| counted)
        .filter(own)
}

/// The frontend side of every proxy, then the backend side.
pub(crate) struct File {
    /// The backends' part has begun.
    backends: bool,
    /// The number of the proxy it is at.
    at: usize,
    /// The server which comes next, `None` before the proxy has begun.
    server: Option<usize>,
    started: bool,
}

impl File {
    pub(crate) fn new() -> File {
        File {
            backends: false,
            at: 0,
            server: None,
            started: false,
        }
    }

    /// Appends the next part, about a buffer of it, so that others get their
    /// turn between; false once there is no more.
    pub(crate) fn part(&mut self, shared: &Shared, out: &mut Vec<u8>) -> bool {
        let now = shared.clock.now();
        let size = shared.global.tune.bufsize as usize;
        if !std::mem::replace(&mut self.started, true) {
            header(out, false);
        }
        while out.len() < size {
            if self.at >= shared.proxies.len() {
                if self.backends {
                    return false;
                }
                (self.backends, self.at, self.server) = (true, 0, None);
                out.push(b'\n');
                header(out, true);
                continue;
            }
            let at = self.at;
            let proxy = &shared.proxies[at];
            let side = if self.backends { Caps::BE } else { Caps::FE };
            if shared.proxies.is_removed(at)
                || proxy.disabled
                || proxy.uuid == 0
                || !proxy.caps.contains(side)
            {
                (self.at, self.server) = (at + 1, None);
                continue;
            }
            if !self.backends {
                if let Some(guid) = &proxy.guid {
                    let counters = *shared.states[at].front.lock();
                    line(out, guid, |out| file_front(out, &counters, now));
                }
                for listener in listeners_of(shared, at) {
                    let listener = &shared.listeners[listener];
                    if let Some(guid) = &listener.guid {
                        let counters = *listener.counters.lock();
                        line(out, guid, |out| file_front(out, &counters, now));
                    }
                }
                self.at += 1;
                continue;
            }
            let next = proxy.servers.live_from(self.server.unwrap_or(0)).next();
            if let Some((number, server)) = next {
                self.server = Some(number + 1);
                if let Some(guid) = &server.settings.guid {
                    let counters = *shared.states[at].servers[number].counters.lock();
                    line(out, guid, |out| file_back(out, &counters, now));
                }
                continue;
            }
            if let Some(guid) = &proxy.guid {
                let counters = *shared.states[at].back.lock();
                line(out, guid, |out| file_back(out, &counters, now));
            }
            (self.at, self.server) = (at + 1, None);
        }
        true
    }
}

/// What a GUID names.
#[derive(Clone, Copy)]
enum Named {
    Proxy(usize),
    Server(usize, usize),
    Listener(usize),
}

/// What a column's values are read as, and put into.
#[derive(Debug, PartialEq, Eq)]
enum Value {
    /// `read_uint64()`, which stops at the highest.
    Counter(u64),
    /// `read_uint()`, which wraps: the rates and the ages.
    Short(u32),
}

/// `load_ctr()`: the value of column `at`, `None` unless it is all digits.
fn value(at: usize, text: &[u8]) -> Option<Value> {
    if !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let digits = text.iter().map(|c| c - b'0');
    Some(match at {
        px::RATE | px::REQ_RATE | px::CONN_RATE | px::LASTCHG | px::LASTSESS => {
            Value::Short(digits.fold(0u32, |n, d| n.wrapping_mul(10).wrapping_add(d.into())))
        }
        _ => {
            Value::Counter(digits.fold(0u64, |n, d| n.saturating_mul(10).saturating_add(d.into())))
        }
    })
}

fn load_front(c: &mut Frontend, at: usize, value: Value, now: u64) {
    let value = match value {
        Value::Counter(value) => value,
        Value::Short(value) => {
            let rate = match at {
                px::RATE => &mut c.session_rate,
                px::REQ_RATE => &mut c.request_rate,
                px::CONN_RATE => &mut c.conn_rate,
                _ => return,
            };
            return rate.now.preload(now, value);
        }
    };
    let counter = match at {
        px::STOT => &mut c.sessions,
        px::BIN | px::REQ_IN => &mut c.bytes.req_in,
        px::BOUT | px::RES_IN => &mut c.bytes.res_in,
        px::REQ_OUT => &mut c.bytes.req_out,
        px::RES_OUT => &mut c.bytes.res_out,
        px::DREQ => &mut c.denied_requests,
        px::DRESP => &mut c.denied_responses,
        px::DCON => &mut c.denied_connections,
        px::DSES => &mut c.denied_sessions,
        px::EREQ => &mut c.failed_requests,
        px::CONN_TOT => &mut c.connections,
        px::INTERCEPTED => &mut c.intercepted,
        px::CACHE_LOOKUPS => &mut c.cache_lookups,
        px::CACHE_HITS => &mut c.cache_hits,
        px::CACHE_HINT_HITS => &mut c.cache_hint_hits,
        px::HRSP_1XX..=px::HRSP_5XX => &mut c.responses[at - px::HRSP_1XX + 1],
        px::HRSP_OTHER => &mut c.responses[0],
        // As `file_front` reads it.
        px::REQ_TOT => &mut c.server_aborts,
        px::WREW => &mut c.failed_rewrites,
        px::EINT => &mut c.internal_errors,
        px::H1SESS => &mut c.h1_sessions,
        px::H2SESS => &mut c.h2_sessions,
        px::H3SESS => &mut c.h3_sessions,
        px::COMP_IN => &mut c.compressed_in,
        px::COMP_OUT => &mut c.compressed_out,
        px::COMP_BYP => &mut c.bypassed,
        px::COMP_RSP => &mut c.compressed_responses,
        px::REQ_OTHER => &mut c.requests[0],
        px::H1REQ => &mut c.requests[1],
        px::H2REQ => &mut c.requests[2],
        px::H3REQ => &mut c.requests[3],
        _ => return,
    };
    *counter = value;
}

fn load_back(c: &mut Backend, at: usize, value: Value, now: u64) {
    let value = match value {
        Value::Counter(value) => value,
        Value::Short(value) => {
            // C keeps when it was, in 32 bits.
            let since = u64::from((epoch_seconds() as u32).wrapping_sub(value));
            match at {
                px::RATE => c.session_rate.now.preload(now, value),
                px::LASTCHG => c.loaded_change = Some(since),
                px::LASTSESS => c.last_session = since,
                _ => {}
            }
            return;
        }
    };
    let counter = match at {
        px::STOT => &mut c.sessions,
        px::BIN | px::REQ_IN => &mut c.bytes.req_in,
        px::BOUT | px::RES_IN => &mut c.bytes.res_in,
        px::REQ_OUT => &mut c.bytes.req_out,
        px::RES_OUT => &mut c.bytes.res_out,
        px::DREQ => &mut c.denied_requests,
        px::DRESP => &mut c.denied_responses,
        px::ECON => &mut c.failed_connections,
        px::ERESP => &mut c.failed_responses,
        px::WRETR => &mut c.retries,
        px::WREDIS => &mut c.redispatches,
        px::CHKFAIL => &mut c.failed_checks,
        px::CHKDOWN => &mut c.down_transitions,
        px::LBTOT => &mut c.balanced,
        px::HRSP_1XX..=px::HRSP_5XX => &mut c.responses[at - px::HRSP_1XX + 1],
        px::HRSP_OTHER => &mut c.responses[0],
        px::HANAFAIL => &mut c.failed_hana,
        px::REQ_TOT => &mut c.requests,
        px::CLI_ABRT => &mut c.client_aborts,
        px::SRV_ABRT => &mut c.server_aborts,
        px::COMP_IN => &mut c.compressed_in,
        px::COMP_OUT => &mut c.compressed_out,
        px::COMP_BYP => &mut c.bypassed,
        px::COMP_RSP => &mut c.compressed_responses,
        px::WREW => &mut c.failed_rewrites,
        px::CONNECT => &mut c.connects,
        px::REUSE => &mut c.reuses,
        px::CACHE_LOOKUPS => &mut c.cache_lookups,
        px::CACHE_HITS => &mut c.cache_hits,
        px::EINT => &mut c.internal_errors,
        px::CACHE_HINT_HITS => &mut c.cache_hint_hits,
        _ => return,
    };
    *counter = value;
}

/// The columns a header names, `None` for one the side does not have.
fn columns(names: &[Vec<u8>], backend: bool) -> Vec<Option<usize>> {
    let find = |name: &Vec<u8>| {
        let at = PROXY.iter().position(|c| c.name.as_bytes() == name)?;
        in_file(at, backend).then_some(at)
    };
    // `STAT_FILE_MAX_COL_COUNT`
    names.iter().take(2 * PROXY.len()).map(find).collect()
}

/// Puts what `stats-file` said into the counters, before anything counts
/// (`apply_stats_file()`). Its warnings have been said.
pub(crate) fn load(shared: &Shared, sections: &[StatsSection]) {
    if sections.is_empty() {
        return;
    }
    let mut named: HashMap<&[u8], Named> = HashMap::new();
    for (at, proxy) in shared.proxies.live() {
        if let Some(guid) = &proxy.guid {
            named.insert(guid, Named::Proxy(at));
        }
        for (number, server) in proxy.servers.live() {
            if let Some(guid) = &server.settings.guid {
                named.insert(guid, Named::Server(at, number));
            }
        }
    }
    for (at, listener) in shared.listeners.iter().enumerate() {
        if let Some(guid) = &listener.guid {
            named.insert(guid, Named::Listener(at));
        }
    }
    let now = shared.clock.now();
    for section in sections {
        let columns = columns(&section.columns, section.backend);
        for line in &section.lines {
            let mut tokens = line.split(|&c| c == b',');
            let Some(&found) = tokens.next().and_then(|guid| named.get(guid)) else {
                continue;
            };
            let values = columns
                .iter()
                .zip(tokens)
                .filter_map(|(&at, text)| Some((at?, text)))
                .filter(|(_, text)| !text.is_empty())
                .filter_map(|(at, text)| Some((at, value(at, text)?)));
            match found {
                Named::Proxy(at) => {
                    let caps = shared.proxies[at].caps;
                    if section.backend && caps.contains(Caps::BE) {
                        let mut counters = shared.states[at].back.lock();
                        values.for_each(|(c, v)| load_back(&mut counters, c, v, now));
                    } else if !section.backend && caps.contains(Caps::FE) {
                        let mut counters = shared.states[at].front.lock();
                        values.for_each(|(c, v)| load_front(&mut counters, c, v, now));
                    }
                }
                Named::Server(at, number) if section.backend => {
                    let mut counters = shared.states[at].servers[number].counters.lock();
                    values.for_each(|(c, v)| load_back(&mut counters, c, v, now));
                }
                Named::Listener(at) if !section.backend => {
                    let listener = &shared.listeners[at];
                    // Without `option socket-stats` it has no counters.
                    let Owner::Frontend { proxy, .. } = listener.owner else {
                        continue;
                    };
                    let options = &shared.proxies[proxy].options;
                    if options.on.contains(Flags::SOCKET_STATS) {
                        let mut counters = listener.counters.lock();
                        values.for_each(|(c, v)| load_front(&mut counters, c, v, now));
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_digits_and_nothing_else() {
        assert_eq!(value(px::STOT, b"12"), Some(Value::Counter(12)));
        assert_eq!(value(px::STOT, b"-1"), None);
        assert_eq!(value(px::STOT, b"1 "), None);
        let long = b"99999999999999999999999";
        assert_eq!(value(px::STOT, long), Some(Value::Counter(u64::MAX)));
        assert_eq!(value(px::RATE, b"4294967297"), Some(Value::Short(1)));
    }

    #[test]
    fn a_header_keeps_the_places_of_its_names() {
        let names = ["stot", "unknown", "econ", "ereq"].map(|n| n.as_bytes().to_vec());
        assert_eq!(
            columns(&names, false),
            [Some(px::STOT), None, None, Some(px::EREQ)]
        );
        assert_eq!(
            columns(&names, true),
            [Some(px::STOT), None, Some(px::ECON), None]
        );
    }
}
