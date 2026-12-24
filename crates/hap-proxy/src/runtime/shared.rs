//! What all threads see. The configuration does not change after start-up;
//! what does is in atomics and short locks.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};
use std::time::Instant;

use hap_config::env::Environment;
use hap_config::global::Global;
use hap_config::proxy::Proxy;
use hap_config::sections::http_errors::HttpErrors;
use hap_http::error_file::Limits;
use hap_http::h1::Options;
use hap_http::message::BUFFER_HEADER_SIZE;
use hap_sample::LocalTime;
use hap_sample::pattern::File;
use hap_sample::vars::{VarLimits, Vars};
use parking_lot::Mutex;
use tokio::sync::{Notify, watch};

use super::State;
use crate::balance::Balancer;
use crate::log::Logs;

/// Where a thread is in C's numbering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadInfo {
    /// From 0.
    pub index: usize,
    /// The thread group, from 0.
    pub group: usize,
}

/// The changing part of a proxy.
pub struct ProxyState {
    pub balancer: Balancer,
    /// Client connections it has now (`feconn`).
    pub connections: Arc<AtomicU32>,
    /// Connections it has accepted, as a frontend.
    pub accepted: AtomicU64,
    /// Streams it has taken, as a backend.
    pub streams: AtomicU64,
    /// Streams assigned to it now (`beconn`).
    pub current: AtomicU32,
}

pub struct Shared {
    pub global: Global,
    pub logs: Logs,
    pub proxies: Vec<Proxy>,
    pub states: Vec<ProxyState>,
    pub state: watch::Sender<State>,
    /// Told when a connection ends.
    pub released: Notify,
    /// Client connections of all proxies (`actconn`).
    pub connections: Arc<AtomicU32>,
    /// Connections of `stats socket` lines.
    pub cli_connections: Arc<AtomicU32>,
    /// Every connection, which a soft stop waits for (`jobs`).
    pub jobs: AtomicU32,
    /// Held while a connection is counted and accepted.
    pub accepting: Mutex<()>,
    /// `global.maxconn`
    pub max_connections: u32,
    /// Connections accepted in one go.
    pub max_accept: u32,
    /// `global.maxsock`
    pub max_fd: Option<i32>,
    pub limits: Limits,
    pub client_parser: Options,
    pub server_parser: Options,
    /// `tune.http.logurilen`
    pub uri_length: usize,
    pub proc_vars: Mutex<Vars>,
    pub var_limits: VarLimits,
    pub env: Environment,
    pub hostname: Vec<u8>,
    pub local_time: fn(i64) -> LocalTime,
    pub started: Instant,
    pub seed: u64,
    /// The pattern files, which `add-acl` and `set-map` change.
    pub patterns: Vec<Arc<File>>,
    /// The `http-errors` sections.
    pub http_errors: HttpErrors,
}

impl Shared {
    pub fn stopping(&self) -> bool {
        *self.state.borrow() == State::Stopping
    }

    /// The room of a message: a buffer less its header.
    pub fn message_capacity(&self) -> usize {
        (self.global.tune.bufsize as usize).saturating_sub(BUFFER_HEADER_SIZE)
    }

    /// What one read takes while a message head is awaited.
    pub fn head_read_limit(&self) -> usize {
        (self.global.tune.bufsize as usize)
            .saturating_sub(self.global.tune.max_rewrite.max(0) as usize)
    }

    /// What parsing may add to a message, which leaves rules
    /// `tune.maxrewrite`.
    pub fn payload_limit(&self) -> usize {
        self.message_capacity()
            .saturating_sub(self.global.tune.max_rewrite.max(0) as usize)
    }

    /// The file a rule names (`pat_ref_lookup`).
    pub fn pattern_file(&self, name: &[u8]) -> Option<&Arc<File>> {
        let path = match name {
            [b'f', b'i', b'l', b'e', b'@', path @ ..] | [b'o', b'p', b't', b'@', path @ ..]
                if !path.is_empty() =>
            {
                path
            }
            _ => name,
        };
        if path.is_empty() {
            return None;
        }
        self.patterns.iter().find(|file| file.name == path)
    }

    /// `maxconn` of a frontend, which defaults to the global one.
    pub fn frontend_limit(&self, proxy: usize) -> u32 {
        match self.proxies[proxy].max_conn {
            0 => self.max_connections,
            limit => limit,
        }
    }
}

/// Whether an address may be outside our own networks, which makes the
/// default HTTP hardening stricter (`is_ip_untrusted`).
pub fn is_untrusted(address: IpAddr) -> bool {
    let local_v4 = |v4: std::net::Ipv4Addr| {
        v4.octets()[0] == 0 || v4.is_loopback() || v4.is_private() || v4.is_link_local()
    };
    match address {
        IpAddr::V4(v4) => !local_v4(v4),
        IpAddr::V6(v6) => {
            let high = (u128::from(v6) >> 64) as u64;
            let low = u128::from(v6) as u64;
            if high != 0 {
                // unique local, link local and site local
                let local = high & 0xfe00_0000_0000_0000 == 0xfc00_0000_0000_0000
                    || high & 0xffc0_0000_0000_0000 == 0xfe80_0000_0000_0000
                    || high & 0xffc0_0000_0000_0000 == 0xfec0_0000_0000_0000;
                !local
            } else if low >> 32 != 0xffff {
                low > 1
            } else {
                !local_v4(std::net::Ipv4Addr::from(low as u32))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_local_addresses_are_trusted() {
        for trusted in [
            "127.0.0.1",
            "10.1.2.3",
            "::1",
            "fe80::1",
            "::ffff:192.168.0.1",
        ] {
            assert!(
                !is_untrusted(trusted.parse().expect("address")),
                "{trusted}"
            );
        }
        for public in ["8.8.8.8", "2001:db8::1", "::ffff:100.64.0.1"] {
            assert!(is_untrusted(public.parse().expect("address")), "{public}");
        }
    }
}
