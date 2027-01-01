//! What all threads see. The configuration does not change after start-up;
//! what does is in atomics and short locks.

use hap_core::netns::Netns;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::filters::load;
use hap_config::diag::StartupLog;
use hap_config::env::Environment;
use hap_config::global::Global;
use hap_config::proxy::Proxy;
use hap_config::sections::http_errors::HttpErrors;
use hap_core::addr::Address;
use hap_core::slots::Slots;
use hap_http::error_file::Limits;
use hap_http::h1::Options;
use hap_http::h1::serialize::CaseMap;
use hap_http::message::BUFFER_HEADER_SIZE;
use hap_net::{BindOptions, Endpoint, Receiver};
use hap_sample::LocalTime;
use hap_sample::Measure;
use hap_sample::pattern::File;
use hap_sample::vars::{VarLimits, Vars};
use parking_lot::Mutex;
use tokio::sync::{Notify, watch};

use super::State;
use super::counters::{self, Clock};
use crate::balance::Balancer;
use crate::filters::Rates;
use crate::filters::cache::Caches;
use crate::log::Logs;
use crate::persistence;
use crate::resolvers::Resolvers;
use crate::server::queue::Queues;
use crate::server::state::ServerState;
use crate::{Owner, ProcessInfo};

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
    /// Connections accepted which have not yet had the chance to become a
    /// session, or to be refused, which `rate-limit sessions` counts with.
    pub arriving: AtomicU32,
    /// Streams it has taken, as a backend.
    pub streams: AtomicU64,
    /// Streams assigned to it now (`beconn`).
    pub current: Arc<AtomicU32>,
    pub front: counters::Counted<counters::Frontend>,
    pub back: counters::Counted<counters::Backend>,
    /// Of its HTTP/1 connections with clients and with servers.
    pub h1_front: Arc<counters::H1>,
    pub h1_back: Arc<counters::H1>,
    /// One per server, in order.
    pub servers: Slots<ServerState>,
    /// Where servers were last found by name.
    pub(crate) names: Mutex<HashMap<Vec<u8>, usize>>,
    /// Seconds the backend has had no server, without the current time.
    pub down_time: Mutex<u64>,
    /// The streams which wait for a server.
    pub queues: Mutex<Queues>,
    /// `fullconn`
    pub full_conn: u32,
    /// `set maxconn frontend`; 0 is the global limit.
    pub max_conn: AtomicU32,
    status: AtomicU8,
    /// `PR_FL_TO_PURGE`: to be removed once nothing uses it.
    pub to_purge: AtomicBool,
    /// The servers' cookies.
    pub(crate) cookies: persistence::Cookies,
    /// `be-unpublished`, `unpublish backend`: switching rules pass it by.
    pub unpublished: AtomicBool,
    /// What `show errors` has of it.
    pub(crate) captures: crate::cli::errors::Captures,
}

/// Whether a frontend's listeners accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Open,
    /// `disable frontend`
    Paused,
    /// `shutdown frontend`
    Stopped,
}

impl ProxyState {
    /// Whether it waits to be removed.
    pub fn is_purged(&self) -> bool {
        self.to_purge.load(Ordering::Relaxed)
    }

    pub fn new(proxy: &Proxy, groups: usize, threads: usize) -> ProxyState {
        let balancer = Balancer::new(proxy, groups);
        let current = balancer.load().streams.clone();
        ProxyState {
            arriving: AtomicU32::new(0),
            balancer,
            connections: Arc::new(AtomicU32::new(0)),
            accepted: AtomicU64::new(0),
            streams: AtomicU64::new(0),
            current,
            front: counters::Counted::default(),
            h1_front: Arc::default(),
            h1_back: Arc::default(),
            back: counters::Counted::new(counters::Backend {
                last_change: counters::epoch_seconds(),
                ..counters::Backend::default()
            }),
            servers: proxy
                .servers
                .iter()
                .map(|server| ServerState::new(server, threads))
                .collect(),
            names: Mutex::default(),
            down_time: Mutex::new(0),
            queues: Mutex::new(Queues::new(proxy.servers.len(), groups)),
            full_conn: proxy.connections.full_conn,
            max_conn: AtomicU32::new(proxy.max_conn),
            status: AtomicU8::new(0),
            cookies: persistence::Cookies::new(proxy),
            unpublished: AtomicBool::new(proxy.unpublished),
            to_purge: AtomicBool::new(false),
            captures: Default::default(),
        }
    }

    pub fn status(&self) -> Status {
        match self.status.load(Ordering::Acquire) {
            0 => Status::Open,
            1 => Status::Paused,
            _ => Status::Stopped,
        }
    }

    pub fn set_status(&self, status: Status) {
        let value = match status {
            Status::Open => 0,
            Status::Paused => 1,
            Status::Stopped => 2,
        };
        self.status.store(value, Ordering::Release);
    }
}

/// One listening socket.
pub struct ListenerState {
    /// The thread group, from 0, and the threads of it which accept, as
    /// `show fd` has them. Set once the socket is there.
    pub(crate) polled: (usize, u64),
    pub owner: Owner,
    /// Where it listens.
    pub endpoint: Endpoint,
    /// Its number within its frontend (`luid`).
    pub number: u32,
    /// The `guid-prefix` of its `bind` line, `-` and its place among the
    /// line's listeners.
    pub guid: Option<Vec<u8>>,
    /// Another descriptor of the socket, to stop it with; gone once the
    /// frontend is.
    pub socket: Mutex<Option<Receiver>>,
    pub counters: counters::Counted<counters::Frontend>,
    /// Connections it has now.
    pub connections: Arc<AtomicU32>,
    pub max_connections: u32,
    /// Paused: nothing is accepted from it until it is resumed.
    pub suspended: AtomicBool,
    /// `namespace` of its `bind` line.
    pub netns: Option<Arc<Netns>>,
    /// What to bind it again with, while an abstract socket is unbound.
    pub unbound: Mutex<Option<Arc<BindOptions>>>,
}

impl ListenerState {
    /// The name of its protocol.
    pub fn protocol(&self) -> &'static str {
        let datagram = self.endpoint.datagram;
        // Those of `dgram-bind`; the other datagrams are QUIC's.
        let plain = matches!(self.owner, Owner::Forward { .. });
        let mptcp = self.endpoint.mptcp;
        match self.endpoint.address {
            Address::V4(_) if datagram && plain => "udp4",
            Address::V6(_) if datagram && plain => "udp6",
            Address::Abns(_) if datagram => "abns_dgram",
            Address::Abnsz(_) if datagram => "abnsz_dgram",
            Address::Unix(_) if datagram => "uxdg",
            Address::V4(_) if datagram => "quic4",
            Address::V6(_) if datagram => "quic6",
            Address::V4(_) if mptcp => "mptcpv4",
            Address::V6(_) if mptcp => "mptcpv6",
            Address::V4(_) => "tcpv4",
            Address::V6(_) => "tcpv6",
            Address::Sockpair(_) => "sockpair",
            Address::Rhttp => "rev",
            Address::Abns(_) => "abns_stream",
            Address::Abnsz(_) => "abnsz_stream",
            _ => "unix_stream",
        }
    }
}

/// What the process counts as a whole.
#[derive(Debug, Default, Clone, Copy)]
pub struct Totals {
    /// `totalconn`
    pub connections: u64,
    pub conn_rate: counters::Rate,
    pub session_rate: counters::Rate,
    /// TLS connections accepted, and handshakes which needed the key.
    pub ssl_rate: counters::Rate,
    pub ssl_key_rate: counters::Rate,
    /// And those with servers.
    pub ssl_be_key_rate: counters::Rate,
    /// Streams now and ever, those of command line connections included.
    pub current_streams: u32,
    pub streams: u64,
    /// Times a connection found `global.maxconn` reached.
    pub maxconn_reached: u32,
}

/// The stored limit of a frontend which `set maxconn frontend` has set to 0: it
/// accepts nothing, where 0 is otherwise no limit of its own. No command takes
/// a number this large.
pub(crate) const NO_CONNECTION: u32 = u32::MAX;

pub struct Shared {
    /// The namespaces the configuration names.
    pub(crate) netns: Vec<Arc<Netns>>,
    /// Names resolved at run time.
    pub resolvers: Resolvers,
    /// What the QUIC listeners share.
    pub(crate) quic: crate::quic::Quic,
    /// Held while the state of a server changes: of that one and, in the same
    /// hold, of those which track it.
    pub changes: Mutex<()>,
    pub global: Global,
    /// The pipes, and what goes through them.
    pub(crate) splicing: Arc<crate::splicing::Splicing>,
    /// The Lua states.
    pub(crate) lua: crate::lua::Engine,
    /// What `httpclient` and Lua send requests with.
    pub(crate) http_client: Option<crate::httpclient::Client>,
    pub(crate) acme: crate::acme::Acme,
    /// The places of the proxies the clients have, which no listing has.
    pub(crate) internal_proxies: std::ops::Range<usize>,
    pub default_filters: Vec<(Vec<u8>, hap_config::filters::Filters)>,
    /// Nothing but logs goes to standard error (`-q`, or in the background).
    pub quiet: bool,
    pub master_id: Option<Vec<u8>>,
    /// `show startup-logs`
    pub startup_log: Arc<OnceLock<StartupLog>>,
    /// The group of each thread and the percentage of its time it slept.
    pub idle: Box<[(usize, AtomicU8)]>,
    /// What each thread counts for `show activity` and `show threads`.
    pub(crate) activity: Box<[crate::cli::engine::Activity]>,
    /// `worker_id`
    pub worker_id: Vec<u8>,
    /// `-d` has each stream written about.
    pub traces: bool,
    pub accounts: crate::auth::Accounts,
    /// The `http-hardening` profiles, which `set http-hardening` changes.
    pub hardening: hap_config::sections::hardening::Profiles,
    pub logs: Logs,
    pub(crate) spoe: crate::filters::spoe::Agents,
    pub proxies: Slots<Proxy>,
    pub states: Slots<ProxyState>,
    /// What `add server` reads its line with; `None` in tests.
    pub runtime: Mutex<Option<Box<hap_config::dynamic::Runtime>>>,
    /// The uninterruptible commands under way, each told when it is killed.
    pub cli_jobs: Mutex<Vec<Arc<Notify>>>,
    /// When the configuration was done with, from which the first checks are
    /// timed (`now_ms` in C's `start_checks()`). What takes the start longer
    /// after that, such as a `register_init`, delays none of them.
    pub(crate) checks_from: tokio::time::Instant,
    /// The servers added at run time whose check tasks are to be started.
    pub new_checks: Mutex<Vec<(usize, usize)>>,
    pub check_added: Notify,
    /// Told when something waits to be purged.
    pub purge: Notify,
    /// Counts the times a server has been removed (`srv_id_reuse_cnt`), which
    /// a server added later is told apart by.
    pub removed_servers: AtomicU32,
    /// The lowest number for the next backend made by `add backend`
    /// (`dynpx_next_id`).
    pub next_backend: AtomicU32,
    /// Changed by [`Shared::enter`], and waited for by those who subscribe.
    pub state: watch::Sender<State>,
    /// `state` for those who only look, several times a request: the channel is
    /// looked into behind a lock.
    pub stage: AtomicU8,
    /// Until when a soft stop spreads the closing of idle connections
    /// (`close_spread_end`), with `close-spread-time`.
    pub close_spread_end: Mutex<Option<Instant>>,
    /// Every listener of `GLOBAL` is paused.
    pub cli_paused: AtomicBool,
    /// `shutdown frontend #0` has closed them.
    pub cli_stopped: AtomicBool,
    /// The `maxconn` of `GLOBAL`, which `set maxconn frontend #0` changes.
    pub cli_max_conn: AtomicU32,
    /// Told when a connection ends.
    pub released: Notify,
    /// Messages refused or captured so far, which numbers them
    /// (`error_snapshot_id`).
    pub error_count: AtomicU32,
    /// Client connections of all proxies (`actconn`).
    pub connections: Arc<AtomicU32>,
    /// Connections of `stats socket` lines.
    pub cli_connections: Arc<AtomicU32>,
    /// Open connections to servers, idle ones included.
    pub server_connections: AtomicU32,
    /// Every connection, which a soft stop waits for (`jobs`).
    pub jobs: AtomicU32,
    /// The tasks of a master which runs the commands of a worker, besides
    /// those of any process.
    pub(crate) master_tasks: AtomicU32,
    /// Who still has a descriptor of a socket which a soft stop closes.
    pub(crate) listening: crate::listener::Listening,
    /// Held while a connection is counted and accepted.
    pub accepting: Mutex<()>,
    /// `global.maxconn`, which the command line may change.
    pub max_connections: AtomicU32,
    /// The most `global.maxconn` may be (`hardmaxconn`).
    pub hard_max_connections: u32,
    /// `set rate-limit connections global` and `sessions`, 0 for none.
    pub conn_rate_limit: AtomicU32,
    pub session_rate_limit: AtomicU32,
    /// [`ProxyState::arriving`] of all frontends.
    pub arriving: AtomicU32,
    /// `set rate-limit ssl-sessions global`
    pub ssl_rate_limit: AtomicU32,
    /// `set rate-limit http-compression global`, in bytes a second.
    pub compression_rate_limit: AtomicU32,
    pub compression: Rates,
    /// The `cache` sections.
    pub(crate) caches: Caches,
    /// The `fcgi-app` of each backend, by its index.
    pub(crate) fcgi: Vec<Option<Arc<crate::fcgi::App>>>,
    /// `set anon global-key`
    pub anon_key: AtomicU32,
    pub listeners: Vec<ListenerState>,
    /// The `bind rhttp@` lines among them.
    pub(crate) reverse: Vec<Arc<crate::rhttp::Listener>>,
    /// `global.nbthread` and `global.thread-groups`
    pub threads: u32,
    pub thread_groups: u32,
    pub totals: Mutex<Totals>,
    /// Warnings said so far (`tot_warnings`).
    pub warnings: AtomicU32,
    pub clock: Clock,
    /// The stick tables.
    pub(crate) tables: crate::stick::Tables,
    /// The `peers` sections at work.
    pub(crate) peers: crate::peers::Peers,
    pub process: ProcessInfo,
    pub(crate) developer: crate::Developer,
    /// The watch over the threads.
    pub(crate) watch: crate::watchdog::Watch,
    /// Connections accepted in one go.
    pub max_accept: u32,
    /// `global.maxsock`
    pub max_fd: Option<i32>,
    pub limits: Limits,
    pub client_parser: Options,
    pub server_parser: Options,
    /// The spellings of `h1-case-adjust`.
    pub case_map: Arc<CaseMap>,
    /// `tune.http.logurilen`
    pub uri_length: usize,
    pub proc_vars: Mutex<Vars>,
    /// `Tainted`: what has been used that bug reports should know of.
    pub tainted: AtomicU32,
    /// Where the revisions of the servers added at run time come from.
    pub(crate) server_removals: AtomicU64,
    pub(crate) streams: Arc<crate::stream::registry::Registry>,
    /// Whether tasks are profiled, which each stream asks as it starts.
    pub(crate) profiled: std::sync::atomic::AtomicBool,
    /// `set profiling`
    pub(crate) profiling: Mutex<crate::cli::debug::Measured>,
    /// `DebugCommandsIssued`
    pub debug_commands: AtomicU32,
    pub var_limits: VarLimits,
    pub env: Environment,
    pub hostname: Vec<u8>,
    pub local_time: fn(i64) -> LocalTime,
    /// Prepares the command of an external check.
    pub child_setup: crate::ChildSetup,
    pub started: Instant,
    pub seed: u64,
    /// What the `bind` lines with TLS serve.
    pub tls: crate::tls::Tls,
    /// The keys and settings of the converters of tokens.
    pub jwt: hap_tls::jose::Jwt,
    /// The pattern files, which `add-acl` and `set-map` change.
    pub patterns: Vec<Arc<File>>,
    /// The `http-errors` sections.
    pub http_errors: HttpErrors,
}

impl Shared {
    /// Whether the logs of the frontend `proxy` need its connections' transport
    /// to the end (`CO_FL_XPRT_TRACKED`).
    pub(crate) fn transport_tracked(&self, proxy: usize) -> bool {
        self.logs.proxies[proxy]
            .needs
            .contains(crate::log::Needs::XPRT)
    }

    /// The figures of the process, which any expression may ask for.
    pub fn measure(&self, what: Measure) -> Option<i64> {
        let value = match what {
            Measure::Connections => self.connections.load(Ordering::Relaxed),
            Measure::H2Enabled => self.global.tune.h2_frontend.into(),
            Measure::CpuUsageThread => 100 - u32::from(load::idle_percent().min(100)),
            Measure::CpuUsageGroup => {
                let own = load::group();
                let idle = self.idle.iter().filter(|(group, _)| *group == own);
                load::busy_percent(idle.map(|(_, idle)| idle.load(Ordering::Relaxed)))
            }
            Measure::CpuUsageProcess => {
                load::busy_percent(self.idle.iter().map(|(_, i)| i.load(Ordering::Relaxed)))
            }
            _ => return None,
        };
        Some(value.into())
    }

    /// Whether a connection of a stopping proxy is closed when it is looked
    /// at now (`h1_process`, `h2_process`): always, or never where
    /// `close-spread-time infinite` leaves that to the peer, or with a window
    /// more likely the further it is gone.
    pub fn closes_now(&self) -> bool {
        let Some(end) = *self.close_spread_end.lock() else {
            return self.global.active_close;
        };
        let remaining = end.saturating_duration_since(Instant::now());
        let window = Duration::from_millis(self.global.close_spread_ms.into());
        remaining.is_zero() || remaining <= crate::h2::within(window)
    }

    /// [`Shared::closing`] and [`Shared::closes_now`].
    pub fn closes(&self, proxy: usize) -> bool {
        self.closing(proxy) && self.closes_now()
    }

    /// Whether a stopping proxy keeps no connection to a server: not where
    /// closing them is spread or left to the peers.
    pub fn leaves(&self, proxy: usize) -> bool {
        self.closing(proxy) && self.global.active_close && self.close_spread_end.lock().is_none()
    }

    /// `stopping`, which is set during `grace` already.
    pub fn stopping(&self) -> bool {
        self.stage.load(Ordering::Acquire) != State::Running as u8
    }

    /// Whether the soft stop has stopped listeners and proxies.
    pub fn stops_proxies(&self) -> bool {
        self.stage.load(Ordering::Acquire) >= State::Stopping as u8
    }

    /// Goes on to `state`, and wakes those who wait for it.
    pub(crate) fn enter(&self, state: State) {
        self.stage.store(state as u8, Ordering::Release);
        self.state.send_replace(state);
    }

    /// Whether connections of the proxy are no longer to be kept: the process
    /// is stopping or `shutdown frontend` has stopped the proxy
    /// (`PR_FL_STOPPED`). A paused one keeps them.
    pub fn closing(&self, proxy: usize) -> bool {
        self.stops_proxies() || self.states[proxy].status() == Status::Stopped
    }

    /// The room of a message: a buffer less its header.
    pub fn message_capacity(&self) -> usize {
        (self.global.tune.bufsize as usize).saturating_sub(BUFFER_HEADER_SIZE)
    }

    /// The room of a message in a buffer of `tune.bufsize.large`, if there
    /// are any.
    pub fn large_capacity(&self) -> Option<usize> {
        let size = self.global.tune.bufsize_large as usize;
        (size != 0).then(|| size.saturating_sub(BUFFER_HEADER_SIZE))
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

    /// The proxy of this name, which a section of defaults is not.
    pub fn proxy_named(&self, name: &[u8]) -> Option<usize> {
        let mut found = self.proxies.live();
        found.find(|(_, p)| p.name == name).map(|(at, _)| at)
    }

    /// The file a rule names (`pat_ref_lookup`).
    pub fn pattern_file(&self, name: &[u8]) -> Option<&Arc<File>> {
        hap_sample::pattern::lookup_name(&self.patterns, name)
    }

    /// `maxconn` of a frontend, which defaults to the global one.
    pub fn frontend_limit(&self, proxy: usize) -> u32 {
        match self.accept_limit(proxy) {
            NO_CONNECTION => 0,
            limit => limit,
        }
    }

    /// The same as the listeners hold to it, which may be [`NO_CONNECTION`].
    pub fn accept_limit(&self, proxy: usize) -> u32 {
        match self.states[proxy].max_conn.load(Ordering::Relaxed) {
            0 => self.max_connections.load(Ordering::Relaxed),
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
