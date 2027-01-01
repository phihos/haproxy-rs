//! The proxy runtime: it takes the configuration and the sockets start-up has
//! bound, and serves until it is told to stop.
//!
//! One module per part, each owned by the items that extend it:
//!
//! - [`runtime`]: threads, shared state, signals, soft stop.
//! - [`listener`]: accepting, with the connection limits as backpressure.
//! - [`session`]: a client connection; HTTP/1 keep-alive creates a stream per
//!   request.
//! - [`stream`]: one transaction, phase by phase in C's analyser order, then
//!   forwarding and tunnels.
//! - [`h1`]: HTTP/1 framing and connection modes on both sides (parsing is in
//!   `hap-http`).
//! - [`http_rules`]: the actions of `http-request` and `http-response`.
//! - [`balance`]: choosing the server.
//! - [`server`]: connecting, timeouts and retries.
//! - [`checks`]: health checks; they change what `balance` may choose.
//! - [`errors`]: the responses the proxy makes itself.
//! - [`log`]: the `log` lines and the logging of streams.
//! - [`cli`]: `stats socket`: the command line interface, `show stat` and
//!   `show info`.
//! - [`tcp`]: `mode tcp`, `tcp-request` and `tcp-response` rules, and what a
//!   connection goes through before it is a session.
//!
//! Parts to come, and where they plug in:
//!
//! - `stats`: counters and the statistics page; `runtime::ProxyState` holds
//!   the counters, the page intercepts in `stream::phases`.

mod auth;
mod balance;
mod checks;
mod cli;
mod clock;
/// How the command line of the `stats socket` lines reads and lists commands,
/// for the master's, which has its own commands.
pub mod command_line {
    pub use crate::cli::command::{Listed, listed, usage};
    pub use crate::cli::input::{Command, Input, Line, MAX_ARGS, Parsed, words};
}
/// What `mcli-debug-mode on` gives a client of the master.
pub mod debug_mode {
    pub use crate::cli::master::{Listed, Listing, Master, Session, State, knows, marks_messages};
}
mod acme;
mod errors;
mod fcgi;
mod filters;
mod h1;
mod h2;
mod haterm;
mod http_rules;
mod httpclient;
mod listener;
mod log;
mod lua;
mod ocsp;
mod peers;
pub use log::forked as log_forked;
use lua::StartedFilter;
pub use lua::boot::PostInitError;
pub use lua::{Mailers, mailers};
mod persistence;
mod quic;
mod resolvers;
mod rhttp;
pub use rhttp::target as rhttp_target;
mod ring;
mod runtime;
pub use runtime::shm_stats;
mod server;
mod service;
mod services;
mod session;
mod splicing;
mod spop;
mod stats_file;
mod stick;
mod stream;
mod tcp;
#[cfg(test)]
mod tests;
pub mod tls;
mod trace;
mod usermsgs;
mod watchdog;
pub use watchdog::{traceback, traceback_wanted};

use hap_core::netns::Netns;
use hap_core::slots::Slots;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use hap_config::bind::Member;
use hap_config::diag::StartupLog;
use hap_config::env::Environment;
use hap_config::global::Global;
use hap_config::proxy::options::Flags;
use hap_config::proxy::{Caps, Proxy, Target};
use hap_config::sections::cache::CacheSection;
use hap_config::sections::http_errors::HttpErrors;
use hap_core::addr::Address;
use hap_http::error_file::Limits;
use hap_http::h1::serialize::CaseMap;
use hap_http::h1::{Options, Violations};
use hap_net::{Endpoint, Receiver};
use hap_sample::LocalTime;
use hap_sample::pattern::File as PatternFile;
use hap_sample::vars::{VarLimits, Vars};
use parking_lot::Mutex;
use tokio::sync::{Notify, watch};

/// What filters have to say after `-c`, which has initialized none (`trace_deinit`).
pub fn filters_checked(proxies: &[Proxy]) {
    filters::trace::checked(proxies);
}

/// What filters have to say at start, once the configuration is checked and
/// before the limits are computed (`trace_init`).
pub fn filters_initialized(proxies: &[Proxy]) {
    filters::trace::initialized(proxies);
}

pub use runtime::ThreadInfo;
pub use stream::context::utc;

use listener::Socket;
use runtime::counters::{self, Clock};
use runtime::{ListenerState, ProxyState, Shared, State, Totals};
use server::idle::Place;

/// What a socket listens for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// The `bind` line at `bind` of the proxy at `proxy`.
    Frontend { proxy: usize, bind: usize },
    /// A `stats socket` line.
    Cli { bind: usize },
    /// The `bind` or `dgram-bind` line at `bind` of the `log-forward` section
    /// at `section`.
    Forward { section: usize, bind: usize },
    /// A `bind` line of a `peers` section.
    Peers { section: usize, bind: usize },
}

/// What `show dev` answers, gathered at start: the text before the two names
/// which `set anon` hashes, and what follows them.
#[derive(Debug, Clone, Default)]
pub struct Developer {
    pub head: Vec<u8>,
    pub node_name: Vec<u8>,
    pub distro: Vec<u8>,
    pub tail: Vec<u8>,
}

/// What start-up knows of the process, which `show info` reports.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessInfo {
    /// `maxpipes`
    pub max_pipes: u32,
    /// The descriptor limit in force (`Ulimit-n`).
    pub ulimit_n: u64,
    /// `global.maxsock`
    pub max_sockets: u64,
    /// `global.hardmaxconn`
    pub hard_max_conn: u32,
    /// The `-m` limit in megabytes, 0 for none.
    pub memory_mb: u64,
    /// Warnings start-up has said.
    pub warnings: u32,
    /// How long start-up took.
    pub boot_ms: u64,
    /// Listeners which are not among the sockets: those of the master.
    pub listeners: u32,
}

/// The program of one run of an external check.
pub struct Program<'a> {
    /// `external-check command`, searched for in `PATH` of `environment` if it
    /// has no slash.
    pub command: &'a [u8],
    pub args: [&'a [u8]; 4],
    /// `name=value`, in the order the program sees them.
    pub environment: Vec<std::ffi::CString>,
}

/// Starts such a program as a process of ours and gives its number. It does not
/// wait for the program to run: one which cannot be run ends with code 255.
pub type ChildSetup = Arc<dyn Fn(Program<'_>) -> std::io::Result<i32> + Send + Sync>;

/// Everything start-up hands over.
pub struct Setup {
    /// The namespaces the configuration names, their files open.
    pub netns: Vec<Arc<Netns>>,
    pub process: ProcessInfo,
    pub developer: Developer,
    /// TLS of the `bind` lines.
    pub tls: tls::Tls,
    pub global: Global,
    pub proxies: Vec<Proxy>,
    /// The internal proxies of the HTTP client, that of the command line and
    /// Lua first.
    pub http_clients: Vec<Proxy>,
    /// The `acme` sections.
    pub acme: Vec<hap_config::sections::acme::AcmeSection>,
    /// What `add server` reads with.
    pub runtime: Option<Box<hap_config::dynamic::Runtime>>,
    /// The environment as the configuration left it.
    pub env: Environment,
    pub hostname: Vec<u8>,
    /// The threads in C's order.
    pub threads: Vec<ThreadInfo>,
    /// The listening sockets.
    pub sockets: Vec<(Owner, Option<Receiver>, Option<Member>)>,
    /// The effective `global.maxconn`.
    pub max_conn: u32,
    /// `global.maxsock`
    pub max_fd: Option<i32>,
    /// Converts to local time, which needs the system.
    pub local_time: fn(i64) -> LocalTime,
    /// How only the binary may start the program of an external check: with
    /// which descriptors, limits and signals.
    pub child_setup: ChildSetup,
    /// Run first in every thread: what only the binary may do to it.
    pub on_thread_start: Arc<dyn Fn(usize) + Send + Sync>,
    /// Run in the main thread once all threads run.
    pub on_threads_started: Box<dyn FnOnce()>,
    /// Something unpredictable.
    pub seed: u64,
    /// The `proc` variables the configuration names, which exist from the start.
    pub vars: Vars,
    /// The pattern files the configuration has loaded.
    pub patterns: Vec<Arc<PatternFile>>,
    /// The `http-errors` sections, which replies name.
    pub http_errors: HttpErrors,
    /// The `userlist` sections.
    pub userlists: hap_config::sections::userlist::Userlists,
    /// The `http-hardening` profiles.
    pub hardening: hap_config::sections::hardening::Profiles,
    /// The `cache` sections.
    pub caches: Vec<CacheSection>,
    /// The `fcgi-app` sections.
    pub fcgi_apps: hap_config::sections::fcgi_app::FcgiApps,
    /// The Lua states, the shared one first and then one per thread; empty without Lua.
    pub lua: Vec<hap_lua::api::State>,
    /// What `get_mailers` says of each proxy.
    pub mailers: lua::Mailers,
    /// The `new` of the filter lines of `lua-load`, which has run.
    pub lua_filters: Vec<StartedFilter>,
    /// The filters of the named `defaults` sections, which the CLI shows.
    pub default_filters: Vec<(Vec<u8>, hap_config::filters::Filters)>,
    /// The master's `HAPROXY_MASTER_ID`, in master-worker mode.
    pub master_id: Option<Vec<u8>>,
    /// What `show startup-logs` answers, known once the threads run.
    pub startup_log: Arc<OnceLock<StartupLog>>,
    /// What scripts logged before there were loggers.
    pub early_logs: Vec<(u8, Vec<u8>)>,
    /// `-q`, or running in the background.
    pub quiet: bool,
    /// `-d` without `-q`, or with `-V`.
    pub traces: bool,
    /// The sinks, `ring` and `log-forward` sections.
    pub log_sections: LogSections,
    /// The `peers` sections which are kept.
    pub peers: hap_config::sections::peers::PeersSections,
    /// The processes which this one replaces (`nb_oldpids`).
    pub old_processes: usize,
    /// The `resolvers` sections.
    pub resolvers: hap_config::sections::resolvers::ResolversSections,
}

/// What the configuration declares for logs besides the `log` lines of the
/// proxies.
#[derive(Debug, Default)]
pub struct LogSections {
    /// The `traces` sections and `-dt`.
    pub traces: hap_config::sections::traces::Traces,
    /// All sinks in the order they were named.
    pub sinks: hap_config::sections::ring::Sinks,
    pub rings: Vec<hap_config::sections::ring::Ring>,
    pub forwards: Vec<hap_config::sections::log_forward::LogForward>,
    /// What `log ... profile` and `do-log` name.
    pub profiles: Vec<hap_config::sections::log_profile::LogProfile>,
    pub loggers: Vec<hap_config::sections::loggers::LoggerSection>,
    /// The `log-stderr` lines of the `fcgi-app` sections.
    pub applications: Vec<hap_config::proxy::logging::Logger>,
}

fn parser_options(global: &Global, request: bool) -> Options {
    Options {
        accept: Violations::NONE,
        hardening: global.hardening_trusted.get(),
        payload_with_any_method: global.h1.payload_with_any_method && request,
        keep_alive_on_te_with_cl: global.h1.keep_alive_on_te_with_cl,
        max_headers: global.tune.max_http_headers.into(),
        buffer_size: global.tune.bufsize as usize,
    }
}

/// `h1-case-adjust`, with what its file has added.
fn case_map(global: &Global) -> CaseMap {
    let mut map = CaseMap::default();
    for (name, spelling) in &global.h1.case_adjust {
        map.insert(name, spelling);
    }
    map
}

/// Gives each backend without `fullconn` a tenth of what the frontends which
/// may use it allow (`proxy_adjust_all_maxconn`).
fn set_full_conn(proxies: &Slots<Proxy>, states: &mut Slots<ProxyState>, global: u32) {
    let mut allowed = vec![0u64; proxies.len()];
    for (at, proxy) in proxies.iter().enumerate() {
        if proxy.disabled || !proxy.caps.contains(Caps::FE) {
            continue;
        }
        let limit = u64::from(match proxy.max_conn {
            0 => global,
            limit => limit,
        });
        let default = match proxy.default_backend {
            Some(Target::Proxy(backend)) => Some(backend),
            _ => proxy.caps.contains(Caps::LISTEN).then_some(at),
        };
        let mut targets: Vec<usize> = proxy
            .switching_rules
            .iter()
            .filter_map(|rule| match rule.target {
                Target::Proxy(backend) => Some(backend),
                _ => None,
            })
            .collect();
        targets.sort_unstable();
        targets.dedup();
        targets.retain(|&backend| Some(backend) != default);
        for backend in targets.into_iter().chain(default) {
            allowed[backend] += limit;
        }
    }
    for ((proxy, state), allowed) in proxies.iter().zip(states).zip(allowed) {
        if !proxy.disabled && state.full_conn == 0 && proxy.caps.contains(Caps::BE) {
            state.full_conn = allowed.div_ceil(10).clamp(1, u64::from(u32::MAX)) as u32;
            state.balancer.load().set_full_conn(state.full_conn);
        }
    }
}

fn shared(setup: &mut Setup, global: Global, threads: &[ThreadInfo]) -> Shared {
    // The clients' proxies go last, and no listing has them: they are as
    // ones which are gone.
    let mut proxies = std::mem::take(&mut setup.proxies);
    let first = proxies.len();
    proxies.append(&mut setup.http_clients);
    let internal = first..proxies.len();
    let client = proxies
        .get(first)
        .map(|p| httpclient::Client::new(first, p));
    let proxies = Slots::from(proxies);
    internal.clone().for_each(|at| proxies.remove(at));
    let groups = threads.iter().map(|t| t.group + 1).max().unwrap_or(1);
    let mut states: Slots<ProxyState> = proxies
        .iter()
        .map(|proxy| ProxyState::new(proxy, groups, threads.len()))
        .collect();
    // A proxy without `maxconn` has the one the process starts with, which
    // `set maxconn global` does not change.
    for state in states.iter() {
        let _ = state.max_conn.compare_exchange(
            0,
            setup.max_conn,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }
    shm_stats::attach(&proxies, &states);
    set_full_conn(&proxies, &mut states, setup.max_conn);
    server::statefile::apply(&proxies, &mut states);
    checks::prepare(&proxies, &mut states);
    let resolvers = resolvers::Resolvers::new(&setup.resolvers, &proxies, &global);
    let max_rewrite = global.tune.max_rewrite.max(0) as usize;
    let limits = Limits {
        buffer_size: global.tune.bufsize as usize,
        max_rewrite,
        max_headers: global.tune.max_http_headers.into(),
    };
    let vars = &global.tune.vars;
    let var_limits = VarLimits {
        global: vars.global.into(),
        proc: vars.process.into(),
        sess: vars.session.into(),
        txn: vars.transaction.into(),
        reqres: vars.request_response.into(),
        check: vars.check.into(),
        large: global.tune.bufsize_large.into(),
    };
    let max_accept = global
        .tune
        .max_accept
        .map_or(4, |n| u32::try_from(n.get()).unwrap_or(u32::MAX));
    let bufsize = global.tune.bufsize;
    let sections = std::mem::take(&mut setup.peers);
    let tables = stick::Tables::new(
        &proxies,
        &sections.tables,
        &sections.table_places,
        global.stick_counters,
        bufsize,
    );
    let peers = peers::Peers::new(&global, &proxies, &sections, &tables, setup.old_processes);
    let jwt = hap_tls::jose::Jwt {
        allow_none_alg: global.jwt.allow_none_alg,
        algorithms: global.jwt.algorithms.clone(),
        encodings: global.jwt.encodings.clone(),
        keys: std::sync::RwLock::new(global.tls.store.jwt_tree()),
    };
    Shared {
        netns: std::mem::take(&mut setup.netns),
        http_client: client,
        internal_proxies: internal,
        acme: acme::Acme::new(&std::mem::take(&mut setup.acme), global.acme_scheduler),
        resolvers,
        peers,
        jwt,
        quic: quic::Quic::new(&global),
        splicing: Arc::new(splicing::Splicing::new(&global, setup.process.max_pipes)),
        changes: Mutex::new(()),
        lua: lua::Engine::new(std::mem::take(&mut setup.lua)),
        default_filters: std::mem::take(&mut setup.default_filters),
        startup_log: std::mem::take(&mut setup.startup_log),
        master_id: setup.master_id.take(),
        quiet: setup.quiet,
        traces: setup.traces,
        idle: threads
            .iter()
            .map(|t| (t.group, AtomicU8::new(100)))
            .collect(),
        activity: threads.iter().map(|_| Default::default()).collect(),
        worker_id: match &global.worker_id {
            Some(id) => id.clone(),
            None => {
                let generated = setup.env.get(b"HAPROXY_WORKER_ID");
                generated.unwrap_or_default().to_vec()
            }
        },
        accounts: auth::Accounts::new(std::mem::take(&mut setup.userlists)),
        hardening: std::mem::take(&mut setup.hardening),
        logs: {
            log::set_send_buffer(global.tune.backend_sndbuf);
            log::Logs::new(&global, &proxies, &mut setup.log_sections)
        },
        spoe: Default::default(),
        fcgi: fcgi::of_backends(proxies.iter(), &setup.fcgi_apps),
        client_parser: parser_options(&global, true),
        server_parser: parser_options(&global, false),
        case_map: Arc::new(case_map(&global)),
        uri_length: global.tune.requri_len.map_or(1024, |n| n.get() as usize) - 1,
        proxies,
        states,
        runtime: Mutex::new(setup.runtime.take()),
        cli_jobs: Mutex::default(),
        purge: Notify::new(),
        new_checks: Mutex::default(),
        checks_from: tokio::time::Instant::now(),
        check_added: Notify::new(),
        removed_servers: AtomicU32::new(0),
        next_backend: AtomicU32::new(2),
        state: watch::Sender::new(State::Running),
        stage: AtomicU8::new(State::Running as u8),
        close_spread_end: Mutex::default(),
        cli_paused: AtomicBool::new(false),
        cli_stopped: AtomicBool::new(false),
        cli_max_conn: AtomicU32::new(global.stats.max_conn.max(0) as u32),
        released: Notify::new(),
        error_count: Default::default(),
        connections: Arc::new(AtomicU32::new(0)),
        cli_connections: Arc::new(AtomicU32::new(0)),
        server_connections: AtomicU32::new(0),
        master_tasks: AtomicU32::new(0),
        jobs: AtomicU32::new(0),
        listening: Default::default(),
        accepting: Mutex::new(()),
        max_connections: AtomicU32::new(setup.max_conn),
        hard_max_connections: setup.process.hard_max_conn.max(setup.max_conn),
        conn_rate_limit: AtomicU32::new(global.max_conn_rate.max(0) as u32),
        session_rate_limit: AtomicU32::new(global.max_sess_rate.max(0) as u32),
        ssl_rate_limit: AtomicU32::new(global.max_ssl_rate.max(0) as u32),
        arriving: AtomicU32::new(0),
        compression_rate_limit: AtomicU32::new(global.max_comp_rate.max(0) as u32),
        compression: Default::default(),
        caches: filters::cache::Caches::new(
            std::mem::take(&mut setup.caches),
            global.tune.bufsize as usize,
            max_rewrite,
            setup.seed,
        ),
        anon_key: AtomicU32::new(global.anon_key),
        listeners: Vec::new(),
        reverse: Vec::new(),
        threads: threads.len() as u32,
        thread_groups: groups as u32,
        // What `set-var-fmt` of `global` made counts as C counts it.
        totals: Mutex::new(Totals {
            connections: global.formatted_sets.into(),
            ..Totals::default()
        }),
        warnings: AtomicU32::new(setup.process.warnings),
        clock: Clock::new(),
        tables,
        process: setup.process,
        developer: std::mem::take(&mut setup.developer),
        watch: Default::default(),
        max_accept,
        max_fd: setup.max_fd,
        limits,
        proc_vars: Mutex::new(std::mem::take(&mut setup.vars)),
        tainted: AtomicU32::new(global.experimental_used.into()),
        debug_commands: AtomicU32::new(0),
        server_removals: AtomicU64::new(0),
        streams: stream::registry::Registry::new(threads.len()),
        profiled: (global.profiling.tasks == hap_config::global::TaskProfiling::On).into(),
        profiling: Mutex::new(cli::debug::Measured::new(global.profiling.tasks)),
        var_limits,
        env: std::mem::take(&mut setup.env),
        hostname: std::mem::take(&mut setup.hostname),
        local_time: setup.local_time,
        child_setup: setup.child_setup.clone(),
        started: Instant::now(),
        seed: setup.seed,
        tls: std::mem::take(&mut setup.tls),
        patterns: std::mem::take(&mut setup.patterns),
        http_errors: std::mem::take(&mut setup.http_errors),
        global,
    }
}

/// Which threads accept on the sockets of the `bind` line of `owner` (`bind_complete_thread_setup`): all
/// without `thread`.
fn accepting_threads(
    shared: &Shared,
    owner: Owner,
    member: Option<Member>,
    threads: &[ThreadInfo],
) -> Arc<[bool]> {
    let line = match owner {
        Owner::Frontend { proxy, bind } => &shared.proxies[proxy].binds[bind],
        Owner::Cli { bind } => &shared.global.stats.sockets[bind],
        Owner::Forward { section, bind } => {
            &shared.logs.forward_sections[section].proxy.binds[bind]
        }
        Owner::Peers { section, bind } => &shared.peers.sections[section].binds[bind],
    };
    let groups = &shared.global.thread_groups;
    // The configuration's checks have refused a set which names no thread there is.
    let resolved = line.threads.resolve(groups).ok();
    threads
        .iter()
        .map(|thread| {
            let base = groups
                .get(thread.group)
                .map_or(0, |group| group.base as usize);
            let number = thread.index.saturating_sub(base);
            if let Some(member) = member {
                return member.group == thread.group
                    && number < 64
                    && member.mask & (1 << number) != 0;
            }
            let mask = resolved.as_ref().map_or(u64::MAX, |r| r[thread.group]);
            number >= 64 || mask & (1 << number) != 0
        })
        .collect()
}

/// The server, its name as written and `nbconn` of a `bind rhttp@` line.
/// Start-up has checked that it can be had.
fn reverse_of(shared: &Shared, owner: Owner) -> Option<(Place, Vec<u8>, u32)> {
    let Owner::Frontend { proxy, bind } = owner else {
        return None;
    };
    let line = &shared.proxies[proxy].binds[bind];
    let name = line.listen.last()?.text.get(6..)?.to_vec();
    let slash = name.iter().position(|&c| c == b'/')?;
    let by_name = |wanted: &[u8], caps| cli::proxies::find(shared, wanted, caps);
    let backend = by_name(&name[..slash], Caps::BE)?;
    let server = &name[slash + 1..];
    let by_number = server.strip_prefix(b"#").map(hap_core::number::atol);
    let mut servers = shared.proxies[backend].servers.live();
    let (server, _) =
        servers.find(|(_, s)| by_number.map_or(s.name == server, |n| i64::from(s.id) == n))?;
    let place = Place { backend, server };
    Some((place, name, line.nbconn.max(1)))
}

/// The GUID `guid-prefix` gives the next listener of a `bind` line
/// (`bind_generate_guid`).
fn guid_of(
    shared: &Shared,
    owner: Owner,
    of_line: &mut std::collections::HashMap<(usize, usize), usize>,
) -> Option<Vec<u8>> {
    let Owner::Frontend { proxy, bind } = owner else {
        return None;
    };
    let prefix = shared.proxies[proxy].binds[bind].guid_prefix.as_ref()?;
    let next = of_line.entry((proxy, bind)).or_insert(0);
    let guid = [&prefix[..], format!("-{next}").as_bytes()].concat();
    *next += 1;
    Some(guid)
}

/// The thread group of the threads which `accepting` names, and their places in
/// it.
fn polled(accepting: &[bool], threads: &[ThreadInfo]) -> (usize, u64) {
    let mut of = None;
    let mut mask = 0;
    for (thread, _) in threads.iter().zip(accepting).filter(|&(_, &a)| a) {
        if *of.get_or_insert(thread.group) == thread.group {
            let before = threads.iter().take(thread.index);
            mask |= 1u64 << (before.filter(|t| t.group == thread.group).count() % 64);
        }
    }
    (of.unwrap_or(0), mask)
}

/// The `bind` lines, as frontend and place in it, of whose listeners none has
/// the line's `id`.
fn lost_ids(planned: &[Planned]) -> std::collections::HashSet<(usize, usize)> {
    let mut lost = std::collections::HashSet::new();
    let mut kept = std::collections::HashSet::new();
    for &Planned { owner, member, .. } in planned {
        if let Owner::Frontend { proxy, bind } = owner {
            match member {
                Some(member) if !member.keeps_id => lost.insert((proxy, bind)),
                _ => kept.insert((proxy, bind)),
            };
        }
    }
    lost.retain(|line| !kept.contains(line));
    lost
}

/// The number of a frontend's listener: its line's `id`, else the first after
/// the listener before it which is not `taken`.
fn luid(taken: &mut std::collections::HashSet<u32>, id: Option<u32>, previous: u32) -> u32 {
    let number = id.unwrap_or_else(|| {
        let mut number = previous.saturating_add(1);
        while taken.contains(&number) && number < u32::MAX {
            number += 1;
        }
        number
    });
    taken.insert(number);
    number
}

/// A listener which has no socket yet: where it will listen.
pub struct Planned {
    pub owner: Owner,
    pub endpoint: Endpoint,
    pub member: Option<Member>,
    /// `bind rhttp@`, which never has a socket.
    pub reverse: bool,
}

impl Planned {
    fn of(sockets: &[(Owner, Option<Receiver>, Option<Member>)]) -> Vec<Planned> {
        let planned = sockets.iter().map(|(owner, receiver, member)| Planned {
            owner: *owner,
            endpoint: receiver.as_ref().map_or_else(
                || Endpoint {
                    address: Address::Rhttp,
                    port: 0,
                    mptcp: false,
                    datagram: false,
                },
                |r| r.endpoint().clone(),
            ),
            member: *member,
            reverse: receiver.is_none(),
        });
        planned.collect()
    }
}

/// What the threads share, before anything listens: C runs `register_init` here, with the proxies, the
/// servers, the tables and the certificates made, and no socket bound.
pub struct Booting {
    shared: Arc<Shared>,
    /// Which threads are to have each listener's socket, by the listener's place.
    members: Vec<Option<Member>>,
    threads: Vec<ThreadInfo>,
    /// What [`Booting::serve`] takes.
    setup: Setup,
    /// The states of the scripts, once [`Booting::post_init`] has run.
    states: Option<Vec<hap_lua::api::State>>,
}

/// What start-up only has once the sockets are bound and the process is restricted. What is `None` stays
/// as [`boot`] took it from the [`Setup`].
#[derive(Default)]
pub struct Late {
    pub env: Option<Environment>,
    pub process: Option<ProcessInfo>,
    pub developer: Option<Developer>,
    pub patterns: Option<Vec<Arc<PatternFile>>>,
    pub runtime: Option<Box<hap_config::dynamic::Runtime>>,
    pub max_fd: Option<i32>,
    pub child_setup: Option<ChildSetup>,
    pub quiet: Option<bool>,
    pub traces: Option<bool>,
    pub on_threads_started: Option<Box<dyn FnOnce()>>,
}

/// Makes what the threads share. `planned` are the listeners in the order of the configuration.
pub fn boot(mut setup: Setup, planned: Vec<Planned>) -> Result<Booting, String> {
    filters::bwlim::start_clock();
    let threads = std::mem::take(&mut setup.threads);
    let mut global = std::mem::take(&mut setup.global);
    // Rules never get more than half of a buffer (`init`).
    let half = i32::try_from(global.tune.bufsize / 2).unwrap_or(i32::MAX);
    global.tune.max_rewrite = global.tune.max_rewrite.min(half);
    let mut shared = shared(&mut setup, global, &threads);
    let mut numbers = vec![0_u32; shared.proxies.len()];
    // What each frontend's lines ask for, and what has been given
    // (`listener_get_next_id`).
    let mut taken = vec![std::collections::HashSet::new(); shared.proxies.len()];
    // An `id` which none of its line's listeners keeps is free for others.
    let lost = lost_ids(&planned);
    let mut command_sockets = 0;
    // How many listeners each `bind` line has had (`guid_idx`).
    let mut of_line = std::collections::HashMap::new();
    let mut members = Vec::new();
    for planned in planned {
        let Planned {
            owner,
            endpoint,
            member,
            reverse,
        } = planned;
        let (limit, number) = match owner {
            Owner::Frontend { proxy, bind } => {
                let binds = &shared.proxies[proxy].binds;
                // Of the listeners of an address one has the line's `id`.
                let id = binds[bind].id.filter(|_| member.is_none_or(|m| m.keeps_id));
                let taken = &mut taken[proxy];
                if taken.is_empty() {
                    let kept = binds
                        .iter()
                        .enumerate()
                        .filter(|&(at, _)| !lost.contains(&(proxy, at)));
                    taken.extend(kept.filter_map(|(_, b)| b.id));
                }
                numbers[proxy] = luid(taken, id, numbers[proxy]);
                (binds[bind].max_conn, numbers[proxy])
            }
            Owner::Cli { bind } => {
                command_sockets += 1;
                (shared.global.stats.sockets[bind].max_conn, command_sockets)
            }
            Owner::Forward { section, bind } => {
                let line = &shared.logs.forward_sections[section].proxy.binds[bind];
                (line.max_conn, line.id.unwrap_or(bind as u32 + 1))
            }
            Owner::Peers { section, bind } => {
                let line = &shared.peers.sections[section].binds[bind];
                (line.max_conn, line.id.unwrap_or(bind as u32 + 1))
            }
        };
        // A `bind rhttp@` line has no socket: `nbconn` is its limit.
        let wanted = reverse.then(|| reverse_of(&shared, owner)).flatten();
        let limit = wanted.as_ref().map_or(limit, |&(_, _, wanted)| wanted);
        let netns = match owner {
            Owner::Frontend { proxy, bind } => shared.proxies[proxy].binds[bind].namespace.clone(),
            _ => None,
        };
        let guid = guid_of(&shared, owner, &mut of_line);
        members.push(member);
        let counted = match owner {
            Owner::Frontend { proxy, .. } => {
                let options = &shared.proxies[proxy].options;
                options.on.contains(Flags::SOCKET_STATS)
            }
            _ => false,
        };
        let counters = counters::Counted::default();
        counters.attach(
            guid.as_deref()
                .filter(|_| counted)
                .and_then(shm_stats::listener),
        );
        shared.listeners.push(ListenerState {
            polled: (0, 0),
            guid,
            owner,
            endpoint,
            number,
            socket: Mutex::new(None),
            counters,
            connections: Arc::new(AtomicU32::new(0)),
            max_connections: limit,
            suspended: AtomicBool::new(false),
            netns,
            unbound: Mutex::default(),
        });
    }
    let mut servers = log::forward::of_rings(&shared, &setup.log_sections.rings)?;
    servers.extend(log::forward::of_backends(&shared)?);
    shared.logs.forwarders.extend(servers);
    let preload = std::mem::take(&mut shared.global.state_files.preload);
    stats_file::load(&shared, &preload);
    let shared = Arc::new(shared);
    shared.logs.attach(&shared);
    for (level, line) in std::mem::take(&mut setup.early_logs) {
        let cut = &line[..line.len().min(shared.logs.size.saturating_sub(1))];
        shared.logs.send_global(level, cut, shared.local_time);
    }
    Ok(Booting {
        shared,
        members,
        threads,
        setup,
        states: None,
    })
}

struct Attached {
    shared: Arc<Shared>,
    accepted: Vec<(Socket, Receiver)>,
    threads: Vec<ThreadInfo>,
    setup: Setup,
}

impl Booting {
    /// The `filter` lines of the filters of `lua-load`, then `hlua_post_init()`: the states of the other
    /// threads, whose scripts `loader` serves, and the `register_init` functions. `aside` takes what the process says meanwhile.
    pub fn post_init(
        &mut self,
        states: hap_lua::api::States,
        loader: &mut hap_config::global::Loader<'_>,
        aside: hap_config::diag::Aside,
    ) -> Result<(), PostInitError> {
        let mailers = self.setup.mailers.clone();
        let threads = self.threads.len();
        let (done, filters) =
            lua::boot::post_init(&self.shared, mailers, states, threads, loader, aside)?;
        self.states = Some(done);
        self.setup.lua_filters = filters;
        Ok(())
    }

    /// Stops, without a word, the proxies a script has stopped while it was loaded.
    pub fn stop(&self, proxies: &[usize]) {
        for &at in proxies {
            if at < self.shared.states.len() {
                self.shared.states[at].set_status(runtime::Status::Stopped);
            }
        }
    }

    /// Whether a script has stopped the proxy at `proxy`.
    pub fn stopped(&self, proxy: usize) -> bool {
        let states = &self.shared.states;
        (proxy < states.len()) && states[proxy].status() == runtime::Status::Stopped
    }

    /// What the threads are to share and accept from, with the sockets in the order of the listeners,
    /// and what is left of the [`Setup`].
    fn attach(
        self,
        late: Late,
        sockets: Vec<(Owner, Option<Receiver>, Option<Member>)>,
    ) -> Result<Attached, &'static str> {
        let Booting {
            shared,
            members,
            threads,
            mut setup,
            states,
        } = self;
        // Nothing else holds it: what `register_init` had is weak.
        let Some(mut shared) = Arc::into_inner(shared) else {
            return Err("Cannot start: register_init has kept the process's state");
        };
        if let Some(env) = late.env {
            shared.env = env;
        }
        if let Some(process) = late.process {
            shared
                .warnings
                .fetch_add(process.warnings, Ordering::Relaxed);
            shared.process = process;
        }
        if let Some(developer) = late.developer {
            shared.developer = developer;
        }
        if let Some(patterns) = late.patterns {
            shared.patterns = patterns;
        }
        if let Some(runtime) = late.runtime {
            shared.runtime = Mutex::new(Some(runtime));
        }
        if let Some(max_fd) = late.max_fd {
            shared.max_fd = Some(max_fd);
        }
        if let Some(child_setup) = late.child_setup {
            shared.child_setup = child_setup;
        }
        if let Some(quiet) = late.quiet {
            shared.quiet = quiet;
        }
        if let Some(traces) = late.traces {
            shared.traces = traces;
        }
        let filters = std::mem::take(&mut setup.lua_filters);
        // Without `post_init`, the states there are came with the `Setup`.
        if let Some(states) = states {
            shared.lua.adopt(states, filters);
        }
        let mut accepted = Vec::new();
        let load: rhttp::Load = threads.iter().map(|_| AtomicU32::new(0)).collect();
        let mut bound = sockets.into_iter();
        for (at, &member) in members.iter().enumerate() {
            let owner = shared.listeners[at].owner;
            if let Owner::Frontend { proxy, .. } = owner
                && shared.states[proxy].status() == runtime::Status::Stopped
            {
                continue;
            }
            let Some((_, receiver, _)) = bound.next() else {
                break;
            };
            let accepting = accepting_threads(&shared, owner, member, &threads);
            let listener = &shared.listeners[at];
            let socket = Socket::new(
                owner,
                at,
                listener.connections.clone(),
                listener.max_connections,
                accepting,
            );
            if let Some(receiver) = receiver {
                let listener = &mut shared.listeners[at];
                listener.endpoint = receiver.endpoint().clone();
                listener.socket = Mutex::new(Some(receiver.share()));
                listener.netns = receiver.options().netns.clone();
                listener.polled = polled(&socket.threads, &threads);
                accepted.push((socket, receiver));
            } else if let Some((place, name, wanted)) = reverse_of(&shared, owner)
                && let Owner::Frontend { proxy, bind } = owner
            {
                let line = &shared.proxies[proxy].binds[bind];
                let limit = socket.max_connections();
                let mut counted = Some(listener.connections.clone());
                // C has a listener for each thread group, each with its own
                // `nbconn` connections.
                for accepting in rhttp::placements(line, &shared.global, &threads) {
                    let held = counted.take().unwrap_or_default();
                    let socket = Socket::new(owner, at, held, limit, accepting);
                    let (of, to) = ((proxy, bind), (place, name.clone()));
                    let listener = rhttp::Listener::new(socket, of, to, wanted, load.clone());
                    shared.reverse.push(Arc::new(listener));
                }
            }
        }
        shared.logs.detach();
        let shared = Arc::new(shared);
        shared.logs.attach(&shared);
        setup.on_threads_started = match late.on_threads_started {
            Some(started) => started,
            None => setup.on_threads_started,
        };
        Ok(Attached {
            shared,
            accepted,
            threads,
            setup,
        })
    }

    /// Takes the sockets, in the order of the listeners, and serves until the process is told to stop and
    /// its connections have ended. A listener of a proxy which has been stopped since has none. `late`
    /// gives what [`boot`] could not have yet. `warn` shows a warning as start-up does.
    pub fn serve(
        self,
        late: Late,
        sockets: Vec<(Owner, Option<Receiver>, Option<Member>)>,
        warn: &mut dyn FnMut(String),
    ) -> u8 {
        runtime::block_signals();
        let Attached {
            shared,
            accepted,
            threads,
            mut setup,
        } = match self.attach(late, sockets) {
            Ok(attached) => attached,
            Err(error) => {
                warn(error.into());
                return 1;
            }
        };
        let on_thread_start = setup.on_thread_start.clone();
        shared
            .lua
            .attach(&shared, std::mem::take(&mut setup.mailers));
        if shared.lua.init_filters(&shared, threads.len()).is_err() {
            return 1;
        }
        // Before the restrictions of `on_threads_started`.
        let signals = match runtime::Signals::new() {
            Ok(signals) => signals,
            Err(error) => {
                warn(format!("Cannot take signals: {error}"));
                return 1;
            }
        };
        // While there is one thread.
        runtime::grow_descriptor_table();
        let on_threads_started = std::mem::replace(&mut setup.on_threads_started, Box::new(|| {}));
        let running = match runtime::start(&shared, &threads, accepted, on_thread_start) {
            Ok(running) => running,
            Err(error) => {
                warn(format!("Cannot start the threads: {error}"));
                return 1;
            }
        };
        on_threads_started();
        runtime::supervise(&shared, running, &signals);
        shm_stats::release();
        filters::trace::deinitialized(shared.proxies.live().map(|(_, p)| p));
        0
    }
}

/// Serves until the process is told to stop and its connections have ended: [`boot`] and what follows it
/// in one, for a [`Setup`] which has its sockets. `warn` shows a warning as start-up does. Returns the exit
/// code.
pub fn serve(mut setup: Setup, warn: &mut dyn FnMut(String)) -> u8 {
    let sockets = std::mem::take(&mut setup.sockets);
    let planned = Planned::of(&sockets);
    match boot(setup, planned) {
        Ok(booting) => booting.serve(Late::default(), sockets, warn),
        Err(error) => {
            warn(error);
            1
        }
    }
}
