//! The `global` section: its keywords and what they configure.

mod bind;
mod buffers;
mod capabilities;
mod cpu;
mod env_vars;
mod h2;
mod http;
mod internals;
mod jwt;
mod limits;
mod lua;
mod lua_world;
mod network;
mod ocsp;
mod path;
mod process;
mod quic;
mod ring;
mod services;
mod settings;
mod ssl;
pub mod state;
mod state_files;
pub(crate) mod state_load;
mod stats;
mod stopping;
mod suggestions;
mod system;
mod threads;
mod tune;
mod values;
pub(crate) mod variables;
mod vars;

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use tests::FakeSystem;

use hap_core::fingerprint::best_match;

pub use crate::bind::{AccessLevel, BindLine, Listen, SeverityOutput, ThreadGroup};
pub use bind::Stats;
pub(crate) use bind::parse_master_cli;
pub use cpu::{Affinity, CpuConfig, POLICIES, Resource, Selection};
pub use h2::{H2LogErrors, H2Side, H2Tune, RqLoad};
pub use http::StatusCodes;
pub use jwt::{ALGORITHMS as JWT_ALGORITHMS, ENCODINGS as JWT_ENCODINGS, JwtSettings};
pub use lua::{
    LUA_LIBRARIES, Loader, LuaBoolConversion, LuaStderr, LuaTune, StderrLine, change_pattern,
    cut_line, stderr_line,
};
pub use lua_world::listener_names;
pub use ocsp::OcspUpdate;
pub use path::{DefaultPath, Mode as DefaultPathMode};
pub use quic::{QuicSide, QuicTune};
pub use services::{AddressFamily, DnsFamilies, HttpClientTune, Profiling, TaskProfiling};
pub use settings::{
    CpuMap, EpollEvents, ExternalCheck, Global, H1, ListenerQueue, NoEffect, Purge, ServerVerify,
    Shards, Startup, Takeover, Tune, UnixBind, UnreliableRules,
};
pub use ssl::{SslGlobal, TlsDefaults};
pub use state_files::{StateFiles, StatsSection};
pub(crate) use suggestions::SECTIONS as ALL_SECTIONS;
pub(crate) use system::ParserEnv;
pub use system::{Datagram, System};
pub use threads::{
    Assignments, GroupRange, MAX_GROUPS, MAX_THREADS, MAX_THREADS_PER_GROUP, Threads,
};
pub(crate) use tune::time;
pub use vars::VarLimits;

use crate::diag::ErrorCode;
use crate::parse::{Context, Section, Statement};
use crate::text::cat;

pub const SECTION: Section = Section {
    name: "global",
    parse,
    post: None,
};

/// A keyword of the `global` section.
pub struct Keyword {
    pub name: &'static str,
    /// Also applied in the discovery pass, which decides how to start.
    pub discovery: bool,
    /// Needs `expose-experimental-directives`.
    pub experimental: bool,
    /// Sets something that nothing serves yet (see [`crate::unserved`]).
    pub unserved: bool,
    pub parse: fn(&mut Context, &Statement) -> KeywordResult,
}

/// What a keyword has to complain about; the location is added for it.
pub enum KeywordError {
    Alert(Vec<u8>),
    Warning(Vec<u8>),
}

pub type KeywordResult = Result<(), KeywordError>;

const fn keyword(
    name: &'static str,
    parse: fn(&mut Context, &Statement) -> KeywordResult,
) -> Keyword {
    Keyword {
        name,
        discovery: false,
        experimental: false,
        unserved: false,
        parse,
    }
}

const fn unserved(
    name: &'static str,
    parse: fn(&mut Context, &Statement) -> KeywordResult,
) -> Keyword {
    Keyword {
        unserved: true,
        ..keyword(name, parse)
    }
}

const fn discovery(
    name: &'static str,
    parse: fn(&mut Context, &Statement) -> KeywordResult,
) -> Keyword {
    Keyword {
        discovery: true,
        ..keyword(name, parse)
    }
}

const fn experimental(
    name: &'static str,
    parse: fn(&mut Context, &Statement) -> KeywordResult,
) -> Keyword {
    Keyword {
        experimental: true,
        ..keyword(name, parse)
    }
}

/// In C's registration order, which decides between equally good suggestions.
pub const KEYWORDS: &[Keyword] = &[
    keyword("tune.h2.be.glitches-threshold", h2::glitches_threshold),
    keyword("tune.h2.be.initial-window-size", h2::initial_window_size),
    keyword(
        "tune.h2.be.max-concurrent-streams",
        h2::max_concurrent_streams,
    ),
    keyword("tune.h2.be.max-frames-at-once", h2::max_frames_at_once),
    keyword("tune.h2.be.rxbuf", h2::rxbuf),
    keyword("tune.h2.fe.glitches-threshold", h2::glitches_threshold),
    keyword("tune.h2.fe.initial-window-size", h2::initial_window_size),
    keyword(
        "tune.h2.fe.max-concurrent-streams",
        h2::max_concurrent_streams,
    ),
    keyword("tune.h2.fe.max-frames-at-once", h2::max_frames_at_once),
    keyword("tune.h2.fe.max-rst-at-once", h2::max_frames_at_once),
    keyword("tune.h2.fe.max-total-streams", h2::max_total_streams),
    keyword("tune.h2.fe.rxbuf", h2::rxbuf),
    keyword("tune.h2.header-table-size", h2::header_table_size),
    keyword("tune.h2.initial-window-size", h2::initial_window_size),
    keyword("tune.h2.log-errors", h2::log_errors),
    keyword("tune.h2.max-concurrent-streams", h2::max_concurrent_streams),
    keyword("tune.h2.max-frame-size", h2::max_frame_size),
    keyword("tune.h2.zero-copy-fwd-send", internals::zero_copy),
    keyword("tune.epoll.mask-events", internals::epoll_mask),
    keyword("cpu-policy", cpu::cpu_policy),
    keyword("cpu-set", cpu::cpu_set_keyword),
    keyword("cpu-affinity", cpu::cpu_affinity),
    unserved("acme.scheduler", services::acme_scheduler),
    unserved("tune.quic.interop", quic::interop),
    keyword("tune.quic.listen", quic::on_off),
    keyword("tune.quic.mem.tx-max", quic::number),
    keyword("tune.quic.sec.stateless-reset-rate", quic::number),
    keyword("tune.quic.zero-copy-fwd-send", quic::on_off),
    keyword("tune.quic.fe.cc.cubic-min-losses", quic::number),
    keyword("tune.quic.fe.cc.hystart", quic::on_off),
    keyword("tune.quic.fe.cc.initial-rtt", quic::time),
    keyword("tune.quic.fe.cc.max-frame-loss", quic::number),
    keyword("tune.quic.fe.cc.max-win-size", quic::number),
    keyword("tune.quic.fe.cc.reorder-ratio", quic::number),
    keyword("tune.quic.fe.max-idle-timeout", quic::time),
    keyword("tune.quic.fe.sec.glitches-threshold", quic::number),
    keyword("tune.quic.fe.sec.retry-threshold", quic::number),
    keyword("tune.quic.fe.sock-per-conn", quic::sock_per_conn),
    keyword("tune.quic.fe.stream.data-ratio", quic::number),
    keyword("tune.quic.fe.stream.max-concurrent", quic::number),
    keyword("tune.quic.fe.stream.max-total", quic::number),
    keyword("tune.quic.fe.stream.rxbuf", quic::number),
    keyword("tune.quic.fe.tx.pacing", quic::on_off),
    keyword("tune.quic.fe.tx.udp-gso", quic::on_off),
    keyword("tune.quic.be.cc.cubic-min-losses", quic::number),
    keyword("tune.quic.be.cc.hystart", quic::on_off),
    keyword("tune.quic.be.cc.initial-rtt", quic::time),
    keyword("tune.quic.be.cc.max-frame-loss", quic::number),
    keyword("tune.quic.be.cc.max-win-size", quic::number),
    keyword("tune.quic.be.cc.reorder-ratio", quic::number),
    keyword("tune.quic.be.max-idle-timeout", quic::time),
    keyword("tune.quic.be.sec.glitches-threshold", quic::number),
    keyword("tune.quic.be.stream.data-ratio", quic::number),
    keyword("tune.quic.be.stream.max-concurrent", quic::number),
    keyword("tune.quic.be.stream.rxbuf", quic::number),
    keyword("tune.quic.be.tx.pacing", quic::on_off),
    keyword("tune.quic.be.tx.udp-gso", quic::on_off),
    keyword("lua-prepend-path", lua::prepend_path),
    keyword("lua-load", lua::load),
    keyword("lua-load-per-thread", lua::load_per_thread),
    keyword("tune.lua.session-timeout", lua::timeout),
    keyword("tune.lua.task-timeout", lua::timeout),
    keyword("tune.lua.service-timeout", lua::timeout),
    keyword("tune.lua.burst-timeout", lua::timeout),
    keyword("tune.lua.forced-yield", lua::forced_yield),
    keyword("tune.lua.maxmem", lua::max_memory),
    keyword("tune.lua.log.loggers", lua::log_loggers),
    keyword("tune.lua.log.stderr", lua::log_stderr),
    keyword("tune.lua.bool-sample-conversion", lua::bool_conversion),
    keyword("tune.lua.openlibs", lua::openlibs),
    keyword(
        "h1-accept-payload-with-any-method",
        http::payload_with_any_method,
    ),
    keyword("h1-case-adjust", http::case_adjust),
    keyword("h1-case-adjust-file", http::case_adjust_file),
    keyword("tune.h1.be.glitches-threshold", http::glitches_threshold),
    keyword("tune.h1.fe.glitches-threshold", http::glitches_threshold),
    keyword("tune.h1.zero-copy-fwd-recv", internals::zero_copy),
    keyword("tune.h1.zero-copy-fwd-send", internals::zero_copy),
    keyword("tune.idle-pool.shared", network::idle_pool_shared),
    keyword("tune.pool-high-fd-ratio", network::pool_fd_ratio),
    keyword("tune.pool-low-fd-ratio", network::pool_fd_ratio),
    keyword("unresolvable-server-fqdn", values::unresolvable_fqdn),
    keyword("profiling.tasks", services::profiling_tasks),
    keyword("default-path", values::default_path),
    unserved(
        "tune.peers.max-updates-at-once",
        services::max_updates_at_once,
    ),
    keyword("stats", stats::stats),
    keyword("pp2-never-send-local", network::pp2_never_send_local),
    keyword("tune.stick-counters", limits::stick_counters),
    keyword("tune.ring.queues", ring::queues),
    keyword("dns-accept-family", services::dns_accept_family),
    keyword("grace", stopping::grace),
    keyword("hard-stop-after", stopping::hard_stop_after),
    keyword("close-spread-time", stopping::close_spread_time),
    keyword(
        "tune.max-checks-per-thread",
        services::max_checks_per_thread,
    ),
    keyword("tune.listener.default-shards", network::default_shards),
    keyword("tune.listener.multi-queue", network::multi_queue),
    keyword("tune.applet.zero-copy-forwarding", internals::zero_copy),
    keyword(
        "httpclient.resolvers.disabled",
        services::resolvers_disabled,
    ),
    keyword("httpclient.resolvers.id", services::resolvers_id),
    keyword("httpclient.resolvers.prefer", services::resolvers_prefer),
    keyword("httpclient.retries", services::retries),
    keyword("httpclient.timeout.connect", services::connect_timeout),
    keyword("httpclient.ssl.verify", services::ssl_verify),
    keyword("httpclient.ssl.ca-file", services::ca_file),
    keyword("set-var", variables::set_var),
    keyword("set-var-fmt", variables::set_var),
    keyword("tune.vars.global-max-size", vars::limit),
    keyword("tune.vars.proc-max-size", vars::limit),
    keyword("tune.vars.sess-max-size", vars::limit),
    keyword("tune.vars.txn-max-size", vars::limit),
    keyword("tune.vars.reqres-max-size", vars::limit),
    keyword("tune.vars.check-max-size", vars::limit),
    keyword("tune.vars.from-map.max", vars::limit),
    keyword(
        "tune.events.max-events-at-once",
        internals::max_events_at_once,
    ),
    keyword("tune.fail-alloc", internals::fail_alloc),
    keyword("tune.memory.hot-size", internals::hot_size),
    keyword("no-memory-trimming", internals::no_memory_trimming),
    keyword(
        "tune.sched.remote-work-budget",
        internals::remote_work_budget,
    ),
    keyword("anonkey", values::anonkey),
    keyword("busy-polling", values::boolean),
    keyword("chroot", process::chroot),
    keyword("cluster-secret", values::cluster_secret),
    keyword("cpu-map", cpu::cpu_map),
    discovery("daemon", process::mode),
    keyword("external-check", values::external_check),
    keyword("description", values::description),
    discovery("expose-deprecated-directives", process::expose),
    discovery("expose-experimental-directives", process::expose),
    keyword("fd-hard-limit", limits::limit),
    experimental("force-cfg-parser-pause", values::parser_pause),
    keyword("h2-workaround-bogus-websocket-clients", values::boolean),
    keyword(
        "harden.reject-privileged-ports.quic",
        limits::privileged_ports,
    ),
    keyword(
        "harden.reject-privileged-ports.tcp",
        limits::privileged_ports,
    ),
    keyword("gid", process::uid_gid),
    keyword("group", process::uid_gid),
    keyword("insecure-fork-wanted", values::boolean),
    keyword("insecure-setuid-wanted", values::boolean),
    keyword("limited-quic", values::boolean),
    keyword("log", values::log),
    keyword("log-send-hostname", values::log_send_hostname),
    keyword("log-tag", values::log_tag),
    discovery("localpeer", process::local_peer),
    discovery("master-worker", process::master_worker),
    keyword("max-spread-checks", limits::max_spread_checks),
    keyword("maxconn", limits::limit),
    keyword("maxconnrate", limits::limit),
    keyword("maxcompcpuusage", limits::compression),
    keyword("maxcomprate", limits::compression),
    keyword("maxpipes", limits::limit),
    keyword("maxsessrate", limits::limit),
    keyword("maxsslrate", limits::limit),
    keyword("maxzlibmem", limits::compression),
    keyword("nbproc", values::unsupported),
    keyword("nogetaddrinfo", values::boolean),
    keyword("node", values::node),
    discovery("noepoll", process::disable_poller),
    discovery("noevports", process::disable_poller),
    discovery("nokqueue", process::disable_poller),
    discovery("noktls", process::disable_ktls),
    discovery("nopoll", process::disable_poller),
    keyword("noreuseport", values::boolean),
    keyword("nosplice", values::boolean),
    keyword("numa-cpu-mapping", values::boolean),
    discovery("pidfile", process::pid_file),
    keyword("prealloc-fd", values::prealloc_fd),
    discovery("presetenv", env_vars::set),
    keyword("quick-exit", values::boolean),
    discovery("quiet", process::mode),
    discovery("resetenv", env_vars::reset),
    discovery("setenv", env_vars::set),
    keyword("set-dumpable", values::set_dumpable),
    keyword("spread-checks", limits::spread_checks),
    keyword("ssl-server-verify", values::ssl_server_verify),
    keyword("stress-level", values::stress_level),
    keyword("strict-limits", values::boolean),
    keyword("tune.bufsize", tune::bufsize),
    keyword("tune.chksize", values::unsupported),
    keyword("tune.cli.max-payload-size", tune::cli_max_payload_size),
    keyword("tune.comp.maxlevel", tune::comp_max_level),
    keyword("tune.comp.res.ring", tune::comp_res_ring),
    keyword("tune.debug-file-directory", tune::debug_file_directory),
    keyword("tune.defaults.purge", tune::defaults_purge),
    keyword("tune.disable-elf-symbols", tune::disable_elf_symbols),
    keyword("tune.disable-fast-forward", tune::forwarding),
    keyword("tune.disable-zero-copy-forwarding", tune::forwarding),
    experimental("tune.fd.tables", tune::fd_tables),
    keyword("tune.glitches.kill.cpu-usage", tune::glitch_cpu_usage),
    keyword("tune.h2.fe.enabled", tune::h2_frontend),
    keyword("tune.http.cookielen", tune::http_length),
    keyword("tune.http.logurilen", tune::http_length),
    keyword("tune.http.maxhdr", tune::max_headers),
    keyword("tune.idletimer", tune::idle_timer),
    keyword("tune.max-rules-at-once", tune::count),
    keyword("tune.maxaccept", tune::max_accept),
    keyword("tune.maxpollevents", tune::max_poll_events),
    keyword("tune.maxrewrite", tune::max_rewrite),
    keyword("tune.notsent-lowat.client", tune::socket_size),
    keyword("tune.notsent-lowat.server", tune::socket_size),
    keyword("tune.pattern.cache-size", tune::count),
    keyword("tune.pipesize", tune::size),
    keyword("tune.rcvbuf.client", tune::socket_size),
    keyword("tune.rcvbuf.server", tune::socket_size),
    keyword("tune.recv_enough", tune::size),
    keyword("tune.renice.runtime", tune::renice),
    keyword("tune.renice.startup", tune::renice),
    keyword("tune.runqueue-depth", tune::runqueue_depth),
    keyword("tune.sndbuf.client", tune::socket_size),
    keyword("tune.sndbuf.server", tune::socket_size),
    keyword("tune.streams-elasticity", tune::streams_elasticity),
    keyword("tune.takeover-other-tg-connections", tune::takeover),
    keyword("uid", process::uid_gid),
    keyword("ulimit-n", limits::limit),
    keyword("unix-bind", values::unix_bind),
    discovery("unsetenv", env_vars::unset),
    keyword("worker-id", process::worker_id),
    keyword("user", process::uid_gid),
    discovery("zero-warning", process::mode),
    keyword("filter-api", values::filter_api),
    keyword("tune.pt.zero-copy-forwarding", internals::zero_copy),
    keyword(
        "h1-do-not-close-on-insecure-transfer-encoding",
        http::keep_insecure_transfer_encoding,
    ),
    experimental("tune.fd.edge-triggered", internals::edge_triggered),
    keyword("tune.sched.low-latency", internals::low_latency),
    discovery("mworker-max-reloads", process::max_reloads),
    keyword("thread-hard-limit", threads::thread_hard_limit),
    keyword("nbthread", threads::nbthread),
    keyword("thread-group", threads::thread_group),
    keyword("thread-groups", threads::thread_groups),
    keyword("max-threads-per-group", threads::max_threads_per_group),
    keyword("on-unreliable-rules", values::unreliable_rules),
    keyword("http-err-codes", http::status_codes),
    keyword("http-fail-codes", http::status_codes),
    keyword(
        "acceptable-http-request-violations",
        http::acceptable_violations,
    ),
    keyword(
        "acceptable-http-response-violations",
        http::acceptable_violations,
    ),
    keyword("jwt.allow_none_alg", jwt::allow_none_alg),
    keyword("jwt.decrypt_alg_list", jwt::decrypt_list),
    keyword("jwt.decrypt_enc_list", jwt::decrypt_list),
    keyword("setcap", capabilities::set_capabilities),
    keyword("server-state-base", state_files::state_file),
    keyword("server-state-file", state_files::state_file),
    keyword("stats-file", state_files::state_file),
    unserved("shm-stats-file", state_files::shm_stats_file),
    keyword(
        "shm-stats-file-max-objects",
        state_files::shm_stats_file_max_objects,
    ),
    keyword("tune.buffers.limit", buffers::count),
    keyword("tune.buffers.reserve", buffers::count),
    keyword("tune.bufsize.large", buffers::size),
    keyword("tune.bufsize.small", buffers::size),
    keyword("warn-blocked-traffic-after", internals::warn_blocked),
    keyword("tune.rcvbuf.backend", network::datagram_buffer),
    keyword("tune.rcvbuf.frontend", network::datagram_buffer),
    keyword("tune.sndbuf.backend", network::datagram_buffer),
    keyword("tune.sndbuf.frontend", network::datagram_buffer),
];

/// The keywords of the section, those of its modules with tables of their own among them.
pub(crate) fn keywords() -> impl Iterator<Item = &'static Keyword> {
    KEYWORDS.iter().chain(ssl::KEYWORDS).chain(ocsp::KEYWORDS)
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    let name = statement.arg(0);
    if name == b"global" {
        if statement.arg(1).is_empty() {
            return ErrorCode::empty();
        }
        context.alert(&[
            b" : 'global' cannot handle unexpected argument '",
            statement.arg(1),
            b"'.",
        ]);
        return ErrorCode::ALERT_FATAL;
    }

    if let Some(keyword) = keywords().find(|k| k.name.as_bytes() == name) {
        if context.discovery && !keyword.discovery {
            return ErrorCode::empty();
        }
        if keyword.experimental {
            if !context.global.experimental_allowed {
                context.alert(&[
                    b" : '",
                    keyword.name.as_bytes(),
                    b"' directive is experimental, must be allowed via a global \
                      'expose-experimental-directives'",
                ]);
                return ErrorCode::ALERT_FATAL;
            }
            context.global.experimental_used = true;
        }
        let result = (keyword.parse)(context, statement);
        if keyword.unserved && !matches!(result, Err(KeywordError::Alert(_))) {
            context.not_served(keyword.name.as_bytes());
        }
        return match result {
            Ok(()) => ErrorCode::empty(),
            Err(KeywordError::Alert(message)) => {
                context.alert(&[b" : ", &message]);
                ErrorCode::ALERT_FATAL
            }
            Err(KeywordError::Warning(message)) => {
                context.warning(&[b" : ", &message]);
                ErrorCode::WARN
            }
        };
    }

    if context.discovery {
        return ErrorCode::empty();
    }
    // What C has, whether it is implemented here or not: a shorter list would
    // suggest something else.
    let keywords = suggestions::KEYWORDS.iter().map(|k| k.as_bytes());
    let keywords = keywords.filter(|&k| k != name);
    let sections = suggestions::SECTIONS.iter().map(|s| s.as_bytes());
    match best_match(name, keywords.chain(sections)) {
        Some(best) => context.alert(&[
            b" : unknown keyword '",
            name,
            b"' in 'global' section; did you mean '",
            best,
            b"' maybe ?",
        ]),
        None => context.alert(&[b" : unknown keyword '", name, b"' in 'global' section"]),
    }
    ErrorCode::ALERT_FATAL
}

fn alert(parts: &[&[u8]]) -> KeywordError {
    KeywordError::Alert(cat(parts))
}

fn warning(parts: &[&[u8]]) -> KeywordError {
    KeywordError::Warning(cat(parts))
}

/// `too_many_args()`: at most `max` words may follow the keyword.
fn too_many(statement: &Statement, max: usize) -> KeywordResult {
    match statement.arg(max + 1) {
        [] => Ok(()),
        extra => Err(alert(&[
            b"'",
            statement.arg(0),
            b"' cannot handle unexpected argument '",
            extra,
            b"'.",
        ])),
    }
}

/// The keyword was given before; C goes on with the first value.
fn repeated(context: &mut Context, statement: &Statement) -> KeywordResult {
    context.warning(&[
        b" : '",
        statement.arg(0),
        b"' already specified. Continuing.",
    ]);
    Ok(())
}
