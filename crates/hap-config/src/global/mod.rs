//! The `global` section: its keywords and what they configure.

mod bind;
mod buffers;
mod cpu;
mod env_vars;
mod http;
mod internals;
mod limits;
mod network;
mod path;
mod process;
mod settings;
mod stats;
mod stopping;
mod system;
mod threads;
mod tune;
mod values;
mod vars;

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use tests::FakeSystem;

use hap_core::fingerprint::best_match;

pub use crate::bind::{AccessLevel, BindLine, Listen, SeverityOutput};
pub use bind::Stats;
pub use cpu::{Affinity, CpuConfig, POLICIES, Resource, Selection};
pub use http::StatusCodes;
pub use path::{DefaultPath, Mode as DefaultPathMode};
pub use settings::{
    CpuMap, EpollEvents, ExternalCheck, Global, H1, ListenerQueue, NoEffect, Purge, ServerVerify,
    Shards, Startup, Takeover, Tune, UnixBind, UnreliableRules,
};
pub(crate) use system::ParserEnv;
pub use system::System;
pub use threads::{
    Assignments, GroupRange, MAX_GROUPS, MAX_THREADS, MAX_THREADS_PER_GROUP, Threads,
};
pub(crate) use tune::time;
pub use vars::VarLimits;

use crate::diag::ErrorCode;
use crate::parse::{Context, Section, Statement};
use crate::registry;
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
        parse,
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
    keyword("tune.epoll.mask-events", internals::epoll_mask),
    keyword("cpu-policy", cpu::cpu_policy),
    keyword("cpu-set", cpu::cpu_set_keyword),
    keyword("cpu-affinity", cpu::cpu_affinity),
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
    keyword("default-path", values::default_path),
    keyword("stats", stats::stats),
    keyword("pp2-never-send-local", network::pp2_never_send_local),
    keyword("grace", stopping::grace),
    keyword("hard-stop-after", stopping::hard_stop_after),
    keyword("close-spread-time", stopping::close_spread_time),
    keyword("tune.listener.default-shards", network::default_shards),
    keyword("tune.listener.multi-queue", network::multi_queue),
    keyword("tune.applet.zero-copy-forwarding", internals::zero_copy),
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
    keyword("tune.comp.maxlevel", tune::comp_max_level),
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

    if let Some(keyword) = KEYWORDS.iter().find(|k| k.name.as_bytes() == name) {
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
        return match (keyword.parse)(context, statement) {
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
    let keywords = KEYWORDS.iter().map(|k| k.name.as_bytes());
    let sections = registry::SECTION_NAMES.iter().map(|name| name.as_bytes());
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
