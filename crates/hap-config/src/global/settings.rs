//! What the `global` section configures. Defaults are those of C's `global`
//! variable; `None` means that no line has set the value.

use hap_core::msg;
use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroI32, NonZeroI64};

use hap_http::h1::{Hardening, LiveHardening, Violations};

use super::bind::Stats;
use super::cpu::CpuConfig;
use super::h2::H2Tune;
use super::http::{self, StatusCodes};
use super::lua::LuaTune;
use super::path::DefaultPath;
use super::quic::QuicTune;
use super::services::{DnsFamilies, HttpClientTune, Profiling};
use super::threads::Threads;
use super::vars::VarLimits;
use crate::diag::{Diagnostics, ErrorCode};
use crate::proxy::logging::Logger;

/// What the command line decided that keywords depend on.
#[derive(Debug, Default, Clone, Copy)]
pub struct Startup {
    /// `-c`
    pub check: bool,
    /// `-W` or `-Ws`
    pub master_worker: bool,
    /// `-Ws`
    pub systemd: bool,
    /// `-L` named the local peer, which `localpeer` then cannot change.
    pub local_peer_on_command_line: bool,
    /// `-N`: the `maxconn` a proxy starts with.
    pub max_per_proxy: u32,
    /// `-dr`
    pub resolve_dontfail: bool,
    /// `-d`
    pub debug: bool,
    /// `-dD`
    pub diagnose: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalCheck {
    Enabled,
    PreserveEnv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerVerify {
    None,
    Required,
}

/// `on-unreliable-rules`: how loudly such rules are reported.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum UnreliableRules {
    #[default]
    Notice,
    Warn,
    Ignore,
}

/// `unix-bind`: defaults of the UNIX sockets of proxies.
#[derive(Debug, Default, Clone)]
pub struct UnixBind {
    pub prefix: Option<Vec<u8>>,
    /// 0 leaves the mode alone.
    pub mode: u32,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

/// One `cpu-map` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuMap {
    /// Bit `n` is thread group `n + 1`.
    pub groups: u64,
    /// Bit `n` is thread `n + 1` of each group.
    pub threads: u64,
    pub cpus: BTreeSet<u16>,
    /// `auto:`: one CPU for each thread or group, in order.
    pub auto: bool,
}

/// Which of the sections a purge of defaults covers.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Purge {
    pub proxies: bool,
    pub servers: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Takeover {
    None,
    Restricted,
    Full,
}

/// `tune.listener.default-shards`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shards {
    ByProcess,
    ByThread,
    ByGroup,
}

/// `tune.listener.multi-queue`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ListenerQueue {
    #[default]
    On,
    Fair,
    Off,
}

/// `tune.epoll.mask-events`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EpollEvents {
    pub error: bool,
    pub hangup: bool,
    pub read_hangup: bool,
}

/// What the `h1-*` and `tune.h1.*` keywords set.
#[derive(Debug, Default, Clone)]
pub struct H1 {
    pub payload_with_any_method: bool,
    /// `h1-do-not-close-on-insecure-transfer-encoding`
    pub keep_alive_on_te_with_cl: bool,
    /// Lower-case header name to the name as it is to be written.
    pub case_adjust: BTreeMap<Vec<u8>, Vec<u8>>,
    pub case_adjust_file: Option<Vec<u8>>,
    /// 0 is no limit.
    pub fe_glitches_threshold: u32,
    pub be_glitches_threshold: u32,
}

/// Settings about mechanisms of C that this implementation does not have.
/// They are accepted and validated as C does and have **no effect**.
#[derive(Debug, Clone)]
pub struct NoEffect {
    pub busy_polling: bool,
    /// `noepoll`, `nopoll`, `nokqueue`, `noevports`: no poller of ours is
    /// selected by these, only `enabled()` reports them.
    pub disabled_pollers: Vec<&'static str>,
    pub runqueue_depth: Option<NonZeroI32>,
    pub max_poll_events: Option<NonZeroI32>,
    pub recv_enough: u32,
    pub fd_tables_per_thread_group: bool,
    pub numa_cpu_mapping: Option<bool>,
    pub disable_elf_symbols: bool,
    pub debug_file_directories: Vec<Vec<u8>>,
    pub buffer_limit: u32,
    pub reserved_buffers: u32,
    pub edge_triggered: bool,
    pub epoll_mask_events: EpollEvents,
    pub low_latency: bool,
    pub remote_work_budget: Option<u32>,
    pub warn_blocked_ms: u32,
    pub fail_alloc_rate: u8,
    pub pool_hot_size: Option<u64>,
    pub no_memory_trimming: bool,
    pub max_events_at_once: u16,
}

impl Default for NoEffect {
    fn default() -> Self {
        Self {
            busy_polling: false,
            disabled_pollers: Vec::new(),
            runqueue_depth: None,
            max_poll_events: None,
            recv_enough: 0,
            fd_tables_per_thread_group: false,
            numa_cpu_mapping: None,
            disable_elf_symbols: false,
            debug_file_directories: Vec::new(),
            buffer_limit: 0,
            reserved_buffers: 4,
            edge_triggered: false,
            epoll_mask_events: EpollEvents::default(),
            low_latency: false,
            remote_work_budget: None,
            warn_blocked_ms: 100,
            fail_alloc_rate: 0,
            pool_hot_size: None,
            no_memory_trimming: false,
            max_events_at_once: 100,
        }
    }
}

/// `tune.*`
#[derive(Debug, Clone)]
pub struct Tune {
    pub bufsize: u32,
    pub max_rewrite: i32,
    pub max_rules_at_once: i32,
    pub max_accept: Option<NonZeroI64>,
    /// `tune.listener.multi-queue`
    pub listener_queue: ListenerQueue,
    pub idle_timer_ms: u32,
    pub client_rcvbuf: u32,
    pub server_rcvbuf: u32,
    pub client_sndbuf: u32,
    pub server_sndbuf: u32,
    pub client_notsent_lowat: u32,
    pub server_notsent_lowat: u32,
    pub pipe_size: u32,
    /// The longest captured cookie, plus one.
    pub cookie_len: Option<NonZeroI32>,
    /// The longest logged URI, plus one.
    pub requri_len: Option<NonZeroI32>,
    pub max_http_headers: u16,
    pub comp_max_level: u8,
    /// `tune.comp.res.ring`: event streams may have a history to compress
    /// against.
    pub comp_res_ring: bool,
    pub pattern_cache_size: u32,
    /// The longest payload of a command; unset is 128 kB.
    pub cli_max_payload_size: Option<u32>,
    /// Percent of `maxconn`; 0 disables.
    pub streams_elasticity: i64,
    pub purge_defaults: Purge,
    pub idle_takeover: Option<Takeover>,
    pub h2_frontend: bool,
    pub glitch_kill_max_idle: u8,
    pub fast_forward: bool,
    pub zero_copy_forwarding: bool,
    /// `tune.applet.zero-copy-forwarding` and the `zero-copy` settings of the multiplexers: whether a
    /// body may pass the stream, which shows in the sizes of what is written and in the counters.
    pub applet_zero_copy: bool,
    pub h1_zero_copy_recv: bool,
    pub h1_zero_copy_send: bool,
    pub h2_zero_copy_send: bool,
    pub quic_zero_copy_send: bool,
    pub pt_zero_copy: bool,
    /// The nice value of the running process.
    pub renice_runtime: Option<i32>,
    pub renice_startup: Option<i32>,
    /// A user or group name has been looked up: what that leaves in `errno`
    /// shows in a later warning.
    pub looked_up_names: bool,
    /// `tune.disable-ktls` and `noktls`.
    pub ktls: bool,
    /// 0 has no large buffers.
    pub bufsize_large: u32,
    /// 0 has no small buffers.
    pub bufsize_small: u32,
    pub default_shards: Shards,
    pub frontend_rcvbuf: u32,
    pub backend_rcvbuf: u32,
    pub frontend_sndbuf: u32,
    pub backend_sndbuf: u32,
    pub idle_pool_shared: bool,
    /// Percent of the most connections there may be.
    pub pool_low_fd_ratio: u8,
    pub pool_high_fd_ratio: u8,
    pub vars: VarLimits,
    pub peers_max_updates_at_once: u32,
    /// 0 is no limit.
    pub max_checks_per_thread: u32,
}

impl Default for Tune {
    fn default() -> Self {
        Self {
            bufsize: 16384,
            max_rewrite: 1024,
            max_rules_at_once: 0,
            max_accept: None,
            listener_queue: ListenerQueue::default(),
            idle_timer_ms: 1000,
            client_rcvbuf: 0,
            server_rcvbuf: 0,
            client_sndbuf: 0,
            server_sndbuf: 0,
            client_notsent_lowat: 0,
            server_notsent_lowat: 0,
            pipe_size: 0,
            cookie_len: None,
            requri_len: None,
            max_http_headers: 101,
            comp_max_level: 1,
            comp_res_ring: true,
            pattern_cache_size: 10000,
            cli_max_payload_size: None,
            streams_elasticity: 0,
            purge_defaults: Purge::default(),
            idle_takeover: None,
            h2_frontend: true,
            glitch_kill_max_idle: 100,
            fast_forward: true,
            zero_copy_forwarding: true,
            applet_zero_copy: true,
            h1_zero_copy_recv: true,
            h1_zero_copy_send: true,
            h2_zero_copy_send: true,
            quic_zero_copy_send: true,
            pt_zero_copy: true,
            renice_runtime: None,
            renice_startup: None,
            looked_up_names: false,
            ktls: true,
            bufsize_large: 0,
            bufsize_small: 1024,
            default_shards: Shards::ByGroup,
            frontend_rcvbuf: 0,
            backend_rcvbuf: 0,
            frontend_sndbuf: 0,
            backend_sndbuf: 0,
            idle_pool_shared: true,
            pool_low_fd_ratio: 20,
            pool_high_fd_ratio: 25,
            vars: VarLimits::default(),
            peers_max_updates_at_once: 200,
            max_checks_per_thread: 0,
        }
    }
}

/// The `global` section.
#[derive(Debug, Clone)]
pub struct Global {
    pub startup: Startup,
    /// `expose-experimental-directives`
    pub experimental_allowed: bool,
    /// `expose-deprecated-directives`
    pub deprecated_allowed: bool,
    /// `set-var-fmt` lines of `global` run, each with a session of its own.
    pub formatted_sets: u32,
    /// Something experimental was used.
    pub experimental_used: bool,
    /// Some keyword needs `CAP_NET_ADMIN` (`LSTCHK_NETADM`).
    pub net_admin_needed: bool,
    /// Something needs `CAP_SYS_ADMIN` (`LSTCHK_SYSADM`).
    pub sys_admin_needed: bool,
    /// `prealloc-fd`
    pub prealloc_fd: bool,
    /// The certificates and CA files of the configuration, which belong to
    /// the settings they were loaded under.
    pub tls: crate::certificates::Certificates,
    pub ssl: super::SslGlobal,
    /// `tune.stick-counters`
    pub stick_counters: u32,
    /// The system takes `SO_REUSEPORT` on no IPv6 socket, as without IPv6.
    pub no_ipv6_reuseport: bool,
    /// The thread groups of the process, which the binary maps before the
    /// configuration is checked.
    pub thread_groups: Vec<crate::bind::ThreadGroup>,

    pub daemon: bool,
    pub quiet: bool,
    pub zero_warning: bool,
    pub master_worker_no_exit_on_failure: bool,
    pub pid_file: Option<Vec<u8>>,
    pub chroot: Option<Vec<u8>>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub local_peer: Vec<u8>,
    pub worker_id: Option<Vec<u8>>,
    pub node: Option<Vec<u8>>,
    pub description: Option<Vec<u8>>,
    pub log_tag: Option<Vec<u8>>,
    pub log_send_hostname: Option<Vec<u8>>,
    /// The `log` lines, which proxies copy with `log global`.
    pub loggers: Vec<Logger>,
    /// The rings made so far for `log` lines that name a stream server.
    pub(crate) implicit_rings: u32,
    pub unix_bind: UnixBind,
    /// Kept as written; its users derive keys from a digest of it.
    pub cluster_secret: Option<Vec<u8>>,
    pub anon_key: u32,
    pub external_check: Option<ExternalCheck>,
    pub ssl_server_verify: ServerVerify,
    pub spread_checks: i32,
    pub max_spread_checks_ms: u32,
    pub stress_level: u8,
    pub cpu_maps: Vec<CpuMap>,
    pub default_path: DefaultPath,
    pub threads: Threads,
    pub cpu: CpuConfig,
    /// How long `grace` delays stopping, 0 not at all.
    pub grace_ms: u32,
    /// 0 waits for ever.
    pub hard_stop_after_ms: u32,
    /// 0 closes idle connections at once.
    pub close_spread_ms: u32,
    /// False with `close-spread-time infinite`.
    pub active_close: bool,
    /// `mworker-max-reloads`
    pub max_reloads: u32,
    /// `unresolvable-server-fqdn warn`
    pub unresolvable_server_warns: bool,
    pub on_unreliable_rules: UnreliableRules,
    /// `filter-api downgrade-to-legacy`: proxies without `filter` lines of
    /// either kind run the filters that others imply as `filter` lines would.
    pub filter_api_downgraded: bool,
    pub pp2_never_send_local: bool,
    pub http_err_codes: StatusCodes,
    pub http_fail_codes: StatusCodes,
    /// `acceptable-http-request-violations`, for proxies that accept any.
    pub accept_request_violations: Violations,
    pub accept_response_violations: Violations,
    /// The profiles `trusted` and `untrusted`, which `http-hardening` sections
    /// may change.
    pub hardening_trusted: LiveHardening,
    pub hardening_untrusted: LiveHardening,
    pub h1: H1,

    pub max_conn: i32,
    pub max_conn_rate: i32,
    pub max_sess_rate: i32,
    pub max_ssl_rate: i32,
    pub max_pipes: i32,
    pub fd_hard_limit: i32,
    pub ulimit_n: i32,
    /// Bytes per second.
    pub max_comp_rate: i32,
    pub max_zlib_mem: i64,
    pub comp_min_idle: u8,
    /// Whether clients may use a source port below 1024.
    pub privileged_ports_tcp: bool,
    pub privileged_ports_quic: bool,

    pub h2_bogus_websocket_workaround: bool,
    pub insecure_fork: bool,
    pub insecure_setuid: bool,
    pub limited_quic: bool,
    pub getaddrinfo: bool,
    pub reuseport: bool,
    pub splice: bool,
    pub quick_exit: bool,
    pub strict_limits: bool,
    pub set_dumpable: bool,
    pub collect_libs: bool,

    pub tune: Tune,
    pub h2: H2Tune,
    pub quic: QuicTune,
    pub lua: LuaTune,
    pub httpclient: HttpClientTune,
    /// `acme.scheduler auto`
    pub acme_scheduler: bool,
    pub jwt: super::JwtSettings,
    pub ocsp: super::OcspUpdate,
    pub state_files: super::StateFiles,
    /// `setcap`, as the bits of `linux/capability.h`.
    pub capabilities: u32,
    pub dns_families: DnsFamilies,
    pub profiling: Profiling,
    pub no_effect: NoEffect,
    /// `stats socket`, `stats timeout` and `stats maxconn`.
    pub stats: Stats,
}

impl Default for Global {
    fn default() -> Self {
        Self {
            tls: Default::default(),
            ssl: Default::default(),
            startup: Startup::default(),
            experimental_allowed: false,
            deprecated_allowed: false,
            formatted_sets: 0,
            experimental_used: false,
            net_admin_needed: false,
            sys_admin_needed: false,
            prealloc_fd: false,
            stick_counters: 3,
            no_ipv6_reuseport: false,
            thread_groups: Vec::new(),
            daemon: false,
            quiet: false,
            zero_warning: false,
            master_worker_no_exit_on_failure: false,
            pid_file: None,
            chroot: None,
            uid: None,
            gid: None,
            local_peer: Vec::new(),
            worker_id: None,
            node: None,
            description: None,
            log_tag: None,
            log_send_hostname: None,
            loggers: Vec::new(),
            implicit_rings: 0,
            unix_bind: UnixBind::default(),
            cluster_secret: None,
            anon_key: 0,
            external_check: None,
            ssl_server_verify: ServerVerify::Required,
            spread_checks: 0,
            max_spread_checks_ms: 0,
            stress_level: 0,
            cpu_maps: Vec::new(),
            default_path: DefaultPath::default(),
            threads: Threads::default(),
            cpu: CpuConfig::default(),
            grace_ms: 0,
            hard_stop_after_ms: 0,
            close_spread_ms: 0,
            active_close: true,
            max_reloads: 50,
            unresolvable_server_warns: false,
            on_unreliable_rules: UnreliableRules::default(),
            filter_api_downgraded: false,
            pp2_never_send_local: false,
            http_err_codes: StatusCodes::client_errors(),
            http_fail_codes: StatusCodes::server_errors(),
            accept_request_violations: Violations::ALL,
            accept_response_violations: Violations::ALL,
            hardening_trusted: LiveHardening::new(Hardening::TRUSTED),
            hardening_untrusted: LiveHardening::new(Hardening::UNTRUSTED),
            h1: H1::default(),
            max_conn: 0,
            max_conn_rate: 0,
            max_sess_rate: 0,
            max_ssl_rate: 0,
            max_pipes: 0,
            fd_hard_limit: 0,
            ulimit_n: 0,
            max_comp_rate: 0,
            max_zlib_mem: 0,
            comp_min_idle: 0,
            privileged_ports_tcp: true,
            privileged_ports_quic: false,
            h2_bogus_websocket_workaround: false,
            insecure_fork: false,
            insecure_setuid: false,
            limited_quic: false,
            getaddrinfo: true,
            reuseport: true,
            splice: true,
            quick_exit: false,
            strict_limits: true,
            set_dumpable: false,
            collect_libs: false,
            tune: Tune::default(),
            h2: H2Tune::default(),
            quic: QuicTune::default(),
            lua: LuaTune::default(),
            httpclient: HttpClientTune::default(),
            acme_scheduler: true,
            jwt: Default::default(),
            ocsp: Default::default(),
            state_files: Default::default(),
            capabilities: 0,
            dns_families: DnsFamilies::default(),
            profiling: Profiling::default(),
            no_effect: NoEffect::default(),
            stats: Stats::default(),
        }
    }
}

impl Global {
    /// The first of C's checks after everything is read. The binary maps the
    /// threads between it and the checks of the proxies, and clamps
    /// `nbthread` when it counts them.
    pub fn check_buffers(&mut self, diag: &mut Diagnostics) {
        let tune = &mut self.tune;
        let size = tune.bufsize;
        if tune.bufsize_large != 0 && tune.bufsize_large <= size {
            if tune.bufsize_large < size {
                diag.warning(msg!(
                    "tune.bufsize.large ({}) is lower than tune.bufsize ({}). large buffers \
                     support is disabled. Please fix either value to remove this warning.",
                    tune.bufsize_large,
                    size
                ));
            }
            tune.bufsize_large = 0;
        }
        if tune.bufsize_small >= size {
            if tune.bufsize_small > size {
                diag.warning(msg!(
                    "invalid small buffer size {} bytes which is greater than default bufsize \
                     {} bytes.",
                    tune.bufsize_small,
                    size
                ));
            }
            tune.bufsize_small = 0;
        }
    }

    /// The limit of the buffers of HTTP proxies. C has it in its loop over
    /// them, and its own HTTP client is one.
    pub fn check_http_buffers(&self, diag: &mut Diagnostics) -> ErrorCode {
        let mut status = ErrorCode::empty();
        for (keyword, value) in [
            ("tune.bufsize", self.tune.bufsize),
            ("tune.bufsize_large", self.tune.bufsize_large),
        ] {
            if value >= 256 << 20 {
                diag.alert(msg!(
                    "global.{} must be below 256 MB when HTTP is in use (current value = \
                     {}).",
                    keyword,
                    value.cast_signed()
                ));
                status |= ErrorCode::ALERT_FATAL;
            }
        }
        status
    }

    /// What is checked after [`Global::check_buffers`] when there is no proxy.
    #[cfg(test)]
    pub(crate) fn check_validity(&mut self, diag: &mut Diagnostics) -> ErrorCode {
        let status = self.check_http_buffers(diag);
        if status.contains(ErrorCode::FATAL) {
            return status;
        }
        status | self.check_rest(diag)
    }

    /// The part of the checks that comes after the proxies.
    pub fn check_rest(&mut self, diag: &mut Diagnostics) -> ErrorCode {
        let status = http::load_case_adjust_file(self, diag);

        if self.experimental_allowed && !self.experimental_used {
            diag.warning(
                "Option 'expose-experimental-directives' is set in the global section but is \
                 no longer used. It is strongly recommended to remove it in order to avoid \
                 using an experimental directive by accident in the future.",
            );
        }
        status
    }
}
