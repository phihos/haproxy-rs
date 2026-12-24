//! What the `global` section configures. Defaults are those of C's `global`
//! variable; `None` means that no line has set the value.

use std::collections::BTreeSet;
use std::num::{NonZeroI32, NonZeroI64};

use super::bind::Stats;
use super::path::DefaultPath;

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

/// Settings about mechanisms of C that this implementation does not have.
/// They are accepted and validated as C does and have **no effect**.
#[derive(Debug, Default, Clone)]
pub struct NoEffect {
    pub busy_polling: bool,
    /// `noepoll`, `nopoll`, `nokqueue`, `noevports`: no poller of ours is
    /// selected by these, only `enabled()` reports them.
    pub disabled_pollers: Vec<&'static str>,
    pub runqueue_depth: Option<NonZeroI32>,
    pub max_poll_events: Option<NonZeroI32>,
    pub recv_enough: u32,
    pub fd_tables_per_thread_group: bool,
    pub prealloc_fd: bool,
    pub numa_cpu_mapping: Option<bool>,
    pub disable_elf_symbols: bool,
    pub debug_file_directories: Vec<Vec<u8>>,
}

/// `tune.*`
#[derive(Debug, Clone)]
pub struct Tune {
    pub bufsize: u32,
    pub max_rewrite: i32,
    pub max_rules_at_once: i32,
    pub max_accept: Option<NonZeroI64>,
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
    pub pattern_cache_size: u32,
    /// Percent of `maxconn`; 0 disables.
    pub streams_elasticity: i64,
    pub purge_defaults: Purge,
    pub idle_takeover: Option<Takeover>,
    pub h2_frontend: bool,
    pub glitch_kill_max_idle: u8,
    pub fast_forward: bool,
    pub zero_copy_forwarding: bool,
    /// The nice value of the running process.
    pub renice_runtime: Option<i32>,
    pub renice_startup: Option<i32>,
    /// `tune.disable-ktls` and `noktls`.
    pub ktls: bool,
}

impl Default for Tune {
    fn default() -> Self {
        Self {
            bufsize: 16384,
            max_rewrite: 1024,
            max_rules_at_once: 0,
            max_accept: None,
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
            pattern_cache_size: 10000,
            streams_elasticity: 0,
            purge_defaults: Purge::default(),
            idle_takeover: None,
            h2_frontend: true,
            glitch_kill_max_idle: 100,
            fast_forward: true,
            zero_copy_forwarding: true,
            renice_runtime: None,
            renice_startup: None,
            ktls: true,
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
    /// Something experimental was used.
    pub experimental_used: bool,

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
    pub no_effect: NoEffect,
    /// `stats socket`, `stats timeout` and `stats maxconn`.
    pub stats: Stats,
}

impl Default for Global {
    fn default() -> Self {
        Self {
            startup: Startup::default(),
            experimental_allowed: false,
            deprecated_allowed: false,
            experimental_used: false,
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
            no_effect: NoEffect::default(),
            stats: Stats::default(),
        }
    }
}

impl Global {
    /// What `check_config_validity()` says about the section once everything
    /// is read.
    pub fn check_validity(&self, diag: &mut crate::diag::Diagnostics) {
        if self.experimental_allowed && !self.experimental_used {
            diag.warning(
                "Option 'expose-experimental-directives' is set in the global section but is \
                 no longer used. It is strongly recommended to remove it in order to avoid \
                 using an experimental directive by accident in the future.",
            );
        }
    }
}
