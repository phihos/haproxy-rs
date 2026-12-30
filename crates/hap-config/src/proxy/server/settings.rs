//! What a `server` or `default-server` line can set.
//! C: server.c: srv_settings_init(), srv_settings_cpy()

use hap_http::h1::LiveHardening;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};

use bitflags::bitflags;
use hap_core::addr::ParsedAddr;
use hap_core::netns::Netns;
use hap_sample::logformat::LogFormat;

/// `observe`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Observe {
    #[default]
    None,
    Layer4,
    Layer7,
}

/// `on-error`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum OnError {
    FastInter,
    #[default]
    FailCheck,
    SuddenDeath,
    MarkDown,
}

/// `ws`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Websocket {
    #[default]
    Auto,
    H1,
    H2,
}

/// `hash-key`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum HashKey {
    #[default]
    Id,
    Id32,
    Guid,
    Address,
    AddressPort,
}

/// `init-state`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum InitState {
    #[default]
    None,
    FullyUp,
    Up,
    Down,
    FullyDown,
}

/// One step of `init-addr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitAddr {
    Libc,
    Last,
    None,
    Ip,
}

/// `log-proto`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum LogProto {
    #[default]
    Legacy,
    OctetCount,
}

/// The multiplexers of the reference, which `proto` and `check-proto` name.
#[derive(Debug, PartialEq, Eq)]
pub struct Mux {
    pub name: &'static str,
    /// The kind of proxy it serves.
    pub mode: MuxMode,
    /// It works on datagrams only (QUIC).
    pub framed: bool,
    pub experimental: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MuxMode {
    Tcp,
    Http,
    Spop,
}

const fn mux(name: &'static str, mode: MuxMode, framed: bool, experimental: bool) -> Mux {
    Mux {
        name,
        mode,
        framed,
        experimental,
    }
}

/// `get_mux_proto()`
pub static MUXES: &[Mux] = &[
    mux("h2", MuxMode::Http, false, false),
    mux("fcgi", MuxMode::Http, false, false),
    mux("spop", MuxMode::Spop, false, false),
    mux("qmux", MuxMode::Http, false, true),
    mux("quic", MuxMode::Http, true, false),
    mux("h1", MuxMode::Http, false, false),
    mux("none", MuxMode::Tcp, false, false),
];

bitflags! {
    /// What `send-proxy` and its relatives ask for (`SRV_PP_*`).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct ProxyProtocol: u32 {
        const V1 = 1 << 0;
        const V2 = 1 << 1;
        const SSL = 1 << 2;
        const SSL_CN = 1 << 3;
        const KEY_ALG = 1 << 4;
        const SIG_ALG = 1 << 5;
        const SSL_CIPHER = 1 << 6;
        const AUTHORITY = 1 << 7;
        const CRC32C = 1 << 8;
        const UNIQUE_ID = 1 << 9;
    }
}

/// `set-proxy-v2-tlv-fmt`
#[derive(Debug, Clone)]
pub struct Tlv {
    pub id: u8,
    pub format: Vec<u8>,
    /// Compiled for the servers, not for `default-server`.
    pub compiled: Option<Arc<LogFormat>>,
}

/// The address `usesrc` uses towards the server.
#[derive(Debug, Clone)]
pub enum UseSource {
    Client,
    ClientIp,
    /// `hdr_ip(name,occurrence)`
    Header {
        name: Vec<u8>,
        occurrence: i32,
    },
    Address(ParsedAddr),
}

/// `source`
#[derive(Debug, Default, Clone)]
pub struct Source {
    pub address: Option<ParsedAddr>,
    /// The ports of the last `source` with a range, which a later one
    /// without does not take back.
    pub ports: Option<(u16, u16)>,
    pub usesrc: Option<UseSource>,
    pub interface: Option<Vec<u8>>,
}

/// `namespace`
#[derive(Debug, Default, Clone)]
pub enum Namespace {
    #[default]
    Default,
    /// `*`: that of the connection.
    FromProxyProtocol,
    Named(Arc<Netns>),
}

/// The `resolve-*` options.
#[derive(Debug, Default, Clone)]
pub struct ResolveOptions {
    /// The family `resolve-prefer` names, or the IPv6 which a copy of a
    /// written line gets (`srv_settings_cpy()`). A server with no line to copy
    /// prefers neither.
    pub prefer_ipv4: Option<bool>,
    /// These are the settings of a `server` or `default-server` line, not
    /// those of a proxy without one.
    pub written: bool,
    pub allow_duplicate_ip: bool,
    pub ignore_weight: bool,
    /// `resolve-net`, at most five networks.
    pub preferred_nets: Vec<(IpAddr, IpAddr)>,
}

/// Health checks of a server.
#[derive(Debug, Clone)]
pub struct CheckSettings {
    pub enabled: bool,
    pub inter: u32,
    pub fast_inter: u32,
    pub down_inter: u32,
    pub rise: i32,
    pub fall: i32,
    pub port: i32,
    pub address: Option<ParsedAddr>,
    pub send_proxy: bool,
    pub via_socks4: bool,
    pub reuse_pool: bool,
    pub pool_conn_name: Option<Vec<u8>>,
    /// `check-proto`, which `default-server` does not pass on.
    pub mux: Option<&'static Mux>,
    pub sni: Option<Vec<u8>>,
    pub alpn: Option<Vec<u8>>,
    /// `check-ssl` is 1, `no-check-ssl` -1.
    pub use_ssl: i8,
    /// `healthcheck`
    pub healthcheck: Option<Vec<u8>>,
}

/// Agent checks of a server.
#[derive(Debug, Clone)]
pub struct AgentSettings {
    pub enabled: bool,
    pub inter: u32,
    pub port: i32,
    /// `agent-port` was given, so `port` no longer sets the agent's.
    pub explicit_port: bool,
    pub address: Option<IpAddr>,
    /// `agent-addr` was given, so `addr` no longer sets the agent's.
    pub explicit_address: bool,
    pub send: Option<Vec<u8>>,
}

/// The TLS versions that `no-tlsv1x`, `force-tlsv1x` and `ssl-min-ver` select.
/// Versions are 1 (`SSLv3`) to 5 (`TLSv1.3`), 0 is unset.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TlsVersions {
    /// Bit `v - 1` set disables version `v`.
    pub disabled: u8,
    pub min: u8,
    pub max: u8,
}

impl TlsVersions {
    /// Which of TLS 1.2 and 1.3 they leave.
    pub fn served(&self) -> (bool, bool) {
        crate::tls::served(self)
    }
}

pub const TLS_VERSIONS: [&str; 5] = ["SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"];

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Verify {
    /// As `ssl-server-verify` says.
    #[default]
    Unset,
    None,
    Required,
}

/// The TLS settings of a server, for the runtime that will use them.
#[derive(Debug, Default, Clone)]
pub struct SslSettings {
    /// `ssl` is 1, `no-ssl` -1.
    pub enabled: i8,
    pub ca_file: Option<Vec<u8>>,
    pub crl_file: Option<Vec<u8>>,
    pub client_crt: Option<Vec<u8>>,
    pub verify: Verify,
    pub verify_host: Option<Vec<u8>>,
    pub ciphers: Option<Vec<u8>>,
    pub ciphersuites: Option<Vec<u8>>,
    pub curves: Option<Vec<u8>>,
    pub sigalgs: Option<Vec<u8>>,
    pub client_sigalgs: Option<Vec<u8>>,
    pub alpn: Option<Vec<u8>>,
    pub npn: Option<Vec<u8>>,
    pub sni: Option<Vec<u8>>,
    pub versions: TlsVersions,
    pub renegotiate: Option<bool>,
    pub early_data: bool,
    pub no_reuse: bool,
    pub no_tickets: bool,
    pub post_handshake_auth: bool,
    pub ktls: bool,
    pub no_auto_sni: bool,
    pub no_check_auto_sni: bool,
    /// Copied from the proxy's `default-server` with `ssl`, so that the
    /// context is prepared even with `no-ssl` (`SRV_F_DEFSRV_USE_SSL`).
    pub inherited: bool,
}

impl SslSettings {
    /// Whether the line names protocols, so that the handshake has a say in
    /// what is spoken on the connection.
    pub fn negotiates(&self) -> bool {
        self.alpn.is_some() || self.npn.is_some()
    }
}

/// `quic-cc-algo`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Congestion {
    pub algorithm: &'static str,
    pub max_window: Option<u64>,
}

/// What the options of `server` and `default-server` lines set.
#[derive(Debug, Clone)]
pub struct ServerSettings {
    /// Its `guid`, which copies of the settings do not get.
    pub guid: Option<Vec<u8>>,
    /// Some option has been written (`SRV_F_UMODIFIED`).
    pub modified: bool,
    pub weight: u16,
    pub backup: bool,
    /// Starts in maintenance.
    pub disabled: bool,
    /// The address is one of QUIC (`srv_is_quic()`).
    pub quic: bool,

    pub max_conn: u32,
    pub min_conn: u32,
    pub max_queue: i32,
    /// In seconds.
    pub slow_start: u32,
    pub cookie: Option<Vec<u8>>,
    pub redirect: Option<Vec<u8>>,
    pub non_stick: bool,
    pub strict_max_conn: bool,
    pub fast_open: bool,

    /// Its health starts at `rise` and not at none: a `default-server` line
    /// gave the settings, or `enabled` did.
    pub starts_at_rise: bool,
    /// The health a server added at run time starts with, which follows the
    /// order of its keywords.
    pub added_health: i32,
    /// It starts out as DOWN, by the same order of the keywords.
    pub starts_down: bool,

    pub observe: Observe,
    pub on_error: OnError,
    pub error_limit: i32,
    pub shutdown_on_marked_down: bool,
    pub shutdown_backups_on_marked_up: bool,

    /// Requests per connection, -1 for no limit.
    pub max_reuse: i32,
    pub pool_purge_delay: u32,
    pub pool_low_conn: u32,
    /// Idle connections kept, -1 for no limit.
    pub pool_max_conn: i32,
    pub pool_conn_name: Option<Vec<u8>>,
    pub idle_ping: u32,
    /// `http-hardening`; `None` takes the preset `trusted`.
    pub hardening: Option<LiveHardening>,

    pub websocket: Websocket,
    pub hash_key: HashKey,
    pub mux: Option<&'static Mux>,
    pub init_state: InitState,
    pub init_addr: Vec<InitAddr>,
    pub init_addr_ip: Option<IpAddr>,
    pub log_proto: LogProto,
    pub log_bufsize: i32,
    pub shard: i32,

    pub proxy_protocol: ProxyProtocol,
    pub tlvs: Vec<Tlv>,
    pub source: Source,
    pub socks4: Option<ParsedAddr>,
    pub tcp_md5sig: Option<Vec<u8>>,
    pub tcp_user_timeout: u32,
    pub congestion_control: Option<Vec<u8>>,
    pub namespace: Namespace,
    pub track: Option<Vec<u8>>,
    pub resolvers: Option<Vec<u8>>,
    pub resolve: ResolveOptions,
    pub quic_cc: Option<Congestion>,

    pub check: CheckSettings,
    pub agent: AgentSettings,
    pub ssl: SslSettings,
}

impl ServerSettings {
    /// Where `socks4` says the SOCKS4 proxy to the server is.
    pub fn socks4_proxy(&self) -> Option<(hap_core::addr::Address, u16)> {
        let proxy = self.socks4.as_ref()?;
        Some((
            proxy.address.clone(),
            u16::try_from(proxy.port).unwrap_or(0),
        ))
    }

    /// What `srv_set_init_state()` makes of [`Self::added_health`].
    pub(super) fn init_added_health(&mut self) {
        let (rise, fall) = (self.check.rise, self.check.fall);
        let health = match self.init_state {
            _ if self.disabled => return,
            InitState::None => return,
            InitState::FullyUp => i64::from(rise) + i64::from(fall) - 1,
            InitState::Up => i64::from(rise),
            InitState::Down => i64::from(rise) - 1,
            InitState::FullyDown => 0,
        };
        self.starts_down = matches!(self.init_state, InitState::Down | InitState::FullyDown);
        self.added_health = i32::try_from(health).unwrap_or(i32::MAX);
    }
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            guid: None,
            modified: false,
            weight: 1,
            backup: false,
            disabled: false,
            quic: false,
            max_conn: 0,
            min_conn: 0,
            max_queue: 0,
            slow_start: 0,
            cookie: None,
            redirect: None,
            non_stick: false,
            strict_max_conn: false,
            fast_open: false,
            starts_at_rise: false,
            added_health: 0,
            starts_down: false,
            observe: Observe::default(),
            on_error: OnError::default(),
            error_limit: 10,
            shutdown_on_marked_down: false,
            shutdown_backups_on_marked_up: false,
            max_reuse: -1,
            pool_purge_delay: 5000,
            pool_low_conn: 0,
            pool_max_conn: -1,
            pool_conn_name: None,
            idle_ping: 0,
            hardening: None,
            websocket: Websocket::default(),
            hash_key: HashKey::default(),
            mux: None,
            init_state: InitState::default(),
            init_addr: Vec::new(),
            init_addr_ip: None,
            log_proto: LogProto::default(),
            log_bufsize: 0,
            shard: 0,
            proxy_protocol: ProxyProtocol::default(),
            tlvs: Vec::new(),
            source: Source::default(),
            socks4: None,
            tcp_md5sig: None,
            tcp_user_timeout: 0,
            congestion_control: None,
            namespace: Namespace::default(),
            track: None,
            resolvers: None,
            resolve: ResolveOptions::default(),
            quic_cc: None,
            check: CheckSettings {
                enabled: false,
                inter: 2000,
                fast_inter: 0,
                down_inter: 0,
                rise: 2,
                fall: 3,
                port: 0,
                address: None,
                send_proxy: false,
                via_socks4: false,
                reuse_pool: false,
                pool_conn_name: None,
                mux: None,
                sni: None,
                alpn: None,
                use_ssl: 0,
                healthcheck: None,
            },
            agent: AgentSettings {
                enabled: false,
                inter: 2000,
                port: 0,
                explicit_port: false,
                address: None,
                explicit_address: false,
                send: None,
            },
            ssl: SslSettings::default(),
        }
    }
}

impl ServerSettings {
    /// What a server or `default-server` takes over from `self`: some
    /// settings are not passed on.
    pub(crate) fn inherit(&self) -> Self {
        let mut copy = self.clone();
        copy.pin_family();
        copy.guid = None;
        copy.check.mux = None;
        copy.idle_ping = 0;
        copy.shard = 0;
        copy.log_proto = LogProto::default();
        for tlv in &mut copy.tlvs {
            tlv.compiled = None;
        }
        copy
    }

    /// The built-in settings, one copy of them for the sections which have
    /// no `default-server` line.
    pub(crate) fn untouched() -> Arc<Self> {
        static UNTOUCHED: LazyLock<Arc<ServerSettings>> = LazyLock::new(Arc::default);
        UNTOUCHED.clone()
    }

    /// Whether [`Self::inherit`] would give the same again.
    pub(crate) fn inherits_as_is(&self) -> bool {
        self.guid.is_none()
            && self.check.mux.is_none()
            && self.idle_ping == 0
            && self.shard == 0
            && self.log_proto == LogProto::default()
            && self.tlvs.iter().all(|t| t.compiled.is_none())
            && !(self.resolve.written && self.resolve.prefer_ipv4.is_none())
    }

    /// What being a copy of a written line does to `resolve-prefer`.
    pub(crate) fn pin_family(&mut self) {
        if self.resolve.written {
            self.resolve.prefer_ipv4.get_or_insert(false);
        }
    }

    /// What `from none` does to settings that exist already: only the fields
    /// `srv_settings_init()` writes go back to their defaults.
    pub(crate) fn reinit(&mut self) {
        let fresh = Self::default();
        self.check.inter = fresh.check.inter;
        self.check.fast_inter = 0;
        self.check.down_inter = 0;
        self.check.rise = fresh.check.rise;
        self.check.fall = fresh.check.fall;
        self.check.port = 0;
        self.modified = false;
        self.starts_at_rise = false;
        self.check.reuse_pool = false;
        self.agent.inter = fresh.agent.inter;
        self.agent.port = 0;
        self.init_state = InitState::default();
        (self.max_queue, self.min_conn, self.max_conn) = (0, 0, 0);
        self.max_reuse = fresh.max_reuse;
        self.pool_max_conn = fresh.pool_max_conn;
        self.pool_purge_delay = fresh.pool_purge_delay;
        self.slow_start = 0;
        self.on_error = fresh.on_error;
        self.error_limit = fresh.error_limit;
        self.weight = fresh.weight;
        self.tlvs.clear();
    }

    /// Copies `from` onto settings that exist already: what it does not set is
    /// kept, and its flags are added.
    pub(crate) fn copy_from(&mut self, from: &Self) {
        let old = std::mem::replace(self, from.inherit());
        macro_rules! keep {
            ($($field:ident).+) => {
                if self.$($field).+.is_none() {
                    self.$($field).+ = old.$($field).+;
                }
            };
        }
        keep!(cookie);
        keep!(redirect);
        keep!(pool_conn_name);
        keep!(tcp_md5sig);
        keep!(congestion_control);
        keep!(track);
        keep!(resolvers);
        keep!(source.ports);
        keep!(source.interface);
        keep!(agent.send);
        keep!(check.sni);
        keep!(check.alpn);
        keep!(check.healthcheck);
        keep!(check.pool_conn_name);
        keep!(ssl.ca_file);
        keep!(ssl.crl_file);
        keep!(ssl.client_crt);
        keep!(ssl.verify_host);
        keep!(ssl.ciphers);
        keep!(ssl.ciphersuites);
        keep!(ssl.curves);
        keep!(ssl.sigalgs);
        keep!(ssl.client_sigalgs);
        keep!(ssl.alpn);
        keep!(ssl.npn);
        keep!(ssl.sni);
        self.check.mux = old.check.mux;
        self.idle_ping = old.idle_ping;
        self.shard = old.shard;
        self.log_proto = old.log_proto;
        self.modified |= old.modified;
        self.backup |= old.backup;
        self.disabled |= old.disabled;
        self.non_stick |= old.non_stick;
        self.fast_open |= old.fast_open;
        self.strict_max_conn |= old.strict_max_conn;
        self.agent.explicit_address |= old.agent.explicit_address;
        self.agent.explicit_port |= old.agent.explicit_port;
        self.ssl.no_check_auto_sni |= old.ssl.no_check_auto_sni;
        self.ssl.inherited |= old.ssl.inherited;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_is_shared_only_where_inheriting_changes_nothing() {
        assert!(ServerSettings::untouched().inherits_as_is());
        let fresh = ServerSettings::default;
        let own_guid = ServerSettings {
            guid: Some(b"a".to_vec()),
            ..fresh()
        };
        let pinged = ServerSettings {
            idle_ping: 1,
            ..fresh()
        };
        let mut written = fresh();
        written.resolve.written = true;
        for changed in [own_guid, pinged, written] {
            assert!(!changed.inherits_as_is());
            assert!(changed.inherit().inherits_as_is());
        }
    }
}
