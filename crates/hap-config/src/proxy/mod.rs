//! Proxies: the `defaults`, `frontend`, `backend` and `listen` sections, as
//! typed configuration.

pub mod balance;
pub(crate) mod bind;
pub mod checks;
pub mod connections;
pub(crate) mod dynamic;
pub mod errors;
pub mod http_client;
pub mod http_rules;
pub(crate) mod keywords;
mod log_backend;
pub mod logging;
pub mod misc;
pub mod options;
pub mod persistence;
pub(crate) mod sample;
mod section;
pub mod server;
mod settings;
mod ssl_f_use;
pub mod stats;
pub mod stick;
mod switching;
pub mod tcp_rules;
mod validate;

#[cfg(test)]
pub(crate) mod tests;

use hap_core::slots::Slots;
use hap_sample::expr::{ArgContext, Expr};
use std::collections::HashMap;
use std::sync::Arc;

use bitflags::bitflags;
use hap_http::error_file::ErrorMessages;
use hap_sample::acl::{AclSet, Condition};
use hap_sample::expr::BadRegex;
use hap_sample::logformat::LogFormat;

pub use crate::bind::{AccessLevel, BindLine, Listen, SeverityOutput};
pub use balance::Balance;
pub use http_rules::HttpRule;
pub use http_rules::Reply as HttpReply;
pub(crate) use keywords::SECTIONS as SECTION_NAMES;
pub(crate) use keywords::{peers_default_server, peers_server, server_line};
pub use sample::SampleState;
pub use server::{HashKey, Server, ServerSettings};
pub(crate) use server::{PeerServer, load_http_client_ca, prepare_peer_tls};
pub use stats::StatsPage;
pub use stick::{StickRule, StickTable};
pub use tcp_rules::TcpRules;
pub(crate) use validate::{check as check_validity, find as find_backend, post_check};

use crate::bind::{FUse, finish_f_use};
use crate::diag::ErrorCode;
use crate::filters;
use crate::parse::{Context, Section};

pub const LISTEN: Section = frontend_section("listen");
pub const FRONTEND: Section = frontend_section("frontend");
pub const BACKEND: Section = section("backend");
pub const DEFAULTS: Section = section("defaults");

const fn section(name: &'static str) -> Section {
    Section {
        name,
        parse: section::parse,
        post: Some(close),
    }
}

const fn frontend_section(name: &'static str) -> Section {
    Section {
        post: Some(close_frontend),
        ..section(name)
    }
}

/// Makes a `crt-list` of the `ssl-f-use` lines, then closes the section.
/// C: post_section_frontend_crt_init()
fn close_frontend(context: &mut Context) -> ErrorCode {
    let mut status = ErrorCode::empty();
    if !context.proxies.f_use.is_empty()
        && let Some(mut current) = context.proxies.current.take()
    {
        status = finish_f_use(context, &mut current.proxy);
        context.proxies.current = Some(current);
    }
    status | close(context)
}

/// Puts the section being read away once it is over.
fn close(context: &mut Context) -> crate::diag::ErrorCode {
    context.proxies.close();
    crate::diag::ErrorCode::empty()
}

/// The configuration keywords of proxy sections that are implemented.
pub fn keyword_names() -> impl Iterator<Item = &'static str> {
    keywords::implemented()
}

bitflags! {
    /// What a section can do (`PR_CAP_*`). `listen` has both halves.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Caps: u8 {
        const FE = 1;
        const BE = 2;
        const DEF = 4;
        /// Made by the process itself, not by a section (`PR_CAP_INT`).
        const INT = 8;
    }
}

impl Caps {
    pub const LISTEN: Caps = Caps::FE.union(Caps::BE);

    /// How messages call a section of these capabilities (`proxy_cap_str()`).
    pub fn type_name(self) -> &'static str {
        if self.contains(Caps::DEF) {
            "defaults"
        } else if self.contains(Caps::LISTEN) {
            "proxy"
        } else if self.contains(Caps::FE) {
            "frontend"
        } else {
            "backend"
        }
    }
}

/// `mode`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Tcp,
    Http,
    Log,
    Spop,
    /// The frontend of a `peers` section.
    Peers,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Tcp => "tcp",
            Mode::Http => "http",
            Mode::Log => "syslog",
            Mode::Spop => "spop",
            Mode::Peers => "peers",
        }
    }
}

/// The `timeout` settings in milliseconds, 0 waiting for ever.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    pub client: u32,
    pub client_hs: u32,
    pub client_fin: u32,
    pub tarpit: u32,
    pub http_request: u32,
    pub http_keep_alive: u32,
    pub connect: u32,
    pub server: u32,
    pub server_fin: u32,
    pub check: u32,
    pub queue: u32,
    pub tunnel: u32,
}

/// The backend a rule or `default_backend` leads to.
#[derive(Debug, Clone)]
pub enum Target {
    /// As written, until everything has been read.
    Name(Vec<u8>),
    /// Position in [`Proxies::list`].
    Proxy(usize),
    /// The name is made for each request.
    Dynamic(Box<LogFormat>),
}

/// A `use_backend` rule.
#[derive(Debug, Clone)]
pub struct SwitchingRule {
    pub target: Target,
    pub condition: Option<Condition>,
    pub file: Vec<u8>,
    pub line: u32,
}

/// The server a `use-server` rule names.
#[derive(Debug, Clone)]
pub enum ServerTarget {
    /// As written, until everything has been read.
    Name(Vec<u8>),
    /// Position in the proxy's servers.
    Server(usize),
    /// The name is made for each request.
    Dynamic(Box<LogFormat>),
}

/// A `use-server` rule.
#[derive(Debug, Clone)]
pub struct ServerRule {
    pub target: ServerTarget,
    pub condition: Condition,
    pub file: Vec<u8>,
    pub line: u32,
}

/// One section.
#[derive(Debug)]
pub struct Proxy {
    /// Empty for a `defaults` section without a name.
    /// What `guid` has named it.
    pub guid: Option<Vec<u8>>,
    pub name: Vec<u8>,
    pub caps: Caps,
    pub file: Vec<u8>,
    pub line: u32,
    /// The number `show stat` and `be_id` know it by.
    pub uuid: u32,
    /// An `id` line gave the number.
    pub forced_uuid: bool,
    pub mode: Mode,
    /// A `mode` line said so, here or in the defaults.
    pub explicit_mode: bool,
    /// `mode haterm`: an HTTP frontend which answers every request itself.
    pub haterm: bool,
    pub disabled: bool,
    pub description: Option<Vec<u8>>,

    /// Connections of the frontend; 0 is the global limit.
    pub max_conn: u32,
    pub backlog: u32,
    /// Connection attempts after the first.
    pub retries: i32,
    pub balance: Balance,
    pub timeouts: Timeouts,

    pub binds: Vec<BindLine>,
    pub servers: Slots<Server>,
    /// `default-server`. Shared between the sections which have the same, most
    /// of which have none: it is some 1300 bytes.
    pub server_defaults: Arc<ServerSettings>,
    /// `default-server name`
    named_defaults: Vec<server::NamedDefaults>,
    /// Finds a server of the section by its name.
    server_names: server::NameIndex,
    /// A `default-server` line without a name, here or in `defaults`
    /// (C: `defsrv`).
    unnamed_defaults: bool,

    pub default_backend: Option<Target>,
    pub switching_rules: Vec<SwitchingRule>,
    pub acls: AclSet,
    /// The stand-in of a line before every proxy section.
    pub(crate) without_acls: bool,
    pub http_request: Vec<HttpRule>,
    pub http_response: Vec<HttpRule>,
    pub http_after_response: Vec<HttpRule>,
    /// The `redirect` lines, which run after the request rules.
    pub redirects: Vec<HttpRule>,
    /// `tcp-request`, `tcp-response` and `quic-initial`
    pub tcp: TcpRules,
    pub server_rules: Vec<ServerRule>,
    pub table: Option<StickTable>,
    /// `stick on`, `stick match` and `stick store-request`
    pub stick_rules: Vec<StickRule>,
    pub store_response_rules: Vec<StickRule>,
    /// How many capture slots requests and responses have.
    pub request_captures: u32,
    pub response_captures: u32,
    pub options: options::Options,
    /// How the servers are checked.
    pub checks: checks::ProxyChecks,
    pub email_alert: checks::EmailAlert,
    pub errors: errors::Errors,
    pub logging: logging::LogSettings,
    pub persistence: persistence::Persistence,
    pub hashing: balance::Hashing,
    /// The compiled expression of `balance hash`.
    pub balance_expr: Option<Expr>,
    pub captures: misc::Captures,
    pub connections: connections::Connections,
    pub monitor: misc::Monitor,
    pub server_state: misc::ServerState,
    pub filters: filters::Filters,
    /// What the `compression` lines say.
    pub compression: Option<filters::compression::Compression>,
    /// What the `decompression` lines say.
    pub decompression: Option<filters::decompression::Decompression>,
    /// `be-unpublished`
    pub unpublished: bool,
    /// An argument names it (`PR_FL_NON_PURGEABLE`).
    pub name_referred: bool,
    /// The last line of the section that was read, where C places arguments
    /// it resolves late.
    last_line: u32,
    /// The named defaults section whose rules run before these.
    pub rules_from: Option<Arc<Proxy>>,
    /// Regular expressions that did not compile; reported at the end.
    bad_regexes: Vec<BadRegex>,
    /// The context of the last expression (`px->conf.args.ctx`), which late
    /// messages name where a keyword sets none.
    arguments: ArgContext,
    /// Some backend it may switch to speaks HTTP.
    pub http_upgrade: bool,
    /// The statistics page, once everything has been read.
    pub stats: Option<Arc<StatsPage>>,
    /// The page while the configuration is read, and that of the `defaults`
    /// section, which the first `stats` line of a section leaves behind.
    pub(crate) stats_index: Option<usize>,
    inherited_stats: Option<usize>,
}

impl Proxy {
    /// The stand-in for a proxy that expressions of the `global` section are
    /// parsed against (`vars_parse_global_set_var`).
    pub(crate) fn of_global() -> Proxy {
        Proxy::new(b"CFG", Caps::empty(), 0)
    }

    /// What expressions of the command line are parsed against.
    pub(crate) fn of_cli() -> Proxy {
        Proxy::new(b"CLI", Caps::empty(), 0)
    }

    /// The names and regular expressions left to resolve.
    pub(crate) fn take_late_arguments(&mut self) -> Vec<hap_sample::LateArg> {
        std::mem::take(&mut self.bad_regexes)
    }

    /// The steps a stream of this frontend is logged at, one bit per step
    /// name and none for all of them, if `log-steps` decides that rather than
    /// what the formats wait for. `option logasap` takes it back (C: `to_log`
    /// is no longer `LW_LOGSTEPS`).
    pub fn log_steps(&self) -> Option<u64> {
        let steps = self.logging.steps?;
        let early = self.options.on.contains(options::Flags::LOGASAP);
        // All three kinds of capture give back the bits which a `log-steps`
        // of `defaults` lacks.
        let restored = self.captures.cookie.is_some()
            && !self.captures.request.is_empty()
            && !self.captures.response.is_empty();
        ((steps.own || restored) && !early).then_some(steps.named)
    }

    /// What `show default-server` lists: `None` for the unnamed instance,
    /// then the named ones in the order of their names.
    pub fn default_servers(&self) -> Vec<Option<&[u8]>> {
        let mut named: Vec<&[u8]> = self.named_defaults.iter().map(|d| &d.name[..]).collect();
        named.sort_unstable();
        let unnamed = self.unnamed_defaults.then_some(None);
        unnamed
            .into_iter()
            .chain(named.into_iter().map(Some))
            .collect()
    }

    /// Whether a `default-server` line declared this name.
    pub fn has_default_server(&self, name: &[u8]) -> bool {
        self.named_defaults.iter().any(|d| d.name == name)
    }

    /// `tune.defaults.purge servers`: forgets the `default-server` lines,
    /// which `from` and `show default-server` could name.
    pub(crate) fn purge_default_servers(&mut self) {
        self.unnamed_defaults = false;
        self.named_defaults.clear();
        self.server_defaults = ServerSettings::untouched();
    }

    /// What a line of `add server` may look at of its backend: its settings,
    /// and its servers if `with_servers`.
    pub(crate) fn shell(&self, with_servers: bool) -> Proxy {
        let mut shell = Proxy::new(&self.name, self.caps, self.max_conn);
        shell.file.clone_from(&self.file);
        shell.line = self.line;
        shell.uuid = self.uuid;
        shell.mode = self.mode;
        shell.explicit_mode = self.explicit_mode;
        shell.server_defaults.clone_from(&self.server_defaults);
        shell.unnamed_defaults = self.unnamed_defaults;
        shell.named_defaults.clone_from(&self.named_defaults);
        shell.options.clone_from(&self.options);
        shell.checks.clone_from(&self.checks);
        shell.connections.clone_from(&self.connections);
        shell.persistence.clone_from(&self.persistence);
        if with_servers {
            shell.servers = self.servers.clone();
        }
        shell
    }

    /// What a section is before any keyword (`init_new_proxy()`).
    fn new(name: &[u8], caps: Caps, max_conn: u32) -> Proxy {
        Proxy {
            name: name.to_vec(),
            caps,
            file: Vec::new(),
            line: 0,
            uuid: 0,
            forced_uuid: false,
            mode: Mode::default(),
            explicit_mode: false,
            haterm: false,
            disabled: false,
            description: None,
            max_conn,
            backlog: 0,
            retries: 3,
            balance: Balance::default(),
            timeouts: Timeouts::default(),
            binds: Vec::new(),
            servers: Slots::new(),
            server_defaults: ServerSettings::untouched(),
            guid: None,
            named_defaults: Vec::new(),
            server_names: Default::default(),
            unnamed_defaults: false,
            default_backend: None,
            switching_rules: Vec::new(),
            acls: AclSet::default(),
            without_acls: false,
            http_request: Vec::new(),
            http_response: Vec::new(),
            http_after_response: Vec::new(),
            redirects: Vec::new(),
            tcp: TcpRules::default(),
            server_rules: Vec::new(),
            table: None,
            stick_rules: Vec::new(),
            store_response_rules: Vec::new(),
            request_captures: 0,
            response_captures: 0,
            options: options::Options::default(),
            checks: checks::ProxyChecks::default(),
            email_alert: checks::EmailAlert::default(),
            errors: errors::Errors::default(),
            logging: logging::LogSettings::default(),
            persistence: persistence::Persistence::default(),
            hashing: balance::Hashing::default(),
            balance_expr: None,
            captures: misc::Captures::default(),
            connections: connections::Connections::default(),
            monitor: misc::Monitor::default(),
            server_state: misc::ServerState::default(),
            filters: filters::Filters::default(),
            compression: None,
            decompression: None,
            unpublished: false,
            name_referred: false,
            last_line: 0,
            rules_from: None,
            bad_regexes: Vec::new(),
            arguments: ArgContext::Acl,
            stats: None,
            stats_index: None,
            inherited_stats: None,
            http_upgrade: false,
        }
    }

    /// The proxy of the `healthcheck` sections (`tcpchecks_proxy`).
    /// A proxy that no proxy section declares: what `log-forward` and `ring`
    /// sections are made into.
    pub(crate) fn internal(name: &[u8], caps: Caps, max_conn: u32) -> Proxy {
        Proxy::new(name, caps, max_conn)
    }

    pub(crate) fn tcpchecks(max_conn: u32) -> Box<Proxy> {
        let mut proxy = Proxy::new(b"TCPCHECKS", Caps::BE, max_conn);
        proxy.file = b"<internal>".to_vec();
        Box::new(proxy)
    }

    /// Takes over what the section before `from` sets (`proxy_defproxy_cpy()`).
    fn inherit(&mut self, from: &Proxy) {
        self.disabled = from.disabled;
        self.explicit_mode = from.explicit_mode;
        self.mode = from.mode;
        self.haterm = from.haterm;
        self.server_defaults = if from.server_defaults.inherits_as_is() {
            from.server_defaults.clone()
        } else {
            Arc::new(from.server_defaults.inherit())
        };
        self.unnamed_defaults |= from.unnamed_defaults;
        self.options.inherit(&from.options, self.caps);
        self.checks
            .inherit(&from.checks, self.caps.contains(Caps::BE));
        self.email_alert.clone_from(&from.email_alert);
        self.logging.inherit(&from.logging, self.caps);
        self.errors.inherit(&from.errors);
        (self.stats_index, self.inherited_stats) = (from.stats_index, from.stats_index);
        self.persistence.inherit(&from.persistence, self.caps);
        self.tcp.request_inspect_delay = from.tcp.request_inspect_delay;
        self.tcp.response_inspect_delay = from.tcp.response_inspect_delay;
        self.connections.inherit(&from.connections, self.caps);
        let (t, d) = (&mut self.timeouts, &from.timeouts);
        if self.caps.contains(Caps::FE) {
            self.max_conn = from.max_conn;
            self.backlog = from.backlog;
            (t.client, t.client_hs, t.client_fin) = (d.client, d.client_hs, d.client_fin);
            (t.tarpit, t.http_request, t.http_keep_alive) =
                (d.tarpit, d.http_request, d.http_keep_alive);
            self.default_backend.clone_from(&from.default_backend);
            self.monitor.uri.clone_from(&from.monitor.uri);
            self.request_captures = from.request_captures;
            self.response_captures = from.response_captures;
        }
        if self.caps.contains(Caps::BE) {
            self.balance.clone_from(&from.balance);
            self.hashing = from.hashing;
            self.server_state.source = from.server_state.source;
            self.retries = from.retries;
            (t.connect, t.server, t.server_fin) = (d.connect, d.server, d.server_fin);
            (t.check, t.queue, t.tunnel) = (d.check, d.queue, d.tunnel);
            (t.tarpit, t.http_request, t.http_keep_alive) =
                (d.tarpit, d.http_request, d.http_keep_alive);
        }
    }

    pub fn type_name(&self) -> &'static str {
        self.caps.type_name()
    }

    fn has_rules(&self) -> bool {
        !self.http_request.is_empty()
            || !self.http_response.is_empty()
            || !self.http_after_response.is_empty()
            || !self.tcp.connection.is_empty()
            || !self.tcp.session.is_empty()
            || !self.tcp.content.is_empty()
            || !self.tcp.response.is_empty()
    }
}

/// A `defaults` section and how it has been referred to.
#[derive(Debug)]
struct Defaults {
    proxy: Arc<Proxy>,
    /// Named in `from`.
    explicit: bool,
    /// Used because it came last.
    implicit: bool,
    /// A proxy holds on to it for its rules or its health check.
    referenced: bool,
    /// The kind of the proxies sharing its rules.
    shared_with: Caps,
    /// No longer found by name: a later section has the same one.
    hidden: bool,
    /// Where an earlier section of the same name was.
    previous: Option<(Vec<u8>, u32)>,
}

/// Whether a `defaults` section was used without being named, and where an
/// earlier one of its name was.
pub(crate) type References = (bool, Option<(Vec<u8>, u32)>);

/// The section whose lines are being read.
#[derive(Debug)]
struct Current {
    proxy: Proxy,
    /// The keyword that opened it.
    section: &'static str,
    /// The timeouts it started from; `None` for a `defaults` section.
    inherited: Option<Timeouts>,
    /// For a `defaults` section.
    previous: Option<(Vec<u8>, u32)>,
}

/// The proxy C makes of the `healthcheck` sections, which the checks after
/// reading look at among the others.
#[derive(Debug)]
pub(crate) struct TcpChecks {
    /// How many proxies were declared before the first section.
    pub after: usize,
    pub proxy: Box<Proxy>,
}

/// All proxies of a configuration.
#[derive(Debug, Default)]
pub struct Proxies {
    /// Whether the section read last was a `defaults` one.
    ended_with_defaults: bool,
    /// `frontend`, `backend` and `listen` sections in order of declaration.
    pub list: Vec<Proxy>,
    /// Where in [`Proxies::list`] the sections of a name are, for
    /// [`Proxies::find_declared`].
    by_name: HashMap<Vec<u8>, Vec<usize>>,
    /// How many entries of the list `by_name` was made from.
    named: usize,
    defaults: Vec<Defaults>,
    /// The defaults sections later proxies start from.
    last_defaults: Option<usize>,
    current: Option<Current>,
    /// The `ssl-f-use` lines waiting for the end of a frontend.
    pub(crate) f_use: Vec<FUse>,
    pub sample: SampleState,
    /// The error messages `errorfile` arguments loaded.
    pub messages: ErrorMessages,
    /// The `guid`s taken and by what.
    guids: Vec<(Vec<u8>, Vec<u8>)>,
    /// Sockets of health and agent checks, which the descriptor limit counts.
    check_sockets: usize,
    /// The steps of the health checks.
    pub rulesets: checks::Rulesets,
    /// The statistics pages, which [`Proxy::stats_index`] names.
    pub(crate) stats_pages: Vec<Arc<StatsPage>>,
    /// What `healthcheck` sections are read into.
    pub(crate) tcpchecks: Option<TcpChecks>,
    /// The proxy of the HTTP client, which no listing of the others has.
    pub http_clients: Vec<Proxy>,
    /// Those a script has stopped while it was loaded, which never listen or check.
    pub stopped: Vec<usize>,
}

impl Proxies {
    /// Puts away the section being read.
    fn close(&mut self) {
        // An unnamed `default-server` without an option is dropped with its
        // section (`post_section_px_cleanup()`), but not with `defaults`.
        if let Some(current) = &mut self.current {
            let proxy = &mut current.proxy;
            if !proxy.caps.contains(Caps::DEF) && !proxy.server_defaults.modified {
                proxy.unnamed_defaults = false;
                proxy.server_defaults = ServerSettings::untouched();
            }
        }
        self.put_away();
    }

    /// As [`Proxies::close`], for a proxy added at run time, which keeps what
    /// it was given.
    fn put_away(&mut self) {
        let Some(current) = self.current.take() else {
            return;
        };
        if current.proxy.caps.contains(Caps::DEF) {
            self.ended_with_defaults = true;
            self.last_defaults = Some(self.defaults.len());
            self.defaults.push(Defaults {
                proxy: Arc::new(current.proxy),
                explicit: false,
                implicit: false,
                referenced: false,
                shared_with: Caps::LISTEN,
                hidden: false,
                previous: current.previous,
            });
        } else {
            self.ended_with_defaults = false;
            let at = self.list.len();
            self.by_name
                .entry(current.proxy.name.clone())
                .or_default()
                .push(at);
            self.named += 1;
            self.list.push(current.proxy);
        }
    }

    /// The ACLs of the proxy section read last, which the expressions of a
    /// later `global` section see (C: `curproxy` stays where it was).
    pub(crate) fn acls_left_behind(&self) -> Option<AclSet> {
        let last = if self.ended_with_defaults {
            self.defaults.last().map(|d| &*d.proxy)
        } else {
            self.list.last()
        };
        last.map(|proxy| proxy.acls.clone())
    }

    /// The filters of the `defaults` sections which can be asked for by name.
    pub fn default_filters(&self) -> Vec<(Vec<u8>, filters::Filters)> {
        let named = self.defaults.iter().rev().filter(|d| !d.hidden);
        named
            .filter(|d| !d.proxy.name.is_empty())
            .map(|d| (d.proxy.name.clone(), d.proxy.filters.clone()))
            .collect()
    }

    /// The frontend or backend (`proxy_find_by_name()`): `#n` asks by number.
    pub fn find(&self, name: &[u8], caps: Caps) -> Option<usize> {
        let fits = |p: &Proxy| p.caps.contains(caps);
        if let Some(number) = name.strip_prefix(b"#") {
            let number = hap_core::number::atol(number);
            return self
                .list
                .iter()
                .position(|p| i64::from(p.uuid) == number && fits(p));
        }
        self.list.iter().position(|p| p.name == name && fits(p))
    }

    /// As [`Proxies::find`], without going through every proxy, which each
    /// section would do several times.
    fn find_declared(&self, name: &[u8], caps: Caps) -> Option<usize> {
        // `add backend` puts other lists in this one's place.
        if name.starts_with(b"#") || self.named != self.list.len() {
            return self.find(name, caps);
        }
        let fits = |&at: &usize| {
            let proxy = &self.list[at];
            proxy.name == name && proxy.caps.contains(caps)
        };
        self.by_name.get(name)?.iter().copied().find(fits)
    }

    /// The sockets of all `bind` lines, which the automatic `maxconn` and the
    /// descriptor limit account for, those of disabled proxies included.
    pub fn sockets(&self) -> usize {
        self.list
            .iter()
            .flat_map(|p| &p.binds)
            .map(BindLine::sockets)
            .sum::<usize>()
            + self.check_sockets
    }

    /// Those of [`Proxies::sockets`] which checks need, and nothing listens on.
    pub fn check_sockets(&self) -> usize {
        self.check_sockets
    }

    /// What has `value` as its `guid`, as messages say it.
    pub(crate) fn guid_refusal(&self, value: &[u8]) -> Vec<u8> {
        match self.guids.iter().find(|(guid, _)| guid == value) {
            Some((_, other)) => [b"duplicate entry with ", &other[..]].concat(),
            None => {
                let bad = hap_core::text::invalid_name_char(value);
                let bad = bad.map_or(&[][..], |at| &value[at..=at]);
                [b"invalid character '", bad, b"'"].concat()
            }
        }
    }

    fn defaults_at(&self, name: &[u8]) -> Option<usize> {
        self.defaults
            .iter()
            .position(|d| !d.hidden && d.proxy.name == name)
    }

    /// Forgets how the `defaults` section `name` has been referred to, and
    /// gives it for [`Proxies::restore_references`].
    pub(crate) fn take_references(&mut self, name: &[u8]) -> Option<References> {
        let at = self.defaults_at(name)?;
        let defaults = &mut self.defaults[at];
        Some((
            std::mem::take(&mut defaults.implicit),
            defaults.previous.take(),
        ))
    }

    pub(crate) fn restore_references(&mut self, name: &[u8], saved: Option<References>) {
        if let (Some(at), Some((implicit, previous))) = (self.defaults_at(name), saved) {
            let defaults = &mut self.defaults[at];
            (defaults.implicit, defaults.previous) = (implicit, previous);
            defaults.referenced = true;
        }
    }

    /// The names of the `defaults` sections, as declared.
    pub(crate) fn default_names(&self) -> impl Iterator<Item = &[u8]> {
        // C has freed the others.
        let kept = self.defaults.iter();
        kept.filter(|d| d.referenced || (!d.hidden && !d.proxy.name.is_empty()))
            .map(|d| d.proxy.name.as_slice())
    }

    /// Says anew what has `guid`.
    pub(crate) fn own_guid(&mut self, guid: &[u8], owner: Vec<u8>) {
        if let Some((_, held)) = self.guids.iter_mut().find(|(g, _)| g == guid) {
            *held = owner;
        }
    }

    /// Says anew what has the `guid` of `owner`, which has another name now.
    pub(crate) fn rename_guid_owner(&mut self, owner: &[u8], to: Vec<u8>) {
        if let Some((_, held)) = self.guids.iter_mut().find(|(_, o)| o == owner) {
            *held = to;
        }
    }

    /// Gives up the `guid` of what is gone.
    pub(crate) fn forget_guid(&mut self, owner: &[u8]) {
        self.guids.retain(|(_, o)| o != owner);
    }

    /// `tune.defaults.purge`: once the configuration has been checked, only
    /// the `defaults` sections a proxy still refers to stay.
    pub(crate) fn purge_defaults(&mut self) {
        self.defaults.retain(|d| d.referenced);
    }

    /// `tune.defaults.purge servers`: no backend of the configuration keeps
    /// its `default-server` lines.
    pub(crate) fn purge_default_servers(&mut self) {
        let backends = self.list.iter_mut().filter(|p| p.caps.contains(Caps::BE));
        backends.for_each(Proxy::purge_default_servers);
    }

    /// The last `defaults` section of the name.
    pub(crate) fn find_defaults(&self, name: &[u8]) -> Option<&Proxy> {
        let found = self.defaults.iter().rev().find(|d| d.proxy.name == name);
        found.map(|d| d.proxy.as_ref())
    }

    /// Whether `guid` is that of a listener.
    pub fn names_listener(&self, guid: &[u8]) -> bool {
        let taken = self.guids.iter().find(|(g, _)| g == guid);
        taken.is_some_and(|(_, owner)| owner.starts_with(b"listener "))
    }

    /// The `guid`s taken and by what.
    pub(crate) fn guids(&self) -> &[(Vec<u8>, Vec<u8>)] {
        &self.guids
    }

    /// Whether anything would be listening.
    pub fn has_listener(&self) -> bool {
        self.list.iter().enumerate().any(|(at, p)| {
            !p.disabled
                && !self.stopped.contains(&at)
                && !p.binds.iter().all(|b| b.listen.is_empty())
        })
    }
}
