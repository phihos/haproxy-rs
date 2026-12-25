//! Health checks: one list of steps for every kind, shared by the servers and
//! `defaults` sections that use it, and what `option *-check`, `http-check`,
//! `tcp-check`, `email-alert` and `external-check` lines set.
//! C: tcpcheck.c, check.c, extcheck.c, mailers.c, cfgparse-listen.c
//!
//! The runtime starts at [`Server::check`](super::Server) and
//! [`Server::agent`](super::Server), which [`resolve`] fills once the whole
//! configuration has been checked.

mod alerts;
mod finalize;
mod lines;
pub(crate) mod protocols;
mod resolve;
mod rules;
mod steps;
#[cfg(test)]
mod tests;

pub(crate) use alerts::{email_without_mailers, external_check, mailers_of};
pub(crate) use finalize::finalize;
pub(crate) use lines::{http_check_line, tcp_check_line};
pub use resolve::{AgentCheck, CheckTarget, ServerCheck, over_quic};
pub(crate) use resolve::{init_server_check, resolve};
pub use steps::{
    Action, CheckStatus, Connect, Custom, Expect, HeaderMatch, HeaderName, HeaderValue, HttpSend,
    Matcher, NameMethod, Send, Step, Text, ValueMethod,
};

use std::collections::HashMap;

use super::keywords::Table;

pub(super) const KEYWORDS: Table = &[
    ("email-alert", alerts::email_alert),
    ("external-check", alerts::external_check_line),
    ("http-check", lines::http_check),
    ("tcp-check", lines::tcp_check),
];

/// What the steps of a ruleset check (`TCPCHK_RULES_PROTO_CHK`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// The ruleset of proxies that chose no check.
    #[default]
    None,
    Pgsql,
    Redis,
    Smtp,
    Http,
    Mysql,
    Ldap,
    SslHello,
    Agent,
    Spop,
    Tcp,
}

impl Protocol {
    /// `tcpcheck_ruleset_type_to_str()`
    pub(crate) fn name(self) -> &'static str {
        match self {
            Protocol::None => "???",
            Protocol::Pgsql => "PGSQL",
            Protocol::Redis => "REDIS",
            Protocol::Smtp => "SMTP",
            Protocol::Http => "HTTP",
            Protocol::Mysql => "MYSQL",
            Protocol::Ldap => "LDAP",
            Protocol::SslHello => "SSL3",
            Protocol::Agent => "AGENT",
            Protocol::Spop => "SPOP",
            Protocol::Tcp => "TCP",
        }
    }
}

/// A variable a check starts with (`preset_vars`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresetVar {
    /// Such as `check.username`.
    pub name: &'static str,
    pub value: PresetValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresetValue {
    Str(Vec<u8>),
    Int(i64),
}

/// A list of steps (`struct tcpcheck_ruleset`).
#[derive(Debug, Default, Clone)]
pub struct Ruleset {
    /// The name it is shared by.
    pub name: Vec<u8>,
    pub protocol: Protocol,
    /// `http-check disable-on-404`
    pub disable_on_404: bool,
    /// `http-check send-state`
    pub send_state: bool,
    pub steps: Vec<Step>,
    /// What a `healthcheck` section leaves besides the steps.
    pub(crate) section: Option<Section>,
}

/// What a `healthcheck` section leaves besides its steps.
#[derive(Debug, Clone)]
pub(crate) struct Section {
    pub file: Vec<u8>,
    pub line: u32,
    pub vars: Vec<PresetVar>,
    pub uses_tls: bool,
}

pub type RulesetId = usize;

/// The rulesets of a configuration, found by name as in C.
#[derive(Debug, Default)]
pub struct Rulesets {
    list: Vec<Ruleset>,
    names: HashMap<Vec<u8>, RulesetId>,
    /// By the proxy which made them.
    owners: HashMap<Vec<u8>, Vec<RulesetId>>,
}

impl Rulesets {
    pub(crate) fn find(&self, name: &[u8]) -> Option<RulesetId> {
        self.names.get(name).copied()
    }

    /// The ruleset of the name, made with `protocol` if there is none.
    pub(crate) fn find_or_create(
        &mut self,
        name: &[u8],
        protocol: Protocol,
        owner: &[u8],
    ) -> RulesetId {
        if let Some(id) = self.find(name) {
            return id;
        }
        let id = self.list.len();
        self.list.push(Ruleset {
            name: name.to_vec(),
            protocol,
            ..Ruleset::default()
        });
        self.names.insert(name.to_vec(), id);
        self.owners.entry(owner.to_vec()).or_default().push(id);
        id
    }

    pub fn get(&self, id: RulesetId) -> Option<&Ruleset> {
        self.list.get(id)
    }

    pub(crate) fn get_mut(&mut self, id: RulesetId) -> Option<&mut Ruleset> {
        self.list.get_mut(id)
    }

    /// Runs `visit` on the rulesets whose steps the lines of `owner` wrote
    /// first.
    pub(crate) fn for_owned(&mut self, owner: &[u8], mut visit: impl FnMut(&mut Ruleset)) {
        for &id in self.owners.get(owner).into_iter().flatten() {
            if let Some(ruleset) = self.list.get_mut(id) {
                visit(ruleset);
            }
        }
    }

    /// The protocol of the ruleset `id`, if there is one.
    pub(crate) fn protocol(&self, id: Option<RulesetId>) -> Protocol {
        id.and_then(|id| self.get(id))
            .map_or(Protocol::None, |r| r.protocol)
    }
}

/// How a proxy checks its servers (`PR_O2_CHK_ANY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// By running the steps of a ruleset.
    Rules,
    /// By running a command (`option external-check`).
    External,
}

/// What the check lines of a proxy section set.
#[derive(Debug, Default, Clone)]
pub struct ProxyChecks {
    /// `None` until an option chooses one; backends then take plain TCP.
    pub method: Option<Method>,
    pub(crate) rules: Option<RulesetId>,
    pub(crate) vars: Vec<PresetVar>,
    /// There are `tcp-check` rules without `option tcp-check`.
    pub(crate) unused_tcp: bool,
    /// There are `http-check` rules without `option httpchk`.
    pub(crate) unused_http: bool,
    /// A `connect` step uses TLS.
    pub(crate) uses_tls: bool,
    /// `external-check command`
    pub command: Option<Vec<u8>>,
    /// `external-check path`
    pub path: Option<Vec<u8>>,
}

impl ProxyChecks {
    /// What a section takes over from its `defaults` (`proxy_defproxy_cpy()`).
    pub(super) fn inherit(&mut self, from: &ProxyChecks, backend: bool) {
        self.method = from.method;
        if backend {
            self.rules = from.rules;
            self.vars.clone_from(&from.vars);
            self.uses_tls = from.uses_tls;
        }
        self.command.clone_from(&from.command);
        self.path.clone_from(&from.path);
    }
}

/// `email-alert`
#[derive(Debug, Clone)]
pub struct EmailAlert {
    /// Some line was accepted (`PR_EMAIL_ALERT_SET`).
    pub set: bool,
    pub mailers: Option<Vec<u8>>,
    pub from: Option<Vec<u8>>,
    pub to: Option<Vec<u8>>,
    pub myhostname: Option<Vec<u8>>,
    /// A syslog severity, `alert` unless said.
    pub level: u8,
}

impl Default for EmailAlert {
    fn default() -> Self {
        EmailAlert {
            set: false,
            mailers: None,
            from: None,
            to: None,
            myhostname: None,
            level: 1,
        }
    }
}
