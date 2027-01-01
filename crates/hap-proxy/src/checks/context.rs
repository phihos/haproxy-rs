//! What expressions and log-formats ask a check, which has no stream: the
//! server it is for, the connection to it, the answer and the variables of
//! the `check` scope.
//! C: tcpcheck.c (`check->sess`), http_fetch.c: smp_prefetch_htx() of checks

use hap_net::LocalEnd;
use hap_stick::Table;
use std::cell::OnceCell;
use std::net::SocketAddr;
use std::sync::Arc;

use hap_config::proxy::checks::{Action, PresetValue, PresetVar, Step};
use hap_config::proxy::http_rules::{Action as Rule, VarValue};
use hap_http::message::Message;
use hap_net::ErrorCode;
use hap_sample::logformat::{Counts, Endpoint, LogAddress, LogContext};
use hap_sample::vars::{VarDesc, VarLimits, VarScopes, Vars};
use hap_sample::{Buffer, ConnectionError, Context, Data, Direction, LocalTime, Measure, Names};
use hap_sample::{ProxyValue, Sample, ServerValue, opt};
use hap_tls::connection::ConnectionData;

use crate::balance::info::{self, Asking};
use crate::http_rules::variables_from_map;
use crate::log;
use crate::runtime::Shared;

pub struct CheckContext<'a> {
    pub shared: &'a Arc<Shared>,
    pub backend: usize,
    pub server: usize,
    pub thread: crate::runtime::ThreadInfo,
    /// The variables of the `check` scope.
    pub vars: Vars,
    /// Those of the session C makes for a check run.
    session_vars: Vars,
    /// Our end of the connection of the check, which the system is asked for when something wants it.
    local: OnceCell<Option<SocketAddr>>,
    local_of: Option<LocalEnd>,
    /// The server's end of it.
    pub peer: Option<SocketAddr>,
    /// The answer to an HTTP check as far as it is parsed.
    pub response: Option<Message>,
    /// The bytes received by a check of another kind.
    pub received: Vec<u8>,
    /// The server has sent all it will.
    pub ended: bool,
    /// What `ssl_bc_*` say of the connection, with TLS.
    pub server_tls: Option<Box<ConnectionData>>,
    /// Whether a connection has been made, for `bc_err`.
    pub connected: bool,
    /// What `tcpcheck_agent_expect_reply()` of C says it does, as `file:line`
    /// and message, for its trace lines.
    pub agent_steps: Vec<(&'static str, &'static str)>,
    unique_id: Option<Vec<u8>>,
}

impl<'a> CheckContext<'a> {
    pub fn new(
        shared: &'a Arc<Shared>,
        backend: usize,
        server: usize,
        thread: crate::runtime::ThreadInfo,
    ) -> CheckContext<'a> {
        CheckContext {
            shared,
            backend,
            server,
            thread,
            vars: Vars::default(),
            session_vars: Vars::default(),
            local: OnceCell::new(),
            local_of: None,
            peer: None,
            response: None,
            received: Vec::new(),
            ended: false,
            server_tls: None,
            agent_steps: Vec::new(),
            connected: false,
            unique_id: None,
        }
    }

    /// Our end of the connection of the check (`conn_get_src`).
    pub fn local(&self) -> Option<SocketAddr> {
        *self
            .local
            .get_or_init(|| self.local_of.as_ref().and_then(LocalEnd::address))
    }

    pub fn set_local(&mut self, address: Option<SocketAddr>) {
        self.local = address.map_or_else(OnceCell::new, |at| OnceCell::from(Some(at)));
        self.local_of = None;
    }

    /// Our end is that of `connection`.
    pub fn local_is_of(&mut self, connection: LocalEnd) {
        self.local = OnceCell::new();
        self.local_of = Some(connection);
    }

    pub fn bufsize(&self) -> usize {
        self.shared.global.tune.bufsize as usize
    }

    /// Gives the variables their values before the first step.
    pub fn preset(&mut self, vars: &[PresetVar]) {
        for var in vars {
            let Ok(desc) = VarDesc::parse(var.name.as_bytes()) else {
                continue;
            };
            let value = match &var.value {
                PresetValue::Str(s) => Data::Str(s.clone()),
                PresetValue::Int(i) => Data::Sint(*i),
            };
            self.set(&desc, &value, 0);
        }
    }

    /// Sets `check.<name>`, which the rules of a protocol read.
    pub fn set_named(&mut self, name: &str, value: &Data) -> bool {
        VarDesc::parse(name.as_bytes()).is_ok_and(|desc| self.set(&desc, value, 0))
    }

    pub fn get_named(&mut self, name: &str) -> Option<Data> {
        let desc = VarDesc::parse(name.as_bytes()).ok()?;
        let mut found = None;
        self.with_vars(&mut |scopes, _| found = scopes.get(&desc));
        found
    }

    fn set(&mut self, desc: &VarDesc, value: &Data, conditions: u32) -> bool {
        let mut done = false;
        self.with_vars(&mut |scopes, limits| {
            done = scopes.set(desc, Some(value), conditions, limits);
        });
        done
    }

    /// Runs a `set-var`, `set-var-fmt`, `unset-var` or `set-vars-from-map` step.
    pub fn run_variable(&mut self, step: &Step) {
        let Action::Variable(rule) = &step.action else {
            return;
        };
        match &**rule {
            Rule::SetVar {
                var,
                conditions,
                value,
            } => {
                let data = match value {
                    VarValue::Format(format) => {
                        let size = self.bufsize();
                        Some(Data::Str(format.render(self, size)))
                    }
                    VarValue::Expression(expr) => {
                        let mut sample = Sample::new(opt::DIR_REQ | opt::FINAL);
                        expr.process(&mut sample, self).then_some(sample.data)
                    }
                };
                if let Some(data) = data {
                    self.set(var, &data, *conditions);
                }
            }
            Rule::UnsetVar(var) => self.with_vars(&mut |scopes, limits| {
                scopes.unset(var, limits);
            }),
            Rule::SetVarsFromMap {
                scope,
                map,
                value_type,
            } => {
                let shared = self.shared.clone();
                variables_from_map(*scope, map, *value_type, &shared, self);
            }
            // The configuration gives check rules no other action.
            _ => {}
        }
    }

    fn address(address: Option<SocketAddr>) -> Option<LogAddress> {
        address.map(LogAddress::Ip)
    }
}

impl Context for CheckContext<'_> {
    fn debug_event(&mut self, sink: &[u8], line: &[u8]) {
        let logs = &self.shared.logs;
        logs.event(sink, line, self.shared.local_time);
    }

    fn table(&self, name: &[u8]) -> Option<Arc<Table>> {
        self.shared.tables.named(name).cloned()
    }

    fn ticks(&self) -> u32 {
        crate::stick::now(self.shared.clock)
    }

    fn jwt(&self) -> Option<&hap_tls::jose::Jwt> {
        Some(&self.shared.jwt)
    }

    fn bufsize(&self) -> usize {
        CheckContext::bufsize(self)
    }

    fn local_time(&self, seconds: i64) -> LocalTime {
        (self.shared.local_time)(seconds)
    }

    fn random(&mut self) -> u32 {
        crate::runtime::random()
    }

    fn env_var(&self, name: &[u8]) -> Option<&[u8]> {
        self.shared.env.get(name)
    }

    fn hostname(&self) -> &[u8] {
        &self.shared.hostname
    }

    fn thread(&self) -> (i64, i64) {
        (self.thread.index as i64, self.thread.group as i64 + 1)
    }

    fn uptime(&self) -> i64 {
        self.shared.started.elapsed().as_secs() as i64
    }

    fn stopping(&self) -> bool {
        self.shared.stopping()
    }

    // A check has one buffer, what it received, which the fetches of both
    // directions read.
    fn one_sided(&self) -> bool {
        true
    }

    fn server_tls(&self) -> Option<&ConnectionData> {
        self.server_tls.as_deref()
    }

    fn server_error(&self) -> Option<ConnectionError> {
        self.connected
            .then(|| log::connection_error(ErrorCode::None))
    }

    fn message(&self, _direction: Direction) -> Option<&Message> {
        self.response.as_ref()
    }

    fn buffer(&self, _direction: Direction) -> Option<Buffer<'_>> {
        self.response.is_none().then(|| Buffer::Raw {
            data: &self.received,
            size: CheckContext::bufsize(self),
            limit: CheckContext::bufsize(self),
            open: !self.ended,
        })
    }

    fn names(&self) -> Names<'_> {
        let proxy = &self.shared.proxies[self.backend];
        let server = &proxy.servers[self.server];
        Names {
            frontend: Some((b"CHECKS-FE", 0)),
            backend: Some((&proxy.name, i64::from(proxy.uuid))),
            server: Some((&server.name, i64::from(server.id))),
            listener: None,
        }
    }

    fn proxy_value(&self, name: &[u8], what: ProxyValue) -> Option<i64> {
        info::proxy_value(self.asking(), name, what)
    }

    fn server_value(&self, backend: &[u8], server: &[u8], what: ServerValue) -> Option<i64> {
        info::server_value(self.asking(), backend, server, what)
    }

    fn measure(&self, what: Measure) -> Option<i64> {
        self.shared.measure(what)
    }

    fn process_uuid(&self, master: bool) -> Option<&[u8]> {
        if master {
            return self.shared.master_id.as_deref();
        }
        Some(&self.shared.worker_id[..])
    }

    fn with_vars(&mut self, f: &mut dyn FnMut(&mut VarScopes<'_>, &VarLimits)) {
        let mut scopes = VarScopes {
            proc: &mut self.shared.proc_vars.lock(),
            sess: Some(&mut self.session_vars),
            txn: None,
            reqres: None,
            check: Some(&mut self.vars),
        };
        f(&mut scopes, &self.shared.var_limits);
    }

    fn as_log(&mut self) -> Option<&mut dyn LogContext> {
        Some(self)
    }
}

impl<'a> CheckContext<'a> {
    fn asking(&self) -> Asking<'a> {
        Asking {
            shared: self.shared,
            backend: self.backend,
            frontend: self.backend,
        }
    }
}

impl LogContext for CheckContext<'_> {
    fn log_address(&self, end: Endpoint) -> Option<LogAddress> {
        match end {
            Endpoint::BackendSource => Self::address(self.local()),
            Endpoint::Server => Self::address(self.peer),
            Endpoint::Client | Endpoint::Frontend => None,
        }
    }

    fn counts(&self) -> Counts {
        Counts::default()
    }

    fn http_backend(&self) -> bool {
        self.shared.proxies[self.backend].mode == hap_config::proxy::Mode::Http
    }

    /// One per run of the check, from the backend's `unique-id-format`.
    fn log_unique_id(&mut self) -> Option<Vec<u8>> {
        if self.unique_id.is_none() {
            let shared = self.shared;
            let format = log::compiled(&shared.proxies[self.backend].logging.unique_id)?;
            // A format that names itself gets nothing.
            self.unique_id = Some(Vec::new());
            let id = format.render(self, log::UNIQUE_ID_SIZE);
            self.unique_id = Some(id);
        }
        self.unique_id.clone()
    }
}
