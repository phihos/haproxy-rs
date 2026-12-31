//! The stream of a connection of the command line, as a command which a script registered sees it: its `applet.f`
//! and `applet.c` ask it, and its variables are those of this stream. Its frontend and backend are C's `GLOBAL`,
//! which has no rules, servers or counters of its own.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use hap_config::proxy::Caps;
use hap_core::term_events::{Place, TermLog, event};
use hap_lua::api::{OwnProxy, Reply, Scalar, Txn};
use hap_sample::logformat::{Counts, Endpoint, LogAddress, LogContext, Timing};
use hap_sample::vars::{VarDesc, VarLimits, VarScopes, Vars, cond};
use hap_sample::{
    Addresses, ConnInfo, ConnectionError, Context, LocalTime, Measure, Mux, Names, Objects,
    ProxyValue, ServerValue,
};
use hap_stick::Table;

use super::host;
use crate::Owner;
use crate::balance::info::{self, Asking};
use crate::runtime::{Shared, current_thread};
use crate::stream::registry::Entry;

/// The variables of a connection, which outlive its commands.
pub(crate) struct CliVars {
    sess: Vars,
    txn: Vars,
    /// C's stream has gone on to the response by the time a command runs, so only `res.` works.
    res: Vars,
}

impl Default for CliVars {
    fn default() -> CliVars {
        CliVars {
            sess: Vars::default(),
            txn: Vars::default(),
            res: Vars::of_response(),
        }
    }
}

/// The stream of the connection `entry`.
pub(crate) struct CliStream<'a> {
    pub shared: &'a Arc<Shared>,
    pub entry: &'a Arc<Entry>,
    pub probe: &'a hap_net::Probe,
    /// The client has closed its side.
    pub shut: bool,
    pub vars: &'a mut CliVars,
}

const NAME: &[u8] = b"GLOBAL";

impl CliStream<'_> {
    fn asking(&self) -> Asking<'_> {
        Asking {
            shared: self.shared,
            backend: 0,
            frontend: 0,
        }
    }

    fn connections(&self) -> i64 {
        let all = self.shared.streams.all();
        all.iter().filter(|e| e.identity.cli).count() as i64
    }

    fn proxy_of(&self, name: &[u8], caps: Caps) -> Option<usize> {
        let mut proxies = self.shared.proxies.live();
        proxies
            .find(|(_, p)| p.caps.contains(caps) && p.name == name)
            .map(|(at, _)| at)
    }
}

impl Context for CliStream<'_> {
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
        self.shared.global.tune.bufsize as usize
    }

    fn large_bufsize(&self) -> usize {
        self.shared.global.tune.bufsize_large as usize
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
        let thread = current_thread();
        (thread.index as i64, thread.group as i64 + 1)
    }

    fn uptime(&self) -> i64 {
        self.shared.started.elapsed().as_secs() as i64
    }

    fn stopping(&self) -> bool {
        self.shared.stopping()
    }

    fn client(&self) -> Addresses {
        Addresses {
            source: self.entry.identity.source,
            destination: self.entry.identity.destination,
        }
    }

    fn connection_info(&self, server: bool, what: ConnInfo) -> Option<i64> {
        if server {
            return None;
        }
        crate::stream::context::tcp_figure(self.probe.clone(), what)
    }

    /// Nothing is noted for this connection while it is open. Once the client has closed its side: the
    /// socket and the multiplexer have seen it, and the stream has passed it on to the applet.
    fn term_events(&self) -> Option<[Option<TermLog>; 7]> {
        let none = TermLog::default();
        let mut places = [none; 5];
        if self.shut {
            places[0].report(Place::Fd, false, event::SHUTR);
            places[1].report(Place::Mux, false, event::SHUTR);
            places[3].report(Place::Stream, false, event::SHUTR);
            places[3].report(Place::Stream, true, event::SHUTW);
            places[4].report(Place::Endpoint, true, event::SHUTW);
        }
        let [fd, mux, endpoint, stream, applet] = places.map(Some);
        Some([fd, mux, endpoint, stream, applet, None, None])
    }

    fn is_local(&self, addr: std::net::IpAddr) -> Option<bool> {
        hap_net::is_local(None, addr)
    }

    fn received_proxy(&self) -> Option<bool> {
        Some(false)
    }

    /// The connection is carried as one of `mode tcp` is.
    fn mux(&self, server: bool) -> Option<Option<Mux>> {
        (!server).then_some(Some(Mux {
            http: None,
            streams: 1,
            limit: 1,
        }))
    }

    fn mux_stream(&self, server: bool) -> Option<Option<i64>> {
        Some((!server).then_some(0))
    }

    fn stream_abort(&self, _server: bool) -> Option<Option<u64>> {
        Some(None)
    }

    fn connection_error(&self) -> Option<ConnectionError> {
        let code = hap_net::ErrorCode::None;
        Some(ConnectionError {
            number: code.number(),
            name: code.name(),
            text: code.text(),
        })
    }

    fn listener_connections(&self) -> Option<i64> {
        let listener = self.shared.listeners.get(self.entry.identity.socket)?;
        Some(listener.connections.load(Ordering::Relaxed).into())
    }

    fn htx_stream(&self) -> Option<bool> {
        Some(false)
    }

    fn names(&self) -> Names<'_> {
        let proxy = Some((NAME, 0));
        let listener = self.shared.listeners.get(self.entry.identity.socket);
        let name = listener.and_then(|l| match l.owner {
            Owner::Cli { bind } => self.shared.global.stats.sockets[bind].name.as_deref(),
            _ => None,
        });
        Names {
            frontend: proxy,
            backend: proxy,
            server: None,
            listener: listener.map(|l| (name.unwrap_or_default(), i64::from(l.number))),
        }
    }

    fn proxy_value(&self, name: &[u8], what: ProxyValue) -> Option<i64> {
        use ProxyValue as V;
        if !name.is_empty() && name != NAME {
            return info::proxy_value(self.asking(), name, what);
        }
        match what {
            V::FrontendConnections => Some(self.connections()),
            V::ClientTimeout => Some(self.shared.global.stats.client_timeout_ms.into()),
            _ => Some(0),
        }
    }

    fn server_value(&self, backend: &[u8], server: &[u8], what: ServerValue) -> Option<i64> {
        if backend.is_empty() || backend == NAME {
            return None;
        }
        info::server_value(self.asking(), backend, server, what)
    }

    /// C's `GLOBAL` has no timeouts of a backend.
    fn current_timeout(&self, what: ProxyValue) -> Option<i64> {
        match what {
            ProxyValue::ClientTimeout => {
                Some(i64::from(self.shared.global.stats.client_timeout_ms))
            }
            _ => Some(0),
        }
    }

    fn measure(&self, what: Measure) -> Option<i64> {
        use Measure as M;
        match what {
            // Nothing of the client's bytes is counted for this stream.
            M::CpuCalls => Some(1),
            M::RequestBytesIn
            | M::RequestBytesOut
            | M::ResponseBytesIn
            | M::ResponseBytesOut
            | M::CpuTime
            | M::Latency => Some(0),
            _ => self.shared.measure(what),
        }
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
            sess: Some(&mut self.vars.sess),
            txn: Some(&mut self.vars.txn),
            reqres: Some(&mut self.vars.res),
            check: None,
        };
        f(&mut scopes, &self.shared.var_limits);
    }

    fn as_log(&mut self) -> Option<&mut dyn LogContext> {
        Some(self)
    }
}

impl LogContext for CliStream<'_> {
    fn log_address(&self, end: Endpoint) -> Option<LogAddress> {
        let address =
            |of: Option<std::net::SocketAddr>| Some(of.map_or(LogAddress::Unix, LogAddress::Ip));
        match end {
            Endpoint::Client => address(self.entry.identity.source),
            Endpoint::Frontend => address(self.entry.identity.destination),
            Endpoint::BackendSource | Endpoint::Server => None,
        }
    }

    fn timing(&self) -> Timing {
        Timing {
            accept: self.entry.identity.accepted,
            close: self.entry.identity.begun.elapsed().as_millis() as i64,
            ..Timing::default()
        }
    }

    fn counts(&self) -> Counts {
        Counts {
            connections: self.shared.connections.load(Ordering::Relaxed).into(),
            frontend: self.connections(),
            request: self.entry.identity.number,
            ..Counts::default()
        }
    }

    fn logs_early(&self) -> bool {
        true
    }
}

impl Objects for CliStream<'_> {
    fn has_userlist(&self, name: &[u8]) -> bool {
        self.shared.accounts.has_list(name)
    }

    fn has_frontend(&self, name: &[u8]) -> bool {
        self.proxy_of(name, Caps::FE).is_some()
    }

    fn has_backend(&self, name: &[u8]) -> bool {
        self.proxy_of(name, Caps::BE).is_some()
    }

    fn has_server(&self, backend: &[u8], server: &[u8]) -> bool {
        self.proxy_of(backend, Caps::BE).is_some_and(|at| {
            let servers = &self.shared.proxies[at].servers;
            servers.live().any(|(_, s)| s.name == server)
        })
    }

    fn has_table(&self, name: &[u8]) -> bool {
        self.shared.tables.named(name).is_some()
    }
}

impl Txn for CliStream<'_> {
    fn is_http(&self) -> bool {
        false
    }

    fn sample(&mut self) -> Option<&mut dyn Context> {
        Some(self)
    }

    fn proxy(&self) -> OwnProxy<'_> {
        OwnProxy {
            name: NAME,
            frontend: true,
            // So a fetch which wants a backend has to be given one.
            backend: false,
        }
    }

    fn get_var(&mut self, name: &[u8]) -> Option<Scalar> {
        let desc = VarDesc::lookup(name)?;
        let bool_as_integer = self.shared.global.lua.settings().bool_as_integer;
        let mut found = None;
        self.with_vars(&mut |scopes, _| found = scopes.get(&desc));
        found.map(|data| host::scalar(data, bool_as_integer))
    }

    fn set_var(&mut self, name: &[u8], value: Scalar, ifexist: bool) -> bool {
        let Ok(desc) = VarDesc::parse(name) else {
            return false;
        };
        // Only variables of the process are not to be created this way.
        let flags = if ifexist && desc.scope == hap_sample::vars::Scope::Proc {
            cond::IFEXISTS
        } else {
            0
        };
        let mut data = host::data(value);
        let mut set = false;
        self.with_vars(&mut |scopes, limits| {
            set = match data.take() {
                Some(data) => scopes.set_owned(&desc, data, flags, limits),
                None => scopes.set(&desc, None, flags, limits),
            };
        });
        set
    }

    fn declare_var(&mut self, var: &VarDesc) -> bool {
        let mut declared = false;
        self.with_vars(&mut |scopes, limits| {
            declared = scopes.set(var, None, cond::CREATEONLY | cond::PERMANENT, limits);
        });
        declared
    }

    fn unset_var(&mut self, name: &[u8]) -> bool {
        let Some(desc) = VarDesc::lookup(name) else {
            return false;
        };
        let mut unset = false;
        self.with_vars(&mut |scopes, limits| unset = scopes.unset(&desc, limits));
        unset
    }

    /// Only a `txn` object ends rules.
    fn done(&mut self, _: Option<Reply>) -> bool {
        false
    }
}
