//! What expressions and log-formats ask the stream.

use hap_core::term_events::TermLog;
use hap_http::message::Text;
use std::cell::OnceCell;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use hap_config::proxy::http_rules::TimeoutKind;
use hap_config::proxy::http_rules::{Action, HttpRule};
use hap_config::proxy::persistence::CookieFlags;
use hap_config::proxy::{Caps, Mode};
use hap_core::time::Tm;
use hap_http::message::{BLOCK_OVERHEAD, Message};
use hap_lua::api::StreamContext;
use hap_net::ErrorCode;
use hap_sample::args::Arg;
use hap_sample::logformat::{Counts, Endpoint, LogAddress, LogContext, Timing};
use hap_sample::vars::{VarLimits, VarScopes};
use hap_sample::{Addresses, Buffer, Direction, LocalTime, Measure, Names};
use hap_sample::{Condition, Sample};
use hap_sample::{ConnInfo, ConnectionError, Entity, Mux, MuxKind, ProxyValue, ServerValue};
use hap_stick::{EntryRef, Table};
use hap_tls::connection::ConnectionData;

use super::{Stream, options};
use crate::balance::info;
use crate::http_rules::{Phase, Target};
use crate::log::Counted;
use crate::log::{self, Needs};
use crate::runtime::{Shared, is_untrusted};
use crate::server::ServerMux;
use crate::session::{ClientMux, MuxFacts, NO_LISTENER};
use crate::stick::{self, Source};
use crate::tcp::pipe::{Pipe, Side};
use crate::tcp::prefetch::Head;

/// What `last_entity` and `waiting_entity` name: written by the rules and by
/// the filters, so the later of them stays.
#[derive(Default)]
pub(crate) struct Entities {
    last: RefCell<Option<Entity>>,
    waiting: RefCell<Option<Entity>>,
}

/// The [`Entities`] of a stream, made when something is first named: a plain
/// request names nothing, and is not to pay for their allocation.
#[derive(Default)]
pub(crate) struct Named(OnceCell<Rc<Entities>>);

impl Named {
    /// Made now, for who keeps them.
    pub fn shared(&self) -> &Rc<Entities> {
        self.0.get_or_init(Rc::default)
    }

    pub fn last(&self) -> Option<Entity> {
        self.0.get()?.last.borrow().clone()
    }

    pub fn waiting(&self) -> Option<Entity> {
        self.0.get()?.waiting.borrow().clone()
    }

    pub fn waits(&self, entity: Entity) {
        self.shared().waits(entity);
    }

    pub fn resume(&self) {
        if let Some(entities) = self.0.get() {
            entities.resume();
        }
    }

    pub fn gave_up(&self, side_failed: bool) {
        if let Some(entities) = self.0.get() {
            entities.gave_up(side_failed);
        }
    }

    pub fn rule(&self, rule: &HttpRule, waits: bool) {
        self.shared().rule(rule, waits);
    }

    pub fn save(&self) -> (Option<Entity>, Option<Entity>) {
        self.0
            .get()
            .map_or((None, None), |entities| entities.save())
    }

    pub fn restore(&self, kept: (Option<Entity>, Option<Entity>)) {
        if self.0.get().is_some() || kept.0.is_some() || kept.1.is_some() {
            self.shared().restore(kept);
        }
    }
}

/// What Lua holds for a stream, in the state of its thread and the common one.
/// Given back when the stream goes, however it ends: a `mode tcp` stream and
/// one which only ran rules have no place where they are wound up.
pub(crate) struct LuaKept {
    shared: Arc<Shared>,
    thread: usize,
    contexts: Box<[StreamContext; 2]>,
}

impl Drop for LuaKept {
    fn drop(&mut self) {
        self.shared.lua.release(self.thread, &mut self.contexts);
    }
}

impl Entities {
    /// `entity` has ended what was being done.
    pub fn interrupted(&self, entity: Entity) {
        *self.last.borrow_mut() = Some(entity);
    }

    /// `entity` has to wait.
    pub fn waits(&self, entity: Entity) {
        *self.waiting.borrow_mut() = Some(entity);
    }

    /// Nothing waits any more.
    pub fn resume(&self) {
        self.waiting.borrow_mut().take();
    }

    /// The action of the rule which waits has given up: it has interrupted,
    /// and stays known as waiting if a side of the stream failed and not its
    /// own time (`http_action_wait_for_body`). What waits for the body by
    /// itself is no rule.
    pub fn gave_up(&self, side_failed: bool) {
        let rule = self.waiting.borrow().clone();
        if let Some(rule @ Entity::Rule { .. }) = rule {
            self.interrupted(rule);
            if !side_failed {
                self.resume();
            }
        }
    }

    /// Both as they are, to put back what a last turn of a script changes.
    pub fn save(&self) -> (Option<Entity>, Option<Entity>) {
        (self.last.borrow().clone(), self.waiting.borrow().clone())
    }

    pub fn restore(&self, (last, waiting): (Option<Entity>, Option<Entity>)) {
        *self.last.borrow_mut() = last;
        *self.waiting.borrow_mut() = waiting;
    }

    /// The same, if a filter is what waited.
    pub fn resume_filters(&self) {
        let mut waiting = self.waiting.borrow_mut();
        if matches!(*waiting, Some(Entity::Filter(_))) {
            *waiting = None;
        }
    }

    pub fn rule(&self, rule: &HttpRule, waits: bool) {
        let entity = Entity::Rule {
            file: rule.file.clone(),
            line: rule.line,
        };
        match waits {
            true => self.waits(entity),
            false => self.interrupted(entity),
        }
    }
}

impl Stream<'_> {
    /// What the multiplexer of one side says, if there is one yet.
    fn mux_facts(&self, server: bool) -> Option<MuxFacts> {
        if server {
            self.server_conn.as_ref()?.mux.facts()
        } else if self.session_rules {
            None
        } else if self.pipe.is_some() {
            Some(MuxFacts::raw())
        } else {
            self.session.mux.facts()
        }
    }

    /// The statistics page of the proxy whose rules run, whose accounts they
    /// may name: the backend is the frontend until one is chosen.
    fn stats_page_of_rules(&self) -> Option<&hap_config::proxy::StatsPage> {
        self.shared.proxies[self.backend].stats.as_deref()
    }
}

impl hap_sample::Context for Stream<'_> {
    fn fcgi_app(&self) -> Option<(&[u8], &[u8])> {
        let app = self.shared.fcgi.get(self.backend)?.as_ref()?;
        Some((&app.docroot, &app.index))
    }

    fn current_timeout(&self, what: ProxyValue) -> Option<i64> {
        use ProxyValue as V;
        let kind = match what {
            V::ClientTimeout => TimeoutKind::Client,
            V::ServerTimeout => TimeoutKind::Server,
            V::ConnectTimeout => TimeoutKind::Connect,
            V::QueueTimeout => TimeoutKind::Queue,
            V::TunnelTimeout => TimeoutKind::Tunnel,
            V::BackendTarpitTimeout => TimeoutKind::Tarpit,
            _ => return None,
        };
        let backend = &self.shared.proxies[self.backend].timeouts;
        Some(self.timeouts.current(kind, backend))
    }

    fn condition(&self, what: Condition) -> bool {
        match what {
            Condition::Error => {
                let http = self.shared.proxies[self.session.frontend].mode == Mode::Http;
                self.record.redispatched
                    || !matches!(self.termination[0], b'-' | b'L')
                    || (self.termination[0] == b'-' && self.record.retries > 0)
                    || (http && self.status >= 500)
            }
            Condition::Forwarded => self.server_conn.is_some(),
            Condition::Applet => self.service_name.is_some(),
        }
    }

    fn debug_event(&mut self, sink: &[u8], line: &[u8]) {
        let logs = &self.shared.logs;
        logs.event(sink, line, self.shared.local_time);
    }

    fn termination_state(&self) -> Option<[u8; 2]> {
        Some(self.termination)
    }

    fn lua_fetch(&mut self, name: &[u8], args: &[Arg], smp: &mut Sample) -> bool {
        crate::lua::run_fetch(self, name, args, smp)
    }

    fn lua_conv(&mut self, name: &[u8], args: &[Arg], smp: &mut Sample) -> bool {
        crate::lua::run_conv(self, name, args, smp)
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

    fn proxy_connection(&self) -> bool {
        self.to_proxy
    }

    fn no_credentials(&self) -> bool {
        self.no_credentials
    }

    fn set_no_credentials(&mut self) {
        self.no_credentials = true;
    }

    fn check_user(&mut self, list: &[u8], user: &[u8], password: &[u8]) -> bool {
        let page = self.stats_page_of_rules();
        self.shared.accounts.check(list, page, user, password)
    }

    fn user_groups(&self, list: &[u8], user: &[u8]) -> Vec<Vec<u8>> {
        self.shared
            .accounts
            .groups(list, self.stats_page_of_rules(), user)
    }

    fn client_is_tls(&self) -> bool {
        crate::tls::on_line(&self.shared, self.session)
    }

    fn tls(&self) -> Option<&ConnectionData> {
        self.session.tls.as_deref()
    }

    fn server_tls(&self) -> Option<&ConnectionData> {
        self.server_conn.as_ref()?.tls().map(|tls| &**tls)
    }

    fn server_error(&self) -> Option<ConnectionError> {
        let error = self.server_conn.as_ref()?.error_code()?;
        Some(crate::log::connection_error(error))
    }

    fn connection_error(&self) -> Option<ConnectionError> {
        // A handshake which early data had overtaken may fail under a stream.
        // While it goes on over TCP there is no error to tell
        // (`CO_FL_WAIT_XPRT`, which a QUIC connection does not have).
        let quic = matches!(self.session.mux, crate::session::ClientMux::Quic(..));
        let code = match self.session.early.as_deref() {
            Some(early) if early.has_failed() => ErrorCode::SslHandshake,
            Some(early) if !early.is_complete() && !quic => return None,
            _ => ErrorCode::None,
        };
        Some(crate::log::connection_error(code))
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
        (
            self.session.thread.index as i64,
            self.session.thread.group as i64 + 1,
        )
    }

    fn uptime(&self) -> i64 {
        self.shared.started.elapsed().as_secs() as i64
    }

    fn stopping(&self) -> bool {
        self.shared.stopping()
    }

    fn request_version(&self) -> Option<&[u8]> {
        // At the accept the request has not been looked at.
        let seen = self
            .client_version
            .as_ref()
            .filter(|_| !self.record.accepting);
        seen.map(Text::as_slice)
    }

    fn response_version(&self) -> Option<&[u8]> {
        self.response_version.as_ref().map(<[u8; 8]>::as_slice)
    }

    fn captured_version(&self) -> Option<&[u8]> {
        self.client_version
            .as_ref()
            .map(Text::as_slice)
            .filter(|_| self.analysed.get())
    }

    fn prefetches(&self) {
        if self.record.accepting {
            self.record.prefetched.set(true);
        }
    }

    fn message(&self, direction: Direction) -> Option<&Message> {
        if self.pipe.is_some() {
            if direction == Direction::Request {
                self.http_seen.set(true);
            }
            // Only requests are parsed, and nothing of an invalid one is seen.
            let parsed = self.head != Head::Invalid && direction == Direction::Request;
            return parsed.then_some(&self.request);
        }
        if direction == Direction::Request {
            self.analysed.set(true);
        }
        Some(match direction {
            Direction::Request => &self.request,
            Direction::Response => &self.response,
        })
    }

    fn buffer(&self, direction: Direction) -> Option<Buffer<'_>> {
        let Some(pipe) = &self.pipe else {
            let message = self.message(direction)?;
            let mut used = message.blocks().map(|b| b.size() - BLOCK_OVERHEAD).sum();
            if direction == Direction::Request {
                used += self.early;
            }
            return Some(Buffer::Http { used });
        };
        let side = match direction {
            Direction::Request => Side::Client,
            Direction::Response => Side::Server,
        };
        Some(Buffer::Raw {
            data: pipe.received(side),
            size: self.shared.global.tune.bufsize as usize,
            limit: pipe.limit(side),
            open: !pipe.ended(side),
        })
    }

    fn first_request(&self) -> bool {
        self.first
    }

    fn txn_status(&self) -> Option<u16> {
        (self.status != 0).then_some(self.status)
    }

    fn cache_name(&self) -> Option<&[u8]> {
        self.cached.as_ref().map(|cache| cache.name())
    }

    fn response_compressed(&self) -> bool {
        let filters = self.filters.as_ref();
        filters.is_some_and(|f| f.response_compressed())
    }

    fn response_compression(&self) -> Option<&'static str> {
        self.filters.as_ref()?.response_compression()
    }

    fn server_status(&self) -> Option<u16> {
        self.record.server_status
    }

    fn retries(&self) -> Option<(i64, i64)> {
        // A stream begins with the `retries` of a frontend which is a backend
        // too, else with none (`stream_new`).
        let frontend = &self.shared.proxies[self.session.frontend];
        let assigned = self.backend != self.session.frontend;
        let most = match assigned || frontend.caps.contains(Caps::BE) {
            true => self.max_retries(),
            false => self.max_retries.unwrap_or(0),
        };
        Some((most.into(), self.record.retries.into()))
    }

    fn redispatched(&self) -> Option<bool> {
        Some(self.record.redispatched)
    }

    fn glitches(&self, server: bool) -> Option<Option<u32>> {
        if self.pipe.is_some() {
            return None;
        }
        if server {
            let connection = self.server_conn.as_ref()?;
            let counted = connection.glitches.as_ref();
            return Some(Some(counted.map_or(0, |g| g.load(Ordering::Relaxed))));
        }
        let counted = (!self.session_rules).then(|| self.session.glitches.load(Ordering::Relaxed));
        Some(counted)
    }

    fn table(&self, name: &[u8]) -> Option<Arc<Table>> {
        self.shared.tables.named(name).cloned()
    }

    fn tracked(&self, number: u32) -> Option<&EntryRef> {
        self.tracked_entry(number as usize)
    }

    fn ticks(&self) -> u32 {
        stick::now(self.shared.clock)
    }

    fn priority(&self) -> Option<(i64, i64)> {
        let (class, offset) = self.record.priority;
        Some((class.into(), offset.into()))
    }

    fn asks_destination(&self) {
        // Only `attach-srv` minds, and its rules run for the session.
        if self.session_rules {
            self.session.private.ask_local();
        }
    }

    fn client(&self) -> Addresses {
        self.client
    }

    fn connection(&self) -> Addresses {
        self.session.connection()
    }

    fn server_connection(&self) -> Option<Addresses> {
        self.server_conn.as_ref()?;
        let address = |address| match address {
            Some(LogAddress::Ip(address)) => Some(address),
            _ => None,
        };
        Some(Addresses {
            source: address(self.record.source_address),
            destination: address(self.record.server_address),
        })
    }

    fn is_local(&self, addr: std::net::IpAddr) -> Option<bool> {
        let listener = self.shared.listeners.get(self.session.socket);
        hap_net::is_local(listener.and_then(|l| l.netns.as_deref()), addr)
    }

    fn term_events(&self) -> Option<[Option<TermLog>; 7]> {
        Some(super::ends::places(self))
    }

    fn connection_info(&self, server: bool, what: ConnInfo) -> Option<i64> {
        if let (false, Some(path)) = (server, &self.path) {
            return path.get(what);
        }
        let probe = if server {
            let connection = self.server_conn.as_ref()?;
            if let ServerMux::Quic(link, ..) = &connection.mux
                && let Some(figure) = crate::quic::backend::info(link, what)
            {
                return figure;
            }
            // A multiplexed connection may be made after the stream has
            // got it.
            connection.probe.clone().or_else(|| connection.mux.probe())
        } else {
            if let ClientMux::Quic(link, _) = &self.session.mux
                && let Some(figure) = crate::quic::info(link, what)
            {
                return figure;
            }
            self.session.probe.clone()
        };
        tcp_figure(probe?, what)
    }

    fn saved_syn(&self) -> Option<Vec<u8>> {
        self.session.probe.as_ref()?.saved_syn()
    }

    fn transport_tracked(&self) -> bool {
        let needs = self.shared.logs.proxies[self.session.frontend].needs;
        needs.contains(crate::log::Needs::XPRT)
    }

    fn mux(&self, server: bool) -> Option<Option<Mux>> {
        if server {
            self.server_conn.as_ref()?;
        }
        Some(self.mux_facts(server).map(|facts| Mux {
            http: facts.http,
            streams: facts.streams,
            limit: facts.limit,
        }))
    }

    fn mux_kind(&self, server: bool) -> Option<MuxKind> {
        // QUIC has no socket per connection; with one it is QMux.
        let quic = |probe: bool| if probe { MuxKind::Qmux } else { MuxKind::Quic };
        if server {
            let connection = self.server_conn.as_ref()?;
            return match &connection.mux {
                ServerMux::H1(_) => Some(MuxKind::H1),
                ServerMux::H2(..) => Some(MuxKind::H2),
                ServerMux::Fcgi(..) => Some(MuxKind::Fcgi),
                ServerMux::Quic(..) => Some(quic(connection.probe.is_some())),
                ServerMux::None | ServerMux::Raw | ServerMux::Unbegun => None,
            };
        }
        if self.session_rules || self.pipe.is_some() {
            return None;
        }
        Some(match &self.session.mux {
            ClientMux::H1(_) => MuxKind::H1,
            ClientMux::H2(..) => MuxKind::H2,
            ClientMux::Quic(..) => quic(self.session.probe.is_some()),
        })
    }

    fn mux_stream(&self, server: bool) -> Option<Option<i64>> {
        (!self.session_rules).then(|| self.mux_facts(server).map(|facts| facts.id))
    }

    fn stream_abort(&self, server: bool) -> Option<Option<u64>> {
        (!self.session_rules).then(|| self.mux_facts(server)?.abort)
    }

    fn received_proxy(&self) -> Option<bool> {
        Some(self.session.rcvd_proxy)
    }

    fn listener_connections(&self) -> Option<i64> {
        let listener = self.shared.listeners.get(self.session.socket)?;
        Some(listener.connections.load(Ordering::Relaxed).into())
    }

    fn htx_stream(&self) -> Option<bool> {
        (!self.session_rules).then_some(self.pipe.is_none())
    }

    fn transaction_method(&self) -> Option<Option<&[u8]>> {
        let seen = self.pipe.is_none() || self.http_seen.get();
        // Where formats or rules need HTTP a `mode tcp` stream has it from the
        // start (`frontend_accept`), with the method still to be looked for.
        let transaction = !self.session_rules
            && (seen || self.shared.logs.proxies[self.session.frontend].transaction);
        // The line of `log-steps accept` is built before there is one, and before
        // anything of the request.
        if self.record.accepting {
            return self.record.prefetched.get().then_some(None);
        }
        let method = self.request_method.as_ref().map(Text::as_slice);
        // What has been looked at in a `mode tcp` stream stays known.
        let parsed = || {
            let looked = self.pipe.is_some() && self.http_seen.get();
            let line = looked.then(|| self.request.request_line()).flatten()?;
            Some(line.name.as_slice())
        };
        transaction.then(|| method.or_else(parsed))
    }

    fn mux_method(&self) -> Option<&[u8]> {
        self.request_method.as_ref().map(Text::as_slice)
    }

    fn last_entity(&self) -> Option<Entity> {
        self.entities.last()
    }

    fn waiting_entity(&self) -> Option<Entity> {
        self.entities.waiting()
    }

    fn pp_tlv(&self, kind: u8, from: usize) -> Option<(usize, &[u8])> {
        let mut tlvs = self.session.tlvs.iter().enumerate().skip(from);
        tlvs.find(|(_, tlv)| tlv.kind == kind)
            .map(|(at, tlv)| (at, tlv.value.as_slice()))
    }

    fn names(&self) -> Names<'_> {
        let name = |at: usize| {
            let proxy = &self.shared.proxies[at];
            (proxy.name.as_slice(), i64::from(proxy.uuid))
        };
        Names {
            frontend: Some(name(self.session.frontend)),
            backend: Some(name(self.backend)),
            server: self.server.map(|at| {
                let server = &self.shared.proxies[self.backend].servers[at];
                (server.name.as_slice(), i64::from(server.id))
            }),
            listener: Some((
                options::listener_name(&self.shared, self.session),
                self.session.listener,
            )),
        }
    }

    fn proxy_value(&self, name: &[u8], what: ProxyValue) -> Option<i64> {
        info::proxy_value(self.into(), name, what)
    }

    fn server_value(&self, backend: &[u8], server: &[u8], what: ServerValue) -> Option<i64> {
        info::server_value(self.into(), backend, server, what)
    }

    fn default_backend(&self) -> Option<&[u8]> {
        info::default_backend(self)
    }

    fn as_log(&mut self) -> Option<&mut dyn LogContext> {
        Some(self)
    }

    fn hardening(&self, client: bool, fixed: bool) -> Option<u32> {
        let (found, done) = self.hardening[usize::from(!client)]?;
        Some(if fixed { done.0 } else { found.0 })
    }

    fn measure(&self, what: Measure) -> Option<i64> {
        let all = self.record.counted == Counted::All;
        let bytes = match what {
            Measure::RequestBytesIn if all => self.record.bytes_in,
            Measure::RequestBytesOut if all => self.sent.req_out,
            Measure::ResponseBytesIn if self.record.counted != Counted::Nothing => {
                self.record.bytes_out
            }
            Measure::ResponseBytesOut if all => self.sent.res_out,
            Measure::RequestBytesIn
            | Measure::RequestBytesOut
            | Measure::ResponseBytesIn
            | Measure::ResponseBytesOut => 0,
            _ => return self.measure_task(what),
        };
        i64::try_from(bytes).ok()
    }

    fn process_uuid(&self, master: bool) -> Option<&[u8]> {
        if master {
            return self.shared.master_id.as_deref();
        }
        Some(&self.shared.worker_id[..])
    }

    fn body_size(&self, direction: Direction) -> u64 {
        self.body_sizes[usize::from(direction == Direction::Response)]
    }

    fn set_capture(&mut self, direction: Direction, index: usize, value: &[u8]) -> bool {
        let frontend = &self.shared.proxies[self.session.frontend];
        self.captured.set(frontend, direction, index, value)
    }

    fn with_vars(&mut self, f: &mut dyn FnMut(&mut VarScopes<'_>, &VarLimits)) {
        let mut scopes = VarScopes {
            proc: &mut self.shared.proc_vars.lock(),
            sess: Some(&mut self.session.vars.borrow_mut()),
            // `tcp-request connection` and `session` rules have no stream.
            txn: (!self.session_rules).then_some(&mut self.vars),
            reqres: (!self.session_rules).then_some(&mut self.message_vars),
            check: None,
        };
        f(&mut scopes, &self.shared.var_limits);
    }
}

impl LogContext for Stream<'_> {
    fn frontend_is_ssl(&self) -> bool {
        crate::tls::on_line(&self.shared, self.session)
    }

    fn ssl_version(&self) -> Option<&[u8]> {
        self.session.tls.as_ref().map(|t| t.version.as_bytes())
    }

    fn ssl_cipher(&self) -> Option<&[u8]> {
        self.session
            .tls
            .as_ref()
            .map(|t| t.cipher_name().as_bytes())
    }

    fn log_address(&self, end: Endpoint) -> Option<LogAddress> {
        // Without a connection of a client there is no address of one, which
        // differs from that of a UNIX socket.
        let none = self.session.socket == NO_LISTENER;
        match end {
            Endpoint::Client if none => self.client.source.map(LogAddress::Ip),
            Endpoint::Frontend if none => self.client.destination.map(LogAddress::Ip),
            // As `set-src` and `set-dst` have left them for this stream.
            Endpoint::Client => log::address(self.client.source),
            Endpoint::Frontend => log::address(self.client.destination),
            Endpoint::BackendSource => self.record.source_address,
            Endpoint::Server => self.record.server_address,
        }
    }

    fn timing(&self) -> Timing {
        let record = &self.record;
        Timing {
            accept: record.accept,
            handshake: record.handshake,
            idle: record.idle,
            request: record.request,
            queue: record.queue,
            connect: record.connect,
            data: record.data,
            close: record.close,
        }
    }

    fn counts(&self) -> Counts {
        let shared = &self.shared;
        let count = |n: &AtomicU32| i64::from(n.load(Ordering::Relaxed));
        let frontend = self.session.frontend;
        Counts {
            connections: count(&shared.connections),
            frontend: count(&shared.states[frontend].connections),
            backend: count(&shared.states[self.backend].current),
            server: self.server.map_or(0, |at| {
                count(&shared.states[self.backend].servers[at].current)
            }),
            retries: self.record.retries.into(),
            reused: self.record.reused,
            redispatched: self.record.redispatched,
            server_queue: self.record.server_queue as i64,
            backend_queue: self.record.backend_queue as i64,
            bytes_from_server: self.record.bytes_out as i64,
            bytes_from_client: self.record.bytes_in as i64,
            logs: shared.logs.proxies[frontend].count.load(Ordering::Relaxed),
            request: self.record.number,
        }
    }

    fn request_captures(&self) -> Option<&[Option<Vec<u8>>]> {
        self.captured.request_values()
    }

    fn response_captures(&self) -> Option<&[Option<Vec<u8>>]> {
        self.captured.response_values()
    }

    fn status(&self) -> i64 {
        // Nothing is decided yet, which a `mode tcp` stream without a
        // transaction says with a 0. One whose frontend's formats or rules
        // need HTTP has it from the start (`frontend_accept`).
        let transaction = || {
            self.pipe.is_none()
                || self.http_seen.get()
                || self.shared.logs.proxies[self.session.frontend].transaction
        };
        if self.no_status {
            0
        } else if self.status == 0 && transaction() {
            -1
        } else {
            self.status.into()
        }
    }

    fn logs_early(&self) -> bool {
        !self.shared.logs.proxies[self.session.frontend]
            .needs
            .contains(Needs::BYTES)
    }

    fn http_backend(&self) -> bool {
        self.shared.proxies[self.backend].mode == Mode::Http
    }

    fn request_line(&self) -> Option<&[u8]> {
        self.uri.as_deref()
    }

    fn target_name(&self) -> Option<&[u8]> {
        let server = self.server.map(|at| {
            self.shared.proxies[self.backend].servers[at]
                .name
                .as_slice()
        });
        self.service_name.as_deref().or(server)
    }

    fn log_frontend_name(&self) -> &[u8] {
        &self.shared.proxies[self.session.frontend].name
    }

    fn backend_name(&self) -> &[u8] {
        &self.shared.proxies[self.backend].name
    }

    fn cookie_state(&self) -> Option<[u8; 2]> {
        let flags = self.shared.proxies[self.backend].persistence.cookie.flags;
        let handled = flags.intersects(
            CookieFlags::REWRITE
                | CookieFlags::INDIRECT
                | CookieFlags::INSERT
                | CookieFlags::PREFIX,
        );
        // Without a transaction there are no letters.
        let none = self.record.accepting && self.no_status;
        (handled && self.pipe.is_none() && !none).then(|| self.persist.log_letters())
    }

    fn client_cookie(&self) -> Option<&[u8]> {
        self.captured.client_cookie()
    }

    fn server_cookie(&self) -> Option<&[u8]> {
        self.captured.server_cookie()
    }

    fn termination(&self) -> [u8; 2] {
        self.termination
    }

    fn log_unique_id(&mut self) -> Option<Vec<u8>> {
        log::unique_id(self)
    }

    fn log_origin(&self) -> &str {
        self.record.origin
    }
}

impl Target for Stream<'_> {
    fn count_failed_rewrite(&mut self) {
        self.front(|c| c.failed_rewrites += 1);
        if self.assigned {
            self.both(|c| c.failed_rewrites += 1);
        }
    }

    fn stream_number(&self) -> u32 {
        self.record.number
    }

    fn filters(&self) -> Option<crate::filters::Filters> {
        self.filters.clone()
    }

    fn table_action(&mut self, action: &Action, proxy: &[u8], phase: Phase) {
        let source = match phase {
            Phase::Request => Source::HttpRequest,
            Phase::Response | Phase::AfterResponse => Source::HttpResponse,
        };
        // Nothing of an HTTP rule may wait.
        Stream::table_action(self, action, proxy, source, true);
    }

    fn answered(&self) -> bool {
        self.service.is_some()
    }

    fn cache_use(&mut self, cache: &[u8], no_early_hints: bool) -> Option<Box<Message>> {
        crate::filters::cache::use_rule(self, cache, no_early_hints)
    }

    fn cache_store(&mut self, proxy: &[u8], cache: &[u8]) {
        crate::filters::cache::store_rule(self, proxy, cache);
    }

    fn use_service(&mut self, service: Box<dyn crate::service::Service>) {
        self.service_name = Some(service.name().to_vec());
        // A rule of a `tcp-request` set intercepts where it stands (`process_use_service`).
        if self.pipe.is_some() && self.backend == self.session.frontend {
            self.frontend(|c| c.intercepted += 1);
        }
        self.service = Some(service);
    }

    fn message_mut(&mut self, direction: Direction) -> &mut Message {
        match direction {
            Direction::Request => &mut self.request,
            Direction::Response => &mut self.response,
        }
    }

    fn client_mut(&mut self) -> &mut Addresses {
        &mut self.client
    }

    fn set_retries(&mut self, retries: i64) {
        self.max_retries = u32::try_from(retries).ok();
    }

    fn set_timeout(&mut self, kind: TimeoutKind, millis: u32) {
        self.timeouts.set(kind, millis);
    }

    fn disable_l7_retry(&mut self) {
        self.no_l7_retry = true;
    }

    fn set_nice(&mut self, nice: i32) {
        self.kill.set_nice(nice);
    }

    fn set_mark(&mut self, server: bool, mark: u32) {
        if server {
            self.bc_mark = Some(mark);
        } else if let Some(socket) = self.session.client_socket {
            socket.set_mark(mark);
        }
    }

    fn set_tos(&mut self, server: bool, tos: i32) {
        if server {
            // C keeps 8 bits of it.
            self.bc_tos = Some(tos as u8);
        } else if let Some(socket) = self.session.client_socket
            && let Some(peer) = self.session.connection().source
        {
            socket.set_tos(peer.ip(), tos);
        }
    }

    fn entities(&self) -> &Rc<Entities> {
        self.entities.shared()
    }

    fn set_log_level(&mut self, level: Option<u8>) {
        self.record.level = Some(level);
    }

    fn default_log_level(&mut self) -> Option<u8> {
        // C: hlua_txn_deflog gives `logs.level` as it keeps it, one above
        // what `set-log-level` named and 0, `emerg`, without one.
        match self.record.level {
            Some(level) => level.map(|level| level + 1),
            None => Some(0),
        }
    }

    fn do_log(&mut self, rule: &log::DoLog<'_>) {
        // The `connection` and `session` rules run before C has a stream.
        if matches!(rule.origin, "tcp-req-conn" | "tcp-req-sess") {
            let shared = self.shared.clone();
            log::session_rule_log(&shared, self.session, rule);
        } else {
            log::rule_log(self, rule);
        }
    }

    fn set_priority(&mut self, class: bool, value: i64) {
        let (old_class, offset) = self.record.priority;
        let (new_class, new_offset) = crate::server::queue::limit_priority(value, value);
        self.record.priority = if class {
            (new_class, offset)
        } else {
            (old_class, new_offset)
        };
    }

    fn error_message(&mut self, status: u16) -> Option<Message> {
        let shared = self.shared.clone();
        self.reply_sources(&shared).error_message(status, self).ok()
    }

    fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    fn session(&self) -> &crate::session::Session {
        self.session
    }

    fn frontend_name(&self) -> &[u8] {
        &self.shared.proxies[self.session.frontend].name
    }

    fn thread_index(&self) -> usize {
        self.session.thread.index
    }

    fn backend_index(&self) -> usize {
        self.backend
    }

    fn tcp_pipe(&mut self) -> Option<&mut Pipe> {
        self.pipe.as_deref_mut()
    }

    fn is_http(&self) -> bool {
        self.pipe.is_none() || self.http_seen.get()
    }

    fn client_is_11(&self) -> bool {
        self.client_is_11
    }

    fn lua_contexts(&mut self) -> &mut [StreamContext; 2] {
        let kept = self.lua.get_or_insert_with(|| LuaKept {
            shared: self.shared.clone(),
            thread: self.session.thread.index,
            contexts: Box::default(),
        });
        &mut kept.contexts
    }

    fn lua_signal(&mut self) -> Arc<crate::lua::Waker> {
        self.lua_signal.get_or_insert_default().clone()
    }

    fn to_proxy(&self) -> bool {
        self.to_proxy
    }

    fn rejects_ctl(&self) -> bool {
        let mut options = self.shared.client_parser;
        if self.session.source.is_some_and(|a| is_untrusted(a.ip())) {
            options.hardening = self.shared.global.hardening_untrusted.get();
        } else {
            options.hardening = self.shared.global.hardening_trusted.get();
        }
        options
            .hardening
            .has(hap_http::h1::Hardening::REJ_CTL_IN_HDR)
    }
}

/// The request line as C keeps it for logs, cut to `size` bytes
/// (`http_fmt_req_line`). It is shared with `show sess`, so that a logged request copies it once.
pub fn format_request_line(line: &hap_http::message::RequestLine, size: usize) -> Arc<[u8]> {
    joined([&line.name, &line.uri, &line.version], size)
}

/// `name uri version`, cut to `size` bytes.
fn joined([name, uri, version]: [&[u8]; 3], size: usize) -> Arc<[u8]> {
    let whole = name.len() + uri.len() + version.len() + 2;
    let mut shared: Arc<[u8]> = std::iter::repeat_n(0, whole.min(size)).collect();
    // Nobody else has it yet.
    let Some(mut left) = Arc::get_mut(&mut shared) else {
        return shared;
    };
    let space: &[u8] = b" ";
    for part in [name, space, uri, space, version] {
        let (into, rest) = left.split_at_mut(part.len().min(left.len()));
        into.copy_from_slice(&part[..into.len()]);
        left = rest;
    }
    shared
}

/// Keeps `Tm` in the signature of [`LocalTime`] providers in one place.
pub fn utc(seconds: i64) -> LocalTime {
    let tm: Tm = hap_core::time::gmtime(seconds);
    LocalTime {
        tm,
        seconds,
        offset: 0,
        zone: "UTC".into(),
    }
}

/// The field of `TCP_INFO` which `fc_rtt` and its siblings ask for.
pub(crate) fn tcp_figure(probe: hap_net::Probe, what: ConnInfo) -> Option<i64> {
    let info = probe.tcp_info()?;
    Some(i64::from(match what {
        ConnInfo::Rtt => info.rtt,
        ConnInfo::RttVar => info.rttvar,
        ConnInfo::Unacked => info.unacked,
        ConnInfo::Sacked => info.sacked,
        ConnInfo::Lost => info.lost,
        ConnInfo::Retrans => info.retrans,
        ConnInfo::Fackets => info.fackets,
        ConnInfo::Reordering => info.reordering,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_request_line_is_cut_where_it_no_longer_fits() {
        let parts: [&[u8]; 3] = [b"GET", b"/a", b"HTTP/1.1"];
        for (size, line) in [
            (64, "GET /a HTTP/1.1"),
            (15, "GET /a HTTP/1.1"),
            (7, "GET /a "),
            (6, "GET /a"),
            (4, "GET "),
            (3, "GET"),
            (0, ""),
        ] {
            assert_eq!(&*joined(parts, size), line.as_bytes(), "{size}");
        }
        assert_eq!(&*joined([b"GET", b"", b"HTTP/1.1"], 64), b"GET  HTTP/1.1");
    }

    #[test]
    fn what_nothing_has_named_is_not_made() {
        let named = Named::default();
        assert!(named.save() == (None, None));
        named.resume();
        named.gave_up(true);
        named.restore((None, None));
        assert!(named.0.get().is_none());
        assert!(named.last().is_none() && named.waiting().is_none());
        named.waits(Entity::BufferRequest);
        assert!(named.waiting() == Some(Entity::BufferRequest));
        named.resume();
        assert!(named.waiting().is_none());
    }
}
