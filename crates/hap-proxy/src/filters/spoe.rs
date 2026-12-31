//! `filter spoe`: at the events of a stream, and when a `send-spoe-group` rule
//! asks, its messages go to an agent and the stream waits for the answer, whose
//! actions set and unset variables.
//! C: flt_spoe.c

use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use hap_config::filters::spoe::{Event as On, SpoeFilter};
use hap_config::proxy::{Caps, Mode};
use hap_sample::vars::{Parent, VarDesc, cond};
use hap_sample::{Context, Data, Direction, Sample, opt};
use parking_lot::Mutex;
use tokio::sync::Notify;
use tokio::sync::oneshot::error::TryRecvError;
use tokio::time::Instant;

use super::analysers as ana;
use super::{Facts, Failed, Filter, Step};
use crate::http_rules::Target;
use crate::log::OwnLog;
use crate::runtime::Shared;
use crate::spop::conn::Settings;
use crate::spop::exchange::{self, Call};
use crate::spop::frame;
use crate::tcp::handshake::{content_lists, lists};

/// The status of a context (`SPOE_CTX_ERR_*`).
const TOO_BIG: u32 = 3;
const INTERRUPT: u32 = 4;

/// `log()` levels.
const WARNING: u8 = 4;
const NOTICE: u8 = 5;

/// What the streams of one `filter spoe` line share.
pub(crate) struct Agent {
    config: Arc<SpoeFilter>,
    /// The backend of `use-backend`.
    backend: usize,
    settings: Arc<Settings>,
    /// `nb_processed` and `nb_errors`
    processed: AtomicU64,
    errors: AtomicU64,
    log: OwnLog,
}

/// The agents of a process, each made when a stream first has its filter.
#[derive(Default)]
pub(crate) struct Agents(Mutex<HashMap<usize, Arc<Agent>>>);

impl Agents {
    fn of(&self, shared: &Shared, config: &Arc<SpoeFilter>) -> Option<Arc<Agent>> {
        let mut agents = self.0.lock();
        let key = Arc::as_ptr(config) as usize;
        if let Some(found) = agents.get(&key) {
            return Some(found.clone());
        }
        let backend = shared.proxies.iter().position(|p| {
            p.name == config.agent.backend && p.caps.contains(Caps::BE) && p.mode == Mode::Spop
        })?;
        let agent = Arc::new(Agent {
            config: config.clone(),
            backend,
            settings: Arc::new(Settings {
                max_frame: config.agent.max_frame_size.into(),
                pipelining: config.agent.pipelining,
                engine: engine_id(),
            }),
            processed: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            log: shared.logs.own(&config.loggers),
        });
        agents.insert(key, agent.clone());
        Some(agent)
    }
}

/// A version 4 UUID (`ha_generate_uuid_v4`).
fn engine_id() -> Vec<u8> {
    let random = || u64::from(crate::runtime::random()) << 32 | u64::from(crate::runtime::random());
    let (low, high) = (random(), random());
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        low as u32,
        (low >> 32) as u16,
        ((low >> 48) & 0xfff) as u16 | 0x4000,
        (high & 0x3fff) as u16 | 0x8000,
        high.rotate_left(50) & 0xffff_ffff_ffff,
    )
    .into_bytes()
}

/// Which messages an exchange is for.
#[derive(Clone, Copy)]
enum Which {
    Event(On),
    Group(usize),
}

/// `ctx->state`
enum State {
    Ready,
    Waiting(Call),
    /// An error has ended the processing for this stream.
    Over,
}

/// The filter of one stream (`spoe_context`).
pub(crate) struct SpoeContext {
    agent: Arc<Agent>,
    /// The proxy of the `filter` line, which rules name it in.
    proxy: Vec<u8>,
    /// Told when an answer has come.
    poke: Rc<Notify>,
    state: State,
    /// The events which have been through (`CLI_CONNECTED`, `SRV_CONNECTED`
    /// and the bits of `pre_analyzers`).
    passed: u32,
    status: u32,
    /// Since when the messages at hand are processed.
    started: Option<Instant>,
    /// Milliseconds of the last processing, -1 if there is none.
    time: i64,
    total: i64,
    /// `timeout processing` of the messages at hand.
    deadline: Option<Instant>,
    /// The stream has ended while it waited.
    aborted: bool,
}

const PASSED_CLIENT: u32 = 1;
const PASSED_SERVER: u32 = 2;

fn passed_bit(event: On) -> u32 {
    4 << event as u32
}

pub(super) fn attach(
    shared: &Arc<Shared>,
    config: &Arc<SpoeFilter>,
    proxy: &[u8],
    poke: &Rc<Notify>,
) -> Option<Box<dyn Filter>> {
    let agent = shared.spoe.of(shared, config)?;
    Some(Box::new(SpoeContext {
        agent,
        proxy: proxy.to_vec(),
        poke: poke.clone(),
        state: State::Ready,
        passed: 0,
        status: 0,
        started: None,
        time: -1,
        total: 0,
        deadline: None,
        aborted: false,
    }))
}

impl SpoeContext {
    fn messages(&self, which: Which) -> impl Iterator<Item = usize> {
        let config = &self.agent.config;
        let (listed, event) = match which {
            Which::Event(event) => (&config.on_event, Some(event)),
            Which::Group(at) => (&config.groups[at].messages, None),
        };
        let sent = move |&at: &usize| event.is_none() || config.messages[at].event == event;
        listed.iter().copied().filter(sent)
    }

    /// The messages of a `NOTIFY` (`spoe_encode_messages`), `None` if they
    /// are too long for a frame.
    fn encode(
        &self,
        list: impl Iterator<Item = usize>,
        direction: Direction,
        context: &mut dyn Context,
    ) -> Option<Vec<u8>> {
        let options = match direction {
            Direction::Request => opt::DIR_REQ | opt::FINAL,
            Direction::Response => opt::DIR_RES | opt::FINAL,
        };
        // Room for the header, and the frame's type which C counts.
        let limit = (self.agent.config.agent.max_frame_size as usize)
            .saturating_sub(frame::HEADER_ROOM + 1);
        // What most messages take, at once.
        let mut out = Vec::with_capacity(limit.min(256));
        for at in list {
            let message = &self.agent.config.messages[at];
            if let Some(condition) = &message.condition
                && condition.holds(options, context) != Some(true)
            {
                continue;
            }
            if out.len() + 2 + message.id.len() + 1 > limit {
                return None;
            }
            frame::put_string(&mut out, &message.id, limit)?;
            out.push(message.args.len() as u8);
            for (name, expr) in &message.args {
                frame::put_string(&mut out, name.as_deref().unwrap_or_default(), limit)?;
                let mut sample = Sample::new(options);
                let found = expr.process(&mut sample, context);
                frame::put_value(&mut out, found.then_some(&sample.data), limit)?;
            }
        }
        Some(out)
    }

    /// Sets `<scope>.<prefix>.<name>`, or unsets it for no value
    /// (`spoe_set_var`, `spoe_unset_var`).
    fn set_var(
        &self,
        scope: &str,
        name: &[u8],
        value: Option<Data>,
        (direction, target): (Direction, &mut dyn Target),
    ) {
        // A stream has the variables of one of its two messages only.
        let other = match direction {
            Direction::Request => "res",
            Direction::Response => "req",
        };
        if scope == other {
            return;
        }
        let agent = &self.agent.config.agent;
        let prefix = agent.var_prefix.as_deref().unwrap_or_default();
        let full = [scope.as_bytes(), b".", prefix, b".", name].concat();
        // A name which C would cut is not used at all. Its names end at a
        // zero byte.
        if full.len() >= 64 {
            return;
        }
        let end = full.iter().position(|&c| c == 0).unwrap_or(full.len());
        let Ok(desc) = VarDesc::parse(&full[..end]) else {
            return;
        };
        let force = agent.force_set_var;
        target.with_vars(&mut |scopes, limits| match &value {
            Some(data) => {
                let flags = if force || desc.scope != hap_sample::vars::Scope::Proc {
                    0
                } else {
                    cond::IFEXISTS
                };
                scopes.set(&desc, Some(data), flags, limits);
            }
            None => {
                scopes.unset(&desc, limits);
            }
        });
    }

    /// The variable and the state which an error leaves
    /// (`spoe_handle_processing_error`).
    fn fail(&mut self, direction: Direction, target: &mut dyn Target) {
        let agent = self.agent.clone();
        let agent = &agent.config.agent;
        if let Some(name) = &agent.var_on_error {
            let status = Data::Bool(self.status.into());
            self.set_var("txn", name, Some(status), (direction, target));
        }
        if !agent.continue_on_error {
            self.state = State::Over;
        }
    }

    /// The end of a processing (`spoe_stop_processing`).
    fn stop(&mut self) {
        self.agent.processed.fetch_add(1, Ordering::Relaxed);
        self.deadline = None;
        self.state = State::Ready;
    }

    /// The times and the error of a processing which is over.
    fn end(&mut self, direction: Direction, target: &mut dyn Target) {
        if let Some(started) = self.started.take() {
            self.time = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
            self.total = self.total.saturating_add(self.time);
        }
        let agent = self.agent.clone();
        let agent = &agent.config.agent;
        if let Some(name) = &agent.var_process_time {
            self.set_var(
                "txn",
                name,
                Some(Data::Sint(self.time)),
                (direction, target),
            );
        }
        if let Some(name) = &agent.var_total_time {
            self.set_var(
                "txn",
                name,
                Some(Data::Sint(self.total)),
                (direction, target),
            );
        }
        self.stop();
        if self.status != 0 {
            // An interrupted one is not counted here (`spoe_process_event`).
            self.agent.errors.fetch_add(1, Ordering::Relaxed);
            self.fail(direction, target);
        }
    }

    /// Takes a processing as far as it goes (`spoe_process_messages`). `None`
    /// while the answer is awaited.
    fn run(&mut self, which: Which, direction: Direction, target: &mut dyn Target) -> Option<()> {
        // Once interrupted, the client is gone and nothing more is asked.
        if matches!(self.state, State::Over) || self.aborted {
            return Some(());
        }
        let now = Instant::now();
        if matches!(self.state, State::Ready) {
            let processing = self.agent.config.agent.processing;
            self.deadline =
                (processing != 0).then(|| now + Duration::from_millis(processing.into()));
            self.started = Some(now);
            self.time = -1;
            self.status = 0;
            let shared = target.shared().clone();
            let context: &mut dyn Context = target;
            match self.encode(self.messages(which), direction, context) {
                None => self.status = TOO_BIG,
                // No condition holds: nothing is sent.
                Some(messages) if messages.is_empty() => {
                    self.started = None;
                    self.stop();
                    return Some(());
                }
                Some(messages) => {
                    let agent = &self.agent;
                    let parent = parent_of(&shared, agent.backend, context);
                    let call = exchange::call(
                        &shared,
                        target.session(),
                        agent.backend,
                        agent.settings.clone(),
                        (messages, parent),
                        self.deadline,
                        self.poke.clone(),
                    );
                    self.state = State::Waiting(call);
                    return None;
                }
            }
        }
        if let State::Waiting(call) = &mut self.state {
            match call.answer.try_recv() {
                Ok(Ok(actions)) => {
                    for action in frame::actions(&actions) {
                        self.set_var(action.scope, action.name, action.value, (direction, target));
                    }
                }
                Ok(Err(status)) => self.status = status,
                Err(TryRecvError::Closed) => self.status = 0x101,
                Err(TryRecvError::Empty) => {
                    if !self.deadline.is_some_and(crate::runtime::timer::is_over) {
                        return None;
                    }
                    self.status = exchange::PROCESSING_TIMEOUT;
                }
            }
        }
        self.end(direction, target);
        Some(())
    }

    /// The line a processing leaves, unless nothing was sent.
    fn say(&self, what: &str, name: &[u8], target: &mut dyn Target) {
        let config = &self.agent.config;
        if self.time == -1 || (self.status == 0 && config.dontlog_normal) {
            return;
        }
        let level = if self.status == 0 { NOTICE } else { WARNING };
        let mut line = b"SPOE: [".to_vec();
        line.extend_from_slice(&config.agent.id);
        line.extend_from_slice(format!("] <{what}:").as_bytes());
        line.extend_from_slice(name);
        line.extend_from_slice(
            format!(
                "> sid={} st={} {} {}/{}\n",
                target.stream_number(),
                self.status,
                self.time,
                self.agent.errors.load(Ordering::Relaxed),
                self.agent.processed.load(Ordering::Relaxed),
            )
            .as_bytes(),
        );
        let shared = target.shared();
        shared
            .logs
            .send_own(&self.agent.log, level, &line, shared.local_time);
    }

    /// `spoe_process_event`
    fn event(
        &mut self,
        event: On,
        direction: Direction,
        target: &mut dyn Target,
    ) -> Result<Step, Failed> {
        if matches!(self.state, State::Over) || self.messages(Which::Event(event)).next().is_none()
        {
            return Ok(Step::Done);
        }
        if self.run(Which::Event(event), direction, target).is_none() {
            return Ok(Step::Wait);
        }
        self.say("EVENT", name_of(event), target);
        Ok(Step::Done)
    }

    /// `send-spoe-group` (`spoe_send_group`). With `last` the rule cannot be
    /// asked again.
    pub fn send_group(
        &mut self,
        group: &[u8],
        direction: Direction,
        last: bool,
        target: &mut dyn Target,
    ) -> Step {
        let config = self.agent.config.clone();
        let Some(at) = config.groups.iter().position(|g| g.id == group) else {
            return Step::Done;
        };
        if matches!(self.state, State::Over) || config.groups[at].messages.is_empty() {
            return Step::Done;
        }
        if self.run(Which::Group(at), direction, target).is_some() {
            self.say("GROUP", group, target);
            return Step::Done;
        }
        if !last {
            return Step::Wait;
        }
        self.interrupted(target);
        Step::Done
    }

    /// Whether `send-spoe-group <engine> ...` of a rule of `proxy` means this.
    pub fn is(&self, proxy: &[u8], engine: &[u8]) -> bool {
        self.proxy == proxy && self.agent.config.engine == engine
    }
}

fn name_of(event: On) -> &'static [u8] {
    match event {
        On::ClientSession => b"on-client-session",
        On::FrontendTcpRequest => b"on-frontend-tcp-request",
        On::SwitchingRules => b"on-switching-rules",
        On::BackendTcpRequest => b"on-backend-tcp-request",
        On::FrontendHttpRequest => b"on-frontend-http-request",
        On::BackendHttpRequest => b"on-backend-http-request",
        On::ServerSession => b"on-server-session",
        On::TcpResponse => b"on-tcp-response",
        On::HttpResponse => b"on-http-response",
    }
}

/// The analyser before which `event` is sent.
const ANALYSERS: [(u32, On); 7] = [
    (ana::REQ_INSPECT_FE, On::FrontendTcpRequest),
    (ana::REQ_SWITCHING_RULES, On::SwitchingRules),
    (ana::REQ_INSPECT_BE, On::BackendTcpRequest),
    (ana::RES_INSPECT, On::TcpResponse),
    (ana::REQ_HTTP_PROCESS_FE, On::FrontendHttpRequest),
    (ana::REQ_HTTP_PROCESS_BE, On::BackendHttpRequest),
    (ana::RES_HTTP_PROCESS, On::HttpResponse),
];

impl Filter for SpoeContext {
    fn id(&self) -> Vec<u8> {
        b"SPOE filter".to_vec()
    }

    fn analysers(&self) -> u32 {
        ANALYSERS
            .iter()
            .filter(|(_, event)| self.messages(Which::Event(*event)).next().is_some())
            .fold(0, |bits, (bit, _)| bits | bit)
    }

    fn receives_first(&self) -> bool {
        let sent_on = |event| self.messages(Which::Event(event)).next().is_some();
        sent_on(On::ClientSession)
            || sent_on(On::FrontendTcpRequest)
            || !self.agent.config.groups.is_empty()
    }

    fn start(&mut self, direction: Direction, target: &mut dyn Target) -> Result<Step, Failed> {
        let (event, mark) = match direction {
            Direction::Request => (On::ClientSession, PASSED_CLIENT),
            Direction::Response => (On::ServerSession, PASSED_SERVER),
        };
        if self.passed & mark != 0 {
            return Ok(Step::Done);
        }
        let step = self.event(event, direction, target)?;
        if step == Step::Done {
            self.passed |= mark;
        }
        Ok(step)
    }

    fn pre_analyze(&mut self, bit: u32, target: &mut dyn Target) -> Result<Step, Failed> {
        let Some(&(_, event)) = ANALYSERS.iter().find(|(b, _)| *b == bit) else {
            return Ok(Step::Done);
        };
        if self.passed & passed_bit(event) != 0 {
            return Ok(Step::Done);
        }
        let direction = match ana::side_of(bit) {
            0 => Direction::Request,
            _ => Direction::Response,
        };
        let step = self.event(event, direction, target)?;
        if step == Step::Done {
            self.passed |= passed_bit(event);
        }
        Ok(step)
    }

    fn headers(&mut self, _: Direction, _: Facts, _: &mut dyn Target) -> Result<Step, Failed> {
        Ok(Step::Done)
    }

    fn interrupted(&mut self, target: &mut dyn Target) {
        if matches!(self.state, State::Waiting(_)) {
            // Its analysis is not ended then, which would forget the error.
            self.aborted = true;
            self.status = INTERRUPT;
            self.stop();
            // Only `txn` variables are set.
            self.fail(Direction::Request, target);
        }
    }

    fn wants_body(&self, _: Direction) -> bool {
        false
    }

    fn end_analyze(&mut self, _: Direction, _: &mut dyn Target) -> Result<Step, Failed> {
        if !matches!(self.state, State::Waiting(_)) && !self.aborted {
            // `spoe_reset_context`
            self.state = State::Ready;
            self.started = None;
            self.time = -1;
            self.total = 0;
        }
        Ok(Step::Done)
    }

    fn as_spoe(&mut self) -> Option<&mut SpoeContext> {
        Some(self)
    }
}

impl Drop for SpoeContext {
    /// `spoe_destroy_context`: a stream which ends counts an error for every
    /// filter which has not stopped before.
    fn drop(&mut self) {
        // One which was interrupted is counted here alone.
        if !matches!(self.state, State::Over) || self.aborted {
            self.agent.errors.fetch_add(1, Ordering::Relaxed);
            if matches!(self.state, State::Waiting(_)) {
                self.agent.processed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// What the agent's stream sees as `psess.`, `ptxn.`, `preq.` and `pres.`, if
/// its backend has anything which could ask (`strm->parent`).
fn parent_of(shared: &Shared, backend: usize, context: &mut dyn Context) -> Option<Parent> {
    let proxy = &shared.proxies[backend];
    let rules = [
        content_lists(proxy, None),
        lists(proxy, |p| &p.tcp.response),
    ];
    if rules.iter().flatten().all(|r| r.is_empty())
        && proxy.server_rules.is_empty()
        && proxy.stick_rules.is_empty()
        && proxy.balance_expr.is_none()
    {
        return None;
    }
    let mut parent = None;
    context.with_vars(&mut |scopes, _| parent = Some(scopes.as_parent()));
    parent
}
