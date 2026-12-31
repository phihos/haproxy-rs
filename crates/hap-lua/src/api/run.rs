//! Running a registered function for a stream (`hlua_action`, `hlua_ctx_resume`).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::trace::traceback;
use super::txn;
use hap_sample::Data;
use hap_sample::args::Arg;

use super::Shared;
use super::applet::{self, ServiceCall};
use super::events::{self, AcmeEvent, ProxyEvent, ServerEvent, Subscribed};
use super::httpclient::Cancel;
use super::samples;
use super::{Host, Platform, RuleKind, Signal, State, World, lock};
use crate::error::{ErrorKind, LuaError};
use crate::value::{ThreadRef, Value};
use crate::vm::{Hook, Lua, Ref, Resume};

/// What an action may return (`enum act_return`).
pub mod act {
    pub const CONTINUE: i64 = 0;
    pub const STOP: i64 = 1;
    pub const YIELD: i64 = 2;
    pub const ERROR: i64 = 3;
    pub const DONE: i64 = 4;
    pub const DENY: i64 = 5;
    pub const ABORT: i64 = 6;
    pub const INVALID: i64 = 7;
}

/// When a suspended function wants to go on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wake {
    /// At once, after others had their turn.
    Now,
    /// After this many milliseconds.
    After(u64),
    /// When something happens to the stream.
    Event,
    /// When something happens to the stream, taking bytes included.
    Sent,
}

/// What [`State::resume`] came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Returned this `act.*` value; `wake` is what `act.wake_time` asked for.
    Done {
        action: i64,
        wake: Option<u64>,
    },
    /// Suspended.
    Again(Wake),
    /// The text of the error.
    Error(Vec<u8>),
    /// A host function panicked, which C has no case of: the request fails.
    Panic(Vec<u8>),
    Timeout,
    BurstTimeout,
    OutOfMemory,
    /// It yielded where that is not allowed.
    NotAllowed,
}

/// What a stream keeps in one state from one call to the next.
#[derive(Debug, Default)]
pub struct StreamContext {
    /// `txn:set_priv`
    private: Option<Ref>,
    /// A function of it has made a socket, which is collected with the context if the script has left it
    /// open and nothing else holds it (`gc_count`).
    sockets: bool,
    /// What only some scripts leave. Every stream has two of these contexts, which stay small for it.
    kept: Option<Box<Kept>>,
}

/// What a function leaves of a [`StreamContext`] for the next one.
#[derive(Debug, Default)]
struct Kept {
    /// What `done()` left on the coroutine C made in place of the one which called it.
    done: Option<i64>,
    /// The coroutine of a filter's callbacks in this direction, which C makes once and runs one
    /// callback after the other on.
    coroutine: Option<(ThreadRef, Ref)>,
    /// The stream's coroutine, on which C runs its actions, fetches and converters one after the other.
    /// What they return stays on its stack, where a later one which returns nothing finds it.
    own: Option<(ThreadRef, Ref)>,
}

impl StreamContext {
    /// Whether dropping it would keep a value alive in the state.
    pub fn holds_value(&self) -> bool {
        self.private.is_some()
            || self.sockets
            || self
                .kept
                .as_ref()
                .is_some_and(|kept| kept.coroutine.is_some() || kept.own.is_some())
    }
}

/// A call of a function which has not ended.
#[derive(Debug)]
pub struct Coroutine {
    thread: ThreadRef,
    anchor: Ref,
    /// The arguments of the rule, until the first resume.
    pending: Option<Call>,
    /// Whether it runs for the rules of the response.
    response: bool,
    /// CPU milliseconds used by the calls that are over.
    spent: u64,
    /// Which limit they count against.
    limit: Limit,
    /// What `register_task` was given to pass to the task.
    given: Vec<Ref>,
    /// The state of a task (`core.thread`).
    state: u32,
    /// What ends with it.
    calls: Vec<Cancel>,
    /// A command of the command line, whose stream has no context of this state: `set_priv` keeps nothing.
    command: bool,
    /// It is the stream's: the context holds it, not this call.
    own: bool,
}

/// The `tune.lua.*-timeout` which holds for a coroutine.
#[derive(Clone, Copy, Debug)]
enum Limit {
    Session,
    Service,
    Task,
}

impl Coroutine {
    pub(crate) fn task(state: u32, thread: ThreadRef, anchor: Ref, given: Vec<Ref>) -> Coroutine {
        Coroutine {
            thread,
            anchor,
            pending: None,
            response: false,
            spent: 0,
            limit: Limit::Task,
            given,
            state,
            calls: Vec::new(),
            command: false,
            own: false,
        }
    }

    /// The `core.thread` of the state it belongs to: 0 for the shared one.
    pub fn state(&self) -> u32 {
        self.state
    }
}

/// What the first resume passes to the function: the TXN object and the words of the rule.
#[derive(Debug)]
pub struct Call {
    pub args: Vec<Vec<u8>>,
    /// Whether the stream speaks HTTP.
    pub http: bool,
    /// What a service gets in place of a txn object.
    pub service: Option<Box<ServiceCall>>,
}

/// The callbacks a filter may have.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Callback {
    StartAnalyze,
    EndAnalyze,
    HttpHeaders,
    HttpPayload,
    HttpEnd,
    TcpPayload,
}

impl Callback {
    pub const ALL: [Callback; 6] = [
        Callback::StartAnalyze,
        Callback::EndAnalyze,
        Callback::HttpHeaders,
        Callback::HttpPayload,
        Callback::HttpEnd,
        Callback::TcpPayload,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Callback::StartAnalyze => "start_analyze",
            Callback::EndAnalyze => "end_analyze",
            Callback::HttpHeaders => "http_headers",
            Callback::HttpPayload => "http_payload",
            Callback::HttpEnd => "http_end",
            Callback::TcpPayload => "tcp_payload",
        }
    }

    /// Given the channel rather than the HTTPMessage.
    pub(super) fn takes_channel(self) -> bool {
        matches!(
            self,
            Callback::StartAnalyze | Callback::EndAnalyze | Callback::TcpPayload
        )
    }
}

/// What a callback of a filter left behind.
pub(super) struct Ran {
    pub value: Option<Value>,
    pub wake: Option<u64>,
    pub data: [Option<bool>; 2],
}

/// The two kinds of keywords scripts register.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeywordKind {
    /// Gets a txn and the words of the line.
    Fetch,
    /// Gets the value, which it takes as a parameter, and the words.
    Converter,
}

/// How a coroutine stopped.
pub(super) enum End {
    /// With the last value it returned.
    Returned(Option<Value>),
    /// `done()`, with what it left with.
    Exit(Value),
    Again(Wake),
    Failed(Outcome),
}

/// The state of the function that is running.
#[derive(Default)]
pub(crate) struct Running {
    pub private: Option<Ref>,
    /// [`Coroutine::command`]
    pub command: bool,
    /// `done()` was called: the error that follows is the way out.
    pub exit: bool,
    /// Whether the rules let the function wait.
    pub may_yield: bool,
    /// It waits for bytes to be written, not only for what its side of the stream sends.
    pub on_write: bool,
    /// `core.yield()`
    pub immediate: bool,
    /// The milliseconds `core.sleep`, `core.wait` and `act.wake_time` asked for.
    pub wake: Option<u64>,
    /// What a filter's callback has registered, for requests and responses.
    pub data: [Option<bool>; 2],
    /// Its host's.
    pub signal: Option<Arc<dyn Signal>>,
    /// `core.tcp()` was called.
    pub sockets: bool,
    /// The requests of `core.httpclient` made in this turn.
    pub calls: Vec<Cancel>,
}

/// The timers of one call of [`State::resume`].
#[derive(Clone, Copy)]
struct Timers {
    started: u64,
    spent: u64,
    burst_ms: u64,
    session_ms: u64,
}

impl Timers {
    /// `hlua_timer_check`
    fn expired(&self, now: u64) -> Option<Outcome> {
        let burst = now.saturating_sub(self.started);
        if self.burst_ms != 0 && burst > self.burst_ms {
            Some(Outcome::BurstTimeout)
        } else if self.session_ms != 0 && self.spent + burst > self.session_ms {
            Some(Outcome::Timeout)
        } else {
            None
        }
    }
}

fn hook(platform: Arc<dyn Platform>, timers: Timers) -> impl FnMut(bool) -> Hook + Send {
    move |yieldable| {
        if platform.traceback_wanted() {
            let platform = platform.clone();
            return Hook::Inspect(Box::new(move |lua, thread| {
                platform.traceback(crate::api::trace::lines(lua, thread));
            }));
        }
        if yieldable {
            return Hook::Yield;
        }
        match timers.expired(platform.cpu_ms()) {
            Some(Outcome::BurstTimeout) => Hook::Abort(b"burst timeout".to_vec()),
            Some(_) => Hook::Abort(b"execution timeout".to_vec()),
            None => Hook::Trap,
        }
    }
}

/// `lua_tointeger`
fn integer(state: &State, value: Value) -> i64 {
    match state.lua.to_number(value) {
        Some(Value::Int(i)) => i,
        Some(Value::Float(f)) => crate::number::float_to_int(f).unwrap_or(0),
        _ => 0,
    }
}

impl State {
    /// The call of the action `name` of `kind` on the coroutine of the stream; `None` if this state has no
    /// such action.
    pub fn start(
        &mut self,
        kind: RuleKind,
        name: &[u8],
        call: Call,
        context: &mut StreamContext,
    ) -> Option<Result<Coroutine, Outcome>> {
        let function = {
            let data = lock(&self.data);
            let action = data
                .actions
                .iter()
                .find(|a| a.kind == kind && a.name == name)?;
            self.lua.deref_ref(&action.function)
        };
        let response = matches!(
            kind,
            RuleKind::TcpResponse | RuleKind::HttpResponse | RuleKind::HttpAfterResponse
        );
        Some(self.with_memory(|state| {
            let (thread, anchor, waits) = state.own_thread(function, context)?;
            Ok(Coroutine {
                thread,
                anchor,
                pending: (!waits).then_some(call),
                response,
                spent: 0,
                limit: Limit::Session,
                given: Vec::new(),
                state: state.id,
                calls: Vec::new(),
                command: false,
                own: true,
            })
        }))
    }

    /// The stream's coroutine, about to run `function`; true if a function
    /// still waits on it, which C then resumes in the new one's place
    /// (`HLUA_IS_RUNNING`).
    fn own_thread(
        &mut self,
        function: Value,
        context: &mut StreamContext,
    ) -> Result<(ThreadRef, Ref, bool), Outcome> {
        let kept = context.kept.get_or_insert_default();
        let own = match kept.own.take() {
            Some((thread, anchor)) if self.lua.thread_waits(thread) => (thread, anchor, true),
            own => {
                let done = kept.done.take();
                let (thread, anchor) = self.thread_for(function, own, true)?;
                if let Some(done) = done {
                    self.lua.leave_below(thread, Value::Int(done));
                }
                (thread, anchor, false)
            }
        };
        kept.own = Some((own.0, Ref::copy(&own.1)));
        Ok(own)
    }

    /// A coroutine which will run the service `name`; `None` if this state has no such service.
    pub fn start_service(&mut self, name: &[u8], call: Call) -> Option<Result<Coroutine, Outcome>> {
        let function = {
            let data = lock(&self.data);
            let service = data.services.iter().find(|s| s.name == name)?;
            self.lua.deref_ref(&service.function)
        };
        Some(self.coroutine(function, call, false, Limit::Service))
    }

    /// The words and the `help` line of each command of the command line, in the order of registration.
    pub fn commands(&self) -> Vec<(Vec<Vec<u8>>, Vec<u8>)> {
        let data = lock(&self.data);
        let commands = data.commands.iter();
        commands
            .map(|c| (c.words.clone(), c.usage.clone()))
            .collect()
    }

    /// The call of the function of the command named `words`, whose argument `call` has as an `AppletTCP`
    /// followed by every word of the line.
    pub fn start_command(
        &mut self,
        words: &[Vec<u8>],
        call: Call,
    ) -> Option<Result<Coroutine, Outcome>> {
        let function = {
            let data = lock(&self.data);
            let command = data.commands.iter().find(|c| c.words == words)?;
            self.lua.deref_ref(&command.function)
        };
        let started = self.coroutine(function, call, false, Limit::Session);
        Some(started.map(|coroutine| Coroutine {
            command: true,
            ..coroutine
        }))
    }

    fn coroutine(
        &mut self,
        function: Value,
        call: Call,
        response: bool,
        limit: Limit,
    ) -> Result<Coroutine, Outcome> {
        self.with_memory(|state| {
            let thread = state
                .lua
                .create_thread(function)
                .map_err(|_| Outcome::OutOfMemory)?;
            let anchor = state
                .lua
                .create_ref(Value::Thread(thread))
                .map_err(|_| Outcome::OutOfMemory)?;
            Ok(Coroutine {
                thread,
                anchor,
                pending: Some(call),
                response,
                spent: 0,
                limit,
                given: Vec::new(),
                state: state.id,
                calls: Vec::new(),
                command: false,
                own: false,
            })
        })
    }

    /// The tasks registered while the scripts were loaded, to be started once the proxy runs.
    pub fn take_tasks(&mut self) -> Vec<Coroutine> {
        std::mem::take(&mut lock(&self.data).tasks)
    }

    /// The events subscribed to while the scripts were loaded.
    pub fn take_subscriptions(&mut self) -> Vec<Subscribed> {
        std::mem::take(&mut lock(&self.data).subscriptions)
    }

    /// Lets the scripts ask about proxies and servers from now on.
    pub fn set_world(&mut self, world: Arc<dyn World>) {
        let told = world.clone();
        self.lua.on_long_work(move || told.working());
        lock(&self.data).world = Some(world);
    }

    /// The call of a subscribed function for one event.
    pub fn start_event(
        &mut self,
        subscribed: &Subscribed,
        event: &ServerEvent,
    ) -> Result<Coroutine, Outcome> {
        self.start_handler(subscribed, |lua, data| {
            events::arguments(lua, data, subscribed, event)
        })
    }

    /// The same for an event of the ACME client.
    pub fn start_acme_event(
        &mut self,
        subscribed: &Subscribed,
        event: &AcmeEvent,
    ) -> Result<Coroutine, Outcome> {
        self.start_handler(subscribed, |lua, _| {
            events::acme_arguments(lua, subscribed, event)
        })
    }

    /// The same for an event of a proxy.
    pub fn start_proxy_event(
        &mut self,
        subscribed: &Subscribed,
        event: &ProxyEvent,
    ) -> Result<Coroutine, Outcome> {
        self.start_handler(subscribed, |lua, data| {
            events::proxy_arguments(lua, data, subscribed, event)
        })
    }

    /// The same for an event of a pattern reference.
    pub fn start_patref_event(
        &mut self,
        subscribed: &Subscribed,
        kind: u32,
        when: i64,
    ) -> Result<Coroutine, Outcome> {
        self.start_handler(subscribed, |lua, _| {
            events::patref_arguments(lua, subscribed, kind, when)
        })
    }

    fn start_handler(
        &mut self,
        subscribed: &Subscribed,
        arguments: impl FnOnce(&mut Lua, &Shared) -> Result<Vec<Value>, LuaError>,
    ) -> Result<Coroutine, Outcome> {
        self.with_memory(|state| {
            let data = state.data.clone();
            let lua = &mut state.lua;
            let mut given = Vec::new();
            let values = arguments(lua, &data).map_err(|_| Outcome::OutOfMemory)?;
            // Each is anchored before the next allocation.
            for value in values {
                given.push(lua.create_ref(value).map_err(|_| Outcome::OutOfMemory)?);
            }
            let function = lua.deref_ref(&subscribed.function);
            let thread = lua
                .create_thread(function)
                .map_err(|_| Outcome::OutOfMemory)?;
            let anchor = lua
                .create_ref(Value::Thread(thread))
                .map_err(|_| Outcome::OutOfMemory)?;
            Ok(Coroutine::task(subscribed.state, thread, anchor, given))
        })
    }

    /// Lets go of the function of a subscription which is over.
    pub fn release_subscription(&mut self, subscribed: Subscribed) {
        self.lua.release(subscribed.function);
    }

    /// Whether a script has registered this service in this state.
    pub fn has_service(&self, name: &[u8]) -> bool {
        lock(&self.data).services.iter().any(|s| s.name == name)
    }

    /// A coroutine about to run `function`: `kept`, one which an earlier call
    /// has ended, or a new one.
    fn thread_for(
        &mut self,
        function: Value,
        kept: Option<(ThreadRef, Ref)>,
        keep_values: bool,
    ) -> Result<(ThreadRef, Ref), Outcome> {
        let out_of_memory = |_| Outcome::OutOfMemory;
        match kept {
            Some((thread, anchor)) if self.lua.rearm_thread(thread, function, keep_values) => {
                Ok((thread, anchor))
            }
            kept => {
                if let Some((_, anchor)) = kept {
                    self.lua.release(anchor);
                }
                let thread = self.lua.create_thread(function).map_err(out_of_memory)?;
                let anchor = self.lua.create_ref(Value::Thread(thread));
                Ok((thread, anchor.map_err(out_of_memory)?))
            }
        }
    }

    /// Runs `function`, a callback of a filter, which cannot wait, to its end.
    pub(super) fn run_callback(
        &mut self,
        function: Value,
        args: Vec<Value>,
        context: &mut StreamContext,
        host: &mut dyn Host,
        keep: bool,
    ) -> Result<Ran, Outcome> {
        let kept = context.kept.as_mut().and_then(|kept| kept.coroutine.take());
        let (thread, anchor) = self.thread_for(function, kept, false)?;
        let mut coroutine = Coroutine {
            thread,
            anchor,
            pending: None,
            response: false,
            spent: 0,
            limit: Limit::Session,
            given: Vec::new(),
            state: self.id,
            calls: Vec::new(),
            command: false,
            own: false,
        };
        self.registered = [None; 2];
        let (end, wake) = self.drive(&mut coroutine, args, context, host, false);
        let data = std::mem::take(&mut self.registered);
        let result = match end {
            End::Returned(value) => Ok(Ran { value, wake, data }),
            End::Exit(value) => Ok(Ran {
                value: Some(value),
                wake,
                data,
            }),
            End::Again(_) => Err(Outcome::NotAllowed),
            End::Failed(outcome) => Err(outcome),
        };
        // One which has not ended stays unfit to run another callback and goes at the next.
        if keep {
            context.kept.get_or_insert_default().coroutine =
                Some((coroutine.thread, coroutine.anchor));
        } else {
            self.lua.release(coroutine.anchor);
        }
        result
    }

    pub(super) fn to_integer(&self, value: Value) -> i64 {
        integer(self, value)
    }

    pub(super) fn class_values(&self) -> Option<txn::Values> {
        lock(&self.data)
            .classes
            .as_ref()
            .map(|c| c.values(&self.lua))
    }

    /// The values the first resume takes.
    fn arguments(&mut self, call: &Call, response: bool) -> Result<Vec<Value>, LuaError> {
        let Some(classes) = self.class_values() else {
            return Ok(Vec::new());
        };
        if let Some(service) = &call.service {
            let applets = lock(&self.data)
                .classes
                .as_ref()
                .map(|c| c.applets(&self.lua));
            let Some(applets) = applets else {
                return Ok(Vec::new());
            };
            let mut values = vec![applet::new(&mut self.lua, &applets, &classes, service)?];
            for word in &call.args {
                values.push(self.lua.new_string(super::c_bytes(word))?);
            }
            return Ok(values);
        }
        let stream = txn::Stream {
            http: call.http,
            response,
            noterm: false,
            filter: false,
            own: false,
        };
        let mut args = vec![txn::new(&mut self.lua, &classes, stream)?];
        for word in &call.args {
            args.push(self.lua.new_string(super::c_bytes(word))?);
        }
        Ok(args)
    }

    /// Runs the coroutine until it ends, suspends itself or has had its turn. `may_yield` is false where the
    /// rules cannot wait.
    pub fn resume(
        &mut self,
        coroutine: &mut Coroutine,
        context: &mut StreamContext,
        host: &mut dyn Host,
        may_yield: bool,
    ) -> Outcome {
        self.with_memory(|state| state.resume_limited(coroutine, context, host, may_yield))
    }

    fn resume_limited(
        &mut self,
        coroutine: &mut Coroutine,
        context: &mut StreamContext,
        host: &mut dyn Host,
        may_yield: bool,
    ) -> Outcome {
        let args = match coroutine.pending.take() {
            Some(call) => match self.arguments(&call, coroutine.response) {
                Ok(args) => args,
                Err(_) => return Outcome::OutOfMemory,
            },
            None => {
                let given = std::mem::take(&mut coroutine.given);
                let values = given.iter().map(|r| self.lua.deref_ref(r)).collect();
                for value in given {
                    self.lua.release(value);
                }
                values
            }
        };
        let (end, wake) = self.drive(coroutine, args, context, host, may_yield);
        match end {
            End::Returned(value) => {
                // What an action returns is looked at and left on the stack.
                let value = match coroutine.own {
                    true => self.lua.top_value(coroutine.thread),
                    false => value,
                };
                let action = value.map_or(act::CONTINUE, |value| integer(self, value));
                Outcome::Done { action, wake }
            }
            End::Exit(value) => {
                let action = integer(self, value);
                if coroutine.own {
                    context.kept.get_or_insert_default().done = Some(action);
                }
                Outcome::Done { action, wake }
            }
            End::Again(wake) => Outcome::Again(wake),
            End::Failed(outcome) => {
                if coroutine.own {
                    self.forget_own(context);
                }
                outcome
            }
        }
    }

    /// C makes a new coroutine for a stream whose function has failed (`hlua_ctx_renew`).
    fn forget_own(&mut self, context: &mut StreamContext) {
        if let Some((_, anchor)) = context.kept.as_mut().and_then(|kept| kept.own.take()) {
            self.lua.release(anchor);
        }
    }

    /// Resumes the coroutine until it stops; also gives what `act.wake_time` and its like asked for.
    fn drive(
        &mut self,
        coroutine: &mut Coroutine,
        mut args: Vec<Value>,
        context: &mut StreamContext,
        host: &mut dyn Host,
        may_yield: bool,
    ) -> (End, Option<u64>) {
        let count = match self.settings.forced_yield {
            0 if self.id == 0 => (10_000 / u64::from(self.threads.max(1))).max(500),
            0 => 10_000,
            count => u64::from(count),
        };
        let timers = Timers {
            started: self.platform.cpu_ms(),
            spent: coroutine.spent,
            burst_ms: self.settings.burst_ms.into(),
            session_ms: match coroutine.limit {
                Limit::Session => self.settings.session_ms.into(),
                Limit::Service => self.settings.service_ms.into(),
                Limit::Task => self.settings.task_ms.into(),
            },
        };
        lock(&self.data).running = Some(Running {
            may_yield,
            command: coroutine.command,
            private: context.private.take(),
            signal: host.signal(),
            ..Running::default()
        });
        let end = loop {
            self.lua
                .set_hook(count, hook(self.platform.clone(), timers));
            self.lua.mark_hooked(coroutine.thread, count);
            if let Some(running) = &mut lock(&self.data).running {
                running.immediate = false;
                running.on_write = false;
                running.wake = None;
            }
            let resumed = self.lua.resume_hosted(coroutine.thread, &args, host);
            args.clear();
            let (exit, immediate, on_write, wake) = match &lock(&self.data).running {
                Some(r) => (r.exit, r.immediate, r.on_write, r.wake),
                None => (false, false, false, None),
            };
            match resumed {
                Resume::Done(values) => break (End::Returned(values.last().copied()), wake),
                Resume::Preempted | Resume::Yielded(_) => {
                    let forced = matches!(resumed, Resume::Preempted);
                    if let Some(expired) = timers.expired(self.platform.cpu_ms()) {
                        break (End::Failed(expired), wake);
                    }
                    if !may_yield {
                        if forced || immediate {
                            continue;
                        }
                        break (End::Failed(Outcome::NotAllowed), wake);
                    }
                    let again = match wake {
                        _ if forced || immediate => Wake::Now,
                        Some(ms) => Wake::After(ms),
                        None if on_write => Wake::Sent,
                        None => Wake::Event,
                    };
                    break (End::Again(again), wake);
                }
                Resume::Error(error) => {
                    if exit && error.kind != ErrorKind::Panic {
                        break (End::Exit(error.value), wake);
                    }
                    break (
                        End::Failed(self.failure(coroutine.thread, error, host)),
                        wake,
                    );
                }
            }
        };
        self.lua.clear_hook();
        coroutine.spent += self.platform.cpu_ms().saturating_sub(timers.started);
        if let Some(running) = lock(&self.data).running.take() {
            context.private = running.private;
            context.sockets |= running.sockets;
            self.registered = running.data;
            coroutine.calls.extend(running.calls);
            // A task may make requests without end.
            coroutine.calls.retain(|call| !call.done());
        }
        end
    }

    fn keyword(&self, kind: KeywordKind, name: &[u8]) -> Option<Value> {
        let data = lock(&self.data);
        let list = match kind {
            KeywordKind::Fetch => &data.fetches,
            KeywordKind::Converter => &data.converters,
        };
        let found = list.iter().find(|k| k.name == name)?;
        Some(self.lua.deref_ref(&found.function))
    }

    /// The fetches and converters scripts have registered in this state, which do not change once the
    /// threads run.
    pub fn keywords(&self) -> Vec<(KeywordKind, Vec<u8>)> {
        let data = lock(&self.data);
        let fetches = data.fetches.iter().map(|k| (KeywordKind::Fetch, &k.name));
        let converters = data.converters.iter();
        let converters = converters.map(|k| (KeywordKind::Converter, &k.name));
        fetches
            .chain(converters)
            .map(|(kind, name)| (kind, name.clone()))
            .collect()
    }

    /// Runs a registered fetch or converter, which cannot wait. `input` is what a converter gets. `None` if this
    /// state has none of that name; `Ok(None)` if there is no result.
    pub fn call_keyword(
        &mut self,
        (kind, name): (KeywordKind, &[u8]),
        input: Option<Data>,
        args: &[Arg],
        (http, response): (bool, bool),
        context: &mut StreamContext,
        host: &mut dyn Host,
    ) -> Option<Result<Option<Data>, Outcome>> {
        let function = self.keyword(kind, name)?;
        Some(self.with_memory(|state| {
            let (thread, anchor, waits) = state.own_thread(function, context)?;
            let mut coroutine = Coroutine {
                thread,
                anchor,
                pending: None,
                response,
                spent: 0,
                limit: Limit::Session,
                given: Vec::new(),
                state: state.id,
                calls: Vec::new(),
                command: false,
                own: true,
            };
            let values = match (kind, input, state.class_values()) {
                _ if waits => Ok(Vec::new()),
                (KeywordKind::Fetch, _, Some(classes)) => {
                    let stream = txn::Stream {
                        http,
                        response,
                        noterm: true,
                        filter: false,
                        own: false,
                    };
                    samples::fetch_arguments(&mut state.lua, &classes, stream, args)
                }
                (KeywordKind::Converter, Some(input), _) => {
                    let boolean = state.settings.bool_as_integer;
                    samples::conv_arguments(&mut state.lua, boolean, input, args)
                }
                _ => Ok(Vec::new()),
            };
            match values {
                Ok(values) => match state.drive(&mut coroutine, values, context, host, false).0 {
                    // C takes the top of the stack off and makes the sample of it.
                    End::Returned(_) => {
                        let value = state.lua.pop_value(coroutine.thread);
                        Ok(value.map(|value| samples::data_of(&state.lua, value)))
                    }
                    End::Exit(value) => Ok(Some(samples::data_of(&state.lua, value))),
                    End::Again(_) => Err(Outcome::NotAllowed),
                    End::Failed(outcome) => {
                        state.forget_own(context);
                        Err(outcome)
                    }
                },
                Err(_) => Err(Outcome::OutOfMemory),
            }
        }))
    }

    fn failure(&mut self, thread: ThreadRef, error: LuaError, host: &mut dyn Host) -> Outcome {
        if error.kind == ErrorKind::Memory {
            return Outcome::OutOfMemory;
        }
        let text = self.text_of(error.value);
        let mut message = format!("[state-id {}] ", self.id).into_bytes();
        if error.kind == ErrorKind::Panic {
            // The frames are gone with the call.
            message.extend_from_slice(b"runtime error: ");
            message.extend(text.unwrap_or_default());
            return Outcome::Panic(message);
        }
        if error.kind == ErrorKind::Handler {
            // Only the value and the line made of it are read.
            self.lua.report_calls(thread, 2, host);
            message.extend_from_slice(b"message handler error");
            if let Some(text) = text {
                message.extend_from_slice(b": ");
                message.extend(text);
            }
            return Outcome::Error(message);
        }
        // The message, each level of the trace and the line made of them are read so; the hook sees that
        // many calls before the message is logged.
        let levels = self.lua.traceback(thread).len();
        let trace = traceback(&self.lua, thread);
        self.lua.report_calls(thread, levels + 2, host);
        match text {
            Some(text) => {
                message.extend_from_slice(b"runtime error: ");
                message.extend(text);
                message.extend_from_slice(b" from ");
            }
            None => message.extend_from_slice(b"unknown runtime error from "),
        }
        message.extend(trace);
        Outcome::Error(message)
    }

    /// The stack of a call which waits, on one line (`hlua_traceback`).
    pub fn trace_of(&self, coroutine: &Coroutine) -> Vec<u8> {
        traceback(&self.lua, coroutine.thread)
    }

    /// Forgets a call, ended or not.
    pub fn finish(&mut self, coroutine: Coroutine) {
        if !coroutine.own {
            self.with_memory(|state| state.lua.release(coroutine.anchor));
        }
    }

    /// Forgets what a stream kept.
    pub fn release(&mut self, context: StreamContext) {
        if !context.holds_value() {
            return;
        }
        self.with_memory(|state| {
            if let Some(kept) = context.kept {
                for (_, anchor) in [kept.coroutine, kept.own].into_iter().flatten() {
                    state.lua.release(anchor);
                }
            }
            if let Some(private) = context.private {
                state.lua.release(private);
            }
            // `hlua_ctx_destroy`: what nothing holds any more is closed now, not at some later collection.
            let open = lock(&state.data).sockets.load(Ordering::Relaxed);
            if context.sockets && open != 0 {
                state.lua.collect_garbage();
                state.lua.finalize_host_objects();
            }
        });
    }
}
