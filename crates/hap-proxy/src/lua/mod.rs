//! Lua functions at run time: the states, the actions of the rules, and what scripts ask of the proxy.
//! C: hlua.c: hlua_action, hlua_sendlog
//!
//! The state of `lua-load` is one for all threads and locked for each slice a function runs; each thread has its
//! own for `lua-load-per-thread`. No lock is held while a function waits.

mod action;
pub(crate) mod boot;
pub(crate) mod cli_stream;
pub(crate) mod command;
pub(crate) mod events;
mod filter;
mod host;
mod httpclient;
mod service;
mod socket;
mod task;
mod turn;
mod world;

use std::collections::HashMap;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hap_lua::api::CertificateUpdate;
use hap_lua::api::{FilterConf, KeywordKind, Outcome, RuleKind, State, StreamContext, Subscribed};
use hap_sample::args::Arg;
use hap_sample::{Data, Sample, flag, opt};
use parking_lot::{Mutex, MutexGuard};

pub(crate) use action::{Pending, Step, run_action, running_action};
pub(crate) use events::Waker;
pub use hap_lua::api::Wake;
use host::StreamHost;
pub(crate) use host::{FilterView, pipe_side};
pub(crate) use service::service;
pub(crate) use socket::STREAM_FRONTEND;
pub(crate) use turn::turn;
pub use world::{Mailers, mailers};

use crate::http_rules::Target;
use crate::log::{ERR, WARNING};
use crate::runtime::Shared;

/// One of the `jobs` a soft stop waits for.
struct Job(Arc<Shared>);

impl Job {
    fn new(shared: &Arc<Shared>) -> Job {
        shared.jobs.fetch_add(1, Ordering::AcqRel);
        Job(shared.clone())
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        self.0.jobs.fetch_sub(1, Ordering::AcqRel);
        self.0.released.notify_waiters();
    }
}

/// Sleeps until something a function of a stream waits for has happened; for ever while it has nothing to
/// wait for.
pub(crate) async fn signalled(signal: Option<Arc<Waker>>) {
    match signal {
        Some(signal) => signal.raised().await,
        None => std::future::pending().await,
    }
}

/// Why a function may not wait any more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The stream is ending or its delay is over (`ACT_OPT_FINAL_EARLY`): a warning.
    Unable,
    /// The rules never wait (`http-after-response`): an error.
    NotAllowed,
}

/// One state and who has it.
struct Slot {
    state: Mutex<State>,
    /// [`this_thread`] of the thread which has locked it, or 0.
    owner: AtomicUsize,
    /// The fetches and converters of the state, known without locking it.
    keywords: Vec<(KeywordKind, Vec<u8>)>,
    /// The filters registered in it, without `lua.`.
    filters: Vec<Vec<u8>>,
    /// The words and `help` lines of its commands of the command line.
    commands: Vec<(Vec<Vec<u8>>, Vec<u8>)>,
}

/// A number no other running thread has, which is not 0.
fn this_thread() -> usize {
    thread_local!(static HERE: u8 = const { 0 });
    HERE.with(|here| std::ptr::from_ref(here).addr())
}

/// A state while a function of it runs.
struct Held<'a> {
    state: MutexGuard<'a, State>,
    owner: &'a AtomicUsize,
    /// For the warnings about a blocked thread.
    running: crate::watchdog::Script,
}

impl Held<'_> {
    /// Says who runs the script.
    fn run_by(&self, who: crate::watchdog::Lua) {
        self.running.run_by(who);
    }
}

impl Deref for Held<'_> {
    type Target = State;

    fn deref(&self) -> &State {
        &self.state
    }
}

impl DerefMut for Held<'_> {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.state
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.owner.store(0, Ordering::Relaxed);
    }
}

/// The states: the shared one first, then one per thread. Empty without Lua.
#[derive(Default)]
pub(crate) struct Engine {
    states: Vec<Slot>,
    /// The copy of its class each `filter` line has, by state, proxy and the line's place among the proxy's
    /// filters.
    confs: parking_lot::RwLock<HashMap<(usize, usize, usize), Arc<FilterConf>>>,
    pub(crate) events: Arc<events::Events>,
    /// What the sockets of the scripts share.
    pub(crate) sockets: socket::Sockets,
    /// Subscriptions made before the threads ran, whose tasks they start.
    pending: Mutex<Vec<Subscribed>>,
    /// The process is starting (`MODE_STARTING`): no task runs yet, and C leaves some messages unsaid.
    booting: AtomicBool,
    /// No task runs yet and no listener takes connections: C ignores `pause` and `resume`, and a change of
    /// address waits for the threads.
    idle: AtomicBool,
    /// The configuration is still being checked, before C has given its proxies their limits.
    checking: AtomicBool,
    /// The addresses a `register_init` function has given to servers, which the first thread applies.
    addresses: Mutex<Vec<((usize, usize), crate::resolvers::Target)>>,
    /// The functions of `core.register_task` which have not ended.
    pub(crate) tasks: AtomicU32,
}

/// The `new` of a filter line which has run at start: the proxy, the line's place among the proxy's
/// filters, and what it gave.
pub type StartedFilter = ((usize, usize), FilterConf);

impl Engine {
    /// How many functions of `core.register_task` have not ended.
    pub(crate) fn running_tasks(&self) -> u32 {
        self.tasks.load(Ordering::Relaxed)
    }

    pub fn new(states: Vec<State>) -> Engine {
        let mut engine = Engine::default();
        engine.adopt(states, Vec::new());
        engine
    }

    /// Whatever happens from now on is queued for these, until their tasks start.
    pub fn queue_for(&self, subscriptions: Vec<Subscribed>) {
        for subscribed in subscriptions {
            self.events.add(&subscribed);
            self.pending.lock().push(subscribed);
        }
    }

    /// Keeps a change of address for the first thread to make.
    pub fn defer_address(&self, server: (usize, usize), target: crate::resolvers::Target) {
        self.addresses.lock().push((server, target));
    }

    pub fn booting(&self) -> bool {
        self.booting.load(Ordering::Relaxed)
    }

    pub fn checking(&self) -> bool {
        self.checking.load(Ordering::Relaxed)
    }

    pub fn set_checking(&self, checking: bool) {
        self.checking.store(checking, Ordering::Relaxed);
    }

    pub fn idle(&self) -> bool {
        self.idle.load(Ordering::Relaxed)
    }

    pub fn set_idle(&self, idle: bool) {
        self.idle.store(idle, Ordering::Relaxed);
    }

    pub fn set_booting(&self, booting: bool) {
        self.booting.store(booting, Ordering::Relaxed);
    }

    /// Takes the states there are once `register_init` has run.
    pub fn adopt(&mut self, mut states: Vec<State>, filters: Vec<StartedFilter>) {
        for state in &mut states {
            self.queue_for(state.take_subscriptions());
        }
        let slot = |state: State| Slot {
            keywords: state.keywords(),
            filters: state.filter_names(),
            commands: state.commands(),
            state: Mutex::new(state),
            owner: AtomicUsize::new(0),
        };
        self.states = states.into_iter().map(slot).collect();
        let mut confs = self.confs.write();
        for ((proxy, number), conf) in filters {
            confs.insert((0, proxy, number), Arc::new(conf));
        }
    }

    /// Lets the scripts ask about what the threads share.
    pub fn attach(&self, shared: &Arc<Shared>, mailers: Mailers) {
        let world = Arc::new(world::Running {
            shared: Arc::downgrade(shared),
            mailers,
        });
        for at in 0..self.states.len() {
            if let Some(mut state) = self.lock(at) {
                state.set_world(world.clone());
            }
        }
    }

    /// Locks the state `at`. A thread must not ask for the one it has ([`Engine::is_mine`]).
    fn lock(&self, at: usize) -> Option<Held<'_>> {
        let slot = self.states.get(at)?;
        let state = slot.state.lock();
        slot.owner.store(this_thread(), Ordering::Relaxed);
        Some(Held {
            state,
            owner: &slot.owner,
            running: crate::watchdog::Script::new(at == 0),
        })
    }

    /// Whether the calling thread has the state `at` locked.
    fn is_mine(&self, at: usize) -> bool {
        let slot = self.states.get(at);
        // Only this thread can have written its own number.
        slot.is_some_and(|s| s.owner.load(Ordering::Relaxed) == this_thread())
    }

    /// Which state has the action for a stream of `thread`.
    fn state_of(&self, kind: RuleKind, name: &[u8], thread: usize) -> Option<usize> {
        [0, thread + 1].into_iter().find(|&at| {
            self.states
                .get(at)
                .is_some_and(|slot| slot.state.lock().has_action(kind, name))
        })
    }

    /// Starts the tasks registered while the configuration was read, on the thread `thread`: those of its state
    /// and, on the first, those of the shared one.
    pub fn start_tasks(&self, shared: &Arc<Shared>, thread: usize) {
        hap_lua::api::cut_time_with(crate::runtime::timer::on_grid);
        if thread == 0 {
            for (server, target) in std::mem::take(&mut *self.addresses.lock()) {
                let shared = shared.clone();
                tokio::task::spawn_local(async move {
                    crate::cli::servers::change_address(&shared, server, target);
                });
            }
        }
        for at in [(thread == 0).then_some(0), Some(thread + 1)]
            .into_iter()
            .flatten()
        {
            let tasks = self.lock(at).map(|mut state| state.take_tasks());
            for one in tasks.into_iter().flatten() {
                task::spawn(shared.clone(), one);
            }
            let mine = |s: &mut Subscribed| s.state() as usize == at;
            let subscriptions: Vec<Subscribed> = self.pending.lock().extract_if(.., mine).collect();
            for one in subscriptions {
                tokio::task::spawn_local(events::run(shared.clone(), one));
            }
        }
    }

    /// Which state has the service for a stream of `thread`.
    fn state_of_service(&self, name: &[u8], thread: usize) -> Option<usize> {
        [0, thread + 1].into_iter().find(|&at| {
            self.states
                .get(at)
                .is_some_and(|slot| slot.state.lock().has_service(name))
        })
    }

    /// Which of the two states has the fetch or converter. This takes no lock: the caller may hold one of
    /// them.
    fn state_with(&self, kind: KeywordKind, name: &[u8], thread: usize) -> Option<usize> {
        [0, thread + 1].into_iter().find(|&at| {
            self.states
                .get(at)
                .is_some_and(|slot| slot.keywords.iter().any(|(k, n)| *k == kind && n == name))
        })
    }

    /// Lets the state forget what a stream kept.
    pub fn release(&self, thread: usize, contexts: &mut [StreamContext; 2]) {
        for (at, context) in [0, thread + 1].into_iter().zip(contexts) {
            if context.holds_value()
                && let Some(mut state) = self.lock(at)
            {
                state.release(std::mem::take(context));
            }
        }
    }
}

/// `hlua_sample_fetch_wrapper`: runs the fetch `lua.<name>` for the stream.
pub(crate) fn run_fetch(
    target: &mut dyn Target,
    name: &[u8],
    args: &[Arg],
    sample: &mut Sample,
) -> bool {
    let response = sample.opt & opt::DIR == opt::DIR_RES;
    let kind = (KeywordKind::Fetch, name);
    match run_keyword(target, kind, None, args, response) {
        Some(data) => {
            sample.data = data;
            // Whatever the function saw, it will not be asked again.
            sample.flags &= !flag::MAY_CHANGE;
            true
        }
        None => false,
    }
}

/// `hlua_sample_conv_wrapper`
pub(crate) fn run_conv(
    target: &mut dyn Target,
    name: &[u8],
    args: &[Arg],
    sample: &mut Sample,
) -> bool {
    let response = sample.opt & opt::DIR == opt::DIR_RES;
    let input = std::mem::take(&mut sample.data);
    let kind = (KeywordKind::Converter, name);
    match run_keyword(target, kind, Some(input), args, response) {
        Some(data) => {
            sample.data = data;
            sample.flags = 0;
            true
        }
        None => false,
    }
}

fn run_keyword(
    target: &mut dyn Target,
    (kind, name): (KeywordKind, &[u8]),
    input: Option<Data>,
    args: &[Arg],
    response: bool,
) -> Option<Data> {
    let shared = target.shared().clone();
    let thread = target.thread_index();
    let proxy = target.backend_index();
    let (what, waited): (&[u8], &[u8]) = match kind {
        KeywordKind::Fetch => (b"Lua sample-fetch '", b"yield not allowed."),
        KeywordKind::Converter => (
            b"Lua converter '",
            b"yield functions like core.tcp() or core.sleep() are not allowed.",
        ),
    };
    let fail = |text: &[u8]| {
        send_error(&shared, Some(proxy), &[what, name, b"': ", text]);
    };
    let engine = &shared.lua;
    let Some(at) = engine.state_with(kind, name, thread) else {
        fail(b"can't initialize Lua context.");
        return None;
    };
    if engine.is_mine(at) {
        // C: the coroutine of the stream is running and cannot be resumed again.
        let message =
            format!("[state-id {at}] runtime error: cannot resume non-suspended coroutine.");
        fail(message.as_bytes());
        return None;
    }
    let slot = usize::from(at != 0);
    let mut context = std::mem::take(&mut target.lua_contexts()[slot]);
    let http = target.is_http();
    let mut host = StreamHost {
        target,
        rules: proxy,
        done: None,
        applet: None,
        filter: None,
    };
    let result = engine.lock(at).and_then(|mut state| {
        state.run_by(crate::watchdog::Lua::Stream);
        state.call_keyword(
            (kind, name),
            input,
            args,
            (http, response),
            &mut context,
            &mut host,
        )
    });
    host.target.lua_contexts()[slot] = context;
    match result? {
        Ok(data) => data,
        Err(outcome) => {
            match outcome {
                Outcome::Error(text) | Outcome::Panic(text) => fail(&[&text[..], b"."].concat()),
                Outcome::Timeout => fail(b"execution timeout."),
                Outcome::BurstTimeout => fail(b"burst timeout."),
                Outcome::OutOfMemory => fail(b"out of memory error."),
                _ => fail(waited),
            }
            None
        }
    }
}

/// `%03d/%02d%02d%02d (pid)`, which starts a line on standard error.
fn stamp(shared: &Shared) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let tm = (shared.local_time)(now.as_secs() as i64).tm;
    format!(
        "{:03}/{:02}{:02}{:02} ({})",
        day_of_year(&tm),
        tm.hour,
        tm.minute,
        tm.second,
        std::process::id()
    )
}

/// `tm_yday`
fn day_of_year(tm: &hap_core::time::Tm) -> i64 {
    let start = hap_core::time::Tm {
        month: 0,
        day: 1,
        ..*tm
    };
    (hap_core::time::timegm(tm) - hap_core::time::timegm(&start)) / 86_400
}

/// Whether start-up's messages still go to standard error.
fn speaks(shared: &Shared) -> bool {
    !shared.quiet
}

/// `hlua_sendlog()`: `proxy` is the one whose loggers take the line, `None` those of `global`.
fn send_line(shared: &Shared, proxy: Option<usize>, level: u8, message: &[u8]) {
    let tune = &shared.global.lua;
    let size = shared.global.tune.bufsize as usize;
    let line = hap_config::global::cut_line(message, size);
    if tune.log_to_loggers {
        send(shared, proxy, level, &line);
    }
    say_line(shared, proxy, level, message);
}

/// The part of [`send_line`] which goes to standard error.
fn say_line(shared: &Shared, proxy: Option<usize>, level: u8, message: &[u8]) {
    let tune = &shared.global.lua;
    let size = shared.global.tune.bufsize as usize;
    let has_loggers = match proxy {
        Some(at) => shared.logs.has_targets(at),
        None => !shared.global.loggers.is_empty(),
    };
    if speaks(shared)
        && let Some(line) = hap_config::global::stderr_line(
            tune,
            has_loggers,
            shared.global.startup.debug,
            level,
            message,
            size,
        )
    {
        eprint_bytes(&line.stamped(&stamp(shared)));
    }
}

/// `send_log()`
fn send(shared: &Shared, proxy: Option<usize>, level: u8, message: &[u8]) {
    // A line of a stream which is being made is written over.
    hap_sample::logformat::said(message, shared.logs.size);
    // C's format ends it with a line feed, so that an empty message is sent.
    let line = [message, b"\n"].concat();
    let cut = &line[..line.len().min(shared.logs.size.saturating_sub(1))];
    match proxy {
        Some(at) => shared.logs.send(
            at,
            level,
            shared.proxies[at].logging.tag.as_deref(),
            cut,
            b"- ",
            shared.local_time,
        ),
        None => shared.logs.send_global(level, cut, shared.local_time),
    }
}

fn eprint_bytes(bytes: &[u8]) {
    use std::io::Write as _;
    // Without a standard error there is nobody to tell.
    let _ = std::io::stderr().lock().write_all(bytes);
}

/// `SEND_ERR()`
pub(crate) fn send_error(shared: &Shared, proxy: Option<usize>, parts: &[&[u8]]) {
    let message = parts.concat();
    send(shared, proxy, ERR, &message);
    if speaks(shared) {
        crate::usermsgs::say("ALERT", b"", &message, false);
    }
}

/// Says that a function which had to end wanted to go on.
fn unable_to_yield(shared: &Shared, proxy: Option<usize>, name: &[u8]) {
    let message = [
        b"Lua function '",
        name,
        b"': unable to yield, aborted Lua execution..",
    ]
    .concat();
    send_line(shared, proxy, WARNING, &message);
}

/// `CertCache.set` of a script.
fn set_certificate(shared: &Arc<Shared>, update: &CertificateUpdate) -> Result<(), Vec<u8>> {
    crate::cli::ssl::set_from_script(shared, update.filename.as_deref(), &update.fields)
}
