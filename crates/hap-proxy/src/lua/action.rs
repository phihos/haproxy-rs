//! `lua.<name>` rules of the HTTP and TCP rule sets (`hlua_action`).

use parking_lot::Mutex;
use std::sync::Arc;

use hap_http::message::Message;
use hap_lua::api::{Call, Coroutine, Outcome, RuleKind, StreamContext, Wake, act};

use super::{Refusal, StreamHost, send_error, unable_to_yield};
use crate::http_rules::Target;
use crate::runtime::Shared;

/// A call which waits.
pub(crate) struct Pending {
    shared: Arc<Shared>,
    state: usize,
    /// `None` when the function returned `act.YIELD` and is to be called again.
    coroutine: Option<Coroutine>,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(coroutine) = self.coroutine.take()
            && let Some(mut state) = self.shared.lua.lock(self.state)
        {
            state.finish(coroutine);
        }
    }
}

/// The action a thread is in, for the dumps of the threads.
#[derive(Default)]
pub(crate) struct Running {
    thread: usize,
    /// Empty when none is.
    pub(crate) name: Vec<u8>,
    pub(crate) file: Vec<u8>,
    pub(crate) line: u32,
}

/// Threads which are a multiple of this apart share a place.
const PLACES: usize = 64;

static RUNNING: [Mutex<Running>; PLACES] = [const {
    Mutex::new(Running {
        thread: 0,
        name: Vec::new(),
        file: Vec::new(),
        line: 0,
    })
}; PLACES];

/// Notes the action `thread` is in until this is dropped.
struct Entered(usize);

impl Entered {
    fn new(thread: usize, name: &[u8], (file, line): (&[u8], u32)) -> Entered {
        let mut running = RUNNING[thread % PLACES].lock();
        running.thread = thread;
        running.line = line;
        running.name.clear();
        running.name.extend_from_slice(name);
        running.file.clear();
        running.file.extend_from_slice(file);
        Entered(thread)
    }
}

impl Drop for Entered {
    fn drop(&mut self) {
        let mut running = RUNNING[self.0 % PLACES].lock();
        if running.thread == self.0 {
            running.name.clear();
        }
    }
}

/// The name, file and line of the action `thread` is in.
pub(crate) fn running_action(thread: usize) -> Option<(String, String, u32)> {
    let running = RUNNING[thread % PLACES].lock();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    (running.thread == thread && !running.name.is_empty())
        .then(|| (text(&running.name), text(&running.file), running.line))
}

/// What an action makes the rules do, other than going on.
#[derive(Debug)]
pub(crate) enum Step {
    /// `act.STOP`
    Stop,
    /// `act.DONE`
    Done,
    /// `act.ERROR`
    Failed,
    /// `act.DENY`
    Deny,
    /// `act.INVALID`
    Invalid,
    /// `txn:done(reply)`
    Answer(Box<Message>),
    /// `txn:done()`: closed without a response.
    Quit,
    /// `act.ABORT` alone: nothing more looks at the request or the response.
    Abandon,
    /// The function waits.
    Wait(Wake),
}

/// The name of an action, its words, and the file and line of its rule.
pub(crate) type Written<'a> = (&'a [u8], &'a [Vec<u8>], (&'a [u8], u32));

/// Runs the action for one turn. `None` goes on with the next rule; `pending` is left where the function has
/// to be resumed. `proxy` is the name of the proxy of the rules.
pub(crate) fn run_action(
    kind: RuleKind,
    (name, args, place): Written<'_>,
    proxy: &[u8],
    target: &mut dyn Target,
    pending: &mut Option<Box<Pending>>,
    refusal: Option<Refusal>,
) -> Option<Step> {
    let shared = target.shared().clone();
    let thread = target.thread_index();
    let logs = shared.proxy_named(proxy);
    let fail = |text: &[u8]| {
        send_error(&shared, logs, &[b"Lua function '", name, text]);
    };
    let refused = || match refusal {
        Some(Refusal::NotAllowed) => fail(b"': yield not allowed."),
        _ => unable_to_yield(&shared, logs, name),
    };
    let mut call = match pending.take() {
        Some(call) => call,
        None => {
            let state = shared.lua.state_of(kind, name, thread);
            let Some(state) = state else {
                fail(b"': can't initialize Lua context.");
                return None;
            };
            Box::new(Pending {
                shared: shared.clone(),
                state,
                coroutine: None,
            })
        }
    };
    let at = usize::from(call.state != 0);
    let mut context = std::mem::take(&mut target.lua_contexts()[at]);
    let http = target.is_http();
    let rules = logs.unwrap_or_else(|| target.backend_index());
    let mut host = StreamHost {
        target,
        rules,
        done: None,
        applet: None,
        filter: None,
    };
    let words = Call {
        args: args.to_vec(),
        http,
        service: None,
    };
    let may_yield = refusal.is_none();
    let entered = Entered::new(thread, name, place);
    let outcome = resume(
        &shared,
        &mut call,
        (kind, name),
        words,
        &mut context,
        &mut host,
        may_yield,
    );
    drop(entered);
    let done = host.done.take();
    target.lua_contexts()[at] = context;
    let Some(outcome) = outcome else {
        fail(b"': can't initialize Lua context.");
        return None;
    };
    match outcome {
        Outcome::Done { action, wake } => {
            if let Some(coroutine) = call.coroutine.take()
                && let Some(mut state) = shared.lua.lock(call.state)
            {
                state.finish(coroutine);
            }
            match action {
                act::STOP => Some(Step::Stop),
                act::DONE => Some(Step::Done),
                act::ERROR => Some(Step::Failed),
                act::DENY => Some(Step::Deny),
                act::INVALID => Some(Step::Invalid),
                act::ABORT => Some(match done {
                    Some(Some(message)) => Step::Answer(message),
                    Some(None) => Step::Quit,
                    None => Step::Abandon,
                }),
                act::YIELD if !may_yield => {
                    refused();
                    None
                }
                act::YIELD => {
                    *pending = Some(call);
                    Some(Step::Wait(wake.map_or(Wake::Event, Wake::After)))
                }
                _ => None,
            }
        }
        Outcome::Again(wake) => {
            *pending = Some(call);
            Some(Step::Wait(wake))
        }
        Outcome::Error(text) => {
            fail(&[b"': ", &text[..], b"."].concat());
            None
        }
        Outcome::Panic(text) => {
            fail(&[b"': ", &text[..], b"."].concat());
            Some(Step::Failed)
        }
        Outcome::Timeout => {
            fail(b"': execution timeout.");
            None
        }
        Outcome::BurstTimeout => {
            fail(b"': burst timeout.");
            None
        }
        Outcome::OutOfMemory => {
            fail(b"': out of memory error.");
            None
        }
        Outcome::NotAllowed => {
            refused();
            None
        }
    }
}

/// Starts the coroutine if there is none, and resumes it with the lock of its state.
fn resume(
    shared: &Shared,
    call: &mut Pending,
    (kind, name): (RuleKind, &[u8]),
    words: Call,
    context: &mut StreamContext,
    host: &mut StreamHost<'_>,
    may_yield: bool,
) -> Option<Outcome> {
    let mut state = shared.lua.lock(call.state)?;
    state.run_by(crate::watchdog::Lua::Stream);
    if call.coroutine.is_none() {
        match state.start(kind, name, words, context)? {
            Ok(coroutine) => call.coroutine = Some(coroutine),
            Err(outcome) => return Some(outcome),
        }
    }
    let coroutine = call.coroutine.as_mut()?;
    let outcome = state.resume(coroutine, context, host, may_yield);
    // What the script has taken is not left out of what comes next.
    crate::clock::renew();
    if !matches!(outcome, Outcome::Done { .. } | Outcome::Again(_))
        && let Some(coroutine) = call.coroutine.take()
    {
        state.finish(coroutine);
    }
    Some(outcome)
}
