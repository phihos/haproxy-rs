//! `http-request lua.<name>` and `http-response lua.<name>` (`hlua_action`).

use std::sync::Arc;

use hap_lua::api::{Call, Coroutine, Outcome, RuleKind, StreamContext, Wake, act};

use super::host::StreamHost;
use super::{send_error, unable_to_yield};
use crate::http_rules::{Phase, Target, Verdict, Wait};
use crate::runtime::Shared;

/// A call which waits.
pub(crate) struct Pending {
    shared: Arc<Shared>,
    state: usize,
    /// `None` when the function returned `act.YIELD` and is to be called again.
    coroutine: Option<Coroutine>,
    /// The client has left: the function gets one more turn and may not wait.
    pub last: bool,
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
            && let Some(state) = self.shared.lua.states.get(self.state)
        {
            state.lock().finish(coroutine);
        }
    }
}

fn kind_of(phase: Phase) -> RuleKind {
    match phase {
        Phase::Request => RuleKind::HttpRequest,
        Phase::Response => RuleKind::HttpResponse,
        Phase::AfterResponse => RuleKind::HttpAfterResponse,
    }
}

/// Runs the action for one turn. `Ok(None)` goes on with the next rule; `pending` is left where the function
/// has to be resumed. `proxy` is the name of the proxy of the rules.
pub(crate) fn run_action<'a>(
    name: &[u8],
    args: &[Vec<u8>],
    proxy: &[u8],
    phase: Phase,
    target: &mut dyn Target,
    pending: &mut Option<Box<Pending>>,
) -> Option<Verdict<'a>> {
    let shared = target.shared().clone();
    let thread = target.thread_index();
    let logs = shared.proxy_named(proxy);
    let fail = |text: &[u8]| {
        send_error(&shared, logs, &[b"Lua function '", name, text]);
    };
    let mut call = match pending.take() {
        Some(call) => call,
        None => {
            let state = shared.lua.state_of(kind_of(phase), name, thread);
            let Some(state) = state else {
                fail(b"': can't initialize Lua context.");
                return None;
            };
            Box::new(Pending {
                shared: shared.clone(),
                state,
                coroutine: None,
                last: false,
            })
        }
    };
    let last = call.last;
    let at = usize::from(call.state != 0);
    let mut context = std::mem::take(&mut target.lua_contexts()[at]);
    let mut host = StreamHost { target, done: None };
    let outcome = resume(
        &shared,
        &mut call,
        kind_of(phase),
        name,
        args,
        &mut context,
        &mut host,
        !last,
    );
    let done = host.done.take();
    target.lua_contexts()[at] = context;
    let outcome = match outcome {
        Some(outcome) => outcome,
        None => {
            fail(b"': can't initialize Lua context.");
            return None;
        }
    };
    match outcome {
        Outcome::Done { action, wake } => {
            if let Some(coroutine) = call.coroutine.take() {
                shared.lua.states[call.state].lock().finish(coroutine);
            }
            match action {
                act::STOP => Some(Verdict::Stop),
                act::DONE => Some(Verdict::Done),
                act::ERROR => Some(Verdict::Failed),
                act::DENY => Some(Verdict::Forbid),
                act::INVALID => Some(Verdict::Invalid),
                act::ABORT => Some(match done {
                    Some(Some(message)) => Verdict::Answer(message),
                    _ => Verdict::Quit,
                }),
                act::YIELD if last => {
                    unable_to_yield(&shared, logs, name);
                    None
                }
                act::YIELD => {
                    *pending = Some(call);
                    let wake = wake.map_or(Wake::Event, Wake::After);
                    Some(Verdict::Wait(Wait::Lua(wake)))
                }
                _ => None,
            }
        }
        Outcome::Again(wake) => {
            *pending = Some(call);
            Some(Verdict::Wait(Wait::Lua(wake)))
        }
        Outcome::Error(text) => {
            fail(&[b"': ", &text[..], b"."].concat());
            None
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
            unable_to_yield(&shared, logs, name);
            None
        }
    }
}

/// Starts the coroutine if there is none, and resumes it with the lock of its state.
#[allow(clippy::too_many_arguments)]
fn resume(
    shared: &Shared,
    call: &mut Pending,
    kind: RuleKind,
    name: &[u8],
    args: &[Vec<u8>],
    context: &mut StreamContext,
    host: &mut StreamHost<'_>,
    may_yield: bool,
) -> Option<Outcome> {
    let mut state = shared.lua.states.get(call.state)?.lock();
    if call.coroutine.is_none() {
        let words = Call {
            args: args.to_vec(),
            http: true,
        };
        match state.start(kind, name, words)? {
            Ok(coroutine) => call.coroutine = Some(coroutine),
            Err(outcome) => return Some(outcome),
        }
    }
    let coroutine = call.coroutine.as_mut()?;
    let outcome = state.resume(coroutine, context, host, may_yield);
    if !matches!(outcome, Outcome::Done { .. } | Outcome::Again(_))
        && let Some(coroutine) = call.coroutine.take()
    {
        state.finish(coroutine);
    }
    Some(outcome)
}
