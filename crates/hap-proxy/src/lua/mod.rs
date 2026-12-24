//! Lua functions at run time: the states, the actions of the rules, and what scripts ask of the proxy.
//! C: hlua.c: hlua_action, hlua_sendlog
//!
//! The state of `lua-load` is one for all threads and locked for each slice a function runs; each thread has its
//! own for `lua-load-per-thread`. No lock is held while a function waits.

mod action;
mod host;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hap_lua::api::{RuleKind, State, StreamContext};
use parking_lot::Mutex;

pub(crate) use action::{Pending, run_action};
pub use hap_lua::api::Wake;

use crate::log::{ERR, WARNING};
use crate::runtime::Shared;
use crate::stream::client::Request;

/// The states: the shared one first, then one per thread. Empty without Lua.
#[derive(Default)]
pub(crate) struct Engine {
    states: Vec<Mutex<State>>,
}

impl Engine {
    pub fn new(states: Vec<State>) -> Engine {
        Engine {
            states: states.into_iter().map(Mutex::new).collect(),
        }
    }

    /// Which state has the action for a stream of `thread`.
    fn state_of(&self, kind: RuleKind, name: &[u8], thread: usize) -> Option<usize> {
        [0, thread + 1].into_iter().find(|&at| {
            self.states
                .get(at)
                .is_some_and(|state| state.lock().has_action(kind, name))
        })
    }

    /// Lets the state forget what a stream kept.
    pub fn release(&self, thread: usize, contexts: &mut [StreamContext; 2]) {
        for (at, context) in [0, thread + 1].into_iter().zip(contexts) {
            if context.holds_value()
                && let Some(state) = self.states.get(at)
            {
                state.lock().release(std::mem::take(context));
            }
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
    let cut = &message[..message.len().min(shared.logs.size.saturating_sub(1))];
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
fn send_error(shared: &Shared, proxy: Option<usize>, parts: &[&[u8]]) {
    let message = parts.concat();
    send(shared, proxy, ERR, &message);
    if speaks(shared) {
        let head = format!("[ALERT]    ({}) : ", std::process::id());
        eprint_bytes(&[head.as_bytes(), &message, b"\n"].concat());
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

/// Waits as a suspended function asks. False when the client has left, which ends the stream as under
/// `abortonclose`.
pub(crate) async fn wait(wake: Wake, request: &mut impl Request) -> bool {
    match wake {
        Wake::Now => {
            tokio::task::yield_now().await;
            true
        }
        Wake::After(millis) => {
            tokio::select! {
                () = tokio::time::sleep(Duration::from_millis(millis)) => true,
                () = request.gone() => false,
            }
        }
        Wake::Event => {
            request.gone().await;
            false
        }
    }
}
