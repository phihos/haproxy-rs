//! `wait`, which answers once a condition holds or its time has passed, and
//! `kill unintr`, which ends those that nothing else can.
//! C: cli.c: cli_parse_wait, cli_io_handler_wait, cli_parse_kill

use std::sync::Arc;
use std::time::Duration;

use crate::runtime::timer::sleep_until;
use hap_config::bind::AccessLevel;
use hap_config::proxy::Caps;
use hap_core::units::{TimeUnit, parse_time};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::Notify;
use tokio::time::Instant;

use super::command::{Answer, Args, Client, Command, Reply, error, info};
use super::proxies::find;
use crate::runtime::Shared;
use crate::server::dynamic::{self, Refusal};

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["wait"],
        "wait {-h|[-u] <delay_ms>} cond [args...] : wait the specified delay or condition (-h \
         to see list)",
        parse_wait,
    ),
    Command::new(
        &["kill"],
        "kill <target>                           : kill matching CLI jobs",
        kill,
    ),
];

/// `CLI_MAX_JOBS_UNINTR`
const MAX_UNINTERRUPTIBLE: usize = 3;

const USAGE: &str = concat!(
    "Usage: wait {-h|[-u] <duration>} [condition [args...]]\n",
    "  - '-h' displays this help\n",
    "  - '-u' activates uninterruptible mode\n",
    "  - <duration> is the maximum wait time, optionally suffixed by the unit among\n",
    "    'us', 'ms', 's', 'm', 'h', and 'd'. ; the default unit is milliseconds.\n",
    "  - <condition> indicates what to wait for, no longer than the specified\n",
    "    duration. Supported conditions are:\n",
    "    - <none> : by default, just sleep for the specified duration.\n",
    "    - srv-removable <px>/<sv> : wait for this server to become removable.\n",
    "    - srv-unknown <px>/<sv> : wait for this server name to be available.\n",
    "    - be-removable <px> : wait for this backend to become removable.\n",
    "    - be-unknown <px> : wait for this backend name to become available.\n",
);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Condition {
    /// Only the time.
    None,
    ServerRemovable(Vec<u8>, Vec<u8>),
    ServerUnknown(Vec<u8>, Vec<u8>),
    BackendRemovable(Vec<u8>),
    BackendUnknown(Vec<u8>),
}

/// How a condition stands.
#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Done,
    Failed(&'static str),
    /// Not yet, with what is said should the time run out.
    Waiting(Option<&'static str>),
}

/// A `wait` under way.
#[derive(Debug)]
pub(super) struct Wait {
    condition: Condition,
    duration: Duration,
    /// `-u`: neither input nor its end stops it.
    job: Option<Job>,
}

impl PartialEq for Wait {
    fn eq(&self, _: &Wait) -> bool {
        false
    }
}

/// A place among the uninterruptible commands, given up when dropped.
struct Job {
    shared: Arc<Shared>,
    killed: Arc<Notify>,
}

impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Job")
    }
}

impl Job {
    fn new(shared: &Arc<Shared>) -> Option<Job> {
        let mut jobs = shared.cli_jobs.lock();
        (jobs.len() < MAX_UNINTERRUPTIBLE).then(|| {
            let killed = Arc::new(Notify::new());
            jobs.push(killed.clone());
            Job {
                shared: shared.clone(),
                killed,
            }
        })
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        let mut jobs = self.shared.cli_jobs.lock();
        jobs.retain(|job| !Arc::ptr_eq(job, &self.killed));
    }
}

fn parse_wait(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let uninterruptible = args.get(1) == b"-u";
    let mut at = 1 + usize::from(uninterruptible);
    let text = args.get(at);
    if text.is_empty() {
        return Err(error("Expects a duration in milliseconds.\n"));
    }
    let time = parse_time(text, TimeUnit::Millis);
    let millis = match time.value(|w| client.time_warning(&w)) {
        Ok(millis) if millis >= 1 => millis,
        // C then finds the `-h` where the condition is.
        _ if text == b"-h" => {
            at -= 1;
            0
        }
        _ => return Err(error("Invalid duration.\n")),
    };
    let condition = args.get(at + 1);
    let named = args.get(at + 2);
    let server = |make: fn(Vec<u8>, Vec<u8>) -> Condition| {
        if named.is_empty() {
            return Err(error("Missing server name (<backend>/<server>).\n"));
        }
        let mut parts = named.splitn(2, |&c| c == b'/');
        let backend = parts.next().unwrap_or_default();
        match parts.next() {
            Some(server) if !server.is_empty() => Ok(make(backend.to_vec(), server.to_vec())),
            _ => Err(error("Require 'backend/server'.\n")),
        }
    };
    let backend = |make: fn(Vec<u8>) -> Condition| {
        if named.is_empty() {
            Err(error("Missing backend name.\n"))
        } else {
            Ok(make(named.to_vec()))
        }
    };
    let condition = match condition {
        b"" => Condition::None,
        b"srv-removable" => server(Condition::ServerRemovable)?,
        b"srv-unknown" => server(Condition::ServerUnknown)?,
        b"be-removable" => backend(Condition::BackendRemovable)?,
        b"be-unknown" => backend(Condition::BackendUnknown)?,
        b"-h" => return Ok(info(USAGE)),
        _ => return Err(error(USAGE)),
    };
    let job = match uninterruptible {
        true => Some(
            Job::new(&client.shared)
                .ok_or_else(|| error("Cannot start a new uninterruptible job.\n"))?,
        ),
        false => None,
    };
    Ok(Reply::Wait(Wait {
        condition,
        duration: Duration::from_millis(millis.into()),
        job,
    }))
}

fn kill(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    match args.get(1) {
        b"" => return Err(error("Expects an argument.\n")),
        b"unintr" => {}
        _ => return Err(error("Unsupported target value.\n")),
    }
    if !args.get(2).is_empty() {
        return Err(error("Invalid extra argument.\n"));
    }
    let jobs = client.shared.cli_jobs.lock();
    for job in jobs.iter() {
        job.notify_one();
    }
    let count = jobs.len();
    let what = if count == 1 { "job" } else { "jobs" };
    Ok(info(format!("Killed {count} {what}.\n")))
}

fn check(shared: &Shared, condition: &Condition) -> State {
    let refused = |refusal: Refusal| match refusal {
        Refusal::Never(why) => State::Failed(why),
        Refusal::Busy(why) => State::Waiting(Some(why)),
    };
    let _one_at_a_time = shared.changes.lock();
    match condition {
        Condition::None => State::Waiting(None),
        Condition::ServerRemovable(backend, server) => {
            let Some(at) = find(shared, backend, Caps::BE) else {
                return State::Failed("No such backend.");
            };
            let Some(server) = dynamic::find_server(shared, at, server) else {
                return State::Failed("No such server.");
            };
            match dynamic::removable(shared, (at, server), false) {
                Ok(()) => State::Done,
                Err(refusal) => refused(refusal),
            }
        }
        Condition::BackendRemovable(name) => {
            match dynamic::backend_removable(shared, name, false) {
                Ok(_) => State::Done,
                Err(refusal) => refused(refusal),
            }
        }
        Condition::ServerUnknown(backend, server) => {
            let found = find(shared, backend, Caps::BE)
                .and_then(|at| Some((at, dynamic::find_server(shared, at, server)?)));
            match found {
                None => State::Done,
                Some((at, server)) if shared.states[at].servers[server].is_purged() => {
                    State::Waiting(None)
                }
                Some(_) => State::Failed("Server not scheduled for purge.\n"),
            }
        }
        Condition::BackendUnknown(name) => {
            let runtime = shared.runtime.lock();
            if runtime.as_ref().is_some_and(|r| r.has_defaults(name)) {
                return State::Failed("Name already used by a default instance.\n");
            }
            match find(shared, name, Caps::empty()) {
                None => State::Done,
                Some(at) if shared.proxies[at].caps.contains(Caps::FE) => {
                    State::Failed("Name already used by a frontend/listen instance.\n")
                }
                Some(at) if shared.states[at].is_purged() => State::Waiting(None),
                Some(_) => State::Failed("Backend not scheduled for purge.\n"),
            }
        }
    }
}

/// Why a wait ends.
enum End {
    Done,
    Failed,
    Expired,
    Interrupted,
    Killed,
}

/// The input of the connection while a wait is under way.
pub(super) struct Input<'a, R> {
    pub reader: &'a mut R,
    /// What has arrived and is not processed, at most `room` bytes.
    pub buffer: &'a mut Vec<u8>,
    pub chunk: &'a mut [u8],
    pub ended: &'a mut bool,
}

/// Waits, and returns the answer. `None` if the connection is lost.
pub(super) async fn run<R: AsyncRead + Unpin>(
    shared: &Shared,
    wait: Wait,
    input: Input<'_, R>,
) -> Option<Reply> {
    let start = Instant::now();
    let deadline = start + wait.duration;
    let mut message = None;
    let end = loop {
        match check(shared, &wait.condition) {
            State::Done => break End::Done,
            State::Failed(why) => {
                message = Some(why);
                break End::Failed;
            }
            State::Waiting(why) => message = why.or(message),
        }
        let now = Instant::now();
        if crate::runtime::timer::is_over(deadline) {
            break match wait.condition {
                Condition::None => End::Done,
                _ => End::Expired,
            };
        }
        // Looks again after half of what has passed, but ten times at least.
        let pause = ((now - start) / 2 + Duration::from_millis(1))
            .min(wait.duration / 10)
            .max(Duration::from_millis(1))
            .min(deadline.saturating_duration_since(now));
        let again = sleep_until(now + pause);
        tokio::pin!(again);
        match &wait.job {
            Some(job) => tokio::select! {
                () = again => {}
                () = job.killed.notified() => break End::Killed,
            },
            None => loop {
                if *input.ended && input.buffer.is_empty() {
                    break;
                }
                let room = input.chunk.len().saturating_sub(input.buffer.len());
                tokio::select! {
                    () = &mut again => break,
                    read = input.reader.read(&mut input.chunk[..room]),
                        if room > 0 && !*input.ended => match read {
                            Ok(0) => *input.ended = true,
                            Ok(n) => input.buffer.extend_from_slice(&input.chunk[..n]),
                            Err(_) => return None,
                        },
                }
            },
        }
        if wait.job.is_none() && *input.ended && input.buffer.is_empty() {
            break End::Interrupted;
        }
    };
    let message = message.unwrap_or("(null)");
    Some(match end {
        End::Done => info("Done.\n"),
        End::Failed => error(format!("Failed. {message}\n")),
        End::Expired => error(format!("Wait delay expired. {message}\n")),
        End::Interrupted => error(format!("Interrupted. {message}\n")),
        End::Killed => info("Killed.\n"),
    })
}
