//! When checks run, and what their results do: one task for each server with
//! `check`, spread over the threads and over the interval.
//! C: check.c: process_chk_conn(), start_checks(), set_server_check_status(),
//! check_notify_failure(), check_notify_success(), check_notify_stopping()

use std::sync::Arc;
use std::time::Duration;

use hap_config::proxy::checks::CheckTarget;
use hap_config::proxy::options::Flags;
use tokio::sync::Semaphore;
use tokio::task::spawn_local;
use tokio::time::{Instant, sleep, sleep_until};

use super::context::CheckContext;
use super::pass_on;
use super::run::{Recorder, Run};
use super::status::{Outcome, Status, append_info};
use crate::log;
use crate::runtime::{Shared, ThreadInfo, random};
use crate::server::state::{self, Change, Operational};

/// Takes a result of a server's check, and says it where
/// `log-health-checks` does. C: set_server_check_status
pub fn record(
    shared: &Arc<Shared>,
    (at, number): (usize, usize),
    status: Status,
    description: &[u8],
    code: i32,
) {
    let proxy = &shared.proxies[at];
    let run = &shared.states[at].servers[number];
    let (recorded, after) = {
        let mut check = run.health.lock();
        check.code = code;
        (check.record(status, description), check.clone())
    };
    if recorded.failed {
        run.counters.lock().failed_checks += 1;
    }
    if recorded.report {
        crate::lua::events::checked(shared, (at, number));
    }
    if !recorded.report || !proxy.options.on.contains(Flags::LOG_HEALTH_CHECKS) {
        return;
    }
    let server = &proxy.servers[number];
    let outcome = status.outcome();
    let mut line = format!(
        "Health check for {}server {}/{} {}{}",
        if server.settings.backup {
            "backup "
        } else {
            ""
        },
        String::from_utf8_lossy(&proxy.name),
        String::from_utf8_lossy(&server.name),
        if outcome == Some(Outcome::ConditionalPass) {
            "conditionally "
        } else {
            ""
        },
        if outcome == Some(Outcome::Failed) {
            "failed"
        } else {
            "succeeded"
        },
    )
    .into_bytes();
    let duration = u64::try_from(after.duration).ok();
    append_info(&mut line, status, after.code, &after.description, duration);
    let weight = run.settings().weight;
    line.extend_from_slice(format!(", status: {}", after.counts(weight)).as_bytes());
    let message = format!("{}.", String::from_utf8_lossy(&line));
    crate::usermsgs::say("WARNING", b"", message.as_bytes(), shared.quiet);
    shared
        .warnings
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    log::proxy_event(shared, proxy, NOTICE, &message);
}

const NOTICE: u8 = 5;

/// What the reason of a change of state says, where no line about the check
/// has said it (`check_notify_cause`, `check_append_info`).
fn reason(shared: &Shared, (at, number): (usize, usize)) -> Vec<u8> {
    let proxy = &shared.proxies[at];
    let mut reason = Vec::new();
    if proxy.servers[number].tracked.is_none()
        && !proxy.options.on.contains(Flags::LOG_HEALTH_CHECKS)
    {
        let check = shared.states[at].servers[number].health.snapshot();
        let duration = u64::try_from(check.duration).ok();
        append_info(
            &mut reason,
            check.status,
            check.code,
            &check.description,
            duration,
        );
    }
    reason
}

/// Makes of a finished check the state of its server. The caller holds
/// [`Shared::changes`].
pub fn notify(shared: &Arc<Shared>, server: (usize, usize), outcome: Option<Outcome>) {
    let (at, number) = server;
    let run = &shared.states[at].servers[number];
    let settings = run.settings();
    let check = run.health.snapshot();
    let tracked = shared.proxies[at].servers[number].tracked;
    let followed_down = tracked.is_some_and(|(p, s)| {
        shared.states[p].servers[s].settings().operational == Operational::Stopped
    });
    let to = match outcome {
        Some(Outcome::Failed) if check.health == 0 => Operational::Stopped,
        Some(Outcome::Passed) => Operational::Running,
        Some(Outcome::ConditionalPass) => Operational::Stopping,
        _ => return,
    };
    if settings.maint
        || to != Operational::Stopped && (followed_down || check.enabled && !check.good())
    {
        return;
    }
    let reason = reason(shared, server);
    pass_on(shared, server, Change::Health(to), &reason);
}

/// What records the results of a run of one server's check.
struct Records {
    shared: Arc<Shared>,
    server: (usize, usize),
}

impl Recorder for Records {
    fn record(&mut self, status: Status, description: &[u8], code: i32) {
        record(&self.shared, self.server, status, description, code);
    }
}

/// Runs the check of one server once and acts on what comes of it.
async fn check_once(shared: &Arc<Shared>, server: (usize, usize), thread: ThreadInfo) {
    let (at, number) = server;
    let Some(check) = &shared.proxies[at].servers[number].check else {
        return;
    };
    let CheckTarget::Rules(rules) = &check.target else {
        return;
    };
    let health = &shared.states[at].servers[number].health;
    health.lock().start();
    health.lock().in_progress = true;
    let mut ctx = CheckContext::new(shared, at, number, thread);
    ctx.preset(&check.vars);
    let recorder = Records {
        shared: shared.clone(),
        server,
    };
    let (outcome, _) = Run::new(check, rules, ctx, recorder).run().await;
    // C changes the server's state in a later turn of the check, so a handler of its events runs first.
    if shared.lua.events.wanted() {
        tokio::task::yield_now().await;
    }
    {
        let _one_at_a_time = shared.changes.lock();
        notify(shared, server, outcome);
    }
    health.lock().in_progress = false;
}

/// The interval with `spread-checks` applied, in milliseconds.
fn spread(interval: u32, percent: i32) -> u64 {
    let percent = u64::from(percent.unsigned_abs());
    let interval = u64::from(interval);
    let range = interval * percent / 100;
    if range == 0 {
        return interval;
    }
    let offset = (u64::from(random()) * (2 * range + 1)) >> 32;
    (interval + range).saturating_sub(offset)
}

fn stopped(shared: &Shared, (at, number): (usize, usize)) -> bool {
    shared.states[at].servers[number].settings().operational == Operational::Stopped
}

fn interval(shared: &Shared, server: (usize, usize)) -> u32 {
    let health = &shared.states[server.0].servers[server.1].health;
    health.lock().interval(stopped(shared, server))
}

/// The task of one server's check.
async fn task(
    shared: Arc<Shared>,
    server: (usize, usize),
    thread: ThreadInfo,
    first: Instant,
    running: Option<std::rc::Rc<Semaphore>>,
) {
    let health = &shared.states[server.0].servers[server.1].health;
    let mut due = first;
    loop {
        tokio::select! {
            () = sleep_until(due) => {}
            () = health.wake.notified() => {
                // Something asks for an earlier look.
                let sooner = Instant::now()
                    + Duration::from_millis(interval(&shared, server).into());
                if sooner < due {
                    due = sooner;
                    health.lock().fast = false;
                }
                continue;
            }
        }
        if shared.closing(server.0) || shared.proxies[server.0].servers.is_removed(server.1) {
            return;
        }
        if !health.lock().active() {
            let inter = Duration::from_millis(health.lock().inter.max(1).into());
            while due <= Instant::now() {
                due += inter;
            }
            continue;
        }
        {
            // `tune.max-checks-per-thread`
            let _turn = match &running {
                Some(running) => {
                    health.lock().fast = false;
                    running.acquire().await.ok()
                }
                None => None,
            };
            check_once(&shared, server, thread).await;
        }
        let interval = interval(&shared, server);
        let percent = shared.global.spread_checks;
        due = Instant::now() + Duration::from_millis(spread(interval, percent).max(1));
        health.lock().fast = false;
    }
}

/// Starts the checks which `thread` runs. The servers are spread over the
/// threads in turn, and their first checks over the shortest interval.
pub fn start(shared: &Arc<Shared>, thread: ThreadInfo) {
    let mut servers = Vec::new();
    for (at, proxy) in shared.proxies.iter().enumerate() {
        if proxy.disabled {
            continue;
        }
        for (number, server) in proxy.servers.iter().enumerate() {
            if server.check.is_some() {
                servers.push((at, number));
            }
            // A server which starts up warming has its task too.
        }
    }
    let count = servers.len() as u64;
    // Intervals shorter than a second do not decide how the others start.
    let shortest = servers
        .iter()
        .map(|&s| interval(shared, s))
        .filter(|&i| i >= 1000)
        .min()
        .unwrap_or(0);
    let limit = shared.global.tune.max_checks_per_thread;
    let running = (limit != 0).then(|| std::rc::Rc::new(Semaphore::new(limit as usize)));
    let now = Instant::now();
    let threads = u64::from(shared.threads.max(1));
    for (position, &server) in servers.iter().enumerate() {
        let position = position as u64;
        if position % threads != thread.index as u64 {
            continue;
        }
        let mut wait = u64::from(shortest.max(interval(shared, server)));
        let percent = shared.global.spread_checks;
        let base = interval(shared, server);
        wait = (wait + spread(base, percent)).saturating_sub(base.into());
        let most = u64::from(shared.global.max_spread_checks_ms);
        if most != 0 {
            wait = wait.min(most);
        }
        let first = now + Duration::from_millis(wait * position / count.max(1));
        spawn_local(task(shared.clone(), server, thread, first, running.clone()));
    }
}

/// Asks for the task of a server added at run time.
pub fn watch(shared: &Arc<Shared>, server: (usize, usize)) {
    shared.new_checks.lock().push(server);
    shared.check_added.notify_one();
}

/// Starts the tasks of the servers added at run time, on the one thread which
/// runs this.
pub async fn added(shared: Arc<Shared>, thread: ThreadInfo) {
    loop {
        shared.check_added.notified().await;
        let servers = std::mem::take(&mut *shared.new_checks.lock());
        for server in servers {
            let wait = Duration::from_millis(interval(&shared, server).into());
            let first = Instant::now() + wait;
            spawn_local(task(shared.clone(), server, thread, first, None));
        }
    }
}

/// Follows the `slowstart` of a server which has just come up
/// (`server_warmup`).
pub fn warm_up(shared: Arc<Shared>, (at, number): (usize, usize)) {
    let length = shared.proxies[at].servers[number].settings.slow_start;
    // Twentieths of the whole, but not below a second; `length` is in seconds.
    let step = Duration::from_millis(1000.max(u64::from(length) / 20));
    let since = shared.states[at].servers[number].settings().warming;
    spawn_local(async move {
        loop {
            sleep(step).await;
            let _one_at_a_time = shared.changes.lock();
            let now = shared.states[at].servers[number].settings().warming;
            // A later slowstart has a task of its own.
            if now != since {
                return;
            }
            let proxy = &shared.proxies[at];
            let via = proxy.servers[number]
                .tracked
                .map(|followed| super::path(&shared, followed))
                .unwrap_or_default();
            let (more, said) = state::warm(proxy, &shared.states[at], number, &via);
            let over = shared.states[at].servers[number].settings().warming;
            if now.is_some() && over.is_none() {
                crate::lua::events::warmed(&shared, (at, number));
            }
            if let Some(event) = said {
                let (alert, level) = (event.alert, event.level);
                crate::cli::announce(&shared, proxy, alert, level, &event.message, None);
            }
            if !more {
                return;
            }
        }
    });
}
