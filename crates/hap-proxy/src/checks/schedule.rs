//! When checks run, and what their results do: one task for each server with
//! `check`, spread over the threads and over the interval.
//! C: check.c: process_chk_conn(), start_checks(), set_server_check_status(),
//! check_notify_failure(), check_notify_success(), check_notify_stopping()

use hap_core::msg;
use std::cell::OnceCell;
use std::sync::Arc;
use std::time::Duration;

use crate::runtime::timer::{sleep, sleep_until};
use hap_config::proxy::checks::CheckTarget;
use hap_config::proxy::options::Flags;
use std::sync::atomic::Ordering::Relaxed;
use tokio::sync::Semaphore;
use tokio::task::spawn_local;
use tokio::time::Instant;

use super::context::CheckContext;
use super::run::{Recorder, Run};
use super::status::{Outcome, Status, append_info};
use super::{Kind, agent, external, load, now, pace, pass_on, spawner};
use crate::log;
use crate::runtime::{Shared, ThreadInfo, random};
use crate::server::state::{self, Change, Operational};
use crate::trace::check::{self as trace, Stage, event};
use crate::trace::level;

/// Takes a result of one of a server's checks, and says it where
/// `log-health-checks` does. C: set_server_check_status
pub fn record(
    shared: &Arc<Shared>,
    (at, number): (usize, usize),
    kind: Kind,
    status: Status,
    description: &[u8],
    code: i32,
) {
    let proxy = &shared.proxies[at];
    let run = &shared.states[at].servers[number];
    let (recorded, after) = {
        let mut check = run.check(kind).lock();
        check.code = code;
        let recorded = check.record(status, description);
        // Copied, text and all, only where a line says it.
        (recorded, recorded.report.then(|| check.clone()))
    };
    if recorded.failed {
        run.counters.lock().failed_checks += 1;
    }
    // A check which passes forgets what the traffic showed.
    if kind == Kind::Agent
        && matches!(
            status.outcome(),
            Some(Outcome::Passed | Outcome::ConditionalPass)
        )
    {
        run.health.lock().consecutive_errors = 0;
    }
    // The server may have moved.
    if matches!(status, Status::L4Connection | Status::L4Timeout) {
        shared.resolvers.trigger((at, number));
    }
    if recorded.report {
        crate::lua::events::checked(shared, (at, number), kind);
    }
    if !recorded.report || !proxy.options.on.contains(Flags::LOG_HEALTH_CHECKS) {
        return;
    }
    let server = &proxy.servers[number];
    let outcome = status.outcome();
    let mut line = msg!(
        "{} check for {}server {}/{} {}{}",
        match kind {
            Kind::Health => "Health",
            Kind::Agent => "Agent",
        },
        if server.settings.backup {
            "backup "
        } else {
            ""
        },
        proxy.name,
        server.name,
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
    );
    let Some(after) = after else {
        return;
    };
    let duration = u64::try_from(after.duration).ok();
    append_info(&mut line, status, after.code, &after.description, duration);
    let weight = run.settings().weight;
    line.extend_from_slice(format!(", status: {}", after.counts(weight)).as_bytes());
    line.push(b'.');
    let message = line;
    crate::usermsgs::say("WARNING", b"", &message, shared.quiet);
    shared
        .warnings
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    log::proxy_event(shared, proxy, NOTICE, &message);
}

const NOTICE: u8 = 5;

/// What the reason of a change of state says, where no line about the check
/// has said it (`check_notify_cause`, `check_append_info`).
fn reason(shared: &Shared, (at, number): (usize, usize), kind: Kind) -> Vec<u8> {
    let proxy = &shared.proxies[at];
    let mut reason = Vec::new();
    if proxy.servers[number].tracked.is_none()
        && !proxy.options.on.contains(Flags::LOG_HEALTH_CHECKS)
    {
        let check = shared.states[at].servers[number].check(kind).snapshot();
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
/// [`Shared::changes`]. C: check_notify_failure(), check_notify_success(),
/// check_notify_stopping()
pub fn notify(shared: &Arc<Shared>, server: (usize, usize), kind: Kind, outcome: Option<Outcome>) {
    let (at, number) = server;
    let run = &shared.states[at].servers[number];
    let settings = run.settings();
    let (health, status) = {
        let check = run.check(kind).lock();
        (check.health, check.status)
    };
    let tracked = shared.proxies[at].servers[number].tracked;
    // Said where C's check_notify_*() get past their guards.
    let traced = |at: &'static str, events: u64, message: &str| {
        let how = (level::STATE, events, at, None);
        let agent = kind == Kind::Agent;
        let external = false;
        trace::outside(
            shared,
            server,
            agent,
            external,
            how,
            Stage::Running,
            message,
        );
    };
    let followed_down = tracked.is_some_and(|(p, s)| {
        shared.states[p].servers[s].settings().operational == Operational::Stopped
    });
    let to = match outcome {
        // Only an agent which says so takes a server down.
        Some(Outcome::Failed)
            if health == 0 && (kind == Kind::Health || status == Status::L7Status) =>
        {
            Operational::Stopped
        }
        Some(Outcome::Passed) => Operational::Running,
        Some(Outcome::ConditionalPass) if kind == Kind::Health => Operational::Stopping,
        _ => return,
    };
    if to != Operational::Stopped {
        // Each check which is on has to be good.
        let holds = |kind| {
            let check = run.check(kind).lock();
            check.enabled && !check.good()
        };
        if settings.maint
            || followed_down
            || holds(Kind::Health)
            || holds(Kind::Agent)
            // An agent does not take a server out of NOLB.
            || kind == Kind::Agent && settings.operational == Operational::Stopping
        {
            return;
        }
        if to == Operational::Running {
            traced(
                "src/check.c:626",
                event::END | event::SUCCESS,
                "health-check succeeded, set server RUNNING",
            );
        } else {
            traced(
                "src/check.c:655",
                event::END | event::SUCCESS,
                "health-check condionnaly succeeded, set server STOPPING",
            );
        }
    } else {
        traced(
            "src/check.c:592",
            event::END | event::FAILURE,
            "health-check failed, set server DOWN",
        );
        if settings.maint {
            return;
        }
    }
    // Most checks change nothing, for which the reason is not worked out.
    // (`server::state` makes this same test first, and says nothing else.)
    if settings.maint || settings.operational == to {
        return;
    }
    let reason = reason(shared, server, kind);
    pass_on(shared, server, Change::Health(to), &reason, kind);
}

/// The result of a check which has ended, not recorded yet.
pub(super) struct Found {
    pub status: Status,
    pub description: Vec<u8>,
    pub code: i32,
}

/// What takes the results of a run of one server's check. Those which end it
/// wait for the change they make to the server: C holds the server's lock over
/// both, so that no command sees the one without the other.
struct Records {
    shared: Arc<Shared>,
    server: (usize, usize),
    kind: Kind,
    found: Vec<Found>,
}

impl Recorder for Records {
    fn record(&mut self, status: Status, description: &[u8], code: i32) {
        if status.outcome().is_some() {
            self.found.push(Found {
                status,
                description: description.to_vec(),
                code,
            });
            return;
        }
        record(
            &self.shared,
            self.server,
            self.kind,
            status,
            description,
            code,
        );
    }
}

/// Runs one check of a server once and acts on what comes of it.
async fn check_once(shared: &Arc<Shared>, server: (usize, usize), kind: Kind, thread: ThreadInfo) {
    let (at, number) = server;
    let configured = &shared.proxies[at].servers[number];
    let health = shared.states[at].servers[number].check(kind);
    let agent_check;
    let (check, to) = match kind {
        Kind::Health => match &configured.check {
            Some(check) => (check.as_ref(), None),
            None => return,
        },
        Kind::Agent => match agent::check(configured, &health.snapshot()) {
            Some((check, to)) => {
                agent_check = check;
                (&agent_check, Some(to))
            }
            None => return,
        },
    };
    health.lock().start();
    health.lock().in_progress = true;
    let (outcome, found) = match &check.target {
        CheckTarget::Rules(rules) => {
            // C's rules clear the code as they are run, so none of the run
            // before is shown; that of a command's stays until it ends.
            health.lock().code = 0;
            let mut ctx = CheckContext::new(shared, at, number, thread);
            ctx.preset(&check.vars);
            let recorder = Records {
                shared: shared.clone(),
                server,
                kind,
                found: Vec::new(),
            };
            let mut run = Run::new(check, rules, ctx, recorder);
            if let Some(to) = to {
                run = run.for_agent(to);
            }
            let outcome = run.run().await;
            (outcome, std::mem::take(&mut run.recorder().found))
        }
        CheckTarget::External { command, path } => {
            external_line(shared, server, kind);
            let found = external::check(shared, server, command.as_deref(), path.as_deref()).await;
            (found.status.outcome(), vec![found])
        }
    };
    let say = || {
        if matches!(check.target, CheckTarget::External { .. }) {
            external_line(shared, server, kind);
        }
        for found in &found {
            record(
                shared,
                server,
                kind,
                found.status,
                &found.description,
                found.code,
            );
        }
    };
    // C changes the server's state in a later turn of the check, so a handler of its events runs first.
    let handlers = shared.lua.events.wanted();
    if handlers {
        say();
        tokio::task::yield_now().await;
    }
    {
        let _one_at_a_time = shared.changes.lock();
        if !handlers {
            say();
        }
        if let CheckTarget::Rules(_) = &check.target {
            report_line(shared, server, kind, outcome);
        }
        notify(shared, server, kind, outcome);
        if let CheckTarget::Rules(_) = &check.target {
            let how = (
                level::DEVELOPER,
                event::TASK_WAKE,
                "src/check.c:1479",
                Some("process_chk_conn"),
            );
            trace::outside(
                shared,
                server,
                kind == Kind::Agent,
                false,
                how,
                Stage::Sleeping,
                "leaving",
            );
        }
    }
    health.lock().in_progress = false;
}

/// What `process_chk_conn()` says as the check of a removed server ends.
fn purged_lines(shared: &Shared, server: (usize, usize), kind: Kind) {
    let lines = [
        (level::DEVELOPER, "src/check.c:1169", "entering"),
        (
            level::STATE,
            "src/check.c:1280",
            "health-check state to purge",
        ),
        (
            level::STATE,
            "src/check.c:1364",
            "health-check complete or aborted",
        ),
        (level::DEVELOPER, "src/check.c:1479", "leaving"),
    ];
    for (said, at, message) in lines {
        let function = (said == level::DEVELOPER).then_some("process_chk_conn");
        let how = (said, event::TASK_WAKE, at, function);
        let agent = kind == Kind::Agent;
        trace::outside(shared, server, agent, false, how, Stage::Sleeping, message);
    }
}

/// What `process_chk_conn()` says of a check woken before its time, which it
/// may bring forward.
fn early_lines(shared: &Shared, server: (usize, usize), kind: Kind, advanced: bool) {
    let message = if advanced {
        ("src/check.c:1293", "health-check was advanced")
    } else {
        ("src/check.c:1298", "health-check wake up too early")
    };
    let lines = [
        (level::DEVELOPER, "src/check.c:1169", "entering"),
        (level::STATE, message.0, message.1),
        (level::DEVELOPER, "src/check.c:1479", "leaving"),
    ];
    for (said, at, message) in lines {
        let function = (said == level::DEVELOPER).then_some("process_chk_conn");
        let how = (said, event::TASK_WAKE, at, function);
        let agent = kind == Kind::Agent;
        trace::outside(shared, server, agent, false, how, Stage::Sleeping, message);
    }
}

/// What `process_chk_conn()` says of a check which is due and may not run.
fn paused_lines(shared: &Shared, server: (usize, usize), kind: Kind) {
    let lines = [
        (level::DEVELOPER, "src/check.c:1169", "entering"),
        (
            level::STATE,
            "src/check.c:1308",
            "health-check paused or disabled",
        ),
        (level::DEVELOPER, "src/check.c:1479", "leaving"),
    ];
    for (said, at, message) in lines {
        let function = (said == level::DEVELOPER).then_some("process_chk_conn");
        let how = (said, event::TASK_WAKE, at, function);
        let agent = kind == Kind::Agent;
        trace::outside(shared, server, agent, false, how, Stage::Sleeping, message);
    }
}

/// `set_server_check_status()` of an external check, which has no other lines.
fn external_line(shared: &Shared, server: (usize, usize), kind: Kind) {
    let how = (
        level::DEVELOPER,
        event::RUN,
        "src/check.c:458",
        Some("set_server_check_status"),
    );
    let agent = kind == Kind::Agent;
    trace::outside(shared, server, agent, true, how, Stage::Running, "in");
}

/// What `process_chk_conn()` says before it passes the result on.
fn report_line(shared: &Shared, server: (usize, usize), kind: Kind, outcome: Option<Outcome>) {
    let (at, events, message) = match outcome {
        Some(Outcome::Failed) => ("src/check.c:1395", event::FAILURE, "report failure"),
        Some(Outcome::ConditionalPass) => (
            "src/check.c:1400",
            event::SUCCESS,
            "report conditional success",
        ),
        Some(Outcome::Passed) => ("src/check.c:1405", event::SUCCESS, "report success"),
        _ => return,
    };
    let events = event::TASK_WAKE | event::END | events;
    let how = (level::DEVELOPER, events, at, Some("process_chk_conn"));
    let agent = kind == Kind::Agent;
    trace::outside(shared, server, agent, false, how, Stage::Running, message);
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

fn interval(shared: &Shared, server: (usize, usize), kind: Kind) -> u32 {
    let health = shared.states[server.0].servers[server.1].check(kind);
    health.lock().interval(stopped(shared, server))
}

/// The task of one check of a server.
async fn task(
    shared: Arc<Shared>,
    server: (usize, usize),
    kind: Kind,
    thread: ThreadInfo,
    first: Instant,
    running: Option<Arc<Semaphore>>,
    // Whether another thread has handed the check over to run now.
    mut adopted: bool,
) {
    let health = shared.states[server.0].servers[server.1].check(kind);
    let mut due = first;
    // One which is due at once runs in C before anything is read, so one in
    // maintenance for want of an address has had its turn when a resolver's
    // answer arrives.
    if crate::runtime::timer::is_over(due) && !health.lock().active() {
        due += Duration::from_millis(health.lock().inter.max(1).into());
    }
    // The check's turn, given back once it has run.
    let mut turn = None;
    loop {
        tokio::select! {
            () = sleep_until(due) => {}
            () = health.wake.notified() => {
                // Its server has been removed.
                if shared.proxies[server.0].servers.is_removed(server.1) {
                    purged_lines(&shared, server, kind);
                    return;
                }
                // Something asks for an earlier look.
                let sooner = now::turn(&shared, thread)
                    + Duration::from_millis(interval(&shared, server, kind).into());
                if shared.logs.trace.on(trace::SOURCE) {
                    early_lines(&shared, server, kind, sooner < due);
                }
                if sooner < due {
                    due = sooner;
                    health.lock().fast = false;
                }
                continue;
            }
        }
        // The last wait before a check is started, or a command's process.
        if runs_command(&shared, server, kind) {
            spawner::turn().await;
        } else {
            pace::turn(pace::clients(&shared, thread), now::waits(&shared, thread)).await;
        }
        if shared.closing(server.0) || shared.proxies[server.0].servers.is_removed(server.1) {
            // What was handed over is no longer due.
            if adopted {
                load::of(&shared, thread.index).active.fetch_sub(1, Relaxed);
            }
            return;
        }
        // `tune.max-checks-per-thread`, which does not count the health check
        // of `option external-check`.
        if turn.is_none() && !runs_command(&shared, server, kind) {
            if !std::mem::take(&mut adopted) {
                // C looks for a thread with less to do before the first.
                if load::hand_over(&shared, thread, (server, kind)) {
                    return;
                }
                let here = load::of(&shared, thread.index);
                here.active.fetch_add(1, Relaxed);
            }
            let permit = match &running {
                Some(running) => {
                    health.lock().fast = false;
                    running.clone().acquire_owned().await.ok()
                }
                None => None,
            };
            turn = Some(load::Turn::new(&shared, thread, permit));
        }
        if !health.lock().active() {
            paused_lines(&shared, server, kind);
            let inter = Duration::from_millis(health.lock().inter.max(1).into());
            while crate::runtime::timer::is_over(due) {
                due += inter;
            }
            continue;
        }
        // Boxed: what a run needs is some 11 kB, which a server whose check
        // waits for its time does without.
        Box::pin(check_once(&shared, server, kind, thread)).await;
        turn = None;
        let interval = interval(&shared, server, kind);
        let percent = shared.global.spread_checks;
        due = now::turn(&shared, thread) + Duration::from_millis(spread(interval, percent).max(1));
        health.lock().fast = false;
    }
}

/// The most neighbours in the order of first checks which one thread takes
/// before the next has its share.
const BLOCK: u64 = 64;

/// The thread of the check at `position` of `count`. Checks gather into one
/// wake-up only where they fall due close together (see [`now`]), so a thread
/// takes a run of neighbours: dealt one by one, those of a thread would stand
/// `threads` times as far apart, and each would have a wake-up of its own. C
/// starts them all on one thread, which hands some away (`wake_expired_tasks`).
/// The runs are short enough that the checks of one backend, which may cost
/// more than others, are not all of one thread.
fn thread_of(position: u64, count: u64, threads: u64) -> u64 {
    position / count.div_ceil(threads).clamp(1, BLOCK) % threads
}

/// Starts the checks which `thread` runs. The servers are spread over the
/// threads in runs, and their first checks over the shortest interval.
pub fn start(shared: &Arc<Shared>, thread: ThreadInfo) {
    // A state file may have left servers in their slowstart.
    if thread.index == 0 {
        for (at, state) in shared.states.iter().enumerate() {
            for (number, run) in state.servers.iter().enumerate() {
                // Without a `slowstart` it stays starting.
                let warming = run.settings().warming;
                if warming.is_some_and(|w| w.length != 0) {
                    warm_up(shared.clone(), (at, number));
                }
            }
        }
    }
    let running = running(shared);
    // Checks which another thread hands to this one.
    if let Some(mut handed) = load::handed(shared, thread) {
        let shared = shared.clone();
        let running = running.clone();
        spawn_local(async move {
            while let Some((server, kind)) = handed.recv().await {
                let now = Instant::now();
                let limit = running.clone();
                spawn_local(task(shared.clone(), server, kind, thread, now, limit, true));
            }
        });
    }
    let mut servers = Vec::new();
    for (at, proxy) in shared.proxies.iter().enumerate() {
        if proxy.disabled {
            continue;
        }
        for (number, server) in proxy.servers.iter().enumerate() {
            if server.check.is_some() {
                servers.push(((at, number), Kind::Health));
            }
            if server.agent.is_some() {
                servers.push(((at, number), Kind::Agent));
            }
        }
    }
    let count = servers.len() as u64;
    // Intervals shorter than a second do not decide how the others start.
    let shortest = servers
        .iter()
        .map(|&(s, kind)| interval(shared, s, kind))
        .filter(|&i| i >= 1000)
        .min()
        .unwrap_or(0);
    let from = shared.checks_from;
    let threads = u64::from(shared.threads.max(1));
    for (position, &(server, kind)) in servers.iter().enumerate() {
        let position = position as u64;
        if thread_of(position, count, threads) != thread.index as u64 {
            continue;
        }
        let mut wait = u64::from(shortest.max(interval(shared, server, kind)));
        let percent = shared.global.spread_checks;
        let base = interval(shared, server, kind);
        wait = (wait + spread(base, percent)).saturating_sub(base.into());
        let most = u64::from(shared.global.max_spread_checks_ms);
        if most != 0 {
            wait = wait.min(most);
        }
        let first = from + Duration::from_millis(wait * position / count.max(1));
        let limit = running.clone();
        let task = task(shared.clone(), server, kind, thread, first, limit, false);
        spawn_local(task);
    }
}

/// What `tune.max-checks-per-thread` leaves this thread to run at once, the
/// same for every check it has.
fn running(shared: &Shared) -> Option<Arc<Semaphore>> {
    thread_local! {
        static RUNNING: OnceCell<Option<Arc<Semaphore>>> = const { OnceCell::new() };
    }
    let limit = shared.global.tune.max_checks_per_thread;
    RUNNING.with(|running| {
        running
            .get_or_init(|| (limit != 0).then(|| Arc::new(Semaphore::new(limit as usize))))
            .clone()
    })
}

/// Whether it is the health check of `option external-check`, which
/// `tune.max-checks-per-thread` does not count.
fn runs_command(shared: &Shared, (at, number): (usize, usize), kind: Kind) -> bool {
    let check = &shared.proxies[at].servers[number].check;
    kind == Kind::Health
        && check
            .as_ref()
            .is_some_and(|c| matches!(c.target, CheckTarget::External { .. }))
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
            let configured = &shared.proxies[server.0].servers[server.1];
            let kinds = [
                (configured.check.is_some(), Kind::Health),
                (configured.agent.is_some(), Kind::Agent),
            ];
            for (_, kind) in kinds.into_iter().filter(|&(has, _)| has) {
                let wait = Duration::from_millis(interval(&shared, server, kind).into());
                let first = Instant::now() + wait;
                let limit = running(&shared);
                spawn_local(task(
                    shared.clone(),
                    server,
                    kind,
                    thread,
                    first,
                    limit,
                    false,
                ));
            }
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

#[cfg(test)]
mod tests {
    use super::thread_of;

    fn threads_of(count: u64, threads: u64) -> Vec<u64> {
        (0..count).map(|at| thread_of(at, count, threads)).collect()
    }

    #[test]
    fn neighbours_in_time_share_a_thread() {
        assert_eq!(threads_of(8, 4), [0, 0, 1, 1, 2, 2, 3, 3]);
        assert_eq!(threads_of(5, 4), [0, 0, 1, 1, 2]);
        assert_eq!(threads_of(3, 4), [0, 1, 2]);
        assert_eq!(threads_of(3, 1), [0, 0, 0]);
        let many = threads_of(1000, 4);
        assert_eq!((many[63], many[64], many[255], many[256]), (0, 1, 3, 0));
    }
}
