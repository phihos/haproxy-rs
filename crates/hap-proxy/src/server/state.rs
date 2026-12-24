//! What may change about a server while the process runs, and what follows
//! from a change of its state: what the balancer may choose, the counts of the
//! backend and the messages.
//! C: server.c: srv_update_status, srv_set_admin_flag

use std::sync::atomic::{AtomicU32, Ordering};

use hap_config::proxy::options::Flags;
use hap_config::proxy::{Caps, Proxy, Server};
use hap_core::addr::Address;
use parking_lot::Mutex;

use super::{idle, shutdown};
use crate::runtime::ProxyState;
use crate::runtime::counters::{self, epoch_seconds};
use crate::stream::queue;

/// The operational state (`SRV_ST_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operational {
    Stopped,
    /// Up, but to get no new load (`NOLB`).
    Stopping,
    Running,
}

/// The settings and states a command may change.
#[derive(Debug, Clone)]
pub struct Settings {
    pub address: Address,
    pub port: u16,
    /// The client's port plus `port` is used.
    pub map_ports: bool,
    /// `uweight`, 0 to 256.
    pub weight: u16,
    /// 0 is none.
    pub max_conn: u32,
    /// In forced maintenance (`SRV_ADMF_FMAINT`).
    pub maint: bool,
    /// In forced drain (`SRV_ADMF_FDRAIN`).
    pub drain: bool,
    pub operational: Operational,
    /// Counts changes of the address, which connections kept for later must
    /// not outlive.
    pub generation: u32,
    /// Seconds spent down, without the current time down.
    pub down_time: u64,
}

pub struct ServerState {
    settings: Mutex<Settings>,
    pub counters: Mutex<counters::Backend>,
    /// Streams connecting or connected (`cur_sess`).
    pub current: AtomicU32,
    /// The connections that wait for another request.
    pub idle: idle::Pool,
    /// The streams which `on-marked-down` or `on-marked-up` may end.
    pub holders: shutdown::Holders,
}

impl ServerState {
    pub fn new(server: &Server) -> ServerState {
        let address = match server.resolved {
            Some(std::net::IpAddr::V4(ip)) => Address::V4(ip),
            Some(std::net::IpAddr::V6(ip)) => Address::V6(ip),
            None => server.address.address.clone(),
        };
        let disabled = server.settings.disabled;
        ServerState {
            settings: Mutex::new(Settings {
                address,
                port: server.address.port as u16,
                map_ports: server.map_ports,
                weight: server.settings.weight,
                max_conn: server.settings.max_conn,
                maint: disabled,
                drain: false,
                operational: if disabled {
                    Operational::Stopped
                } else {
                    Operational::Running
                },
                generation: 0,
                down_time: 0,
            }),
            counters: Mutex::new(counters::Backend {
                last_change: epoch_seconds(),
                ..counters::Backend::default()
            }),
            current: AtomicU32::new(0),
            idle: idle::Pool::default(),
            holders: shutdown::Holders::default(),
        }
    }

    /// Whether a new connection may be made: under `strict-maxconn` there are
    /// never more than `maxconn` of them, for which an idle one is closed.
    pub fn may_connect(&self, server: &Server) -> bool {
        let max = self.settings().max_conn;
        !server.settings.strict_max_conn
            || max == 0
            || self.idle.connections() < max
            || self.idle.evict()
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().clone()
    }

    /// Changes a setting which no state follows from: address, port, maxconn.
    /// Only the fields `change` writes are touched, here and in [`apply`], so
    /// that the two do not undo each other.
    pub fn change(&self, change: impl FnOnce(&mut Settings)) {
        let mut settings = self.settings.lock();
        let generation = settings.generation;
        change(&mut settings);
        let moved = settings.generation != generation;
        drop(settings);
        // Connections to where it was are of no use.
        if moved {
            self.idle.clear();
        }
    }
}

impl Settings {
    /// Whether load balancing may choose it (`srv_willbe_usable`).
    pub fn usable(&self) -> bool {
        self.weight != 0 && !self.maint && !self.drain && self.operational == Operational::Running
    }
}

/// How many servers a backend may choose from, and their weights.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    pub active: u32,
    pub backup: u32,
    /// Of the servers that would be chosen (`tot_weight`).
    pub weight: u64,
    /// `be_usable weight` as `show stat` adds it up.
    pub user_weight: u64,
}

/// `recount_servers` and `update_backend_weight`.
pub fn totals(proxy: &Proxy, state: &ProxyState) -> Totals {
    let mut totals = Totals::default();
    let mut active = 0;
    let mut backup = 0;
    let mut first_backup = None;
    for (server, run) in proxy.servers.iter().zip(&state.servers) {
        let settings = run.settings();
        if !settings.usable() {
            continue;
        }
        let weight = u64::from(settings.weight);
        if server.settings.backup {
            totals.backup += 1;
            backup += weight;
            first_backup.get_or_insert(weight);
        } else {
            totals.active += 1;
            active += weight;
        }
    }
    // Only the first backup serves, without `option allbackups`.
    let all_backups = proxy.options.on.contains(Flags::ALLBACKUPS);
    totals.weight = match first_backup.filter(|_| !all_backups) {
        _ if totals.active != 0 => active,
        Some(first) => first,
        None => backup,
    };
    totals.user_weight = totals.weight;
    // All servers count with weight 1 there until their state is set.
    if let Some(sticky) = state.balancer.sticky_totals() {
        (totals.active, totals.backup) = (sticky.active, sticky.backups);
        totals.weight = sticky.weight.into();
        if let (0, Some(first)) = (sticky.active, sticky.first_backup) {
            totals.user_weight = state.servers[first].settings().weight.into();
        }
    }
    totals
}

/// A change of state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Maint(bool),
    Drain(bool),
    /// `set server ... health`
    Health(Operational),
    Weight(u16),
}

/// Something to be said, at `alert` or warning level.
#[derive(Debug, PartialEq, Eq)]
pub struct Event {
    pub alert: bool,
    /// The level of the line for the `log` lines.
    pub level: u8,
    pub message: String,
    /// What the `log` lines say where it is not `message`.
    pub logged: Option<String>,
}

const EMERG: u8 = 0;
const ALERT: u8 = 1;
const NOTICE: u8 = 5;

fn kind(proxy: &Proxy) -> &'static str {
    if proxy.caps.contains(Caps::LISTEN) {
        "proxy"
    } else if proxy.caps.contains(Caps::FE) {
        "frontend"
    } else {
        "backend"
    }
}

/// `on-marked-down shutdown-sessions` for a server which goes down, and
/// `on-marked-up shutdown-backup-sessions` for one which comes up and takes
/// new streams.
fn end_sessions(
    proxy: &Proxy,
    state: &ProxyState,
    at: usize,
    before: &Settings,
    after: &Settings,
) -> bool {
    let server = &proxy.servers[at].settings;
    let stopped = |settings: &Settings| settings.operational == Operational::Stopped;
    let goes = !before.maint && after.maint || !stopped(before) && stopped(after);
    let ended = goes && server.shutdown_on_marked_down;
    if ended {
        state.servers[at].holders.end_all(b'D');
    }
    if stopped(before)
        && after.operational == Operational::Running
        && server.shutdown_backups_on_marked_up
        && !server.backup
        && after.weight != 0
    {
        for (backup, run) in proxy.servers.iter().zip(&state.servers) {
            if backup.settings.backup {
                run.holders.end_all(b'U');
            }
        }
    }
    ended
}

/// Moves the streams which wait as the change asks, and returns how many it
/// took out of a queue. C: srv_update_status: pendconn_redistribute,
/// process_srv_queue, srv_dequeue_to_backups
fn requeue(
    proxy: &Proxy,
    state: &ProxyState,
    at: usize,
    before: &Settings,
    after: &Settings,
    change: Change,
) -> u32 {
    let down = |settings: &Settings| settings.operational != Operational::Running;
    let goes = !before.maint && after.maint
        || !down(before) && down(after)
        || before.operational == Operational::Stopping && after.operational == Operational::Stopped
        || !before.drain && after.drain && !after.maint;
    let load = state.balancer.load();
    let mut queues = state.queues.lock();
    // Under the lock, so that a stream which ends gives its slot to none of
    // those which are about to be moved.
    let ended = end_sessions(proxy, state, at, before, after);
    let requeued = if goes {
        let options = proxy.options.on & (Flags::REDISPATCH | Flags::PERSIST);
        let redispatch = options == Flags::REDISPATCH;
        let mut requeued = 0;
        if after.maint || redispatch {
            // With `option redispatch` they keep the server they had.
            let keep = proxy.options.on.contains(Flags::REDISPATCH).then_some(at);
            requeued = queues.flush(load, Some(at), keep);
            state.balancer.load_changed(at);
        }
        if state.balancer.usable() == 0 {
            requeued += queues.flush(load, None, None);
        }
        // `srv_shutdown_streams` has moved them already.
        if ended { 0 } else { requeued }
    } else if !after.maint
        && (before.operational != after.operational
            || before.drain != after.drain
            || matches!(change, Change::Weight(_)))
    {
        queue::dequeue(state, &mut queues, at)
    } else {
        0
    };
    // No active server is left: the backups must now serve the queue.
    if load.backend_queued() != 0 && totals(proxy, state).active == 0 {
        for server in 0..proxy.servers.len() {
            if proxy.servers[server].settings.backup {
                queue::dequeue(state, &mut queues, server);
            }
        }
    }
    requeued
}

/// Makes `change` to the server at `at` and returns what is to be said about
/// it. The caller holds [`ProxyState::administration`].
pub fn apply(proxy: &Proxy, state: &ProxyState, at: usize, change: Change) -> Vec<Event> {
    let server = &proxy.servers[at];
    let run = &state.servers[at];
    let before = run.settings();
    let mut after = before.clone();
    match change {
        // Setting what is set, and clearing what is not, is nothing.
        Change::Maint(on) if before.maint != on => {
            after.maint = on;
            if on {
                after.operational = Operational::Stopped;
            } else {
                after.operational = Operational::Running;
            }
        }
        Change::Drain(on) if before.drain != on => after.drain = on,
        Change::Health(to) if !before.maint && before.operational != to => after.operational = to,
        Change::Weight(weight) => after.weight = weight,
        _ => return Vec::new(),
    }
    let had = totals(proxy, state);
    // Not the whole: another command may be changing the address.
    run.change(|settings| {
        settings.maint = after.maint;
        settings.drain = after.drain;
        settings.operational = after.operational;
        settings.weight = after.weight;
    });
    if matches!(change, Change::Maint(true)) {
        run.idle.clear();
    }
    state
        .balancer
        .update(at, after.usable().then_some(after.weight));
    if let Change::Weight(weight) = change {
        state.balancer.reweighed(at, weight);
    }
    let requeued = requeue(proxy, state, at, &before, &after, change);
    let now = totals(proxy, state);
    let mut events = Vec::new();
    let name = format!(
        "{}Server {}/{}",
        if server.settings.backup {
            "Backup "
        } else {
            ""
        },
        String::from_utf8_lossy(&proxy.name),
        String::from_utf8_lossy(&server.name),
    );
    let sessions = run.current.load(Ordering::Relaxed);
    let left = state.balancer.load().queued(at);
    let more = |stopped: bool| {
        let backup = if now.backup != 0 && now.active == 0 {
            " Running on backup."
        } else {
            ""
        };
        if stopped {
            format!(
                ". {} active and {} backup servers left.{backup} {sessions} sessions active, \
                 {requeued} requeued, {left} remaining in queue",
                now.active, now.backup
            )
        } else {
            format!(
                ". {} active and {} backup servers online.{backup} {requeued} sessions \
                 requeued, {left} total in queue",
                now.active, now.backup
            )
        }
    };
    let mut say = |level: u8, message: String| {
        events.push(Event {
            alert: false,
            level,
            message: format!("{message}."),
            logged: None,
        });
    };
    let was_stopping = before.operational == Operational::Stopping || before.drain;
    let stopped = after.operational == Operational::Stopped;
    let up = if stopped { "DOWN" } else { "UP" };
    match change {
        Change::Health(to) => {
            let cause = ", changed from CLI";
            let (what, level) = match to {
                Operational::Stopped if was_stopping => ("is DOWN", NOTICE),
                Operational::Stopped => ("is DOWN", ALERT),
                Operational::Stopping => ("is stopping", NOTICE),
                Operational::Running => ("is UP", NOTICE),
            };
            say(level, format!("{name} {what}{cause}{}", more(stopped)));
        }
        Change::Maint(true) if before.operational == Operational::Stopped => {
            say(
                NOTICE,
                format!("{name} was DOWN and now enters maintenance"),
            );
        }
        Change::Maint(true) => {
            let level = if was_stopping { NOTICE } else { ALERT };
            say(
                level,
                format!("{name} is going DOWN for maintenance{}", more(true)),
            );
        }
        Change::Maint(false) => {
            let drain = if after.drain { "DRAIN" } else { "READY" };
            say(
                NOTICE,
                format!("{name} is {up}/{drain} (leaving forced maintenance)"),
            );
        }
        Change::Drain(_) | Change::Weight(_) => {}
    }
    if !after.maint {
        match (before.drain, after.drain) {
            (false, true) => say(
                NOTICE,
                format!("{name} enters drain state{}", more(stopped)),
            ),
            (true, false) => say(NOTICE, format!("{name} is {up} (leaving forced drain)")),
            // Still draining after leaving maintenance.
            (true, true) if change == Change::Maint(false) => {
                say(NOTICE, format!("{name} remains in forced drain mode"));
            }
            _ => {}
        }
    }
    let mut counters = run.counters.lock();
    if before.operational != after.operational {
        let now_seconds = epoch_seconds();
        if before.operational == Operational::Stopped {
            let down = now_seconds.saturating_sub(counters.last_change);
            run.change(|settings| settings.down_time += down);
        } else if after.operational == Operational::Stopped {
            counters.down_transitions += 1;
        }
        counters.last_change = now_seconds;
    }
    drop(counters);
    let count = |t: Totals| t.active + t.backup;
    if count(had) != 0 && count(now) == 0 {
        let mut backend = state.back.lock();
        backend.last_change = epoch_seconds();
        backend.down_transitions += 1;
        drop(backend);
        events.push(Event {
            alert: true,
            level: EMERG,
            message: format!(
                "{} '{}' has no server available!",
                kind(proxy),
                String::from_utf8_lossy(&proxy.name)
            ),
            logged: Some(format!(
                "{} {} has no server available!",
                kind(proxy),
                String::from_utf8_lossy(&proxy.name)
            )),
        });
    } else if count(had) == 0 && count(now) != 0 {
        let now_seconds = epoch_seconds();
        let mut backend = state.back.lock();
        let down = now_seconds.saturating_sub(backend.last_change);
        backend.last_change = now_seconds;
        drop(backend);
        *state.down_time.lock() += down;
    }
    events
}
