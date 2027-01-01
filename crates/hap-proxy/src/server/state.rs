//! What may change about a server while the process runs, and what follows
//! from a change of its state: what the balancer may choose, the counts of the
//! backend and the messages.
//! C: server.c: srv_update_status, srv_set_admin_flag

use hap_core::msg;
use std::sync::atomic::{AtomicBool, AtomicI8, AtomicU32, Ordering};

use hap_config::proxy::options::Flags;
use hap_config::proxy::server::InitState;
use hap_config::proxy::{Caps, Proxy, Server};
use hap_core::addr::Address;
use parking_lot::Mutex;

use super::queue::Queues;
use super::{idle, shutdown};
use crate::checks::Kind;
use crate::checks::health::Health;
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
    /// The port C's `s->addr` carries beside `svc_port`: the one of a line
    /// with an IP literal, 0 for a host name, and 0 from the moment the
    /// address is taken away (`ipcpy`). Only the comparison of equal dynamic
    /// cookies sees it.
    pub address_port: u16,
    /// `uweight`, 0 to 256.
    pub weight: u16,
    /// 0 is none.
    pub max_conn: u32,
    /// In maintenance, forced or inherited (`SRV_ADMF_MAINT`).
    pub maint: bool,
    /// In drain, forced or inherited (`SRV_ADMF_DRAIN`).
    pub drain: bool,
    /// What commands said (`FMAINT`, `FDRAIN`).
    pub forced_maint: bool,
    pub forced_drain: bool,
    /// What the resolver says (`RMAINT`): its name gives no address.
    pub resolve_maint: bool,
    /// Its name is not the configured one (`FQDN_CHANGED`).
    pub renamed: bool,
    /// `renamed` as `show servers state` tells it: from the next change of
    /// the server's state or weight on (`cur_admin`, which `srv_update_status`
    /// copies).
    pub renamed_told: bool,
    /// What the tracked server passes on (`IMAINT`, `IDRAIN`).
    pub inherited_maint: bool,
    pub inherited_drain: bool,
    pub operational: Operational,
    /// The server is up but in its `slowstart` (`SRV_ST_STARTING`).
    pub warming: Option<Warming>,
    /// Counts changes of the address, which connections kept for later must
    /// not outlive.
    pub generation: u32,
    /// Seconds spent down, without the current time down.
    pub down_time: u64,
}

/// A `slowstart` under way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Warming {
    /// Seconds since the epoch.
    pub since: u64,
    /// Seconds the whole takes.
    pub length: u32,
}

impl Warming {
    /// The part of the time gone by (`server_warmup`, `srv_dynamic_maxconn`).
    pub fn percent(self) -> u64 {
        let gone = epoch_seconds().saturating_sub(self.since);
        gone.saturating_mul(100) / u64::from(self.length.max(1))
    }
}

/// The weight a server in its slowstart has, in sixteenths of a unit
/// (`server_recalc_eweight`); `None` once it has its whole weight.
/// `from_down`: it starts from being down.
pub fn warming_weight(weight: u16, warming: Warming, from_down: bool) -> Option<u32> {
    let gone = epoch_seconds().saturating_sub(warming.since);
    let step = if from_down {
        1
    } else if gone >= u64::from(warming.length) {
        return None;
    } else {
        (16 * gone + u64::from(warming.length)) / u64::from(warming.length.max(1))
    };
    Some(u32::from(weight).saturating_mul(step as u32))
}

pub struct ServerState {
    settings: Mutex<Settings>,
    pub counters: counters::Counted<counters::Backend>,
    /// Streams connecting or connected (`cur_sess`).
    pub current: AtomicU32,
    /// The connections that wait for another request.
    pub idle: idle::Pool,
    /// The ports a `source` with a range connects from.
    pub source_ports: Option<std::sync::Arc<hap_net::PortRange>>,
    /// `use_ssl`: 1 with TLS, 0 or -1 without, which
    /// `set server ... ssl` changes.
    use_ssl: AtomicI8,
    /// What `show servers state` says, where a server state file has asked
    /// for another number than the one TLS goes by.
    told_ssl: AtomicI8,
    /// `SRV_F_TO_PURGE`: to be removed once nothing uses it.
    pub to_purge: AtomicBool,
    /// `SRV_F_DYNAMIC`: added at run time.
    dynamic: AtomicBool,
    /// `rid`: tells a server added at run time from one deleted before,
    /// whose name or number it may have.
    pub revision: AtomicU32,
    /// The streams which `on-marked-down` or `on-marked-up` may end.
    pub holders: shutdown::Holders,
    /// What the health check knows.
    pub health: Health,
    pub agent: Health,
    /// The servers which track this one, as proxy and server, in the order C
    /// goes through them.
    pub trackers: Mutex<Vec<(usize, usize)>>,
}

impl ServerState {
    pub fn new(server: &Server, threads: usize) -> ServerState {
        let address = match server.resolved {
            Some(std::net::IpAddr::V4(ip)) => Address::V4(ip),
            Some(std::net::IpAddr::V6(ip)) => Address::V6(ip),
            None => server.address.address.clone(),
        };
        let literal =
            server.address.fqdn.is_none() && matches!(address, Address::V4(_) | Address::V6(_));
        let disabled = server.settings.disabled;
        let unresolved = server.unresolved;
        // `init-state none` leaves what an inherited one had said.
        let down = server.settings.starts_down;
        ServerState {
            settings: Mutex::new(Settings {
                address,
                port: server.address.port as u16,
                map_ports: server.map_ports,
                address_port: if literal {
                    server.address.port as u16
                } else {
                    0
                },
                weight: server.settings.weight,
                max_conn: server.settings.max_conn,
                maint: disabled || unresolved,
                resolve_maint: unresolved,
                renamed: false,
                renamed_told: false,
                drain: false,
                forced_maint: disabled,
                forced_drain: false,
                inherited_maint: false,
                inherited_drain: false,
                warming: None,
                operational: if disabled || unresolved || down {
                    Operational::Stopped
                } else {
                    Operational::Running
                },
                generation: 0,
                down_time: 0,
            }),
            counters: counters::Counted::new(counters::Backend {
                last_change: epoch_seconds(),
                // C takes one whose name gave no address down as the
                // process starts, and counts that.
                down_transitions: u64::from(unresolved && !disabled && !down),
                ..counters::Backend::default()
            }),
            current: AtomicU32::new(0),
            source_ports: super::connect::port_range(&server.settings),
            use_ssl: AtomicI8::new(server.settings.ssl.enabled),
            told_ssl: AtomicI8::new(server.settings.ssl.enabled),
            to_purge: AtomicBool::new(false),
            dynamic: AtomicBool::new(false),
            revision: AtomicU32::new(0),
            idle: idle::Pool::default(),
            holders: shutdown::Holders::new(threads),
            health: Health::new(server),
            agent: Health::new_agent(server),
            trackers: Mutex::default(),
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

    /// Whether it waits to be removed.
    pub fn is_purged(&self) -> bool {
        self.to_purge.load(Ordering::Relaxed)
    }

    pub fn mark_dynamic(&self) {
        self.dynamic.store(true, Ordering::Relaxed);
    }

    pub fn is_dynamic(&self) -> bool {
        self.dynamic.load(Ordering::Relaxed)
    }

    pub fn use_ssl(&self) -> i8 {
        self.use_ssl.load(Ordering::Relaxed)
    }

    /// `use_ssl` as `show servers state` prints it.
    pub fn told_ssl(&self) -> i8 {
        self.told_ssl.load(Ordering::Relaxed)
    }

    /// `srv_set_ssl` with the number of a server state file: every one but 0
    /// switches TLS on.
    pub fn load_use_ssl(&self, value: i8) {
        self.set_use_ssl(value != 0);
        self.told_ssl.store(value, Ordering::Relaxed);
    }

    /// `srv_set_ssl`
    pub fn set_use_ssl(&self, on: bool) {
        self.use_ssl.store(i8::from(on), Ordering::Relaxed);
        self.told_ssl.store(i8::from(on), Ordering::Relaxed);
        // `srv_cleanup_connections`
        self.idle.clear();
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().clone()
    }

    /// Looks at the settings without a copy, for what goes through every
    /// server of a backend.
    pub fn peek<T>(&self, look: impl FnOnce(&Settings) -> T) -> T {
        look(&self.settings.lock())
    }

    /// Changes a setting which no state follows from: address, port, maxconn.
    /// Only the fields `change` writes are touched, here and in [`apply`], so
    /// that the two do not undo each other.
    pub fn change(&self, change: impl FnOnce(&mut Settings)) {
        let mut settings = self.settings.lock();
        let generation = settings.generation;
        let state = settings.state();
        change(&mut settings);
        if settings.state() != state {
            settings.renamed_told = settings.renamed;
        }
        let moved = settings.generation != generation;
        drop(settings);
        // Connections to where it was are of no use.
        if moved {
            self.idle.clear();
        }
    }
}

impl Settings {
    /// What a change of makes C apply the flags of the server.
    fn state(&self) -> ([bool; 7], Operational) {
        let flags = [
            self.maint,
            self.drain,
            self.forced_maint,
            self.forced_drain,
            self.resolve_maint,
            self.inherited_maint,
            self.inherited_drain,
        ];
        (flags, self.operational)
    }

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
    for (number, server) in proxy.servers.live() {
        let run = &state.servers[number];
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
    // A server in its slowstart counts with the part it has so far.
    if state.balancer.warms_in_parts() {
        totals.weight = u64::try_from(state.balancer.total_weight()).unwrap_or(0);
    }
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
    /// Maintenance forced by a command.
    Maint(bool),
    Drain(bool),
    /// Maintenance for what the resolver says.
    ResolveMaint(bool),
    /// Maintenance and drain passed on by the tracked server.
    InheritedMaint(bool),
    InheritedDrain(bool),
    /// The server is up, stopping or down, as a check, a command or the
    /// tracked server says (`srv_set_running` and its like).
    Health(Operational),
    Weight(u16),
}

/// What a change needs to be made and said.
#[derive(Debug, Clone, Default)]
pub struct Cause<'a> {
    /// What the message of a change of health says of its reason.
    pub reason: &'a [u8],
    /// The state of the tracked server, if the server has one.
    pub followed: Option<Operational>,
    /// The tracked server as `proxy/server`, empty without one.
    pub via: &'a [u8],
}

impl ServerState {
    /// What is known of one of the server's two checks.
    pub fn check(&self, kind: Kind) -> &Health {
        match kind {
            Kind::Health => &self.health,
            Kind::Agent => &self.agent,
        }
    }
}

/// Something to be said, at `alert` or warning level.
#[derive(Debug, PartialEq, Eq)]
pub struct Event {
    pub alert: bool,
    /// The level of the line for the `log` lines.
    pub level: u8,
    pub message: Vec<u8>,
    /// What the `log` lines say where it is not `message`.
    pub logged: Option<Vec<u8>>,
    /// C says nothing of it while the process starts (`MODE_STARTING`).
    pub unsaid_at_start: bool,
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

/// Lets those who wait for the server `at`, and those who wait for the backend
/// if it has no server left, choose again (`pendconn_redistribute`). Returns
/// how many there were.
fn redistribute(
    proxy: &Proxy,
    state: &ProxyState,
    queues: &mut Queues,
    at: usize,
    maint: bool,
) -> u32 {
    let load = state.balancer.load();
    let options = proxy.options.on & (Flags::REDISPATCH | Flags::PERSIST);
    let mut requeued = 0;
    if maint || options == Flags::REDISPATCH {
        // With `option redispatch` they keep the server they had.
        let keep = proxy.options.on.contains(Flags::REDISPATCH).then_some(at);
        requeued = queues.flush(load, Some(at), keep);
        state.balancer.load_changed(at);
    }
    if state.balancer.usable() == 0 {
        requeued += queues.flush(load, None, None);
    }
    requeued
}

/// Ends the streams of the server `at`, for a command (`srv_shutdown_streams`).
pub fn shut_down_streams(proxy: &Proxy, state: &ProxyState, at: usize) {
    let maint = state.servers[at].settings().maint;
    let mut queues = state.queues.lock();
    state.servers[at].holders.end_all(b'K');
    redistribute(proxy, state, &mut queues, at, maint);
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
        for (number, backup) in proxy.servers.live() {
            if backup.settings.backup {
                let run = &state.servers[number];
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
) -> u32 {
    let down = |settings: &Settings| settings.operational != Operational::Running;
    let goes = !before.maint && after.maint
        || !down(before) && down(after)
        || before.operational == Operational::Stopping && after.operational == Operational::Stopped
        || !before.drain && after.drain && !after.maint;
    let load = state.balancer.load();
    let mut queues = state.queues.lock();
    // One whose slowstart runs is not `SRV_ST_RUNNING`. Only a change of
    // state takes back what it said of being idle.
    let running = !down(after) && after.warming.is_none();
    let was_running = !down(before) && before.warming.is_none();
    let same_state = before.operational == after.operational && running == was_running;
    if !running && !same_state {
        queues.not_ready(at);
    }
    // Under the lock, so that a stream which ends gives its slot to none of
    // those which are about to be moved.
    let ended = end_sessions(proxy, state, at, before, after);
    let requeued = if goes {
        let requeued = redistribute(proxy, state, &mut queues, at, after.maint);
        // `srv_shutdown_streams` has moved them already.
        if ended { 0 } else { requeued }
    } else if !after.maint && before.operational != after.operational {
        // Neither leaving drain nor a new weight serves the queue at once.
        let requeued = queue::dequeue(state, &mut queues, at, 0);
        // Only here does C look at a queue without knowing that one waits:
        // a server which comes back says that it is idle.
        if running {
            queues.is_idle(load, at);
        }
        requeued
    } else {
        0
    };
    dequeue_to_backups(proxy, state, &mut queues);
    requeued
}

/// With no active server left the backups must serve the backend's queue,
/// which C looks at on every `srv_update_status`, whatever has changed.
/// C: srv_dequeue_to_backups
fn dequeue_to_backups(proxy: &Proxy, state: &ProxyState, queues: &mut Queues) {
    let load = state.balancer.load();
    if load.backend_queued() == 0 || state.balancer.active_servers() != 0 {
        return;
    }
    for (server, configured) in proxy.servers.live() {
        if configured.settings.backup && state.balancer.backup_takes_queue(server) {
            queue::dequeue(state, queues, server, 0);
            queues.is_idle(load, server);
        }
    }
}

/// What the server's state becomes under `change`; `None` if that is nothing.
fn changed(
    server: &Server,
    before: &Settings,
    change: Change,
    cause: &Cause<'_>,
    good: bool,
) -> Option<Settings> {
    let mut after = before.clone();
    match change {
        // Setting what is set, and clearing what is not, is nothing.
        Change::Maint(on) if before.forced_maint != on => after.forced_maint = on,
        Change::InheritedMaint(on) if before.inherited_maint != on => after.inherited_maint = on,
        Change::ResolveMaint(on) if before.resolve_maint != on => after.resolve_maint = on,
        Change::Drain(on) if before.forced_drain != on => after.forced_drain = on,
        Change::InheritedDrain(on) if before.inherited_drain != on => after.inherited_drain = on,
        Change::Health(to) if !before.maint && before.operational != to => {
            // One which is up does not start anew.
            after.operational = to;
        }
        Change::Weight(weight) => after.weight = weight,
        _ => return None,
    }
    after.maint = after.forced_maint || after.inherited_maint || after.resolve_maint;
    after.drain = after.forced_drain || after.inherited_drain;
    if !before.maint && after.maint {
        after.operational = Operational::Stopped;
    } else if before.maint && !after.maint {
        // Out of maintenance a server is up if nothing speaks against it.
        let init = server.settings.init_state;
        let followed = cause.followed;
        let up = match init {
            InitState::None => followed != Some(Operational::Stopped) && good,
            InitState::FullyUp | InitState::Up => true,
            InitState::Down | InitState::FullyDown => false,
        };
        after.operational = if !up {
            Operational::Stopped
        } else if followed == Some(Operational::Stopping) {
            Operational::Stopping
        } else {
            Operational::Running
        };
    }
    Some(after)
}

/// Whether a maintenance other than the one `change` ends remains.
fn held(before: &Settings, change: Change) -> bool {
    let ends = |kind: Change| change == kind;
    before.forced_maint && !ends(Change::Maint(false))
        || before.inherited_maint && !ends(Change::InheritedMaint(false))
        || before.resolve_maint && !ends(Change::ResolveMaint(false))
}

/// Makes `change` to the server at `at` and returns what is to be said about
/// it, and whether the trackers are to be told. The caller holds
/// [`Shared::changes`](crate::runtime::Shared).
pub fn apply(
    proxy: &Proxy,
    state: &ProxyState,
    at: usize,
    change: Change,
    cause: &Cause<'_>,
) -> (Vec<Event>, bool, u32) {
    let server = &proxy.servers[at];
    let run = &state.servers[at];
    let before = run.settings();
    let good = {
        let mut check = run.health.lock();
        match change {
            // Maintenance stops the checks, and leaving it starts them as
            // good as they may be to be run at once.
            Change::Maint(true) | Change::InheritedMaint(true) | Change::ResolveMaint(true)
                if !before.maint =>
            {
                if check.enabled {
                    check.paused = true;
                }
                // One which was down already, and is not checked, is left.
                if check.enabled || before.operational != Operational::Stopped {
                    check.health = 0;
                }
            }
            Change::Maint(false) | Change::InheritedMaint(false) | Change::ResolveMaint(false)
                if before.maint && !held(&before, change) =>
            {
                // Checks which do not run are left as they are.
                if check.enabled {
                    check.paused = false;
                    check.health = check.rise;
                }
                match server.settings.init_state {
                    InitState::None => {}
                    InitState::FullyUp => check.health = check.rise + check.fall - 1,
                    InitState::Up => check.health = check.rise,
                    InitState::Down => check.health = check.rise - 1,
                    InitState::FullyDown => check.health = 0,
                }
            }
            _ => {}
        }
        let agent = run.agent.lock();
        (!check.enabled || check.good()) && (!agent.enabled || agent.good())
    };
    let Some(mut after) = changed(server, &before, change, cause, good) else {
        return (Vec::new(), false, 0);
    };
    // A slowstart starts when the server comes up.
    let came_up =
        after.operational == Operational::Running && before.operational != Operational::Running;
    // The slowstart as it looks while the change is made.
    let mut early = None;
    if came_up {
        let length = server.settings.slow_start;
        // C: server_recalc_eweight() and srv_dynamic_maxconn() run before
        // `last_change` is set, and still count from the change before.
        let last = run.counters.lock().last_change;
        let now = epoch_seconds();
        let over = before.operational == Operational::Stopping
            && now >= last.saturating_add(length.into());
        after.warming = (length != 0 && !over).then_some(Warming { since: now, length });
        early = after.warming.map(|_| Warming {
            since: last,
            length,
        });
    } else if after.operational != Operational::Running {
        after.warming = None;
    }
    // Not `totals`, which looks at every server: a change of one server may
    // be one of thousands.
    let had = state.balancer.counts();
    // Not the whole: another command may be changing the address.
    run.change(|settings| {
        settings.maint = after.maint;
        settings.drain = after.drain;
        settings.forced_maint = after.forced_maint;
        settings.forced_drain = after.forced_drain;
        settings.inherited_maint = after.inherited_maint;
        settings.inherited_drain = after.inherited_drain;
        settings.resolve_maint = after.resolve_maint;
        settings.operational = after.operational;
        settings.warming = after.warming;
        settings.weight = after.weight;
        settings.renamed_told = settings.renamed;
    });
    if !before.maint && after.maint {
        run.idle.clear();
    }
    let seen = Settings {
        warming: early.or(after.warming),
        ..after.clone()
    };
    reweigh(state, at, &seen, before.operational == Operational::Stopped);
    // One which warms has the part `reweigh` computed.
    if after.warming.is_some() && state.balancer.warms_in_parts() {
    } else if let Change::Weight(weight) = change {
        state.balancer.reweighed(at, weight);
    } else if before.maint && !after.maint
        || before.drain && !after.drain && !after.maint
        || before.operational != after.operational && after.operational == Operational::Running
    {
        // Coming up or leaving either recomputes the weight, also of a server
        // which may still not be chosen. Going down, into them or to `NOLB`
        // does not: `balance sticky` then shows the one it started with.
        state.balancer.reweighed(at, after.weight);
    }
    let requeued = requeue(proxy, state, at, &before, &after);
    if early.is_some() && after.usable() {
        state.balancer.load().set_warming(at, after.warming);
    }
    let (active, backups) = state.balancer.counts();
    let mut events = Vec::new();
    let name = msg!(
        "{}Server {}/{}",
        if server.settings.backup {
            "Backup "
        } else {
            ""
        },
        proxy.name,
        server.name,
    );
    let sessions = run.current.load(Ordering::Relaxed);
    let left = state.balancer.load().queued(at);
    let more = |stopped: bool| {
        let backup = if backups != 0 && active == 0 {
            " Running on backup."
        } else {
            ""
        };
        if stopped {
            format!(
                ". {} active and {} backup servers left.{backup} {sessions} sessions active, \
                 {requeued} requeued, {left} remaining in queue",
                active, backups
            )
        } else {
            format!(
                ". {} active and {} backup servers online.{backup} {requeued} sessions \
                 requeued, {left} total in queue",
                active, backups
            )
        }
    };
    let mut say = |level: u8, mut message: Vec<u8>| {
        message.push(b'.');
        events.push(Event {
            alert: false,
            level,
            message,
            logged: None,
            unsaid_at_start: false,
        });
    };
    // Whether what this change says of maintenance or drain is kept back while the process starts.
    let mut starting_up = false;
    let was_stopping = before.operational == Operational::Stopping || before.drain;
    let stopped = after.operational == Operational::Stopped;
    let up = if stopped { "DOWN" } else { "UP" };
    // The server whose state this one follows, unless a command spoke.
    let tracked = |forced: bool| match cause.via {
        b"" => Vec::new(),
        _ if forced => Vec::new(),
        via => msg!(" via {}", via),
    };
    let reason = cause.reason;
    let mode = |drain: bool| if drain { "DRAIN" } else { "READY" };
    match change {
        Change::Health(to) => {
            let (what, level) = match to {
                Operational::Stopped if was_stopping => ("is DOWN", NOTICE),
                Operational::Stopped => ("is DOWN", ALERT),
                Operational::Stopping => ("is stopping", NOTICE),
                Operational::Running => ("is UP", NOTICE),
            };
            let via = tracked(false);
            say(
                level,
                msg!("{} {}{}{}{}", name, what, reason, via, more(stopped)),
            );
        }
        Change::Maint(true) | Change::InheritedMaint(true) | Change::ResolveMaint(true)
            if !before.maint =>
        {
            starting_up = true;
            let forced = after.forced_maint;
            if before.operational == Operational::Stopped {
                let via = tracked(forced);
                say(
                    NOTICE,
                    msg!(
                        "{} was DOWN and now enters maintenance{}{}",
                        name,
                        reason,
                        via
                    ),
                );
            } else {
                let level = if was_stopping { NOTICE } else { ALERT };
                let via = tracked(forced);
                say(
                    level,
                    msg!(
                        "{} is going DOWN for maintenance{}{}{}",
                        name,
                        reason,
                        via,
                        more(true)
                    ),
                );
            }
        }
        Change::Maint(false) if !after.maint => {
            say(
                NOTICE,
                msg!(
                    "{} is {}/{} (leaving forced maintenance)",
                    name,
                    up,
                    mode(after.drain)
                ),
            );
        }
        Change::InheritedMaint(false) if !after.maint => {
            say(
                NOTICE,
                msg!(
                    "{} is {}/{} (leaving maintenance)",
                    name,
                    up,
                    mode(after.drain)
                ),
            );
        }
        // The cause of these two is the name of the host.
        Change::ResolveMaint(false) if !after.maint => {
            say(
                NOTICE,
                msg!(
                    "{} ('{}') is {}/{} (resolves again)",
                    name,
                    reason,
                    up,
                    mode(after.drain)
                ),
            );
        }
        Change::ResolveMaint(false) => {
            let via = tracked(false);
            say(
                NOTICE,
                msg!(
                    "{} ('{}') resolves again but remains in maintenance{}",
                    name,
                    reason,
                    via
                ),
            );
        }
        Change::Maint(false) => {
            let via = tracked(false);
            say(
                NOTICE,
                msg!(
                    "{} is leaving forced maintenance but remains in maintenance{}",
                    name,
                    via
                ),
            );
        }
        Change::InheritedMaint(false) => {
            say(NOTICE, msg!("{} remains in forced maintenance", name));
        }
        _ => {}
    }
    if !after.maint {
        match (before.drain, after.drain) {
            (false, true) => {
                let via = tracked(after.forced_drain);
                starting_up = true;
                say(
                    NOTICE,
                    msg!(
                        "{} enters drain state{}{}{}",
                        name,
                        reason,
                        via,
                        more(stopped)
                    ),
                );
            }
            (true, false) if before.forced_drain => {
                say(NOTICE, msg!("{} is {} (leaving forced drain)", name, up));
            }
            (true, false) => {
                let via = tracked(false);
                say(NOTICE, msg!("{} is {} (leaving drain){}", name, up, via));
            }
            // Still draining after leaving maintenance, or one kind of drain.
            (true, true) if !matches!(change, Change::Health(_) | Change::Weight(_)) => {
                if after.forced_drain {
                    say(NOTICE, msg!("{} remains in forced drain mode", name));
                } else {
                    let via = tracked(false);
                    say(NOTICE, msg!("{} remains in drain mode{}", name, via));
                }
            }
            _ => {}
        }
    }
    let changed_state = before.operational != after.operational
        || before.warming.is_some() != after.warming.is_some();
    if changed_state {
        let mut counters = run.counters.lock();
        let now_seconds = epoch_seconds();
        if before.operational == Operational::Stopped && after.operational != before.operational {
            let down = now_seconds.saturating_sub(counters.last_change);
            run.change(|settings| settings.down_time += down);
        } else if after.operational == Operational::Stopped
            && before.operational != after.operational
        {
            counters.down_transitions += 1;
        }
        counters.last_change = now_seconds;
        counters.loaded_change = None;
    }
    if starting_up {
        for event in &mut events {
            event.unsaid_at_start = true;
        }
    }
    count_backend(proxy, state, had, &mut events);
    // Trackers follow a change of state, or one of the flags which hold them.
    let passed = match change {
        Change::Health(_) => before.operational != after.operational,
        Change::Maint(_) | Change::InheritedMaint(_) | Change::ResolveMaint(_) => {
            before.maint != after.maint
        }
        Change::Drain(_) | Change::InheritedDrain(_) => before.drain != after.drain,
        Change::Weight(_) => false,
    };
    (events, passed, requeued)
}

/// Gives the balancer the weight the server now has.
fn reweigh(state: &ProxyState, at: usize, settings: &Settings, from_down: bool) {
    if !settings.usable() {
        let starts = settings
            .warming
            .and_then(|warming| warming_weight(settings.weight, warming, from_down));
        state.balancer.keep_part(at, starts);
        state.balancer.update(at, None);
        state.balancer.load().set_warming(at, None);
        return;
    }
    let part = settings
        .warming
        .filter(|_| state.balancer.warms_in_parts())
        .and_then(|warming| warming_weight(settings.weight, warming, from_down));
    state.balancer.load().set_warming(at, settings.warming);
    match part {
        Some(part) => state.balancer.update_part(at, part),
        None => state.balancer.update(at, Some(settings.weight)),
    }
}

/// What the backend says when it loses its last server or gets one again.
fn count_backend(proxy: &Proxy, state: &ProxyState, had: (u32, u32), events: &mut Vec<Event>) {
    let now = state.balancer.counts();
    let count = |(active, backups): (u32, u32)| active + backups;
    if count(had) != 0 && count(now) == 0 {
        let mut backend = state.back.lock();
        backend.last_change = epoch_seconds();
        backend.loaded_change = None;
        backend.down_transitions += 1;
        drop(backend);
        events.push(Event {
            alert: true,
            level: EMERG,
            message: msg!("{} '{}' has no server available!", kind(proxy), proxy.name),
            logged: Some(msg!(
                "{} {} has no server available!",
                kind(proxy),
                proxy.name
            )),
            unsaid_at_start: true,
        });
    } else if count(had) == 0 && count(now) != 0 {
        let now_seconds = epoch_seconds();
        let mut backend = state.back.lock();
        let down = now_seconds.saturating_sub(backend.last_change);
        backend.last_change = now_seconds;
        backend.loaded_change = None;
        drop(backend);
        *state.down_time.lock() += down;
    }
}

/// Gives a server in its slowstart the weight of this moment, and ends the
/// slowstart once its time is over. False when there is none left; with it
/// comes what C says at the end, as the server coming up once more. `via`
/// names the server it tracks, or is empty.
/// C: server_warmup
pub fn warm(proxy: &Proxy, state: &ProxyState, at: usize, via: &[u8]) -> (bool, Option<Event>) {
    let server = &proxy.servers[at];
    let run = &state.servers[at];
    let settings = run.settings();
    let Some(warming) = settings.warming else {
        return (false, None);
    };
    if settings.maint {
        return (false, None);
    }
    let over = epoch_seconds() >= warming.since + u64::from(warming.length);
    if over {
        run.change(|s| s.warming = None);
        {
            let mut counters = run.counters.lock();
            counters.last_change = epoch_seconds();
            counters.loaded_change = None;
        }
    }
    reweigh(state, at, &run.settings(), false);
    let requeued = {
        let mut queues = state.queues.lock();
        // `server_recalc_eweight` goes through `srv_update_status` first.
        dequeue_to_backups(proxy, state, &mut queues);
        let requeued = queue::dequeue(state, &mut queues, at, 0);
        // Every step looks at the queue, also with none waiting, and so says
        // that the server is idle.
        queues.is_idle(state.balancer.load(), at);
        requeued
    };
    let said = over.then(|| {
        let (active, backups) = state.balancer.counts();
        let backup = if backups != 0 && active == 0 {
            " Running on backup."
        } else {
            ""
        };
        let which = if server.settings.backup {
            "Backup "
        } else {
            ""
        };
        let via = if via.is_empty() {
            Vec::new()
        } else {
            msg!(" via {}", via)
        };
        Event {
            unsaid_at_start: false,
            alert: false,
            level: NOTICE,
            message: msg!(
                "{}Server {}/{} is UP{}. {} active and {} backup servers online.{} \
                 {} sessions requeued, {} total in queue.",
                which,
                proxy.name,
                server.name,
                via,
                active,
                backups,
                backup,
                requeued,
                state.balancer.load().queued(at)
            ),
            logged: None,
        }
    });
    (!over, said)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_which_comes_from_being_down_starts_with_the_smallest_part() {
        let long_ago = Warming {
            since: epoch_seconds() - 100,
            length: 10,
        };
        assert_eq!(warming_weight(100, long_ago, true), Some(100));
        assert_eq!(warming_weight(100, long_ago, false), None);
        let half = Warming {
            since: epoch_seconds() - 5,
            length: 10,
        };
        // Nine sixteenths, give or take the second which just began.
        assert!([Some(900), Some(1000)].contains(&warming_weight(100, half, false)));
    }
}
