//! What changes the course of the whole process: pausing and resuming the
//! listeners, the soft and hard stop, and the dump of `SIGHUP`. The signals
//! call these from the main thread and the command line pauses and resumes
//! from its own.
//! C: proxy.c: soft_stop(), hard_stop(); listener.c: suspend_listener(),
//! resume_listener(); haproxy.c: sig_dump_state()

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use hap_config::proxy::{Caps, Mode};
use hap_net::{ErrorFlags, Suspended};

use super::counters::LIMITED_BY_ROOM;
use super::{Shared, State, Status};
use crate::{Owner, log, usermsgs};

/// A proxy which can have listeners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Member {
    /// The frontend of the `stats socket` lines, `GLOBAL`.
    Cli,
    Proxy(usize),
    /// A `log-forward` section, which is not among C's `main_proxies`: it is
    /// neither dumped nor told of a hard stop.
    Forward(usize),
    /// The frontend of a `peers` section, which is paused and resumed like
    /// the others and is in none of the lists of proxies.
    Peers(usize),
}

/// `GLOBAL` is made where the first `stats socket` stands, so after the
/// proxies written before it.
pub(crate) fn members(shared: &Shared) -> Vec<Member> {
    let proxies = shared.proxies.live().map(|(at, _)| Member::Proxy(at));
    let mut all: Vec<Member> = proxies.collect();
    if let Some(socket) = shared.global.stats.sockets.first() {
        let after = all.iter().position(|&m| match m {
            Member::Proxy(at) => {
                let proxy = &shared.proxies[at];
                proxy.file == socket.file && proxy.line > socket.line
            }
            Member::Cli | Member::Forward(_) | Member::Peers(_) => false,
        });
        let same_file = shared.proxies.live().any(|(_, p)| p.file == socket.file);
        let at = after.unwrap_or(if same_file { all.len() } else { 0 });
        all.insert(at, Member::Cli);
    }
    all
}

fn member_of(owner: Owner) -> Member {
    match owner {
        Owner::Frontend { proxy, .. } => Member::Proxy(proxy),
        Owner::Cli { .. } => Member::Cli,
        Owner::Forward { section, .. } => Member::Forward(section),
        Owner::Peers { section, .. } => Member::Peers(section),
    }
}

fn name(shared: &Shared, member: Member) -> &[u8] {
    match member {
        Member::Cli => b"GLOBAL",
        Member::Proxy(at) => &shared.proxies[at].name,
        Member::Forward(at) => &shared.logs.forward_sections[at].proxy.name,
        Member::Peers(at) => shared.peers.sections[at].local_name(),
    }
}

/// `proxy_cap_str`
fn kind(shared: &Shared, member: Member) -> &'static str {
    match member {
        Member::Cli | Member::Forward(_) => "frontend",
        Member::Peers(_) => "proxy",
        Member::Proxy(at) => {
            let caps = shared.proxies[at].caps;
            if caps.contains(Caps::LISTEN) {
                "proxy"
            } else if caps.contains(Caps::FE) {
                "frontend"
            } else {
                "backend"
            }
        }
    }
}

/// `ha_warning()` and, for a message of a proxy, `send_log()` to its `log`
/// lines. `GLOBAL` has none.
fn warn(shared: &Shared, member: Option<Member>, message: &[u8]) {
    tell(shared, "WARNING", message);
    shared.warnings.fetch_add(1, Ordering::Relaxed);
    match member {
        Some(Member::Proxy(at)) => log::proxy_line(shared, at, log::WARNING, message),
        Some(Member::Forward(at)) => log::forward_line(shared, at, log::WARNING, message),
        Some(Member::Cli | Member::Peers(_)) | None => {}
    }
}

fn tell(shared: &Shared, label: &str, message: &[u8]) {
    usermsgs::say(label, b"", message, shared.quiet);
}

/// A warning of the process, which goes to the `log` lines of `global`.
fn warn_global(shared: &Shared, message: &str) {
    warn(shared, None, message.as_bytes());
    log_global(shared, log::WARNING, message);
}

fn log_global(shared: &Shared, level: u8, message: &str) {
    let line = format!("{message}\n");
    shared
        .logs
        .send_global(level, line.as_bytes(), shared.local_time);
}

/// Has every thread look again at what it may do.
pub(crate) fn wake(shared: &Shared) {
    shared.state.send_modify(|_| {});
    shared.released.notify_waiters();
}

/// The listeners of `member`, by their places.
fn listeners_of(shared: &Shared, member: Member) -> impl Iterator<Item = usize> {
    let listeners = shared.listeners.iter().enumerate();
    listeners.filter_map(move |(at, l)| (member_of(l.owner) == member).then_some(at))
}

fn is_suspended(shared: &Shared, at: usize) -> bool {
    shared.listeners[at].suspended.load(Ordering::Acquire)
}

/// The `master-socket` of a worker, which is neither paused nor stopped.
fn is_unstoppable(shared: &Shared, at: usize) -> bool {
    matches!(shared.listeners[at].owner, Owner::Cli { bind }
        if shared.global.stats.sockets[bind].unstoppable)
}

/// `shutdown frontend` and the soft stop delete the listeners.
fn is_deleted(shared: &Shared, at: usize) -> bool {
    match member_of(shared.listeners[at].owner) {
        Member::Proxy(proxy) if shared.states[proxy].status() == Status::Stopped => true,
        _ => shared.stops_proxies(),
    }
}

/// Whether the listener at `at` has been given up for good, which `show info`
/// no longer counts (`__delete_listener`).
pub(crate) fn is_gone(shared: &Shared, at: usize) -> bool {
    let stopped = match member_of(shared.listeners[at].owner) {
        Member::Cli => shared.cli_stopped.load(Ordering::Acquire),
        Member::Forward(f) => shared.logs.forward_sections[f]
            .stopped
            .load(Ordering::Acquire),
        Member::Proxy(_) | Member::Peers(_) => false,
    };
    !is_unstoppable(shared, at) && (stopped || is_deleted(shared, at))
}

/// `PR_FL_PAUSED`
fn is_paused(shared: &Shared, member: Member) -> bool {
    match member {
        Member::Cli => shared.cli_paused.load(Ordering::Acquire),
        Member::Forward(at) => shared.logs.forward_sections[at]
            .paused
            .load(Ordering::Acquire),
        Member::Peers(at) => shared.peers.sections[at].paused.load(Ordering::Acquire),
        Member::Proxy(at) => shared.states[at].status() == Status::Paused,
    }
}

fn set_paused(shared: &Shared, member: Member, paused: bool) {
    match member {
        Member::Cli => shared.cli_paused.store(paused, Ordering::Release),
        Member::Forward(at) => shared.logs.forward_sections[at]
            .paused
            .store(paused, Ordering::Release),
        Member::Peers(at) => shared.peers.sections[at]
            .paused
            .store(paused, Ordering::Release),
        Member::Proxy(at) => {
            let status = if paused { Status::Paused } else { Status::Open };
            shared.states[at].set_status(status);
        }
    }
}

fn say_of_listening(shared: &Shared, member: Member, what: &str) {
    let message = [
        format!("{what} {} ", kind(shared, member)).as_bytes(),
        name(shared, member),
        b".",
    ]
    .concat();
    warn(shared, Some(member), &message);
}

/// Stops the listener at `at` from taking connections, and says so once its
/// proxy has none that does (`suspend_listener`). False if the socket cannot
/// be stopped, which leaves it as it was.
pub(crate) fn suspend_listener(shared: &Shared, at: usize) -> bool {
    let listener = &shared.listeners[at];
    if is_deleted(shared, at) || is_suspended(shared, at) || is_unstoppable(shared, at) {
        return true;
    }
    // C cannot pause one which has no socket to stop.
    if listener.endpoint.address == hap_core::addr::Address::Rhttp {
        if let Owner::Frontend { proxy, .. } = listener.owner {
            let message = b"cannot disable a reverse-HTTP listener.";
            log::proxy_line(shared, proxy, log::ERR, message);
        }
        return false;
    }
    // Before the socket is stopped, so that no thread takes the error it
    // then has for one of accepting.
    listener.suspended.store(true, Ordering::Release);
    let mut socket = listener.socket.lock();
    match socket.as_ref().map(|s| (s.suspend(), s.options())) {
        Some((Ok(Suspended::Unbound), options)) => {
            *listener.unbound.lock() = Some(options);
            *socket = None;
        }
        Some((Err(_), _)) => {
            listener.suspended.store(false, Ordering::Release);
            return false;
        }
        Some((Ok(Suspended::Paused), _)) | None => {}
    }
    drop(socket);
    let member = member_of(listener.owner);
    // The `master-socket` does not keep its frontend from counting as paused.
    let all = listeners_of(shared, member)
        .all(|at| is_suspended(shared, at) || is_unstoppable(shared, at));
    if all && !is_paused(shared, member) {
        set_paused(shared, member, true);
        say_of_listening(shared, member, "Paused");
    }
    true
}

/// `shutdown frontend` of a frontend which is no proxy of the list, `GLOBAL`
/// or a `log-forward` section: every socket of it goes, but the master's.
pub(crate) fn stop_member(shared: &Shared, member: Member) {
    match member {
        Member::Cli => shared.cli_stopped.store(true, Ordering::Release),
        Member::Forward(at) => shared.logs.forward_sections[at]
            .stopped
            .store(true, Ordering::Release),
        Member::Proxy(_) | Member::Peers(_) => return,
    }
    for at in listeners_of(shared, member) {
        if !is_unstoppable(shared, at) {
            suspend_socket(shared, at);
            shared.listeners[at]
                .suspended
                .store(true, Ordering::Release);
            shared.listeners[at].socket.lock().take();
        }
    }
    wake(shared);
    // C says it of a section as of any proxy with a listener, not of `GLOBAL`.
    if let Member::Forward(at) = member
        && listeners_of(shared, member).next().is_some()
    {
        let section = &shared.logs.forward_sections[at];
        let message = [
            &b"Proxy "[..],
            name(shared, member),
            format!(
                " stopped (cumulated conns: FE: {}, BE: 0).",
                section.accepted.load(Ordering::Relaxed)
            )
            .as_bytes(),
        ]
        .concat();
        // Not to its `log` lines, which are for what it forwards.
        tell(shared, "WARNING", &message);
        shared.warnings.fetch_add(1, Ordering::Relaxed);
    }
}

/// `disable frontend` of such a one. False if a socket would not stop.
pub(crate) fn suspend_member(shared: &Shared, member: Member) -> bool {
    let mut all = true;
    for at in listeners_of(shared, member) {
        all &= suspend_listener(shared, at);
    }
    wake(shared);
    all
}

/// `enable frontend` of such a one. False if a socket could not be resumed.
pub(crate) fn resume_member(shared: &Shared, member: Member) -> bool {
    let mut all = true;
    for at in listeners_of(shared, member) {
        all &= resume_listener(shared, at);
    }
    wake(shared);
    all
}

/// Stops a socket which is about to go from accepting at once. One handed
/// down is shared with the process which did: it is only left alone.
pub(crate) fn suspend_socket(shared: &Shared, at: usize) {
    if let Some(socket) = shared.listeners[at].socket.lock().as_ref() {
        // What cannot be stopped is no longer accepted from.
        let _ = socket.suspend();
    }
}

/// The backlog `listen()` is given again.
fn backlog(shared: &Shared, at: usize) -> u32 {
    let listener = &shared.listeners[at];
    match listener.owner {
        Owner::Frontend { proxy, bind } => {
            let line = &shared.proxies[proxy].binds[bind];
            hap_net::listener_backlog(
                line.backlog,
                shared.proxies[proxy].backlog,
                line.max_conn,
                shared.frontend_limit(proxy),
            )
        }
        Owner::Cli { .. } => {
            hap_net::listener_backlog(0, shared.global.stats.max_conn.max(0) as u32, 0, 0)
        }
        Owner::Peers { section, bind } => {
            let section = &shared.peers.sections[section];
            let line = &section.binds[bind];
            // Its frontend has no `backlog` but that of its `default-bind`.
            hap_net::listener_backlog(line.backlog, 0, line.max_conn, section.max_connections)
        }
        Owner::Forward { section, bind } => {
            let proxy = &shared.logs.forward_sections[section].proxy;
            let line = &proxy.binds[bind];
            hap_net::listener_backlog(line.backlog, proxy.backlog, line.max_conn, proxy.max_conn)
        }
    }
}

/// The listener whose socket the one at `at` has a copy of (C's cloned
/// listener): an earlier one of the same `bind` line at the same address.
pub(crate) fn source_of(shared: &Shared, at: usize) -> Option<usize> {
    let listener = &shared.listeners[at];
    (0..at).find(|&other| {
        let other = &shared.listeners[other];
        other.owner == listener.owner && other.endpoint == listener.endpoint
    })
}

/// Binds the abstract socket of the listener at `at` again, with what C says
/// of a failure.
fn rebind(shared: &Shared, at: usize) -> bool {
    let listener = &shared.listeners[at];
    let Some(options) = listener.unbound.lock().clone() else {
        return false;
    };
    if let Some(source) = source_of(shared, at) {
        return share(shared, at, source);
    }
    let (statuses, receiver) = hap_net::rebind(&listener.endpoint, &options);
    say_of_resuming(shared, at, statuses);
    let Some(receiver) = receiver else {
        return false;
    };
    *listener.socket.lock() = Some(receiver);
    listener.unbound.lock().take();
    true
}

/// A cloned listener does not bind: it takes another copy of the socket of
/// its source, which has to be bound first.
fn share(shared: &Shared, at: usize, source: usize) -> bool {
    let listener = &shared.listeners[at];
    let source = &shared.listeners[source];
    let bound = source.unbound.lock().is_none();
    let copy = bound.then(|| {
        source
            .socket
            .lock()
            .as_ref()
            .map(|socket| socket.try_clone())
    });
    let Some(Some(Ok(copy))) = copy else {
        let name = hap_net::unix_name(&listener.endpoint.address);
        say_of_resuming(shared, at, vec![hap_net::not_bound(&name)]);
        return false;
    };
    *listener.socket.lock() = Some(copy);
    listener.unbound.lock().take();
    true
}

/// What C says of an attempt to resume.
fn say_of_resuming(shared: &Shared, at: usize, statuses: Vec<hap_net::Status>) {
    let protocol = shared.listeners[at].protocol();
    for status in statuses {
        let label = if status.flags.contains(ErrorFlags::ALERT) {
            "ALERT"
        } else if status.flags.contains(ErrorFlags::WARN) {
            "WARNING"
        } else {
            continue;
        };
        let message = [
            format!("Resuming listener: protocol {protocol}: ").as_bytes(),
            status.message.as_deref().unwrap_or_default(),
            b".",
        ]
        .concat();
        tell(shared, label, &message);
    }
}

/// Whether the listener at `at` is in C's `LI_PAUSED`: suspended, and its socket
/// kept. One whose socket the suspension closed is only `LI_ASSIGNED`.
pub(crate) fn is_socket_paused(shared: &Shared, at: usize) -> bool {
    is_suspended(shared, at) && shared.listeners[at].unbound.lock().is_none()
}

/// Listens again on a suspended listener (`resume_listener`). False if it
/// cannot.
pub(crate) fn resume_listener(shared: &Shared, at: usize) -> bool {
    let listener = &shared.listeners[at];
    if is_deleted(shared, at) || !is_suspended(shared, at) {
        return true;
    }
    let resumed = if listener.unbound.lock().is_some() {
        rebind(shared, at)
    } else {
        let socket = listener.socket.lock();
        let backlog = backlog(shared, at);
        socket.as_ref().is_some_and(|s| s.resume(backlog).is_ok())
    };
    if !resumed {
        return false;
    }
    listener.suspended.store(false, Ordering::Release);
    // It is ready or full, no longer `LI_LIMITED`, until it is asked again.
    listener.counters.lock().limited &= !LIMITED_BY_ROOM;
    let member = member_of(listener.owner);
    let none = listeners_of(shared, member).all(|at| !is_suspended(shared, at));
    if none && is_paused(shared, member) {
        set_paused(shared, member, false);
        say_of_listening(shared, member, "Resumed");
    }
    true
}

/// The listeners as C's protocols hold them: one protocol after another, in the
/// order it registers them.
fn by_protocol(shared: &Shared) -> Vec<usize> {
    const ORDER: [&str; 16] = [
        "quic6",
        "quic4",
        "rev",
        "mptcpv6",
        "mptcpv4",
        "tcpv6",
        "tcpv4",
        "abnsz_stream",
        "abns_stream",
        "unix_stream",
        "sockpair",
        "udp6",
        "udp4",
        "abnsz_dgram",
        "abns_dgram",
        "uxdg",
    ];
    let mut all: Vec<usize> = (0..shared.listeners.len()).collect();
    all.sort_by_key(|&at| {
        let protocol = shared.listeners[at].protocol();
        ORDER.iter().position(|&p| p == protocol)
    });
    all
}

/// `SIGTTOU` (`protocol_pause_all`). False if a listener would not.
pub(crate) fn pause_all(shared: &Shared) -> bool {
    let mut all = true;
    for at in by_protocol(shared) {
        all &= suspend_listener(shared, at);
    }
    wake(shared);
    all
}

/// What follows a listener which would not pause.
pub(crate) fn refused_pause(shared: &Shared) {
    warn_global(
        shared,
        "Some proxies refused to pause, performing soft stop now.",
    );
}

/// `SIGTTIN` (`protocol_resume_all`), which also resumes what `disable
/// frontend` has paused.
pub(crate) fn resume_all(shared: &Shared) {
    let mut all = true;
    for at in by_protocol(shared) {
        all &= resume_listener(shared, at);
    }
    wake(shared);
    if !all {
        warn_global(
            shared,
            "Some proxies refused to resume, probably due to a conflict on a listening port. You \
             may want to try again after the conflicting application is stopped, otherwise a \
             restart might be needed to resume safe operations.",
        );
    }
}

/// The soft stop of `SIGUSR1`, which `grace` puts off: returns for how long.
/// [`stop_now`] is then still to be called.
pub(crate) fn soft_stop(shared: &Shared) -> Option<Duration> {
    let grace = crate::server::millis(shared.global.grace_ms);
    let Some(grace) = grace else {
        stop_now(shared);
        return None;
    };
    // `stopping` from now on, though everything still accepts.
    shared.state.send_replace(State::Grace);
    let message = format!("Scheduling a soft-stop in {} ms.", shared.global.grace_ms);
    tell(shared, "NOTICE", message.as_bytes());
    log_global(shared, log::WARNING, &message);
    Some(grace)
}

pub(crate) fn grace_expired(shared: &Shared) {
    let message = "Grace period expired, proceeding with soft-stop now.";
    tell(shared, "NOTICE", message.as_bytes());
    log_global(shared, log::NOTICE, message);
    stop_now(shared);
}

/// `do_soft_stop_now`: stops the listeners and the proxies.
pub(crate) fn stop_now(shared: &Shared) {
    let spread = crate::server::millis(shared.global.close_spread_ms);
    *shared.close_spread_end.lock() = spread.map(|spread| Instant::now() + spread);
    // The proxies in the order in which they lose their last listener, then
    // those without one.
    let forwards = (0..shared.logs.forward_sections.len()).map(Member::Forward);
    let mut members = members(shared);
    members.extend(forwards.filter(|&m| listeners_of(shared, m).next().is_some()));
    let bound = by_protocol(shared);
    let mut order: Vec<(usize, Member)> = members
        .iter()
        .map(|&member| {
            let last = bound
                .iter()
                .rposition(|&at| member_of(shared.listeners[at].owner) == member);
            (last.unwrap_or(bound.len()), member)
        })
        .collect();
    order.sort_by_key(|&(last, _)| last);
    let order: Vec<Member> = order
        .into_iter()
        .map(|(_, member)| member)
        .filter(|&member| match member {
            Member::Cli | Member::Peers(_) => false,
            Member::Forward(_) => true,
            Member::Proxy(at) => {
                // `shutdown frontend` has stopped one and said so.
                !shared.proxies[at].disabled && shared.states[at].status() != Status::Stopped
            }
        })
        .collect();
    crate::peers::hold(shared);
    crate::peers::unlisten(shared);
    // The threads drop their descriptors, and with these the sockets go.
    for (at, listener) in shared.listeners.iter().enumerate() {
        if !is_unstoppable(shared, at) {
            listener.socket.lock().take();
        }
    }
    // Before any connection says goodbye: whoever it is said to may come back
    // at once, to the new process.
    shared.listening.stop(|| shared.state.send_modify(|_| {}));
    shared.state.send_replace(State::Stopping);
    wake(shared);
    for member in order {
        let (frontend, backend, logged) = match member {
            Member::Cli | Member::Peers(_) => continue,
            Member::Proxy(at) => {
                let state = &shared.states[at];
                let mode = shared.proxies[at].mode;
                (
                    state.front.lock().connections,
                    state.back.lock().sessions,
                    matches!(mode, Mode::Tcp | Mode::Http | Mode::Spop),
                )
            }
            // Its `log` lines are for what it forwards.
            Member::Forward(at) => {
                let section = &shared.logs.forward_sections[at];
                (section.accepted.load(Ordering::Relaxed), 0, false)
            }
        };
        let message = [
            &b"Proxy "[..],
            name(shared, member),
            format!(" stopped (cumulated conns: FE: {frontend}, BE: {backend}).").as_bytes(),
        ]
        .concat();
        tell(shared, "WARNING", &message);
        shared.warnings.fetch_add(1, Ordering::Relaxed);
        if logged && let Member::Proxy(at) = member {
            log::proxy_line(shared, at, log::WARNING, &message);
        }
    }
}

/// Client connections of the proxy now (`feconn`).
fn frontend_connections(shared: &Shared, member: Member) -> u32 {
    match member {
        Member::Cli => shared.cli_connections.load(Ordering::Relaxed),
        Member::Proxy(at) => shared.states[at].connections.load(Ordering::Relaxed),
        Member::Forward(at) => shared.logs.forward_sections[at]
            .connections
            .load(Ordering::Relaxed),
        Member::Peers(_) => 0,
    }
}

/// `hard-stop-after` has passed: every stream is ended. What has none has a
/// second more, after which [`resisted`] ends the process.
pub(crate) fn hard_stop(shared: &Shared) {
    warn_global(
        shared,
        "soft-stop running for too long, performing a hard-stop.",
    );
    for member in members(shared) {
        let frontend = match member {
            Member::Cli => true,
            Member::Proxy(at) => shared.proxies[at].caps.contains(Caps::FE),
            Member::Forward(_) | Member::Peers(_) => false,
        };
        let left = frontend_connections(shared, member);
        if !frontend || left == 0 {
            continue;
        }
        let message = [
            &b"Proxy "[..],
            name(shared, member),
            format!(" hard-stopped ({left} remaining conns will be closed).").as_bytes(),
        ]
        .concat();
        warn(shared, Some(member), &message);
    }
    shared.state.send_replace(State::HardStop);
}

/// What is left a second after the hard stop goes with the process.
pub(crate) fn resisted(shared: &Shared) {
    warn_global(shared, "Some tasks resisted to hard-stop, exiting now.");
}

/// What the last line of a proxy says of its connections.
#[derive(Default)]
struct Tally {
    frontend: u32,
    backend: u32,
    pending: u32,
    unassigned: u32,
    frontend_total: u64,
    backend_total: u64,
}

impl Tally {
    fn of(shared: &Shared, member: Member) -> Tally {
        match member {
            Member::Forward(_) | Member::Peers(_) => Tally::default(),
            // A command line connection is a session of its own backend.
            Member::Cli => {
                let now = frontend_connections(shared, member);
                let all: u64 = listeners_of(shared, member)
                    .map(|at| shared.listeners[at].counters.lock().connections)
                    .sum();
                Tally {
                    frontend: now,
                    backend: now,
                    frontend_total: all,
                    backend_total: all,
                    ..Tally::default()
                }
            }
            Member::Proxy(at) => {
                let state = &shared.states[at];
                let load = state.balancer.load();
                Tally {
                    frontend: frontend_connections(shared, member),
                    backend: state.current.load(Ordering::Relaxed),
                    pending: load.total_queued(),
                    unassigned: load.backend_queued(),
                    frontend_total: state.front.lock().connections,
                    backend_total: state.back.lock().sessions,
                }
            }
        }
    }

    fn text(&self) -> String {
        format!(
            "Conn: act(FE+BE): {}+{}, {} pend ({} unass), tot(FE+BE): {}+{}.",
            self.frontend,
            self.backend,
            self.pending,
            self.unassigned,
            self.frontend_total,
            self.backend_total
        )
    }
}

fn server_text(proxy: &[u8], server: &[u8], up: bool, act: u32, pend: u32, total: u64) -> Vec<u8> {
    [
        &b"SIGHUP: Server "[..],
        proxy,
        b"/",
        server,
        format!(
            " is {}. Conn: {act} act, {pend} pend, {total} tot.",
            if up { "UP" } else { "DOWN" }
        )
        .as_bytes(),
    ]
    .concat()
}

/// `SIGHUP`
pub(crate) fn dump_state(shared: &Shared) {
    warn(shared, None, b"SIGHUP received, dumping servers states.");
    for member in members(shared) {
        dump_proxy(shared, member);
    }
    // Those of the clients, the last first as C has them in its list.
    for at in shared.internal_proxies.clone().rev() {
        dump_internal(shared, at);
    }
}

/// The lines of a proxy of a client, which go to the global log as well as to
/// that of the proxy.
fn dump_internal(shared: &Shared, at: usize) {
    let proxy = &shared.proxies[at];
    let state = &shared.states[at];
    let log = |message: &[u8]| {
        let line = [message, b"\n"].concat();
        shared
            .logs
            .send_global(log::NOTICE, &line, shared.local_time);
    };
    let name = String::from_utf8_lossy(&proxy.name);
    log(format!("SIGHUP received, dumping servers states for proxy {name}.").as_bytes());
    let load = state.balancer.load();
    for (server, settings) in proxy.servers.live() {
        let total = state.servers[server].counters.lock().sessions;
        let (act, pend) = (load.served(server), load.queued(server));
        let line = server_text(&proxy.name, &settings.name, true, act, pend, total);
        warn(shared, None, &line);
        log(&line);
    }
    let tally = Tally::of(shared, Member::Proxy(at)).text();
    let line = format!("SIGHUP: Proxy {name} has no server available ! {tally}");
    warn(shared, None, line.as_bytes());
    log(line.as_bytes());
}

fn dump_proxy(shared: &Shared, member: Member) {
    let id = name(shared, member);
    let log = |message: &[u8]| {
        if let Member::Proxy(at) = member {
            log::proxy_line(shared, at, log::NOTICE, message);
        }
    };
    let both = |message: &[u8]| {
        warn(shared, None, message);
        log(message);
    };
    log(&[
        &b"SIGHUP received, dumping servers states for proxy "[..],
        id,
        b".",
    ]
    .concat());
    let mut servers = 0;
    if let Member::Proxy(at) = member {
        let state = &shared.states[at];
        for (number, server) in shared.proxies[at].servers.live() {
            servers += 1;
            let run = &state.servers[number];
            let up = run.settings().operational != crate::server::state::Operational::Stopped;
            both(&server_text(
                id,
                &server.name,
                up,
                run.current.load(Ordering::Relaxed),
                state.balancer.load().queued(number),
                run.counters.lock().sessions,
            ));
        }
    }
    let tally = Tally::of(shared, member).text();
    let rest = match member {
        Member::Proxy(at) if servers != 0 => {
            let totals = crate::server::state::totals(&shared.proxies[at], &shared.states[at]);
            if totals.active == 0 {
                let what = if totals.backup != 0 {
                    "is running on backup servers"
                } else {
                    "has no server available"
                };
                format!(" {what} ! {tally}")
            } else {
                format!(
                    " has {} active servers and {} backup servers available. {tally}",
                    totals.active, totals.backup
                )
            }
        }
        _ => format!(" has no servers. {tally}"),
    };
    both(&[&b"SIGHUP: Proxy "[..], id, rest.as_bytes()].concat());
}
