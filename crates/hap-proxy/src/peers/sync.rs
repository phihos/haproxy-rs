//! The task of a section: who is connected to, who teaches whom, and the
//! timers of both.
//! C: peers.c: process_peer_sync(), __process_running_peer_sync(),
//! __process_stopping_peer_sync(), sync_peer_learn_state(),
//! sync_peer_app_state()

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use hap_core::freq::tick;
use tokio::sync::Notify;
use tokio::task::spawn_local;
use tokio::time::sleep;

use super::session::{self, HEARTBEAT};
use super::wire;
use super::{AppState, LearnState, Peer, Section, SessionRef, State, flag, resync};
use crate::Owner;
use crate::runtime::Shared;

/// `PEER_RESYNC_TIMEOUT`, `PEER_RECONNECT_TIMEOUT` and
/// `PEER_LOCAL_RECONNECT_TIMEOUT`
const RESYNC: u32 = 5000;
const RECONNECT: u32 = 5000;
const LOCAL_RECONNECT: u32 = 500;

/// A number nobody can foresee.
pub(super) fn random() -> u32 {
    static DRAWN: AtomicU64 = AtomicU64::new(0);
    static KEYS: std::sync::LazyLock<RandomState> = std::sync::LazyLock::new(RandomState::new);
    KEYS.hash_one(DRAWN.fetch_add(1, Ordering::Relaxed)) as u32
}

/// The earlier of two ticks, 0 being never (`tick_first`).
fn first(a: u32, b: u32) -> u32 {
    match (a, b) {
        (0, _) => b,
        (_, 0) => a,
        _ if tick::is_before(a, b) => a,
        _ => b,
    }
}

/// `clear_peer_learning_status()`
fn stop_learning(flags: &mut u32, timeout: &mut u32, peer: &mut Peer, local: bool, now: u32) {
    if peer.learn_state != LearnState::NotAssigned {
        *flags &= !resync::ASSIGNED;
        *flags |= if local {
            resync::LOCAL_ABORT
        } else {
            resync::REMOTE_ABORT
        };
        *timeout = tick::add(now, RESYNC);
        peer.learn_state = LearnState::NotAssigned;
    }
    peer.flags &= !flag::LEARN_NOT_UP_TO_DATE;
}

fn wake(peer: &Peer) {
    if let Some(session) = &peer.session {
        session.notify.notify_one();
    }
}

/// `sync_peer_learn_state()`
fn learnt(section: &Section, state: &mut State, at: usize, now: u32) {
    if state.peers[at].learn_state != LearnState::Finished {
        return;
    }
    let config = &section.peers[at];
    let mut flags = 0;
    if state.peers[at].flags & flag::LEARN_NOT_UP_TO_DATE != 0 {
        flags |= if config.local {
            resync::LOCAL_PARTIAL
        } else {
            resync::REMOTE_PARTIAL
        };
        state.resync_timeout = tick::add(now, RESYNC);
    } else {
        let mut all = true;
        if config.shard != 0 {
            flags |= resync::REMOTE_PARTIAL;
            state.peers[at].flags |= flag::LEARN_NOT_UP_TO_DATE;
            for (other, peer) in state.peers.iter_mut().enumerate() {
                let shard = section.peers[other].shard;
                if shard == 0 || other == at {
                    continue;
                }
                // No other of the same shard has to be asked,
                if shard == config.shard {
                    peer.flags |= flag::LEARN_NOT_UP_TO_DATE;
                } else if peer.flags & flag::LEARN_NOT_UP_TO_DATE == 0 {
                    // but all shards have to be.
                    all = false;
                }
            }
            if !all {
                state.resync_timeout = tick::add(now, RESYNC);
            }
        }
        if all {
            flags |= resync::FINISHED;
            flags |= if config.local {
                resync::LOCAL_DONE
            } else {
                resync::REMOTE_DONE
            };
        }
    }
    let peer = &mut state.peers[at];
    peer.learn_state = LearnState::NotAssigned;
    state.flags &= !resync::ASSIGNED;
    state.flags |= flags;
    wake(peer);
}

/// `sync_peer_app_state()`
fn follow(section: &Section, state: &mut State, at: usize, now: u32) {
    let local = section.peers[at].local;
    let State {
        flags,
        resync_timeout,
        peers,
        ..
    } = state;
    let peer = &mut peers[at];
    match peer.app_state {
        AppState::Stopping => {
            stop_learning(flags, resync_timeout, peer, local, now);
            peer.app_state = AppState::Stopped;
        }
        AppState::Starting => {
            stop_learning(flags, resync_timeout, peer, local, now);
            let accepted = peer.session.as_ref().is_some_and(|s| s.accepted);
            let free = *flags & resync::ASSIGNED == 0;
            // The process we replace has connected to us,
            if local && accepted {
                if *flags & resync::STATE == resync::FROM_LOCAL && free {
                    peer.learn_state = LearnState::Assigned;
                    *flags |= resync::ASSIGNED | resync::LOCAL_ASSIGNED;
                }
            // or a remote one is there to ask.
            } else if !local && *flags & resync::STATE == resync::FROM_REMOTE && free {
                peer.learn_state = LearnState::Assigned;
                *flags |= resync::ASSIGNED | resync::REMOTE_ASSIGNED;
            }
            peer.app_state = AppState::Running;
            wake(peer);
        }
        AppState::Stopped | AppState::Running => {}
    }
}

/// Both of the above, and lets a session which waits for it go on.
fn acknowledge(section: &Section, state: &mut State, at: usize, now: u32) {
    learnt(section, state, at, now);
    follow(section, state, at, now);
    let peer = &mut state.peers[at];
    if peer.flags & flag::WAIT_SYNC_ACK != 0 {
        peer.flags &= !flag::WAIT_SYNC_ACK;
        wake(peer);
    }
}

/// A session to be made.
struct Connect {
    at: usize,
    id: u64,
    notify: Arc<Notify>,
}

/// `peer_session_create()`
fn create(section: &Section, peer: &mut Peer, at: usize, stopping: bool, now: u32) -> Connect {
    peer.new_connections += 1;
    let wait = if stopping { LOCAL_RECONNECT } else { RECONNECT };
    peer.reconnect = tick::add(now, wait);
    peer.heartbeat = 0;
    // C writes its hello into the buffer of a stream which has yet to
    // connect: a connect which fails leaves this status, one worth retrying.
    peer.status = wire::CONNECTED;
    peer.last_handshake = now;
    let (id, notify) = (section.next_id(), Arc::new(Notify::new()));
    peer.session = Some(SessionRef {
        id,
        notify: notify.clone(),
        accepted: false,
        connected: false,
        stream_state: "CON",
        turns: 0,
        addresses: None,
        tls: false,
    });
    section.counts.active.fetch_add(1, Ordering::Relaxed);
    section.counts.outgoing.fetch_add(1, Ordering::Relaxed);
    Connect { at, id, notify }
}

/// Whether there is anything the peer has not been sent.
fn behind(section: &Section, peer: &Peer) -> bool {
    peer.tables
        .iter()
        .any(|t| t.last_pushed != section.tables[t.at].table.local_update())
}

/// One run of a process which is not stopping. Returns when to run again.
fn running(
    shared: &Shared,
    section: &Section,
    state: &mut State,
    connects: &mut Vec<Connect>,
    now: u32,
) -> u32 {
    let mut next = 0;
    // For the case that the process we replace never connects.
    if state.resync_timeout == 0 {
        state.resync_timeout = tick::add(now, RESYNC);
    }
    if state.flags & resync::STATE == resync::FROM_LOCAL
        && (section.old_processes == 0 || tick::is_expired(state.resync_timeout, now))
        && state.flags & resync::ASSIGNED == 0
    {
        state.flags |= resync::LOCAL_FINISHED | resync::LOCAL_TIMEOUT;
        state.resync_timeout = tick::add(now, RESYNC);
    }
    for at in 0..section.peers.len() {
        acknowledge(section, state, at, now);
        if section.peers[at].local {
            continue;
        }
        let flags = state.flags;
        let peer = &mut state.peers[at];
        if peer.session.is_none() {
            let broke = matches!(
                peer.status,
                wire::CONNECTING | wire::SUCCESS | wire::CONNECTED
            );
            if peer.status == 0 || (broke && tick::is_expired(peer.reconnect, now)) {
                connects.push(create(section, peer, at, shared.stopping(), now));
            } else if !tick::is_expired(peer.reconnect, now) {
                next = first(next, peer.reconnect);
            }
        } else if peer.status == wire::SUCCESS {
            if flags & resync::STATE == resync::FROM_REMOTE
                && flags & resync::ASSIGNED == 0
                && peer.flags & flag::LEARN_NOT_UP_TO_DATE == 0
            {
                peer.learn_state = LearnState::Assigned;
                state.flags |= resync::ASSIGNED | resync::REMOTE_ASSIGNED;
                wake(peer);
            } else if behind(section, peer) {
                // What is sent says as much as a heartbeat would.
                peer.flags &= !flag::HEARTBEAT;
                peer.heartbeat = tick::add(now, HEARTBEAT);
                if tick::is_expired(peer.reconnect, now) {
                    peer.reconnect = tick::add(now, RECONNECT);
                }
                next = first(next, first(peer.reconnect, peer.heartbeat));
                wake(peer);
            } else {
                if tick::is_expired(peer.reconnect, now) {
                    if peer.flags & flag::ALIVE != 0 {
                        peer.flags &= !flag::ALIVE;
                        peer.reconnect = tick::add(now, RECONNECT);
                    } else {
                        // Not a word for a whole period.
                        peer.reconnect = tick::add(now, 50 + random() % 2000);
                        peer.heartbeat = 0;
                        section.shut_down(peer);
                        follow(section, state, at, now);
                        state.peers[at].no_heartbeats += 1;
                    }
                } else if tick::is_expired(peer.heartbeat, now) {
                    peer.heartbeat = tick::add(now, HEARTBEAT);
                    peer.flags |= flag::HEARTBEAT;
                    wake(peer);
                }
                let peer = &state.peers[at];
                next = first(next, first(peer.reconnect, peer.heartbeat));
            }
        }
    }
    if state.flags & resync::STATE == resync::FROM_REMOTE
        && state.flags & resync::ASSIGNED == 0
        && (tick::is_expired(state.resync_timeout, now) || section.peers.len() == 1)
    {
        state.flags |= resync::REMOTE_FINISHED | resync::REMOTE_TIMEOUT;
    }
    if state.flags & resync::STATE != resync::FINISHED
        && !tick::is_expired(state.resync_timeout, now)
    {
        next = first(next, state.resync_timeout);
    }
    next
}

/// One run of a stopping process (`__process_stopping_peer_sync`).
fn stopping(
    shared: &Shared,
    section: &Section,
    state: &mut State,
    seen: &mut bool,
    connects: &mut Vec<Connect>,
    now: u32,
) -> u32 {
    // C is told of the stop only once `grace` is over.
    let signal = shared.stops_proxies() && !std::mem::replace(seen, true);
    for at in 0..section.peers.len() {
        acknowledge(section, state, at, now);
        if signal {
            let peer = &mut state.peers[at];
            // The other end would do the same at once, and so on.
            peer.reconnect = tick::add(now, 50 + random() % 2000);
            if peer.session.is_some() {
                section.shut_down(peer);
                follow(section, state, at, now);
            }
        }
    }
    if signal {
        state.resync_timeout = tick::add(now, RESYNC);
        state.peers[section.local].reconnect = tick::add(now, 0);
    }
    let holds = || section.holds.load(Ordering::Acquire);
    let release = || {
        if section.holds.swap(false, Ordering::AcqRel) {
            section.released.store(true, Ordering::Release);
            shared.jobs.fetch_sub(1, Ordering::AcqRel);
            shared.released.notify_waiters();
        }
    };
    let finished = state.flags & resync::STATE == resync::FINISHED;
    let peer = &mut state.peers[section.local];
    let mut next = 0;
    if peer.flags & flag::LOCAL_TEACH_COMPLETE != 0 {
        release();
    } else if peer.session.is_none() {
        if state.resync_timeout == 0 {
            state.resync_timeout = tick::add(now, RESYNC);
        }
        let hopeful = matches!(
            peer.status,
            0 | wire::SUCCESS | wire::CONNECTED | wire::TRY_AGAIN
        );
        if finished && !tick::is_expired(state.resync_timeout, now) && hopeful {
            if !tick::is_expired(peer.reconnect, now) {
                next = first(next, peer.reconnect);
            } else if holds() {
                connects.push(create(section, peer, section.local, true, now));
            }
        } else {
            // The new process cannot be taught: stop without it.
            release();
        }
    } else if peer.status == wire::SUCCESS {
        state.resync_timeout = 0;
        if behind(section, peer) {
            wake(peer);
        }
    }
    next
}

async fn run(shared: Arc<Shared>, section: Arc<Section>) {
    let mut changes = shared.state.subscribe();
    let mut seen = false;
    let mut connects = Vec::new();
    loop {
        let now = crate::stick::now(shared.clock);
        let next = {
            let mut state = section.state.lock();
            state.runs = state.runs.wrapping_add(1);
            if shared.stopping() {
                stopping(&shared, &section, &mut state, &mut seen, &mut connects, now)
            } else {
                running(&shared, &section, &mut state, &mut connects, now)
            }
        };
        for connect in connects.drain(..) {
            spawn_local(session::outgoing(
                shared.clone(),
                section.clone(),
                connect.at,
                connect.id,
                connect.notify,
            ));
        }
        let wait = match next {
            0 => Duration::from_secs(3600),
            at => Duration::from_millis(tick::remain(now, at).max(1) as u64),
        };
        tokio::select! {
            () = sleep(wait) => {}
            () = section.wake.notified() => {}
            changed = changes.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}

/// Holds a process which a soft stop is to end until each section has taught
/// the one which replaces it or has given up (`dont_stop`).
pub(crate) fn hold(shared: &Shared) {
    for section in &shared.peers.sections {
        if !section.holds.swap(true, Ordering::AcqRel) {
            shared.jobs.fetch_add(1, Ordering::AcqRel);
        }
    }
}

/// Takes no connection to a section any more, before anything learns of the
/// stop, so that the one to the new process does not come back here.
pub(crate) fn unlisten(shared: &Shared) {
    for listener in &shared.listeners {
        if matches!(listener.owner, Owner::Peers { .. }) {
            listener.socket.lock().take();
        }
    }
}

/// Starts the task of every section, on the calling thread.
pub(crate) fn start(shared: &Arc<Shared>) {
    for section in &shared.peers.sections {
        spawn_local(run(shared.clone(), section.clone()));
    }
}
