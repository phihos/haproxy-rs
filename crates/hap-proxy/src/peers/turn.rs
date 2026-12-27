//! One turn over a session: the messages received are taken and what there is
//! to write is written.
//! C: peers.c: peer_io_handler(), peer_send_msgs()

use hap_core::freq::tick;
use hap_stick::Later;

use super::session::{End, Input, is_current};
use super::teach::{Output, Stop, Teaching};
use super::wire::{self, Framed};
use super::{LearnState, Peer, Section, flag, learn};
use crate::runtime::Shared;

/// What one turn over the session has come to.
pub(super) enum Turn {
    /// Nothing more to do before something happens.
    Wait,
    /// There is more to do.
    Again,
    End(End),
    /// Nothing is read or written until the section's task has seen to the
    /// peer.
    Held,
}

/// How many entries may wait for their place while a lesson is written: a peer
/// which asks for a new one with every turn would have them wait for ever.
const MOST_WAITING: usize = 1 << 16;

/// Gives the entries learnt their places among the updates.
pub(super) fn place(section: &Section, waiting: &mut Vec<Later>) {
    if !waiting.is_empty() {
        for entry in waiting.drain(..) {
            entry.place();
        }
        // Other peers may be taught them.
        section.wake.notify_one();
    }
}

/// Takes the messages received and writes what there is to write. What has been
/// learnt takes its place among the updates only afterwards, and a lesson which
/// is written over several turns does not get it: C's task which places the
/// entries does not run between them unless the lesson has to wait for the
/// peer.
/// C: stick_table.c: stktable_add_pend_updates()
pub(super) fn turn(
    shared: &Shared,
    section: &Section,
    at: usize,
    id: u64,
    input: &mut Input,
    out: &mut Output,
    later: &mut Vec<Later>,
) -> Turn {
    let outcome = exchange(shared, section, at, id, input, out, later);
    let teaching =
        matches!(outcome, Turn::Wait | Turn::Again) && is_teaching(&section.state.lock().peers[at]);
    if !teaching || later.len() >= MOST_WAITING {
        place(section, later);
    }
    outcome
}

/// A lesson is on its way.
fn is_teaching(peer: &Peer) -> bool {
    peer.flags & (flag::TEACH_PROCESS | flag::TEACH_FINISHED) == flag::TEACH_PROCESS
}

fn exchange(
    shared: &Shared,
    section: &Section,
    at: usize,
    id: u64,
    input: &mut Input,
    out: &mut Output,
    later: &mut Vec<Later>,
) -> Turn {
    let now = crate::stick::now(shared.clock);
    let config = &section.peers[at];
    let mut state = section.state.lock();
    let flags = state.flags;
    let peer = &mut state.peers[at];
    if !is_current(peer, id) {
        return Turn::End(End::Close);
    }
    if let Some(session) = &mut peer.session {
        session.turns = session.turns.wrapping_add(1);
    }
    if peer.flags & flag::WAIT_SYNC_ACK != 0 {
        return Turn::Held;
    }
    if peer.learn_state == LearnState::Assigned && config.local {
        peer.learn_state = LearnState::Processing;
    }
    let mut taken = 0;
    let mut used = 0;
    let mut outcome = Turn::Wait;
    while taken < section.max_updates {
        match wire::next_message(&input.buffer[used..], input.room) {
            Framed::Partial => break,
            Framed::BadLength => return Turn::End(End::Protocol),
            Framed::TooLong => return Turn::End(End::TooLong),
            Framed::Message {
                class,
                kind,
                body,
                total,
            } => {
                let body = &input.buffer[used + body.0..used + body.1];
                used += total;
                taken += 1;
                match class {
                    wire::CONTROL => match kind {
                        wire::RESYNC_REQUEST => learn::resync_requested(peer),
                        wire::RESYNC_FINISHED | wire::RESYNC_PARTIAL => {
                            if learn::lesson_over(peer, kind == wire::RESYNC_PARTIAL) {
                                section.wake.notify_one();
                            }
                        }
                        wire::RESYNC_CONFIRM => {
                            if shared.stopping() {
                                peer.flags |= flag::LOCAL_TEACH_COMPLETE;
                                return Turn::End(End::Close);
                            }
                            learn::lesson_confirmed(peer);
                        }
                        wire::HEARTBEAT => {
                            peer.reconnect = tick::add(now, 5000);
                            peer.rx_heartbeats += 1;
                        }
                        _ => {}
                    },
                    wire::STICKTABLE => {
                        if learn::table_message(section, peer, kind, body, now, later).is_err() {
                            return Turn::End(End::Protocol);
                        }
                    }
                    wire::RESERVED => return Turn::End(End::Protocol),
                    _ => {}
                }
                peer.flags |= flag::ALIVE;
                if peer.flags & flag::WAIT_SYNC_ACK != 0 {
                    break;
                }
            }
        }
    }
    input.buffer.drain(..used);
    if taken != 0 {
        section.wake.notify_one();
    }
    if taken >= section.max_updates {
        outcome = Turn::Again;
    }
    if peer.flags & flag::WAIT_SYNC_ACK != 0 {
        return outcome;
    }
    if peer.flags & flag::HEARTBEAT != 0 {
        if out
            .put(&wire::control(wire::CONTROL, wire::HEARTBEAT))
            .is_err()
        {
            return outcome;
        }
        peer.flags &= !flag::HEARTBEAT;
        peer.tx_heartbeats += 1;
    }
    let mut teaching = Teaching {
        section,
        config,
        peer,
        out,
        now,
    };
    match teaching.messages(flags, section.old_processes) {
        Ok(()) | Err(Stop::Full) => outcome,
        Err(Stop::Turn) => Turn::Again,
        Err(Stop::TooLong) => Turn::End(End::Close),
    }
}
