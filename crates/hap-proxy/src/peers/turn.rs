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
use crate::trace::level;
use crate::trace::peers::{Of, St, event};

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
    // The run of one which ends the session is over once that is said.
    if !matches!(outcome, Turn::End(_)) && shared.logs.trace.on(crate::trace::peers::SOURCE) {
        let state = section.state.lock();
        Of::peer(shared, section, at, &state.peers[at], state.flags).run_ends();
    }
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
    Of::peer(shared, section, at, peer, flags).run_starts();
    let waiting = |peer: &Peer| {
        Of::peer(shared, section, at, peer, flags).state(
            event::IO,
            "src/peers.c:3358",
            "peer is waiting for sync task",
        );
    };
    if peer.flags & flag::WAIT_SYNC_ACK != 0 {
        return Turn::Held;
    }
    if peer.learn_state == LearnState::Assigned && config.local {
        peer.learn_state = LearnState::Processing;
        Of::peer(shared, section, at, peer, flags).state(
            event::IO,
            "src/peers.c:3379",
            "peer starts to learn",
        );
    }
    let mut taken = 0;
    let mut used = 0;
    let mut outcome = Turn::Wait;
    let events = event::IO | event::RX;
    while taken < section.max_updates {
        let of = Of::peer(shared, section, at, peer, flags);
        of.devel(events, "peer_recv_msg", "src/peers.c:2607", "entering");
        match wire::next_message(&input.buffer[used..], input.room) {
            Framed::Partial => {
                of.devel(events, "peer_recv_msg", "src/peers.c:2671", "leaving");
                break;
            }
            Framed::BadLength => {
                of.proto(
                    events | event::PROTO_ERR,
                    "src/peers.c:2639",
                    "malformed message: bad message length encoding",
                );
                return Turn::End(End::Protocol);
            }
            Framed::TooLong => {
                let mut of = of;
                if let Some(applet) = &mut of.applet {
                    applet.state = St::ErrSize;
                }
                of.proto(
                    events | event::PROTO_ERR,
                    "src/peers.c:2650",
                    "malformed message: too large length encoding",
                );
                return Turn::End(End::TooLong);
            }
            Framed::Message {
                class,
                kind,
                body,
                total,
            } => {
                let body = &input.buffer[used + body.0..used + body.1];
                used += total;
                taken += 1;
                // C says nothing of leaving with a message of two bytes.
                if class == wire::STICKTABLE {
                    of.devel(events, "peer_recv_msg", "src/peers.c:2660", "leaving");
                }
                of.devel(
                    events,
                    "peer_treat_awaited_msg",
                    "src/peers.c:2684",
                    "entering",
                );
                let control = events | event::CTRL;
                let said = |peer: &Peer, events, at_line, message| {
                    Of::peer(shared, section, at, peer, flags).proto(events, at_line, message);
                };
                let done = |peer: &Peer, events, at_line, message| {
                    Of::peer(shared, section, at, peer, flags).state(events, at_line, message);
                };
                let resync = event::RESYNC | event::CTRL;
                match class {
                    wire::CONTROL => match kind {
                        wire::RESYNC_REQUEST => {
                            said(
                                peer,
                                control,
                                "src/peers.c:2690",
                                "Resync request message received",
                            );
                            learn::resync_requested(peer);
                            done(
                                peer,
                                resync,
                                "src/peers.c:2702",
                                "peer elected to teach lesson to remote peer",
                            );
                        }
                        wire::RESYNC_FINISHED | wire::RESYNC_PARTIAL => {
                            let partial = kind == wire::RESYNC_PARTIAL;
                            let (said_at, heard, done_at, over) = if partial {
                                (
                                    "src/peers.c:2715",
                                    "Partial resync finished message received",
                                    "src/peers.c:2720",
                                    "partial resync finished",
                                )
                            } else {
                                (
                                    "src/peers.c:2705",
                                    "Full resync finished message received",
                                    "src/peers.c:2710",
                                    "Full resync finished",
                                )
                            };
                            said(peer, control, said_at, heard);
                            if learn::lesson_over(peer, partial) {
                                section.wake.notify_one();
                                done(peer, resync, done_at, over);
                            }
                        }
                        wire::RESYNC_CONFIRM => {
                            said(
                                peer,
                                control,
                                "src/peers.c:2727",
                                "Resync confirm message received",
                            );
                            if shared.stopping() {
                                peer.flags |= flag::LOCAL_TEACH_COMPLETE;
                                done(
                                    peer,
                                    resync,
                                    "src/peers.c:2733",
                                    "process stopping, stop any resync",
                                );
                                return Turn::End(End::Close);
                            }
                            learn::lesson_confirmed(peer);
                            done(peer, resync, "src/peers.c:2743", "Stop teaching");
                        }
                        wire::HEARTBEAT => {
                            said(
                                peer,
                                control,
                                "src/peers.c:2746",
                                "Heartbeat message received",
                            );
                            peer.reconnect = tick::add(now, 5000);
                            peer.rx_heartbeats += 1;
                        }
                        _ => {}
                    },
                    wire::STICKTABLE => {
                        let received = match kind {
                            wire::DEFINE => Some((
                                control,
                                "src/peers.c:2753",
                                "Table definition message received",
                            )),
                            wire::SWITCH => {
                                Some((control, "src/peers.c:2758", "Table switch message received"))
                            }
                            wire::UPDATE
                            | wire::INC_UPDATE
                            | wire::UPDATE_TIMED
                            | wire::INC_UPDATE_TIMED => Some((
                                events | event::UPDATE,
                                "src/peers.c:2768",
                                "Update message received",
                            )),
                            wire::ACK => Some((
                                events | event::ACK,
                                "src/peers.c:2777",
                                "Ack message received",
                            )),
                            _ => None,
                        };
                        if let Some((events, at_line, message)) = received {
                            said(peer, events, at_line, message);
                        }
                        let treats = Treats::of(kind);
                        if let Some(treats) = &treats {
                            let table = peer.remote_table.map(|t| &peer.tables[t]);
                            let of = Of::peer(shared, section, at, peer, flags);
                            // The definition is what says which table it is.
                            let table = table.filter(|_| kind != wire::DEFINE);
                            let of = table.map_or(of, |t| of.of_table(t));
                            of.devel(
                                events | treats.event,
                                treats.function,
                                treats.enter,
                                "entering",
                            );
                        }
                        if kind == wire::ACK && peer.flags & flag::TEACH_PROCESS != 0 {
                            Of::peer(shared, section, at, peer, flags).devel(
                                events | event::ACK,
                                "peer_treat_ackmsg",
                                "src/peers.c:2320",
                                "Ignore ack during teaching process",
                            );
                        }
                        let outcome = learn::table_message(section, peer, kind, body, now, later);
                        if kind == wire::ACK && peer.flags & flag::TEACH_PROCESS == 0 {
                            acked(Of::peer(shared, section, at, peer, flags), section, body);
                        }
                        let table = peer.remote_table.map(|t| &peer.tables[t]);
                        let of = Of::peer(shared, section, at, peer, flags);
                        let of = table.map_or(of, |t| of.of_table(t));
                        match outcome {
                            Ok(Some((at_line, message))) => {
                                of.proto(events | ignored(kind), at_line, message);
                            }
                            Ok(None) => {
                                if let (Some(treats), Some(table)) = (&treats, table) {
                                    treats.done(of, section, table);
                                }
                            }
                            Err(learn::Malformed((at_line, message))) => {
                                of.error(events | event::PROTO_ERR, at_line, message);
                                if let Some((treats, at_line)) =
                                    treats.as_ref().and_then(|t| Some((t.function, t.failed?)))
                                {
                                    // C: set before it is said.
                                    let mut of = of;
                                    if let Some(applet) = &mut of.applet {
                                        applet.state = St::ErrProto;
                                    }
                                    of.devel(
                                        events | event::PROTO_ERR,
                                        treats,
                                        at_line,
                                        "leaving in error",
                                    );
                                }
                                // That of an acknowledgement leaves as it
                                // always does.
                                if let Some(treats) = treats.filter(|t| t.event == event::ACK) {
                                    let mut of = Of::peer(shared, section, at, peer, flags);
                                    if let Some(applet) = &mut of.applet {
                                        applet.state = St::ErrProto;
                                    }
                                    of.devel(
                                        events | treats.event,
                                        treats.function,
                                        treats.leave,
                                        "leaving",
                                    );
                                }
                                return Turn::End(End::Protocol);
                            }
                        }
                        if let Some(treats) = &treats {
                            let table = peer.remote_table.map(|t| &peer.tables[t]);
                            let table = table.filter(|_| kind != wire::DEFINE);
                            let of = Of::peer(shared, section, at, peer, flags);
                            let of = table.map_or(of, |t| of.of_table(t));
                            of.devel(
                                events | treats.event,
                                treats.function,
                                treats.leave,
                                "leaving",
                            );
                        }
                    }
                    wire::RESERVED => {
                        let mut of = Of::peer(shared, section, at, peer, flags);
                        if let Some(applet) = &mut of.applet {
                            applet.state = St::ErrProto;
                        }
                        of.proto(
                            events | event::PROTO_ERR,
                            "src/peers.c:2784",
                            "malformed message: reserved",
                        );
                        return Turn::End(End::Protocol);
                    }
                    _ => {}
                }
                Of::peer(shared, section, at, peer, flags).devel(
                    events,
                    "peer_treat_awaited_msg",
                    "src/peers.c:2788",
                    "leaving",
                );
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
        waiting(peer);
        return outcome;
    }
    if peer.flags & flag::HEARTBEAT != 0 {
        if out
            .put(&wire::control(wire::CONTROL, wire::HEARTBEAT))
            .is_err()
        {
            return outcome;
        }
        let of = Of::peer(shared, section, at, peer, flags);
        of.proto(
            event::IO | event::TX | event::CTRL,
            "src/peers.c:1548",
            "send heartbeat message",
        );
        Of::peer(shared, section, at, peer, flags).sent();
        peer.flags &= !flag::HEARTBEAT;
        peer.tx_heartbeats += 1;
    }
    let mut teaching = Teaching {
        shared,
        at,
        flags,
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

/// The function of C which treats a message about a table, and where it says
/// that it is entered, has succeeded and is left.
struct Treats {
    function: &'static str,
    event: u64,
    enter: &'static str,
    done: Option<&'static str>,
    leave: &'static str,
    failed: Option<&'static str>,
}

impl Treats {
    fn of(kind: u8) -> Option<Treats> {
        Some(match kind {
            wire::UPDATE | wire::INC_UPDATE | wire::UPDATE_TIMED | wire::INC_UPDATE_TIMED => {
                Treats {
                    function: "peer_treat_updatemsg",
                    event: event::UPDATE,
                    enter: "src/peers.c:1878",
                    done: Some("src/peers.c:2278"),
                    leave: "src/peers.c:2282",
                    failed: Some("src/peers.c:2296"),
                }
            }
            wire::DEFINE => Treats {
                function: "peer_treat_definemsg",
                event: event::DEF,
                enter: "src/peers.c:2404",
                done: Some("src/peers.c:2575"),
                leave: "src/peers.c:2579",
                failed: Some("src/peers.c:2585"),
            },
            wire::SWITCH => Treats {
                function: "peer_treat_switchmsg",
                event: event::SWITCH,
                enter: "src/peers.c:2362",
                done: Some("src/peers.c:2375"),
                leave: "src/peers.c:2381",
                failed: None,
            },
            wire::ACK => Treats {
                function: "peer_treat_ackmsg",
                event: event::ACK,
                enter: "src/peers.c:2317",
                done: None,
                leave: "src/peers.c:2344",
                failed: None,
            },
            _ => return None,
        })
    }

    /// The message has been taken for `table`.
    fn done(&self, of: Of<'_>, section: &Section, table: &super::TableState) {
        let Some(at_line) = self.done else {
            return;
        };
        // Nothing is formatted for a source which is off.
        if !of.traced() {
            return;
        }
        let name = &section.tables[table.at].name;
        let name = String::from_utf8_lossy(name);
        let message = match self.event {
            event::UPDATE => format!(
                "Update message successfully processed (table={name}, updateid={})",
                table.last_get
            ),
            event::SWITCH => format!("table switch message successfully process (table={name})"),
            _ => format!("table definition message successfully process (table={name})"),
        };
        of.printf(level::DEVELOPER, self.event, at_line, &message);
    }
}

/// Says which table an acknowledgement was for.
fn acked(of: Of<'_>, section: &Section, body: &[u8]) {
    // Nothing is decoded for a source which is off.
    let Some((_, peer, _)) = of.peer.filter(|_| of.traced()) else {
        return;
    };
    let Some((id, _)) = hap_core::number::decode_varint(body).filter(|&(_, n)| body.len() >= n + 4)
    else {
        return;
    };
    let table = peer.tables.iter().find(|t| t.local_id as u64 == id);
    if let Some(table) = table {
        let name = String::from_utf8_lossy(&section.tables[table.at].name);
        let message = format!(
            "Ack message successfully process (table={name}, updateid={})",
            table.update
        );
        of.printf(
            level::DEVELOPER,
            event::IO | event::RX | event::ACK,
            "src/peers.c:2337",
            &message,
        );
    }
}

/// The event of a line which says why a message is passed over.
fn ignored(kind: u8) -> u64 {
    match kind {
        wire::DEFINE => event::DEF,
        _ => event::UPDATE,
    }
}
