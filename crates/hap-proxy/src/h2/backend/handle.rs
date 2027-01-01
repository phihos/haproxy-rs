//! One stream of a connection to a server, as the proxy's stream uses it: the
//! request goes through it to the server and the response comes back. The
//! two directions run side by side and share it.
//! C: mux_h2.c: h2_snd_buf, h2s_snd_bhdrs, h2_rcv_buf, h2_shut, h2_detach

use hap_core::term_events::event;
use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::time::Duration;

use crate::runtime::timer::timeout;
use hap_http::h2::{
    MAX_STREAM_ID, Room, ServerName, Unsendable, flag, frame_type, head_ends_message,
    request_frames_in, request_head, trailer_frames,
};
use hap_http::message::{Block, Message};
use hap_sample::logformat::LogAddress;
use hap_tls::connection::ConnectionData;
use tokio::sync::Notify;

use super::super::conn::{
    Conn, ErrorCode, Flags, H2s, Link, Phase, Received, Seen, State as StreamState,
};
use super::super::stream::{Handed, hand_on};
use super::super::stream::{frame_room, send_data, take_head, turn};
use super::task;
use crate::runtime::ThreadInfo;
use crate::runtime::counters::h2;
use crate::server::ServerMux;
use crate::server::mux::Server;
use crate::stream::client::SendError;
use crate::trace::h2 as h2t;

impl Handle {
    /// The glitches of the connection.
    pub(crate) fn glitches(&self) -> Arc<AtomicU32> {
        self.link.borrow().glitches.clone()
    }
}

/// What of a stream the proxy's stream keeps beside its [`Handle`].
#[derive(Default)]
pub struct Ties {
    /// 0 until the request head has gone out.
    pub sid: Cell<u32>,
    /// The code of the server's RST_STREAM, kept when the stream goes.
    pub abort: Cell<Option<u64>>,
    /// What the endpoint was told, likewise.
    pub seen: Cell<Seen>,
}

pub struct Handle {
    server: Rc<Server>,
    /// The connection, which `server` holds too.
    link: Link,
    /// That of the stream and of the connection.
    thread: ThreadInfo,
    ties: Rc<Ties>,
    /// Told when it has, or will not.
    sent: Notify,
    /// Somebody has waited for that.
    awaited: Cell<bool>,
    /// The request cannot go out any more.
    refused: Cell<bool>,
    /// The stream of the proxy has left without shutting its end.
    unshut: Cell<bool>,
    /// Nothing else of its client is on the way, so that its request need
    /// not wait for others to be written with.
    alone: Cell<bool>,
    /// The end was shut while the stream of the proxy went on, so what it
    /// says is written before the connection goes.
    heard: Cell<bool>,
}

/// What [`drain`] moved.
pub(super) struct Drained {
    /// Anything at all.
    something: bool,
    /// Bytes of data.
    moved: usize,
    /// A head, whose place the next may take.
    heads: bool,
    tunnel: bool,
}

/// Moves what is queued for `stream` into `message` as far as there is room:
/// heads, then data up to `limit` bytes in the message, then trailers. An
/// error is a head or trailers too large for a message of their own.
pub(super) fn drain(
    stream: &mut H2s,
    message: &mut Message,
    tunnel: bool,
    limit: usize,
) -> Result<Drained, ()> {
    let mut something = false;
    let mut heads = false;
    while let Some(head) = stream.rx.heads.front_mut() {
        // One which has no room behind what is there goes in the next round;
        // alone it has to fit.
        if head.used() > message.free() && !message.is_empty() {
            break;
        }
        // C: h2_rcv_buf: an empty buffer is swapped with the stream's, which
        // keeps the blocks where the head was made with them.
        if message.is_empty() && message.capacity() == head.capacity() && !head.eom() {
            std::mem::swap(message, head);
            if !stream.rx.data.is_empty() {
                message.expect_blocks(1);
            }
        } else {
            // The head, then the data and what ends the message: the table
            // of blocks is made once.
            message.expect_blocks(head.blocks().count() + 2);
            for (block, _) in head.drain() {
                message.push(block).map_err(|_| ())?;
            }
        }
        stream.rx.heads.pop_front();
        (something, heads) = (true, true);
    }
    let tunnel = tunnel || stream.flags.tunnel;
    let mut moved = 0;
    while stream.rx.heads.is_empty()
        && let Some(chunk) = stream.rx.data.front_mut()
    {
        let most = chunk.len().min(limit.saturating_sub(message.used()));
        if most == 0 {
            break;
        }
        match hand_on(message, chunk, most, tunnel) {
            Handed::Nothing => {}
            Handed::Part(length) => {
                moved += length;
                break;
            }
            Handed::All(length) => {
                moved += length;
                stream.rx.data.pop_front();
                continue;
            }
        }
        let taken = message.push_data(&chunk[..most], tunnel);
        moved += taken;
        if taken < chunk.len() {
            chunk.drain(..taken);
            break;
        }
        stream.rx.data.pop_front();
    }
    stream.rx.length = stream.rx.length.saturating_sub(moved);
    something |= moved != 0;
    // Data and trailers come after the head.
    let drained = stream.rx.data.is_empty() && stream.rx.heads.is_empty();
    if drained && !message.eom() && !tunnel {
        if let Some(mut trailers) = stream.rx.trailers.take() {
            while let Some(block) = trailers.pop_front() {
                message.push(block).map_err(|_| ())?;
            }
            something = true;
        }
        if stream.flags.end_received {
            message.set_eom();
            something = true;
        }
    }
    Ok(Drained {
        something,
        moved,
        heads,
        tunnel,
    })
}

/// What one look for the response gave.
pub enum Taken {
    /// Something was added to the message.
    Something,
    /// Nothing yet.
    Nothing,
    /// The head could not be taken.
    Invalid,
    /// The stream or its connection is over before the response is.
    Failed,
}

impl Handle {
    pub(super) fn new(server: Rc<Server>, link: Link, thread: ThreadInfo) -> Handle {
        Handle {
            server,
            link,
            thread,
            ties: Rc::default(),
            sent: Notify::new(),
            awaited: Cell::new(false),
            refused: Cell::new(false),
            unshut: Cell::new(false),
            alone: Cell::new(false),
            heard: Cell::new(false),
        }
    }

    /// The request is to be sent again because of what the response says:
    /// nothing is shut, so the server is told nothing of this one
    /// (`do_l7_retry`, `sc_reset_endp`).
    pub fn leave_unshut(&self) {
        self.unshut.set(true);
    }

    /// The request is to be sent again for a failure, which has shut the
    /// stream before it is given up (`do_l7_retry`).
    pub fn shut_before_leaving(&self) {
        self.heard.set(true);
    }

    /// The stream is the only one its client has.
    pub fn set_alone(&self) {
        self.alone.set(true);
    }

    pub fn server(&self) -> &Rc<Server> {
        &self.server
    }

    pub(crate) fn mux(&self) -> ServerMux {
        ServerMux::H2(self.link.clone(), self.ties.clone())
    }

    pub(crate) fn probe(&self) -> Option<hap_net::Probe> {
        probe(&self.link)
    }

    pub fn tls(&self) -> Option<Arc<ConnectionData>> {
        self.link
            .borrow()
            .server
            .as_ref()
            .and_then(|s| s.lease.as_ref())
            .and_then(|l| l.tls.clone())
    }

    /// `ServerConn::late` of the connection.
    pub(crate) fn late(&self) -> Option<crate::server::tls::Late> {
        self.link
            .borrow()
            .server
            .as_ref()
            .and_then(|s| s.lease.as_ref())
            .and_then(|l| l.late.clone())
    }

    pub fn log_addresses(&self) -> (Option<LogAddress>, Option<LogAddress>) {
        self.link
            .borrow()
            .server
            .as_ref()
            .and_then(|s| s.lease.as_ref())
            .map_or((None, None), |l| l.log_addresses)
    }

    /// Sends the head at the start of `message`, which is taken off it. An
    /// upgrade waits for what the server allows.
    pub async fn send_head(
        &self,
        message: &mut Message,
        server_name: Option<(&[u8], &[u8])>,
        max_headers: usize,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        let result = self
            .head(message, server_name, max_headers, inactivity)
            .await;
        if result.is_err() {
            self.refused.set(true);
        }
        if self.awaited.get() {
            self.sent.notify_waiters();
        }
        result
    }

    async fn head(
        &self,
        message: &mut Message,
        server_name: Option<(&[u8], &[u8])>,
        max_headers: usize,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        loop {
            let Some(settled) = self.try_head(message, server_name, max_headers)? else {
                return Ok(());
            };
            let notified = settled.notified();
            match inactivity {
                Some(limit) => timeout(limit, notified)
                    .await
                    .map_err(|_| SendError::TimedOut)?,
                None => notified.await,
            }
        }
    }

    /// Opens the stream with its HEADERS; what to wait for if the server's
    /// SETTINGS are needed first.
    fn try_head(
        &self,
        message: &mut Message,
        server_name: Option<(&[u8], &[u8])>,
        max_headers: usize,
    ) -> Result<Option<Arc<Notify>>, SendError> {
        let mut conn = self.link.borrow_mut();
        let conn = &mut *conn;
        let Some(state) = conn.server.as_mut() else {
            return Err(SendError::Gone);
        };
        let id = (conn.max_id + 1) | 1;
        if conn.phase >= Phase::Error
            || id > MAX_STREAM_ID
            || conn.last_sid.is_some_and(|last| id > last)
        {
            return Err(SendError::Gone);
        }
        let settled = conn.phase != Phase::Settings;
        let head = match request_head(
            message,
            server_name.map(|(header, server)| ServerName {
                header,
                server: Some(server),
            }),
            settled,
            conn.peer_connect,
            max_headers,
        ) {
            Ok(head) => head,
            Err(Unsendable::AwaitSettings) => {
                state.awaited = true;
                return Ok(Some(state.settled.clone()));
            }
            Err(_) => {
                // C: `h2_snd_buf` fails the stream, which is told that the send
                // failed, then that it closed short of its end.
                let mut seen = self.ties.seen.get();
                seen.note(event::SND_ERR);
                seen.note(event::TRUNCATED_SHUTR);
                self.ties.seen.set(seen);
                return Err(SendError::Unwritable);
            }
        };
        let tunnel = head.tunnel();
        let ends = head_ends_message(message) && !tunnel;
        let room = Room {
            stream: id,
            end_stream: ends,
            table_size_update: conn.table_size_update && !conn.table_size_said,
            capacity: conn.config.bufsize,
            max_frame_size: conn.peer_frame_size as usize,
        };
        // Into the output where it is empty, which keeps its memory.
        let into = if conn.out.is_empty() {
            std::mem::take(&mut conn.out)
        } else {
            Vec::new()
        };
        let Ok(frames) = request_frames_in(into, &head, room) else {
            conn.trace(&h2t::HEADERS_TOO_LARGE_TO_FIT_IN_AN_EMPTY_BUFFER_7715, None);
            return Err(SendError::Unwritable);
        };
        let mut stream = state.new_stream(conn.config.initial_window);
        if !ends {
            stream.state = StreamState::Open;
        }
        stream.flags.end_sent = ends;
        stream.flags.more_data = head.more_data() && !head_ends_message(message);
        stream.flags.tunnel = tunnel;
        stream.flags.extended_connect = head.extended_connect;
        stream.flags.bodyless_response = head.bodyless_response();
        stream.upgrade = head.upgrade_protocol.to_vec();
        conn.streams.insert(id, stream);
        conn.open += 1;
        state.reserved = state.reserved.saturating_sub(1);
        conn.max_id = id;
        self.ties.sid.set(id);
        if conn.out.is_empty() {
            conn.out = frames;
        } else {
            conn.out.extend_from_slice(&frames);
        }
        if conn.table_size_update {
            conn.table_size_said = true;
        }
        // C: h2_wake
        if state.closed {
            conn.abort_stream(id, false);
        }
        if conn.traced() {
            conn.trace_head(&h2t::SENT_REQUEST, Some(id), message.blocks().next());
        }
        if ends {
            conn.trace(&h2t::SETTING_ES_ON_HEADERS_FRAME_7702, Some(id));
        }
        drop(head);
        take_head(message);
        // A request with nothing behind its head leaves from here. One with a
        // body leaves with what of it is there, in the task's turn.
        let now = ends && message.is_empty() && self.alone.get();
        if !(now && task::write_at_once(&self.server, conn)) {
            conn.wake.notify_one();
        }
        Ok(None)
    }

    /// Waits until the response says whether the tunnel is there. True if it
    /// was refused.
    async fn tunnel_answer(&self, inactivity: Option<Duration>) -> Result<(), SendError> {
        let sid = self.ties.sid.get();
        loop {
            let notify = {
                let conn = self.link.borrow();
                let Some(stream) = conn.streams.get(&sid) else {
                    return Err(SendError::Gone);
                };
                if conn.unsendable(stream) || stream.state >= StreamState::Error {
                    return Err(SendError::Gone);
                }
                if stream.flags.tunnel && stream.flags.headers_received {
                    return Ok(());
                }
                if stream.flags.tunnel_aborted && stream.flags.end_received {
                    None
                } else if !stream.flags.tunnel && !stream.flags.tunnel_aborted {
                    return Ok(());
                } else {
                    Some(stream.writable.clone())
                }
            };
            let Some(notify) = notify else {
                // Raw data for a tunnel which was refused.
                self.reset(ErrorCode::Cancel);
                return Err(SendError::Gone);
            };
            match inactivity {
                Some(limit) => timeout(limit, notify.notified())
                    .await
                    .map_err(|_| SendError::TimedOut)?,
                None => notify.notified().await,
            }
        }
    }

    /// Sends what follows the head.
    pub async fn send_body(
        &self,
        message: &mut Message,
        drop_trailers: bool,
        max_headers: usize,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        let sid = self.ties.sid.get();
        let link = &self.link;
        let ended = message.eom();
        enum Next {
            Data,
            Trailers,
            Other,
        }
        loop {
            let next = match message.blocks().next() {
                None => break,
                Some(Block::Data(_) | Block::Tunnel(_)) => Next::Data,
                Some(Block::Trailer(_) | Block::EndOfTrailers) => Next::Trailers,
                Some(_) => Next::Other,
            };
            match next {
                Next::Data => {
                    let tunnel = link
                        .borrow()
                        .streams
                        .get(&sid)
                        .is_some_and(|s| s.flags.tunnel || s.flags.tunnel_aborted);
                    if tunnel {
                        self.tunnel_answer(inactivity).await?;
                    }
                    let Some(Block::Data(data) | Block::Tunnel(data)) = message.pop_front() else {
                        break;
                    };
                    let tunnel = link
                        .borrow()
                        .streams
                        .get(&sid)
                        .is_some_and(|s| s.flags.tunnel);
                    let end = ended && message.is_empty() && !tunnel;
                    let alone = message.is_empty();
                    send_data(link, sid, &data, end, alone, false, inactivity).await?;
                }
                Next::Trailers => {
                    turn(link, sid, false, inactivity).await?;
                    let mut conn = link.borrow_mut();
                    let room = Room {
                        stream: sid,
                        end_stream: true,
                        table_size_update: conn.table_size_update && !conn.table_size_said,
                        capacity: conn.config.bufsize,
                        max_frame_size: conn.peer_frame_size as usize,
                    };
                    let Ok(frames) = trailer_frames(message, drop_trailers, max_headers, room)
                    else {
                        drop(conn);
                        self.reset(ErrorCode::InternalError);
                        return Err(SendError::Unwritable);
                    };
                    while message.pop_front().is_some() {}
                    // Only a HEADERS frame says the size of the table.
                    if frames.get(3) == Some(&frame_type::HEADERS) && conn.table_size_update {
                        conn.table_size_said = true;
                    }
                    conn.out.extend_from_slice(&frames);
                    if frames.get(3) == Some(&frame_type::HEADERS) {
                        conn.trace(&h2t::SENT_TRAILERS_HEADERS_FRAME, Some(sid));
                    }
                    conn.end_sent(sid);
                    conn.wake.notify_one();
                }
                Next::Other => {
                    message.pop_front();
                }
            }
        }
        // The end came with nothing to carry it.
        if ended {
            let pending = link.borrow().streams.get(&sid).is_some_and(|s| {
                !s.flags.end_sent && !s.flags.tunnel && s.state != StreamState::Closed
            });
            if pending {
                turn(link, sid, false, inactivity).await?;
                self.finish_writing();
            }
        }
        if let Some(stream) = link.borrow_mut().streams.get_mut(&sid)
            && ended
        {
            stream.flags.more_data = false;
        }
        Ok(())
    }

    /// How many bytes of a body of which `left` are announced go into one frame now. None where
    /// the body is not to be read for that: before the head, and into a tunnel.
    /// C: h2_nego_ff
    pub async fn reserve(
        &self,
        left: u64,
        inactivity: Option<Duration>,
    ) -> Result<Option<usize>, SendError> {
        let sid = self.ties.sid.get();
        let takes = self
            .link
            .borrow()
            .streams
            .get(&sid)
            .is_some_and(|s| !s.flags.tunnel_aborted && !s.flags.end_sent);
        if !takes {
            return Ok(None);
        }
        frame_room(&self.link, sid, left, inactivity)
            .await
            .map(Some)
    }

    /// Closes our side with an empty DATA frame.
    pub fn finish_writing(&self) {
        let sid = self.ties.sid.get();
        let mut conn = self.link.borrow_mut();
        if conn.streams.get(&sid).is_some_and(|s| {
            !s.flags.end_sent && !matches!(s.state, StreamState::Closed | StreamState::Error)
        }) {
            conn.frame(frame_type::DATA, flag::END_STREAM, sid, &[]);
            conn.end_sent(sid);
            conn.trace(&h2t::ES_FLAG_SET_ON_OUTGOING_FRAME, Some(sid));
            conn.wake.notify_one();
        }
    }

    /// Gives the stream up with RST_STREAM.
    fn reset(&self, code: ErrorCode) {
        let sid = self.ties.sid.get();
        let mut conn = self.link.borrow_mut();
        if super::open_stream(&conn, sid) {
            conn.end_reset(sid, code);
            if let Some(stream) = conn.streams.get_mut(&sid) {
                stream.flags.reset_sent = true;
                stream.gone = true;
            }
            conn.close(sid);
            conn.wake.notify_one();
        }
    }

    /// Waits for the head to have gone out, for good or not.
    pub async fn head_sent(&self) {
        loop {
            let sent = self.sent.notified();
            if self.ties.sid.get() != 0 || self.refused.get() {
                return;
            }
            self.awaited.set(true);
            sent.await;
        }
    }

    /// Moves what has arrived of the response into `message`, `limit` bytes
    /// of its body at most: the rules which follow need room in it.
    pub fn take(&self, message: &mut Message, tunnel: bool, limit: usize) -> Taken {
        let sid = self.ties.sid.get();
        if sid == 0 {
            // No response can come before the request has gone.
            return if self.refused.get() {
                Taken::Failed
            } else {
                Taken::Nothing
            };
        }
        let mut conn = self.link.borrow_mut();
        let conn = &mut *conn;
        let Some(stream) = conn.streams.get_mut(&sid) else {
            return Taken::Failed;
        };
        if stream.malformed {
            stream.seen.take_refused();
            // What was not looked at before the bad block counts as received.
            let _ = drain(stream, message, tunnel, limit);
            return Taken::Invalid;
        }
        // What waits behind the data is read before any of it is looked at.
        if stream.behind && conn.phase < Phase::Error && stream.state < StreamState::Error {
            stream.asked = true;
            conn.wake.notify_one();
            return Taken::Nothing;
        }
        let Ok(drained) = drain(stream, message, tunnel, limit) else {
            return Taken::Invalid;
        };
        let Drained {
            something,
            moved,
            heads,
            tunnel,
        } = drained;
        conn.held = conn.held.saturating_sub(moved);
        let over = stream.state >= StreamState::Error || stream.gone;
        let ended = stream.flags.end_received;
        // The end of a tunnel is its stream's end as soon as it takes it
        // (`h2s_propagate_term_flags`, `H2_SF_BODY_TUNNEL`).
        if ended && stream.flags.tunnel && !stream.seen.unread {
            stream.seen.note(event::SHUTR);
            stream.seen.unread = true;
        }
        if moved != 0 {
            conn.regrant(sid);
        }
        // What was taken makes room for a frame which waits for it. C wakes
        // its connection for no other (`H2_CF_DEM_SFULL`).
        if (moved != 0 || heads) && conn.held_up {
            conn.wake.notify_one();
        }
        // The end of the stream is looked at like what came before it.
        if something || over {
            stream_refused(conn, sid);
        }
        if something {
            Taken::Something
        } else if over || ended && tunnel {
            Taken::Failed
        } else {
            Taken::Nothing
        }
    }

    /// Whether something of the response waits to be taken, or nothing more
    /// will come.
    fn arrived(&self) -> Option<Arc<Notify>> {
        let conn = self.link.borrow();
        let stream = conn.streams.get(&self.ties.sid.get())?;
        // What happens to the whole connection reaches every stream.
        let unheard = stream.unheard
            && conn.phase < Phase::Error
            && conn.server.as_ref().is_some_and(|s| !s.closed);
        let waiting = unheard
            || stream.asked
                && !stream.gone
                && !stream.malformed
                && !stream.flags.end_received
                && stream.state < StreamState::Error
                && conn.phase < Phase::Error
            || stream.rx.heads.is_empty()
                && stream.rx.data.is_empty()
                && !stream.flags.end_received
                && !stream.malformed
                && !stream.gone
                && stream.state < StreamState::Error;
        waiting.then(|| stream.readable.clone())
    }

    /// Waits until there is something to take.
    pub async fn readable(&self) {
        if self.ties.sid.get() == 0 {
            self.head_sent().await;
            if self.ties.sid.get() == 0 {
                return;
            }
        }
        // What is there and was not taken has no room yet: as with a full
        // buffer, only what comes next is waited for.
        if self.has_more() {
            let readable = self.stream_notify();
            match readable {
                Some(notify) => notify.notified().await,
                None => std::future::pending().await,
            }
            return;
        }
        while let Some(notify) = self.arrived() {
            notify.notified().await;
        }
    }

    fn stream_notify(&self) -> Option<Arc<Notify>> {
        let conn = self.link.borrow();
        conn.streams
            .get(&self.ties.sid.get())
            .map(|s| s.readable.clone())
    }

    pub fn has_more(&self) -> bool {
        let conn = self.link.borrow();
        conn.streams.get(&self.ties.sid.get()).is_some_and(|s| {
            !s.asked && (!s.rx.heads.is_empty() || !s.rx.data.is_empty() || s.rx.trailers.is_some())
        })
    }

    /// Whether the server has said all it will and it was all taken.
    pub fn complete(&self) -> bool {
        let conn = self.link.borrow();
        conn.streams.get(&self.ties.sid.get()).is_some_and(|s| {
            s.flags.end_received
                && s.rx.heads.is_empty()
                && s.rx.data.is_empty()
                && s.rx.trailers.is_none()
        })
    }

    /// Whether the server ended a response which was short of its length.
    pub fn cut_short(&self) -> bool {
        let conn = self.link.borrow();
        conn.streams
            .get(&self.ties.sid.get())
            .is_some_and(|s| s.seen.cut)
    }

    /// Whether the stream or its connection has been reset short of the
    /// response (`SE_FL_ERROR`).
    pub fn in_error(&self) -> bool {
        let conn = self.link.borrow();
        conn.streams.get(&self.ties.sid.get()).is_some_and(|s| {
            !s.flags.end_received
                && (s.abort.is_some()
                    || s.state == StreamState::Error
                    || conn.phase >= Phase::Error)
        })
    }

    /// What the system has said of the connection, as it was made or read
    /// (`conn->err_code`).
    pub fn connection_error(&self) -> Option<hap_net::ErrorCode> {
        self.link.borrow().server.as_ref().and_then(|s| s.failure)
    }

    /// Whether the server closed a tunnel cleanly: a reset which the stream
    /// finds together with the end is an error.
    pub fn ended(&self) -> bool {
        self.link
            .borrow()
            .streams
            .get(&self.ties.sid.get())
            .is_some_and(|s| s.flags.end_received && !s.malformed && s.abort.is_none())
    }

    /// The server named the length of its body.
    pub fn content_length(&self) -> Option<u64> {
        let conn = self.link.borrow();
        conn.streams
            .get(&self.ties.sid.get())
            .and_then(|s| s.declared)
    }

    /// The hardening conditions met in the response.
    pub fn hardening(&self) -> (hap_http::h1::Hardening, hap_http::h1::Hardening) {
        let conn = self.link.borrow();
        conn.streams
            .get(&self.ties.sid.get())
            .map_or_else(Default::default, |s| s.hardening)
    }
}

/// See [`Seen::take_refused`].
fn stream_refused(conn: &mut Conn, sid: u32) {
    if let Some(stream) = conn.streams.get_mut(&sid) {
        stream.seen.take_refused();
    }
}

impl Drop for Handle {
    /// The stream of the proxy is over: the server is told how, if it does
    /// not know (`h2_shut`, `h2_detach`).
    fn drop(&mut self) {
        let sid = self.ties.sid.get();
        {
            let mut conn = self.link.borrow_mut();
            let conn = &mut *conn;
            let broken = conn.goaway_failed || conn.err_pending;
            // Nothing is said on a shared connection which ends with this
            // stream: nobody takes it, so what is queued goes with it. A
            // private one is kept by its session until that is written.
            let private = conn
                .server
                .as_ref()
                .and_then(|s| s.lease.as_ref())
                .is_some_and(|l| l.private);
            // A server which has only closed its side still reads what is
            // queued for it (`h2c_is_dead` waits for the buffer to empty).
            let half_closed =
                conn.phase < Phase::Error && conn.server.as_ref().is_some_and(|s| s.closed);
            let leaving = !private && conn.attached == 1 && conn.done_for() && !half_closed;
            // A connection of the session's own which has failed for what the
            // server said still writes what a stream which was woken for it
            // says on leaving.
            let failed = conn.phase >= Phase::Error;
            let told = private && conn.goaway_sent;
            let usable = (!leaving || self.heard.get()) && !broken && (!failed || told);
            if let Some(stream) = conn.streams.get(&sid) {
                self.ties.abort.set(stream.abort.map(u64::from));
                self.ties.seen.set(stream.seen);
                let flags = stream.flags;
                // C says which way it gives the stream up whether or not the
                // peer can still be told (`h2_do_shutw`).
                if !self.unshut.get()
                    && !flags.reset_sent
                    && (stream.state == StreamState::Error
                        || stream.state != StreamState::Closed
                            && !flags.end_sent
                            && flags.more_data)
                {
                    let site = if flags.more_data {
                        &h2t::SHUTW_BEFORE_END_OF_DATA_SENDING_CANCEL
                    } else {
                        &h2t::NO_HEADERS_SENT_YET_TRYING_A_RETRYABLE_ABORT_6265
                    };
                    conn.trace(site, Some(sid));
                }
                if usable
                    && (!failed || stream.state == StreamState::Error)
                    && !self.unshut.get()
                    && stream.state != StreamState::Closed
                    && !flags.reset_sent
                {
                    // Without more to come the request ends cleanly.
                    let code = if stream.state == StreamState::Error {
                        Some(stream.error)
                    } else if !flags.end_sent && !flags.more_data {
                        None
                    } else {
                        Some(ErrorCode::Cancel)
                    };
                    match code {
                        Some(code) => {
                            conn.end_reset(sid, code);
                            conn.close(sid);
                        }
                        None => {
                            conn.frame(frame_type::DATA, flag::END_STREAM, sid, &[]);
                            conn.end_sent(sid);
                            // What the response still had to say is not
                            // wanted.
                            if conn
                                .streams
                                .get(&sid)
                                .is_some_and(|s| s.state != StreamState::Closed)
                            {
                                conn.end_reset(sid, ErrorCode::Cancel);
                                conn.close(sid);
                            }
                        }
                    }
                }
                conn.close(sid);
                if let Some(stream) = conn.streams.remove(&sid) {
                    conn.held = conn.held.saturating_sub(stream.rx.length);
                    if let Some(state) = conn.server.as_mut() {
                        state.keep_stream(stream);
                    }
                }
                conn.senders.retain(|&s| s != sid);
            } else if sid == 0
                && let Some(state) = conn.server.as_mut()
            {
                state.reserved = state.reserved.saturating_sub(1);
                conn.counts[h2::OPEN_STREAMS] -= 1;
            }
            conn.attached = conn.attached.saturating_sub(1);
            conn.ping.stale = true;
            conn.wake_sender();
            // Among other streams the connection has something to do only
            // with what was just queued, or a frame which waited for this one.
            let kept = conn.attached == 0
                && conn.pending() == 0
                && !conn.done_for()
                && conn.phase < Phase::Error
                && conn.ping.interval.is_none()
                && conn
                    .server
                    .as_ref()
                    .is_some_and(|s| !s.closing && !s.unconnected && s.connecting.is_none());
            if (conn.attached == 0 && !kept) || !conn.out.is_empty() || conn.held_up {
                conn.wake.notify_one();
            }
        }
        task::flush_counts(self.server.shared(), &self.link);
        self.server.detached(self.thread);
        // C destroys at once a connection nobody keeps, and what was queued
        // for the stream (its reset) is never written.
        let mut conn = self.link.borrow_mut();
        let dropped = conn.attached == 0
            && !self.heard.get()
            && !conn.done_for()
            && conn.server.as_ref().is_some_and(|s| s.closing);
        if dropped {
            conn.out.clear();
        }
    }
}

impl H2s {
    /// A stream to a server whose HEADERS has gone out and ended the request.
    pub(super) fn sent(initial_window: u32) -> H2s {
        H2s::sent_with(initial_window, Received::default(), Default::default())
    }

    /// [`H2s::sent`] with the memory of one which has gone.
    pub(super) fn sent_with(
        initial_window: u32,
        rx: Received,
        (readable, writable): (Arc<Notify>, Arc<Notify>),
    ) -> H2s {
        H2s {
            state: StreamState::HalfClosedLocal,
            flags: Flags {
                headers_sent: true,
                end_sent: true,
                ..Flags::default()
            },
            error: ErrorCode::NoError,
            abort: None,
            window: 0,
            body_len: u64::MAX,
            declared: None,
            hardening: Default::default(),
            received_offset: 0,
            advertised: u64::from(initial_window),
            rx,
            started: true,
            settled: false,
            unparsed: false,
            overtaken: false,
            left_over: false,
            bare_end: false,
            data_read: 0,
            gone: false,
            errored: false,
            malformed: false,
            data_framed: false,
            unheard: false,
            behind: false,
            asked: false,
            seen: Default::default(),
            upgrade: Vec::new(),
            readable,
            writable,
        }
    }
}

/// What `term_events` is to say of a stream to a server: of its endpoint,
/// whether its response came in two goes, and whether the connection was
/// refused or cut by us.
pub(crate) struct ServerStream {
    pub seen: Seen,
    /// Never made (`CO_FL_ERROR` before the connection was there).
    pub unconnected: bool,
    /// The server's end of the connection has been read.
    pub closed: bool,
    /// The connection failed by an error of our own.
    pub failed: bool,
}

/// The client's connection ends with a stream which was on `link`. C destroys
/// a connection of the session's own with the session, and what was queued for
/// the stream (its reset) is never written.
pub(crate) fn client_leaves(link: &Link) {
    let mut conn = link.borrow_mut();
    let private = conn
        .server
        .as_ref()
        .and_then(|s| s.lease.as_ref())
        .is_some_and(|l| l.private);
    if private && conn.attached == 0 {
        conn.out.clear();
    }
}

pub(crate) fn server_stream(link: &Link, sid: u32, left: &Cell<Seen>) -> Option<ServerStream> {
    let conn = link.try_borrow().ok()?;
    let server = conn.server.as_ref()?;
    Some(ServerStream {
        seen: conn
            .streams
            .get(&sid)
            .map_or_else(|| left.get(), |s| s.seen),
        unconnected: server.unconnected,
        closed: server.closed,
        failed: conn.phase >= Phase::Error,
    })
}

/// To ask the system about the connection, once there is one.
pub(crate) fn probe(link: &Link) -> Option<hap_net::Probe> {
    let conn = link.try_borrow().ok()?;
    let lease = conn.server.as_ref().and_then(|s| s.lease.as_ref());
    lease.and_then(|l| l.probe.clone())
}
