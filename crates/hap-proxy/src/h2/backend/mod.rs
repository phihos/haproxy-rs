//! HTTP/2 to servers: one connection carries the streams of many clients at
//! once. A task reads and writes its frames ([`task`]); the streams of the
//! proxy use it through a [`Handle`]. A connection with room is found by the
//! streams of its own thread; one without streams waits among the idle ones of
//! its server, where another thread may take it over.
//! C: mux_h2.c, the backend side; backend.c: connect_server

mod handle;
pub(super) mod receive;
mod task;
#[cfg(test)]
mod tests;

use std::ops::{Deref, DerefMut};
use std::rc::Rc;
use std::sync::Arc;

use hap_net::Transport;
use tokio::sync::Notify;

use super::conn::{Config, Conn, H2s, Phase, State as StreamState};
use crate::runtime::ThreadInfo;
use crate::runtime::counters::h2;
use crate::server::idle::{Lease, Place};
use crate::server::mux::{Listing, Multiplexed, Server};
use crate::trace::h2 as h2t;

pub use super::conn::Link;
pub use handle::{Handle, Taken, Ties};
pub(crate) use handle::{ServerStream, client_leaves, probe, server_stream};
pub use task::{Parked, Pending, Sending, Setup, resume, reversed, start_check, start_connecting};

thread_local! {
    /// What stands in a kept stream while its own waits are moved.
    static NONE: Arc<Notify> = Arc::default();
}

/// What only a connection to a server has.
pub struct State {
    /// Streams which may be open at once (`streams_limit`), and the most we
    /// let the server say.
    pub limit: u32,
    hard: u32,
    /// Streams attached whose request has not gone out (`nb_reserved`).
    pub reserved: u32,
    /// Streams the connection has had (`stream_cnt`).
    stream_count: u32,
    /// `max-reuse`
    max_reuse: i32,
    /// What the lists of the server know of it.
    pub listing: Listing,
    /// The TCP connection is not there yet, which keeps it from the other
    /// streams of its session (`CO_FL_WAIT_XPRT`).
    pub unconnected: bool,
    /// The error of the socket (`conn->err_code`).
    pub failure: Option<hap_net::ErrorCode>,
    /// The socket was accepted: a reversed connection, which is not reset
    /// when it is closed.
    pub accepted: bool,
    /// Told when the server's first SETTINGS are in, or cannot come.
    pub settled: Arc<Notify>,
    /// A stream has waited for them.
    pub awaited: bool,
    /// A write by a stream has failed: the task is to take it as its own.
    pub write_failed: bool,
    /// The last stream to leave, whose memory the next one takes.
    spare: Option<Box<H2s>>,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("limit", &self.limit)
            .field("reserved", &self.reserved)
            .field("listed", &self.listed)
            .finish_non_exhaustive()
    }
}

impl State {
    pub(super) fn new(
        config: &Config,
        max_reuse: i32,
        place: Place,
        lease: Option<Lease>,
    ) -> State {
        State {
            limit: config.streams,
            hard: config.streams,
            reserved: 0,
            stream_count: 0,
            max_reuse,
            listing: Listing::new(place, lease),
            unconnected: false,
            failure: None,
            accepted: false,
            settled: Arc::new(Notify::new()),
            awaited: false,
            write_failed: false,
            spare: None,
        }
    }

    /// A stream whose HEADERS has gone out and ended the request.
    fn new_stream(&mut self, initial_window: u32) -> Box<H2s> {
        let Some(mut stream) = self.spare.take() else {
            return Box::new(H2s::sent(initial_window));
        };
        let waits = (
            std::mem::replace(&mut stream.readable, NONE.with(Arc::clone)),
            std::mem::replace(&mut stream.writable, NONE.with(Arc::clone)),
        );
        let mut rx = std::mem::take(&mut stream.rx);
        rx.data.clear();
        rx.heads.clear();
        rx.length = 0;
        rx.trailers = None;
        *stream = H2s::sent_with(initial_window, rx, waits);
        stream
    }

    /// Keeps the memory of a stream which has left, unless something still
    /// waits for it.
    fn keep_stream(&mut self, mut stream: Box<H2s>) {
        if self.spare.is_some()
            || Arc::strong_count(&stream.readable) != 1
            || Arc::strong_count(&stream.writable) != 1
        {
            return;
        }
        // Nothing which was said for this stream is left for the next.
        for notify in [&stream.readable, &stream.writable] {
            std::pin::pin!(notify.notified()).enable();
        }
        stream.rx.data.clear();
        stream.rx.heads.clear();
        stream.rx.trailers = None;
        stream.upgrade = Vec::new();
        self.spare = Some(stream);
    }

    /// `SETTINGS_MAX_CONCURRENT_STREAMS` of the server.
    pub(super) fn set_limit(&mut self, value: u32) {
        self.limit = value.min(self.hard);
    }
}

impl Deref for State {
    type Target = Listing;

    fn deref(&self) -> &Listing {
        &self.listing
    }
}

impl DerefMut for State {
    fn deref_mut(&mut self) -> &mut Listing {
        &mut self.listing
    }
}

impl Multiplexed for Conn {
    fn listing(&self) -> Option<&Listing> {
        self.server.as_deref().map(|s| &s.listing)
    }

    fn listing_mut(&mut self) -> Option<&mut Listing> {
        self.server.as_deref_mut().map(|s| &mut s.listing)
    }

    fn room(&self) -> u32 {
        self.available()
    }

    fn done_for(&self) -> bool {
        Conn::done_for(self)
    }

    fn refuses(&self) -> bool {
        self.server
            .as_ref()
            .is_some_and(|s| s.closed && (self.broken || self.phase >= Phase::Failed))
    }

    fn errored(&self) -> bool {
        self.broken
            && self
                .server
                .as_ref()
                .is_some_and(|s| s.closed && !s.unconnected)
    }

    fn attached(&self) -> usize {
        self.attached as usize
    }

    fn is_unconnected(&self) -> bool {
        self.server.as_ref().is_some_and(|s| s.unconnected)
    }

    fn fail_silently(&mut self) {
        self.goaway_failed = true;
    }

    fn wake(&self) {
        self.wake.notify_one();
    }

    fn keeps_claim(&self) -> bool {
        // With `idle-ping` the task sets its timer by who is there, a
        // connection still being made its limit, and what waits to be written
        // the time it has to go.
        self.ping.interval.is_none() && !self.is_unconnected() && self.pending() == 0
    }
}

impl Conn {
    fn server_state(&self) -> Option<&State> {
        self.server.as_deref()
    }

    /// Whether no further stream can be opened on a connection to a server
    /// (`h2c_reached_last_stream`).
    fn no_new_stream(&self) -> bool {
        self.last_sid.is_some() || self.max_id >= hap_http::h2::MAX_STREAM_ID
    }

    /// How many more streams the connection may take (`h2_avail_streams`).
    pub fn available(&self) -> u32 {
        let Some(state) = self.server_state() else {
            return 0;
        };
        // C: h2_avail_streams
        if self.no_new_stream() || self.phase >= Phase::Error || state.closing {
            return 0;
        }
        let used = self.open.saturating_add(state.reserved);
        let ids = (hap_http::h2::MAX_STREAM_ID - self.max_id) / 2;
        let mut free = state
            .limit
            .saturating_sub(used)
            .min(ids.saturating_sub(state.reserved + 1));
        if free > 0 && state.max_reuse >= 0 {
            let max = state.max_reuse as u32;
            let left = if state.stream_count <= max {
                max - state.stream_count + 1
            } else {
                0
            };
            free = free.min(left);
        }
        free
    }

    /// Whether the connection is of no more use once its streams are gone
    /// (`h2c_is_dead`).
    pub fn done_for(&self) -> bool {
        let closed = self.server_state().is_some_and(|s| s.closed);
        closed
            || self.err_pending
            || self.phase >= Phase::Failed
            || self.no_new_stream()
            || self.goaway_failed
    }
}

/// Takes a stream of the connection (`h2_attach`).
pub fn attach(server: &Rc<Server>, link: &Link, thread: ThreadInfo) -> Option<Handle> {
    {
        let mut conn = link.borrow_mut();
        let conn = &mut *conn;
        if conn.available() < 1 {
            return None;
        }
        conn.attached += 1;
        let state = conn.server.as_mut()?;
        state.reserved += 1;
        state.stream_count += 1;
        conn.count(h2::OPEN_STREAMS);
        conn.count(h2::STREAMS);
        conn.trace(&h2t::CREATED_NEW_BACK_STREAM, None);
    }
    task::flush_counts(server.shared(), link);
    Some(Handle::new(server.clone(), link.clone(), thread))
}

/// Whether the transport speaks HTTP/2 by what its handshake agreed on.
pub fn negotiated(transport: &Transport) -> bool {
    transport
        .tls()
        .is_some_and(|tls| tls.alpn_protocol() == Some(b"h2"))
}

/// Whether the stream `sid` is still one the peer may be told of.
pub(super) fn open_stream(conn: &Conn, sid: u32) -> bool {
    conn.streams
        .get(&sid)
        .is_some_and(|s| s.state != StreamState::Closed)
}
