//! The streams of one connection (`mux_quic.c`, `quic_stream.c`,
//! `quic_fctl.c`), without sockets and without HTTP/3: [`Mux`] implements the
//! connection's [`Streams`](crate::connection::Streams) and gives the
//! application protocol its side.
//!
//! The application is driven by [`Mux::poll_event`], reads with [`Mux::read`]
//! and [`Mux::consume`], writes with [`Mux::write`] and, once it has dealt
//! with what a datagram brought, calls [`Mux::process`], which forgets the
//! streams that are over. Data not read by then is dropped with its stream,
//! as C does.
//!
//! - `app.rs`: that side.
//! - `rx.rs`: the frames of the peer.
//! - `released.rs`: streams released before their end.
//! - `tx.rs`: the buffers of data to send, kept until acknowledged.
//! - `send.rs`: building the frames, losses and acknowledgements.
//!
//! What a peer can make grow is bounded by what was announced to it: streams
//! by the stream limits, receive buffers by the flow control windows, and
//! sent data by the congestion window.

mod app;
mod buffer;
mod dump;
mod watch;
pub use dump::{Buffers, Descriptor, Received, Sent, StreamDump};
pub use watch::{Step, Watch};
mod elasticity;
mod released;
mod rx;
mod segments;
mod send;
#[cfg(test)]
mod tests;
mod tx;

use std::collections::VecDeque;

use crate::Side;
use crate::connection::{Refused, Streams};
use crate::error::ConnectionError;
use crate::frame::Frame;
use crate::id_map::IdMap;
use crate::transport_params::TransportParameters;

pub use app::{Event, OpenError};
pub use elasticity::{Elasticity, Load};
pub use send::Record;

use tx::TxStream;

/// What the streams need beside the transport parameters.
#[derive(Clone, Debug)]
pub struct Settings {
    /// `tune.bufsize`
    pub bufsize: u32,
    /// `tune.bufsize.small`, the buffers for the head of a message; 0 has
    /// none.
    pub small: u32,
    /// `tune.quic.*.cc.max-frame-loss`
    pub max_frame_loss: u32,
    /// `tune.quic.fe.stream.max-total`, frontend only; 0 is no limit.
    pub max_total_streams: u64,
    /// `tune.streams-elasticity`, frontend only; `None` if it is 0.
    pub elasticity: Option<Elasticity>,
}

/// The states of a stream (`enum qcs_state`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Idle,
    Open,
    HalfClosedLocal,
    HalfClosedRemote,
    Closed,
}

/// The flags of a stream (`QC_SF_*`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Flags {
    size_known: bool,
    fin: bool,
    /// The application waits for room in the send buffer.
    blocked_room: bool,
    detached: bool,
    /// Its send buffers are not held to the congestion window.
    unrestricted: bool,
    read_aborted: bool,
    to_reset: bool,
    to_stop_sending: bool,
    received_reset: bool,
}

/// Flow control for what we send (`struct quic_fctl`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Credit {
    limit: u64,
    /// What has been sent.
    real: u64,
    /// What has been accepted from the application, which may pass the limit
    /// once.
    soft: u64,
}

impl Credit {
    fn new(limit: u64) -> Self {
        Self {
            limit,
            real: 0,
            soft: 0,
        }
    }

    fn real_blocked(&self) -> bool {
        self.real >= self.limit
    }

    fn soft_blocked(&self) -> bool {
        self.soft >= self.limit
    }

    /// `qfctl_set_max()`: whether the soft and the real offset are no longer
    /// blocked, `None` if the limit did not rise.
    fn raise(&mut self, value: u64) -> Option<(bool, bool)> {
        if self.limit >= value {
            return None;
        }
        let soft = self.soft >= self.limit && self.soft < value;
        let real = self.real == self.limit && self.real < value;
        self.limit = value;
        Some((soft, real))
    }

    fn window(&self) -> u64 {
        self.limit.saturating_sub(self.real)
    }
}

/// One stream of the mux (`struct qcs`). What is sent is in [`TxStream`],
/// which may outlive it.
#[derive(Debug)]
struct Stream {
    state: State,
    flags: Flags,
    /// The application holds it (`qcs_sc()`).
    attached: bool,
    /// What a peer's RESET_STREAM or STOP_SENDING closes the connection with,
    /// for a stream which must not be closed.
    critical: Option<u64>,

    /// Read offset and highest offset received.
    offset: u64,
    offset_max: u64,
    buffers: buffer::RxBufs,
    buffers_most: usize,
    /// The limit announced and the one before the last raise.
    max_data: u64,
    max_data_base: u64,
    /// The pending MAX_STREAM_DATA frame, by its number.
    max_data_frame: Option<u64>,

    credit: Credit,
    /// The codes of RESET_STREAM and STOP_SENDING.
    reset_code: u64,
    stop_code: u64,

    /// Places in the queues.
    send_at: Option<i64>,
    credit_wait_at: Option<i64>,
    room_wait_at: Option<i64>,
    purge_at: Option<i64>,
    events_at: Option<i64>,
    events: app::Pending,
    /// What could be read when the peer reset the stream: C has decoded it as
    /// it came, before the reset.
    left: Vec<u8>,
}

impl Stream {
    fn new(max_data: u64, credit: u64) -> Self {
        Self {
            state: State::Idle,
            flags: Flags::default(),
            attached: false,
            critical: None,
            offset: 0,
            offset_max: 0,
            buffers: Vec::new(),
            buffers_most: 0,
            max_data,
            max_data_base: 0,
            max_data_frame: None,
            credit: Credit::new(credit),
            reset_code: 0,
            stop_code: 0,
            send_at: None,
            credit_wait_at: None,
            room_wait_at: None,
            purge_at: None,
            events_at: None,
            events: app::Pending::default(),
            left: Vec::new(),
        }
    }

    fn closed_local(&self) -> bool {
        matches!(self.state, State::HalfClosedLocal | State::Closed)
    }

    fn closed_remote(&self) -> bool {
        matches!(self.state, State::HalfClosedRemote | State::Closed)
    }

    fn idle(&self) -> bool {
        self.state == State::Idle
    }

    /// `qcs_idle_open()`
    fn open(&mut self) {
        if self.state == State::Idle {
            self.state = State::Open;
        }
    }

    /// `qcs_is_completed()`
    fn completed(&self) -> bool {
        (self.state == State::Closed && !self.attached)
            || (self.closed_local() && self.flags.detached && !self.flags.to_stop_sending)
    }
}

/// An ordered list of stream IDs, with the place of each kept by its owner.
#[derive(Debug, Default)]
struct Queue {
    items: IdMap<i64, u64, 1>,
    front: i64,
    back: i64,
}

impl Queue {
    fn push_back(&mut self, id: u64) -> i64 {
        self.back += 1;
        self.items.insert(self.back, id);
        self.back
    }

    fn push_front(&mut self, id: u64) -> i64 {
        self.front -= 1;
        self.items.insert(self.front, id);
        self.front
    }

    fn remove(&mut self, at: &mut Option<i64>) {
        if let Some(at) = at.take() {
            self.items.remove(&at);
        }
    }

    fn first(&self) -> Option<u64> {
        self.items.values().next().copied()
    }

    fn after(&self, at: Option<i64>) -> Option<(i64, u64)> {
        let from = at.map_or(i64::MIN, |at| at.saturating_add(1));
        self.items.first_from(from).map(|(at, &id)| (at, id))
    }
}

/// The limits which we set and the peer must keep (`qcc->lfctl`).
#[derive(Clone, Copy, Debug, Default)]
struct Local {
    streams_bidi_init: u64,
    /// The streams the peer may have open at once.
    streams_bidi_window: u64,
    streams_bidi: u64,
    /// Bidirectional streams of the peer closed since the last MAX_STREAMS.
    closed_bidi: u64,
    streams_uni: u64,
    stream_data_bidi_local: u64,
    stream_data_bidi_remote: u64,
    stream_data_uni: u64,
    max_data: u64,
    max_data_init: u64,
    received: u64,
    consumed: u64,
}

/// The limits which the peer sets (`qcc->rfctl`).
#[derive(Clone, Copy, Debug, Default)]
struct Remote {
    streams_uni: u64,
    streams_bidi: u64,
    stream_data_bidi_local: u64,
    stream_data_bidi_remote: u64,
    stream_data_uni: u64,
}

/// The streams of one connection (`struct qcc`).
pub struct Mux {
    side: Side,
    settings: Settings,
    local: Local,
    remote: Remote,
    credit: Credit,
    streams: IdMap<u64, Box<Stream>>,
    tx: IdMap<u64, TxStream>,
    /// Where the data of a frame is put together when it is in two pieces of
    /// a send buffer.
    joined: Vec<u8>,
    /// The time of the turn, which new send descriptors keep.
    now_ms: u32,
    /// The bytes of send buffers which count against the window.
    in_flight: u64,
    /// The congestion window.
    window: u64,
    window_full: bool,
    /// QMux: see [`Self::set_reliable`].
    reliable: bool,
    largest_bidi_remote: u64,
    largest_uni_remote: u64,
    next_bidi: u64,
    next_uni: u64,
    /// Streams with something to send, RESET_STREAM and STOP_SENDING first.
    sending: Queue,
    /// Streams waiting for connection flow control, and for a buffer.
    credit_waiters: Queue,
    room_waiters: Queue,
    purge: Queue,
    /// Streams forgotten so far.
    freed: u64,
    /// Those of them of which more may be counted for the connection.
    released: released::Released,
    /// How much of the connection's credit [`Mux::take_sent`] has told of.
    told: u64,
    events: Queue,
    /// MAX_DATA, MAX_STREAM_DATA and MAX_STREAMS frames to send, by number.
    control: VecDeque<(u64, send::Control)>,
    control_count: u64,
    /// STREAM frames planned and not sent (`qcc->tx.frms`).
    pending: VecDeque<send::Planned>,
    /// Frames to send again.
    lost: VecDeque<Record>,
    error: Option<ConnectionError>,
    /// Frames refused because a gap would be too small.
    gap_limit: u64,
    watch: Option<Watch>,
    /// Frames are cut wherever the room ends, as in the recorded cases of the
    /// tests.
    #[cfg(test)]
    cuts_anywhere: bool,
}

impl std::fmt::Debug for Mux {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mux")
            .field("side", &self.side)
            .field("streams", &self.streams.len())
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl Mux {
    /// The connection's and the streams' limits on what is sent.
    #[cfg(test)]
    pub(crate) fn send_limits(&self) -> [u64; 4] {
        [
            self.credit.limit,
            self.remote.stream_data_bidi_local,
            self.remote.stream_data_bidi_remote,
            self.remote.streams_bidi,
        ]
    }

    /// `local` are the transport parameters we announce.
    pub fn new(side: Side, local: &TransportParameters, settings: Settings) -> Self {
        let server = side == Side::Server;
        let mux = Self {
            side,
            settings,
            local: Local {
                streams_bidi_init: local.initial_max_streams_bidi,
                streams_bidi_window: local.initial_max_streams_bidi,
                streams_bidi: local.initial_max_streams_bidi,
                closed_bidi: 0,
                streams_uni: local.initial_max_streams_uni,
                stream_data_bidi_local: local.initial_max_stream_data_bidi_local,
                stream_data_bidi_remote: local.initial_max_stream_data_bidi_remote,
                stream_data_uni: local.initial_max_stream_data_uni,
                max_data: local.initial_max_data,
                max_data_init: local.initial_max_data,
                received: 0,
                consumed: 0,
            },
            remote: Remote::default(),
            credit: Credit::default(),
            streams: IdMap::default(),
            tx: IdMap::default(),
            in_flight: 0,
            window: 0,
            window_full: false,
            reliable: false,
            released: released::Released::default(),
            largest_bidi_remote: u64::from(!server),
            largest_uni_remote: if server { 2 } else { 3 },
            next_bidi: u64::from(server),
            next_uni: if server { 3 } else { 2 },
            sending: Queue::default(),
            credit_waiters: Queue::default(),
            room_waiters: Queue::default(),
            purge: Queue::default(),
            freed: 0,
            told: 0,
            events: Queue::default(),
            control: VecDeque::new(),
            control_count: 0,
            pending: VecDeque::new(),
            joined: Vec::new(),
            lost: VecDeque::new(),
            error: None,
            gap_limit: 0,
            watch: None,
            #[cfg(test)]
            cuts_anywhere: false,
            now_ms: 0,
        };
        if let Some(elasticity) = mux.elasticity() {
            elasticity.commit(mux.extra_streams());
        }
        mux
    }

    /// Only frontend connections take part.
    fn elasticity(&self) -> Option<&Elasticity> {
        self.settings.elasticity.as_ref().filter(|_| self.server())
    }

    /// The streams of the window beyond the first one.
    fn extra_streams(&self) -> u64 {
        self.local.streams_bidi_window.saturating_sub(1)
    }

    fn server(&self) -> bool {
        self.side == Side::Server
    }

    /// Whether `id` is a stream which we open.
    fn is_local(&self, id: u64) -> bool {
        (id & 1 != 0) == self.server()
    }

    /// Tells of the stream `id` if it is about to be opened; the caller opens
    /// it (`qcs_idle_open()`), with the lookup it makes anyway.
    #[cold]
    #[inline(never)]
    fn opening(&self, id: u64) {
        if self.streams.get(&id).is_some_and(|s| s.idle()) {
            self.tell(Step::Opening, Some(id));
        }
    }

    fn fail(&mut self, code: u64) -> Refused {
        let error = ConnectionError::transport(code);
        self.error.get_or_insert(error);
        Refused::Close(error)
    }

    /// A new stream `id` (`qcs_new()`).
    fn insert(&mut self, id: u64) {
        let local = self.is_local(id);
        let uni = id & 2 != 0;
        let (max_data, credit) = match (uni, local) {
            (false, true) => (
                self.local.stream_data_bidi_local,
                self.remote.stream_data_bidi_remote,
            ),
            (false, false) => (
                self.local.stream_data_bidi_remote,
                self.remote.stream_data_bidi_local,
            ),
            (true, true) => (0, self.remote.stream_data_uni),
            (true, false) => (self.local.stream_data_uni, 0),
        };
        self.streams
            .insert(id, Box::new(Stream::new(max_data, credit)));
        // Only what we may send on has send buffers.
        if local || !uni {
            self.tx.insert(id, TxStream::new(self.now_ms));
        }
        self.tell(Step::Created, Some(id));
    }

    /// `qcs_close_remote()`
    fn close_remote(&mut self, id: u64) {
        self.tell(Step::ClosingRemote, Some(id));
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        // A detached stream may count as over once closed for sending.
        if stream.completed() || stream.closed_remote() {
            return;
        }
        stream.state = if id & 2 == 0 && stream.state != State::HalfClosedLocal {
            State::HalfClosedRemote
        } else {
            State::Closed
        };
        // STOP_SENDING is of no use any more.
        if stream.state == State::Closed && stream.flags.to_stop_sending {
            stream.flags.to_stop_sending = false;
            self.sending.remove(&mut stream.send_at);
        }
        if stream.completed() {
            self.sending.remove(&mut stream.send_at);
            self.queue_purge(id, Step::PurgeReceived);
        }
    }

    /// `qcs_close_local()`
    fn close_local(stream: &mut Stream, id: u64) {
        stream.state = if id & 2 == 0 && stream.state != State::HalfClosedRemote {
            State::HalfClosedLocal
        } else {
            State::Closed
        };
    }

    fn queue_purge(&mut self, id: u64, why: Step) {
        self.tell(why, Some(id));
        if let Some(stream) = self.streams.get_mut(&id)
            && stream.purge_at.is_none()
        {
            stream.purge_at = Some(self.purge.push_back(id));
        }
    }

    /// Removes the stream from all lists and gives up its receive buffers
    /// (`qcs_free()`); what it sent stays until acknowledged.
    fn free(&mut self, id: u64) {
        if self.watch.is_some() && self.streams.contains_key(&id) {
            self.tell(Step::Releasing, Some(id));
        }
        let Some(mut stream) = self.streams.remove(&id) else {
            return;
        };
        self.sending.remove(&mut stream.send_at);
        self.credit_waiters.remove(&mut stream.credit_wait_at);
        self.room_waiters.remove(&mut stream.room_wait_at);
        self.purge.remove(&mut stream.purge_at);
        self.events.remove(&mut stream.events_at);
        self.release_tx(id, stream.credit.real);
        self.freed += 1;
    }
}

impl Drop for Mux {
    fn drop(&mut self) {
        if let Some(elasticity) = self.elasticity() {
            elasticity.release(self.extra_streams());
        }
    }
}

impl Streams for Mux {
    type Record = Record;

    fn set_time(&mut self, now_ms: u32) {
        self.now_ms = now_ms;
    }

    fn peer_parameters(&mut self, peer: &TransportParameters) {
        self.remote = Remote {
            streams_uni: peer.initial_max_streams_uni,
            streams_bidi: peer.initial_max_streams_bidi,
            stream_data_bidi_local: peer.initial_max_stream_data_bidi_local,
            stream_data_bidi_remote: peer.initial_max_stream_data_bidi_remote,
            stream_data_uni: peer.initial_max_stream_data_uni,
        };
        self.credit.raise(peer.initial_max_data);
    }

    fn congestion_window(&mut self, bytes: u64) {
        self.set_window(bytes);
    }

    fn receive(&mut self, frame: &Frame<'_>) -> Result<(), Refused> {
        self.receive_frame(frame)
    }

    fn has_lost(&self) -> bool {
        self.error.is_none() && !self.lost.is_empty()
    }

    fn fill_lost(&mut self, room: usize, out: &mut Vec<u8>, records: &mut Vec<Record>) {
        self.send_lost(room, out, records);
    }

    fn wants_to_send(&self) -> bool {
        self.error.is_none() && self.has_new()
    }

    fn wants_to_send_ends(&self) -> bool {
        self.error.is_none() && self.has_ends()
    }

    fn fill_ends(&mut self, room: usize, out: &mut Vec<u8>, records: &mut Vec<Record>) -> bool {
        self.error.is_some()
            || self.send_control(room, out, records)
            || self.send_ends(room, out, records)
    }

    fn fill(&mut self, room: usize, out: &mut Vec<u8>, records: &mut Vec<Record>) {
        if self.error.is_none() {
            self.send_new(room, out, records);
        }
    }

    fn resend(
        &mut self,
        record: &Record,
        room: usize,
        out: &mut Vec<u8>,
        records: &mut Vec<Record>,
    ) {
        self.send_again(record, room, out, records);
    }

    fn is_acked(&self, record: &Record) -> bool {
        self.acked_already(record)
    }

    fn acked(&mut self, record: Record) {
        self.acknowledge(record);
    }

    fn lost(&mut self, record: Record) -> bool {
        self.declare_lost(record)
    }
}
