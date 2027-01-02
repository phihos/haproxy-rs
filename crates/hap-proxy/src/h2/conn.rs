//! The state of one HTTP/2 connection which the demultiplexer and the streams
//! share, and the control frames. It lives on one thread and is borrowed for
//! short moments only, never across an `await`.
//! C: mux_h2.c: struct h2c, struct h2s

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll, Waker};

use hap_config::global::H2LogErrors;
use hap_core::term_events::{Place, TermLog, event};
use hap_http::h1::Hardening;
use hap_http::h2::{FrameHeader, flag, frame_type, setting, settings_frame};
use hap_http::hpack::Decoder;
use hap_http::message::Message;
use hap_net::Transport;
use hap_quic::id_map::IdMap;
use hap_quic::streams::Elasticity;
use tokio::io::AsyncWrite;
use tokio::sync::Notify;
use tokio::time::Instant;

pub use hap_http::h2::ErrorCode;

use crate::filters::load;
use crate::h1::spare;
use crate::h1::split::WriteHalf;
use crate::runtime::Shared;
use crate::runtime::counters::{H2_COUNTERS, h2};
use crate::trace::h2 as h2t;

/// The connection window is raised to `2^31-1` with the first update.
const WINDOW_INCREMENT: u32 = (1 << 31) - 1 - 65535;

/// Buffers of output which may wait for the client, `H2C_MBUF_CNT`.
const OUTPUT_BUFFERS: usize = 32;

/// The room for output which a connection keeps.
pub(super) const OUTPUT_KEPT: usize = 2048;

/// Empties `output`, all of which is written: a large one is the next user's,
/// so that a connection with nothing to say holds little. C: the pool of buffers
pub(super) fn retire(output: &mut Vec<u8>) {
    if output.capacity() > OUTPUT_KEPT {
        spare::give(spare::Use::Output, std::mem::take(output));
    } else {
        output.clear();
    }
}

/// What `tune.h2.*` and the size of buffers make of a frontend connection.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    pub bufsize: usize,
    /// What is announced as `SETTINGS_INITIAL_WINDOW_SIZE`.
    pub initial_window: u32,
    /// Streams the client may have open at once.
    pub streams: u32,
    pub frame_size: u32,
    pub table_size: u32,
    /// Receive buffers of the connection, `bl_size`.
    pub rx_buffers: u32,
    /// Bytes of request data a buffer takes.
    pub buffer_payload: u32,
    pub glitches: u32,
    /// The connection is one to a server.
    pub back: bool,
    /// The threshold kills the connection only while the thread is no more
    /// idle than this (`tune.glitches.kill.cpu-usage`).
    pub glitch_max_idle: u8,
    pub max_total_streams: u32,
    pub frames_at_once: u32,
    pub rst_at_once: u32,
    pub log: H2LogErrors,
    pub websocket: bool,
}

impl Config {
    pub fn new(shared: &Shared) -> Config {
        let global = &shared.global;
        let h2 = &global.h2;
        let bufsize = global.tune.bufsize as usize;
        // C: htx_free_data_space of an empty message, at least 16384
        let payload = (bufsize.saturating_sub(48)).max(16384) as u32;
        let or = |a: u32, b: u32| if a != 0 { a } else { b };
        let initial_window = or(
            h2.fe.initial_window_size,
            or(h2.initial_window_size, payload),
        );
        let streams = or(h2.fe.max_concurrent_streams, h2.max_concurrent_streams);
        let frame_size = match h2.max_frame_size {
            0 => bufsize as u32,
            n => n.min(bufsize as u32),
        };
        let rx_buffers = Config::frontend_rx_buffers(shared);
        Config {
            bufsize,
            initial_window,
            streams,
            frame_size,
            table_size: h2.header_table_size,
            rx_buffers: rx_buffers.max(streams),
            buffer_payload: payload,
            glitches: h2.fe.glitches_threshold,
            back: false,
            glitch_max_idle: global.tune.glitch_kill_max_idle,
            max_total_streams: h2.fe_max_total_streams,
            frames_at_once: h2.fe.max_frames_at_once,
            rst_at_once: h2.fe_max_rst_at_once,
            log: h2.log_errors,
            websocket: !global.h2_bogus_websocket_workaround,
        }
    }

    /// The receive buffers `tune.h2.fe.rxbuf` asks for.
    fn frontend_rx_buffers(shared: &Shared) -> u32 {
        let bufsize = shared.global.tune.bufsize as usize;
        let per_buffer = bufsize.saturating_sub(9).max(1);
        (shared.global.h2.fe.rxbuf as usize).div_ceil(per_buffer) as u32
    }

    /// What `tune.h2.be.*` make of a connection to a server.
    pub fn backend(shared: &Shared) -> Config {
        let h2 = &shared.global.h2;
        let mut config = Config::new(shared);
        let or = |a: u32, b: u32| if a != 0 { a } else { b };
        config.back = true;
        config.initial_window = or(
            h2.be.initial_window_size,
            or(h2.initial_window_size, config.buffer_payload),
        );
        config.streams = or(h2.be.max_concurrent_streams, h2.max_concurrent_streams);
        let per_buffer = config.bufsize.saturating_sub(9).max(1);
        let rx_buffers = (h2.be.rxbuf as usize).div_ceil(per_buffer) as u32;
        config.rx_buffers = rx_buffers.max(config.streams);
        config.glitches = h2.be.glitches_threshold;
        config.frames_at_once = h2.be.max_frames_at_once;
        config.rst_at_once = 0;
        config.max_total_streams = 0;
        config.log = H2LogErrors::None;
        config
    }

    /// Our SETTINGS frame (`h2c_send_settings`).
    pub fn settings(&self) -> Vec<u8> {
        // All that can be said, so that it does not grow.
        let mut values = Vec::with_capacity(6);
        if self.back {
            values.push((setting::ENABLE_PUSH, 0));
        }
        if self.websocket {
            values.push((setting::ENABLE_CONNECT_PROTOCOL, 1));
        }
        if self.table_size != 4096 {
            values.push((setting::HEADER_TABLE_SIZE, self.table_size));
        }
        if self.initial_window != 65535 {
            values.push((setting::INITIAL_WINDOW_SIZE, self.initial_window));
        }
        if self.streams != 0 {
            values.push((setting::MAX_CONCURRENT_STREAMS, self.streams));
        }
        if self.frame_size != 16384 {
            values.push((setting::MAX_FRAME_SIZE, self.frame_size));
        }
        settings_frame(&values)
    }
}

/// Where the connection is (`enum h2_cs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    Preface,
    /// The client's SETTINGS are awaited.
    Settings,
    Open,
    /// An error: the GOAWAY is to be sent.
    Error,
    /// It has been sent, or will not be.
    Failed,
}

/// The connection's side of its output, which the streams reach too through
/// [`Direct`]. It is borrowed for one poll at a time.
pub struct Writer(Rc<RefCell<WriteHalf<Transport>>>);

/// What a stream writes through while the connection's task has nothing on its way
/// ([`Conn::write_now`]). Not part of [`Conn`], which goes to another thread when the
/// connection turns around, while the socket's halves stay on theirs.
pub type Direct = Rc<RefCell<Weak<RefCell<WriteHalf<Transport>>>>>;

impl Writer {
    pub fn new(half: WriteHalf<Transport>) -> Writer {
        Writer(Rc::new(RefCell::new(half)))
    }

    pub fn shared(&self) -> Weak<RefCell<WriteHalf<Transport>>> {
        Rc::downgrade(&self.0)
    }

    /// The half itself. Nothing holds it beside this: the others look and let go
    /// within one call.
    pub fn into_half(self) -> WriteHalf<Transport> {
        Rc::into_inner(self.0)
            .expect("no stream holds the output")
            .into_inner()
    }
}

impl AsyncWrite for Writer {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_shutdown(cx)
    }
}

/// The state of a stream (`enum h2_ss`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Open,
    /// We have sent END_STREAM.
    HalfClosedLocal,
    /// The client has.
    HalfClosedRemote,
    Error,
    Closed,
}

/// The flags of a stream, those of `H2_SF_*` which a frontend needs.
#[derive(Debug, Clone, Copy, Default)]
pub struct Flags {
    pub end_received: bool,
    pub end_sent: bool,
    pub reset_received: bool,
    pub reset_sent: bool,
    /// The final response head is out.
    pub headers_sent: bool,
    /// More of the response is to come (`H2_SF_MORE_HTX_DATA`).
    pub more_data: bool,
    pub tunnel: bool,
    /// A tunnel which was refused.
    pub tunnel_aborted: bool,
    /// The request was an extended CONNECT.
    pub extended_connect: bool,
    /// The final response head of a server is in (`H2_SF_HEADERS_RCVD`).
    pub headers_received: bool,
    pub content_length: bool,
    pub bodyless_response: bool,
    /// Counted among the streams which receive data.
    pub receiving: bool,
}

/// What of a request has arrived and not been taken by its stream.
#[derive(Debug, Default)]
pub struct Received {
    pub data: VecDeque<Vec<u8>>,
    pub length: usize,
    /// Response heads from a server, the interim ones first.
    pub heads: VecDeque<Message>,
    /// Trailers, which are a message of their own.
    pub trailers: Option<Message>,
}

#[derive(Debug)]
pub struct H2s {
    pub state: State,
    pub flags: Flags,
    pub error: ErrorCode,
    /// The code of the peer's RST_STREAM, as it came (`abort_info`).
    pub abort: Option<u32>,
    /// Added to the client's initial window.
    pub window: i64,
    /// What is left of the announced content-length.
    pub body_len: u64,
    /// The announced length of a server's response, and the `http-hardening`
    /// conditions met in it.
    pub declared: Option<u64>,
    pub hardening: (Hardening, Hardening),
    /// Data received, padding included, and the offset the last update
    /// allows.
    pub received_offset: u64,
    pub advertised: u64,
    pub rx: Received,
    /// The stream task has started.
    pub started: bool,
    /// It has got as far as connecting to a server, forwarding its request or
    /// waiting for something: what it has not taken of it is as good as taken (see the demultiplexer's
    /// trailers).
    pub settled: bool,
    /// The demultiplexer has left its trailers in the buffer until the stream
    /// has taken the data.
    pub unparsed: bool,
    /// The client has reset it with more queued than the stream could take:
    /// no more than one buffer of that goes on.
    pub overtaken: bool,
    /// What the stream was given did not end where what had arrived did.
    pub left_over: bool,
    /// The client can no longer be heard from: it reset the stream, the
    /// connection failed or closed.
    pub gone: bool,
    /// The connection failed while the stream was still open (`SE_FL_ERROR`).
    pub errored: bool,
    /// Its end came by itself after all the rest had been taken, which in C
    /// adds a block of one byte to the message (`htx_set_eom`).
    pub bare_end: bool,
    /// The read of the connection ([`super::demux::Demux::run`]) which
    /// brought the last of its data.
    pub data_read: u64,
    /// A DATA frame of it has been taken, an empty one too.
    pub data_framed: bool,
    /// Its trailers could not be taken: the message is a bad one.
    pub malformed: bool,
    /// The refusal of its response was never passed on to the stream of the
    /// proxy, which goes on waiting (see `Conn::untold`).
    pub unheard: bool,
    /// Trailers have arrived behind data which was not taken: the stream of
    /// the proxy waits until they have been read.
    pub behind: bool,
    pub asked: bool,
    /// Of a stream to a server.
    pub seen: Seen,
    /// What an extended CONNECT to a server asked to speak.
    pub upgrade: Vec<u8>,
    /// Wakes what waits for the peer's data.
    pub readable: Arc<Notify>,
    /// Wakes what waits to send.
    pub writable: Arc<Notify>,
}

/// What a stream id stands for (`h2c_st_by_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    Idle,
    /// A stream which is not there any more.
    Gone,
    Live,
}

/// What the endpoint of a stream to a server has been told (`se_report_term_evt`
/// from `mux_h2.c`), for `term_events` once the stream is over.
#[derive(Debug, Clone, Copy, Default)]
pub struct Seen {
    pub events: TermLog,
    /// The response ended after its head had been taken.
    pub late: bool,
    /// Its end waited behind the head, so it arrived with it.
    pub held: bool,
    /// The server ended a response which was short of its length.
    pub cut: bool,
    /// The response was refused. The endpoint is told that it is cut off
    /// only when the stream takes what there is of it.
    pub untaken: bool,
    /// The stream of the proxy does not look at the connection again, so it
    /// is not told that the stream of HTTP/2 has closed
    /// (`h2s_propagate_term_flags` from `h2_rcv_buf` alone).
    pub unread: bool,
}

impl Seen {
    pub fn note(&mut self, event: u8) {
        self.events.report(Place::Endpoint, true, event);
    }

    /// The stream of the proxy has looked at a response which was refused.
    pub fn take_refused(&mut self) {
        if std::mem::take(&mut self.untaken) {
            self.note(if self.cut {
                event::SHUTR
            } else {
                event::TRUNCATED_SHUTR
            });
        }
    }
}

/// Events of the multiplexer which streams and endpoints do not have
/// (`muxc_term_event_type`).
pub const OTHER_ERR: u8 = 11;
pub const GRACEFUL_SHUT: u8 = 12;

#[derive(Debug)]
pub struct Conn {
    pub config: Config,
    pub phase: Phase,
    pub error: ErrorCode,
    pub goaway_sent: bool,
    /// Nothing more can be said.
    pub goaway_failed: bool,
    /// What `term_events` says of the multiplexer (`h2c->term_evts_log`).
    pub term: TermLog,
    /// A write has failed (`H2_CF_ERR_PENDING`): nothing more is written, and
    /// the streams go on until what has arrived is read to its end.
    pub err_pending: bool,
    /// A read has failed: the connection was reset (`H2_CF_ERROR`).
    pub broken: bool,
    /// Of a GOAWAY sent or received.
    pub last_sid: Option<u32>,
    /// The highest stream id seen.
    pub max_id: u32,
    /// The stream whose response the last frame made us refuse. C wakes it
    /// when the demultiplexer turns to another stream or is done; a HEADERS
    /// for the same stream next makes it forget which one that was.
    pub untold: Option<u32>,
    pub preface_seen: bool,
    /// The client's initial window and largest frame.
    pub peer_window: u32,
    pub peer_frame_size: u32,
    /// The send window of the connection.
    pub window: i64,
    /// By number, boxed: the ring moves its entries as streams come and go.
    pub streams: IdMap<u32, Box<H2s>, 2>,
    /// Streams not closed yet.
    pub open: u32,
    /// Streams whose task has not finished (`nb_sc`).
    pub attached: u32,
    pub receiving: u32,
    pub total_streams: u32,
    /// Data to acknowledge: of the connection, and of the stream `current`.
    pub unacked: u32,
    pub unacked_stream: u32,
    /// The update pending for `current`.
    pub stream_update: u32,
    pub window_opened: bool,
    /// The stream of the last frame (`dsi`).
    pub current: u32,
    pub current_type: u8,
    /// Shared with what the fetches of the streams see (`fc_glitches`).
    pub glitches: Arc<AtomicU32>,
    /// Frames to be written.
    pub out: Vec<u8>,
    /// What `show sess` and `show fd` say which the task of the connection has
    /// at hand: the demultiplexer is within a frame, the bytes it holds, and
    /// the connection's own timer.
    pub in_frame: bool,
    pub unread: usize,
    pub expires: Option<Instant>,
    /// Bytes handed to the writer and not written yet.
    pub writing: usize,
    /// The client took nothing when last asked, and not all that waited then has gone.
    pub blocked: bool,
    /// What the last of C's output buffers holds (`br_tail(h2c->mbuf)`), where anything waits.
    tail: usize,
    /// Request data held for the streams.
    pub held: usize,
    /// The demultiplexer of a connection to a server has left a frame until a
    /// stream has taken what it holds (`Demux::held_up`).
    pub held_up: bool,
    /// The client changed the table size: say once that ours is 0.
    pub table_size_update: bool,
    pub table_size_said: bool,
    /// The client allows extended CONNECT.
    pub peer_connect: bool,
    /// Streams waiting for the window or the room of the connection, in turn.
    pub senders: VecDeque<u32>,
    pub decoder: Decoder,
    /// Since when the connection has had nothing to do.
    pub idle_start: Instant,
    /// `silent-drop`, with the TTL.
    pub silent_drop: Option<u8>,
    /// The frontend is in `mode haterm`.
    pub haterm: bool,
    /// Wakes the task of the connection.
    pub wake: Arc<Notify>,
    /// A stream has seen the end of its life.
    pub closed_streams: bool,
    /// Frames of streams wait among those to be written.
    pub stream_output: bool,
    /// What has been counted and not yet added to the frontend's.
    pub counts: [i64; H2_COUNTERS],
    /// What only a connection to a server has.
    pub server: Option<Box<super::backend::State>>,
    /// Whether the peer's SETTINGS turn the connection around
    /// ([`crate::rhttp`]).
    pub turn: Turn,
    /// The last bytes read of the peer had to be waited for: the runtime has
    /// looked at the sockets since, as C does in each round of its loop, and has
    /// heard what else had happened by then.
    pub read_waited: bool,
    /// What a client's connection holds of `tune.streams-elasticity`.
    pub committed: Option<Committed>,
    /// `idle-ping`.
    pub ping: super::ping::Ping,
    /// Whose connection it is, for the source `h2`.
    pub tracing: Option<h2t::Tracing>,
}

/// Streams counted as committed until the connection is gone.
#[derive(Debug)]
pub(crate) struct Committed {
    elasticity: Elasticity,
    streams: u64,
}

impl Drop for Committed {
    fn drop(&mut self) {
        self.elasticity.release(self.streams);
    }
}

impl Conn {
    pub fn new(config: Config) -> Conn {
        Conn {
            phase: Phase::Preface,
            error: ErrorCode::NoError,
            goaway_sent: false,
            broken: false,
            goaway_failed: false,
            term: TermLog::default(),
            err_pending: false,
            last_sid: None,
            max_id: 0,
            untold: None,
            preface_seen: false,
            peer_window: 65535,
            peer_frame_size: 16384,
            window: 65535,
            streams: IdMap::default(),
            open: 0,
            attached: 0,
            receiving: 0,
            total_streams: 0,
            unacked: 0,
            unacked_stream: 0,
            stream_update: 0,
            window_opened: false,
            current: 0,
            current_type: 0,
            glitches: Arc::default(),
            out: Vec::new(),
            writing: 0,
            blocked: false,
            tail: 0,
            held: 0,
            held_up: false,
            table_size_update: false,
            table_size_said: false,
            peer_connect: false,
            senders: VecDeque::new(),
            decoder: Decoder::new(config.table_size as usize),
            idle_start: Instant::now(),
            silent_drop: None,
            haterm: false,
            wake: Arc::new(Notify::new()),
            closed_streams: false,
            in_frame: false,
            unread: 0,
            expires: None,
            stream_output: false,
            counts: [0; H2_COUNTERS],
            server: None,
            read_waited: false,
            turn: Turn::No,
            committed: None,
            ping: Default::default(),
            tracing: None,
            config,
        }
    }

    /// How many streams a new connection of a client may have at once, before
    /// anything is said on it (`h2_init()`): fewer where the thread's run
    /// queue is long (`rq-load`) or `tune.streams-elasticity` says so.
    pub fn limit_concurrency(&mut self, shared: &Shared, elasticity: Option<Elasticity>) {
        let h2 = &shared.global.h2;
        let configured = self.config.streams;
        let depth = shared.global.no_effect.runqueue_depth.map(|n| n.get());
        let mut allowed = super::load::moderated(
            configured,
            h2.fe_rq_load,
            depth,
            h2.fe_min_concurrent_streams,
            super::load::current(),
        );
        if let Some(elasticity) = &elasticity {
            allowed = allowed.min(elasticity.max_streams(configured));
        }
        if allowed < configured {
            self.config.streams = allowed;
            self.config.rx_buffers = Config::frontend_rx_buffers(shared).max(allowed);
        }
        if let Some(elasticity) = elasticity {
            self.commit_streams(elasticity);
        }
    }

    /// Counts the streams beyond the first one which the connection may have
    /// open until it is gone (`committed_extra_streams`).
    pub fn commit_streams(&mut self, elasticity: Elasticity) {
        if self.config.streams > 1 {
            let streams = u64::from(self.config.streams - 1);
            elasticity.commit(streams);
            self.committed = Some(Committed {
                elasticity,
                streams,
            });
        }
    }

    /// Counts for the frontend's statistics.
    pub fn count(&mut self, what: usize) {
        self.counts[what] += 1;
    }

    pub fn lookup(&self, sid: u32) -> Lookup {
        if sid == 0 {
            Lookup::Gone
        } else if !self.preface_seen || sid > self.max_id {
            Lookup::Idle
        } else if self.streams.contains_key(&sid) {
            Lookup::Live
        } else {
            Lookup::Gone
        }
    }

    /// Bytes which wait for the client.
    pub fn pending(&self) -> usize {
        self.out.len() + self.writing
    }

    /// Writes what waits at once, as the stream which has made it does in C, so
    /// that the first answer of a thread's turn does not wait for the last
    /// stream of it. Only for a connection with one stream and with nothing on
    /// its way out: what many streams of one have made still leaves in one
    /// write, by the connection's own task, which also finishes what is left
    /// here.
    /// C: h2_snd_buf, h2_send
    pub fn write_now(&mut self, direct: &Direct) {
        if self.attached != 1
            || self.writing != 0
            || self.out.is_empty()
            || self.phase != Phase::Open
            || self.turn != Turn::No
            || self.goaway_sent
            || self.goaway_failed
            || self.err_pending
            || self.broken
            || self.silent_drop.is_some()
        {
            return;
        }
        let Some(writer) = direct.borrow().upgrade() else {
            return;
        };
        let Ok(mut writer) = writer.try_borrow_mut() else {
            return;
        };
        // Where the socket takes nothing the connection's task waits for it.
        let mut context = Context::from_waker(Waker::noop());
        match Pin::new(&mut *writer).poll_write(&mut context, &self.out) {
            Poll::Ready(Ok(0) | Err(_)) => self.send_failed(),
            Poll::Ready(Ok(written)) => self.wrote_now(written),
            Poll::Pending => {}
        }
        // What is left, or what has gone wrong, is the task's.
        if !self.out.is_empty() || self.err_pending {
            self.wake.notify_one();
        }
    }

    /// The first `written` bytes of the output have gone out at once.
    pub(super) fn wrote_now(&mut self, written: usize) {
        self.out.drain(..written);
        // The room of a frame is not kept by a connection with nothing to say.
        if self.out.is_empty() {
            retire(&mut self.out);
        }
        self.wake_sender();
    }

    /// Notes that the connection takes nothing more.
    pub fn send_failed(&mut self) {
        self.note(event::SND_ERR);
        self.err_pending = true;
        self.out.clear();
        self.writing = 0;
        self.blocked = false;
        self.wake_sender();
    }

    /// Forgets what was to be written once a write has failed.
    pub fn discard_output(&mut self) {
        if self.err_pending && !self.out.is_empty() {
            self.out.clear();
            self.wake_sender();
        }
    }

    /// Nothing more of the client's frames is taken while its own answers
    /// wait (`H2_CF_DEM_MROOM`).
    pub fn output_full(&self) -> bool {
        self.pending() >= OUTPUT_BUFFERS * self.config.bufsize
    }

    /// Whether a stream may add data: no more buffers than there are streams
    /// are filled.
    pub fn data_room(&self) -> usize {
        let buffers = (self.open as usize + 1).min(OUTPUT_BUFFERS);
        let room = (buffers * self.config.bufsize).saturating_sub(self.pending());
        if !self.buffers_taken() {
            return room;
        }
        // The last one is filled up, unless little is left of it.
        match self.tail_room() {
            last if last >= self.config.bufsize / 4 => last.min(room),
            _ => 0,
        }
    }

    /// Whether data gets no further buffer of output: the client takes nothing, and as many
    /// as there are streams wait for it. C: h2s_make_data, h2_nego_ff
    pub fn buffers_taken(&self) -> bool {
        let streams = (self.open as usize).clamp(1, OUTPUT_BUFFERS);
        self.blocked && self.pending() + self.config.bufsize > streams * self.config.bufsize
    }

    /// What can still be written behind the last frame, a buffer holding no part of the next one.
    pub fn tail_room(&self) -> usize {
        if self.pending() == 0 {
            self.config.bufsize
        } else {
            self.config.bufsize.saturating_sub(self.tail)
        }
    }

    /// Turns to a fresh buffer of output.
    pub fn new_buffer(&mut self) {
        self.tail = self.config.bufsize;
    }

    /// Makes room for `length` bytes about to be added to the output.
    #[inline]
    fn reserve(&mut self, length: usize) {
        // Room at once for what several streams are about to say, instead of growing by doubling. Not past what
        // an idle connection keeps. A large output is one which was written before (see [`retire`]):
        // a transfer does not allocate and grow one for each write.
        let capacity = self.out.capacity();
        let large = length > OUTPUT_KEPT && capacity <= OUTPUT_KEPT;
        if capacity < self.out.len() + length && large {
            let mut spare = spare::take(spare::Use::Output);
            spare.extend_from_slice(&self.out);
            self.out = spare;
        }
        if self.out.capacity() == 0 || large {
            self.out
                .reserve(length.saturating_mul((self.attached as usize).clamp(1, 12)));
        }
        self.out.reserve(length);
    }

    /// Notes that `length` bytes are being added to the output.
    pub fn filling(&mut self, length: usize) {
        self.reserve(length);
        self.fills(length, self.pending());
    }

    /// Which of C's buffers `length` bytes behind `before` bytes of output go to.
    fn fills(&mut self, length: usize, before: usize) {
        let room = match before {
            0 => self.config.bufsize,
            _ => self.config.bufsize.saturating_sub(self.tail),
        };
        if length <= room {
            self.tail = if before == 0 { 0 } else { self.tail } + length;
        } else {
            self.tail = length.min(self.config.bufsize);
        }
    }

    pub fn frame(&mut self, ft: u8, flags: u8, sid: u32, payload: &[u8]) {
        let header = FrameHeader {
            len: payload.len() as u32,
            ft,
            flags,
            sid,
        };
        self.filling(hap_http::h2::FRAME_HEADER_SIZE + payload.len());
        self.out.extend_from_slice(&header.to_bytes());
        self.out.extend_from_slice(payload);
    }

    /// A DATA frame of what `fill` appends to the output, `most` bytes at most, which it is
    /// given room for, and says how many there are. It returns whether the stream ends with
    /// them. Without any there is no frame.
    pub fn data_from(
        &mut self,
        sid: u32,
        most: usize,
        fill: impl FnOnce(&mut Vec<u8>) -> bool,
    ) -> usize {
        let header = hap_http::h2::FRAME_HEADER_SIZE;
        self.reserve(header + most);
        let at = self.out.len();
        self.out
            .extend_from_slice(&[0; hap_http::h2::FRAME_HEADER_SIZE]);
        let end = fill(&mut self.out);
        let length = self.out.len() - at - header;
        if length == 0 {
            self.out.truncate(at);
            if at == 0 {
                retire(&mut self.out);
            }
            return 0;
        }
        let made = FrameHeader {
            len: length as u32,
            ft: frame_type::DATA,
            flags: if end { flag::END_STREAM } else { 0 },
            sid,
        };
        self.out[at..at + header].copy_from_slice(&made.to_bytes());
        self.fills(header + length, at + self.writing);
        length
    }

    pub fn window_update(&mut self, sid: u32, increment: u32) {
        self.frame(frame_type::WINDOW_UPDATE, 0, sid, &increment.to_be_bytes());
    }

    pub fn settings_ack(&mut self) {
        self.frame(frame_type::SETTINGS, flag::ACK, 0, &[]);
    }

    /// RST_STREAM in answer to a frame, which the statistics count
    /// (`h2c_send_rst_stream`).
    pub fn rst(&mut self, sid: u32, code: ErrorCode) {
        self.end_reset(sid, code);
        self.count(h2::RST_SENT);
    }

    /// RST_STREAM as a stream of the application ends
    /// (`h2s_send_rst_stream`).
    pub fn end_reset(&mut self, sid: u32, code: ErrorCode) {
        self.frame(frame_type::RST_STREAM, 0, sid, &code.code().to_be_bytes());
    }

    /// Notes an event of the multiplexer (`h2c_report_term_evt`).
    pub fn note(&mut self, event: u8) {
        self.term.report(Place::Mux, self.config.back, event);
    }

    /// The input has ended, or broke (`h2_process_demux`): cut short if
    /// there are streams or `in_frame`.
    pub fn note_end(&mut self, in_frame: bool) {
        let cut = !self.streams.is_empty() || in_frame;
        let seen = match (self.broken, cut) {
            (true, false) => event::RCV_ERR,
            (true, true) => event::TRUNCATED_RCV_ERR,
            (false, false) => event::SHUTR,
            (false, true) => event::TRUNCATED_SHUTR,
        };
        self.note(seen);
    }

    /// Says goodbye (`h2c_send_goaway_error`).
    pub fn goaway(&mut self) {
        if self.goaway_failed || self.phase < Phase::Settings {
            return;
        }
        let last = *self.last_sid.get_or_insert(self.max_id);
        let mut payload = [0; 8];
        payload[..4].copy_from_slice(&last.to_be_bytes());
        payload[4..].copy_from_slice(&self.error.code().to_be_bytes());
        self.frame(frame_type::GOAWAY, 0, 0, &payload);
        self.goaway_sent = true;
        let (seen, counted) = match self.error {
            ErrorCode::NoError | ErrorCode::EnhanceYourCalm => (Some(GRACEFUL_SHUT), false),
            ErrorCode::RefusedStream | ErrorCode::Cancel => (None, false),
            ErrorCode::ProtocolError | ErrorCode::FrameSizeError | ErrorCode::CompressionError => {
                (Some(event::PROTO_ERR), true)
            }
            ErrorCode::InternalError => (Some(event::INTERNAL_ERR), true),
            _ => (Some(OTHER_ERR), true),
        };
        if let Some(seen) = seen {
            self.note(seen);
        }
        if counted {
            self.count(h2::GOAWAY_SENT);
        }
    }

    /// A connection error (`h2c_error`).
    pub fn fail(&mut self, error: ErrorCode) {
        self.trace(&h2t::IN_H2C_ERROR, None);
        self.error = error;
        if self.phase < Phase::Settings {
            self.goaway_failed = true;
        }
        self.phase = Phase::Error;
        self.wake.notify_one();
    }

    /// Counts something a client should not do. True when it is one too many
    /// (`_h2c_report_glitch`).
    pub fn glitch(&mut self, increment: u32) -> bool {
        let glitches = self
            .glitches
            .load(Ordering::Relaxed)
            .saturating_add(increment);
        self.glitches.store(glitches, Ordering::Relaxed);
        let threshold = self.config.glitches;
        if threshold != 0 && u64::from(glitches) >= (u64::from(threshold) * 3).div_ceil(4) {
            self.limit_streams();
            if glitches >= threshold && load::idle_percent() <= self.config.glitch_max_idle {
                self.fail(ErrorCode::EnhanceYourCalm);
                return true;
            }
        }
        false
    }

    /// Announces that the connection ends after about as many more streams as
    /// may be open at once.
    pub fn limit_streams(&mut self) {
        let last = self.max_id.saturating_add(2 * self.config.streams);
        if self.last_sid.is_none_or(|sid| sid == 0 || sid > last) {
            self.last_sid = Some(last);
            self.goaway();
        }
    }

    /// Whether no further stream can come (`h2c_reached_last_stream`).
    pub fn reached_last_stream(&self) -> bool {
        self.max_id >= (1 << 31) - 1 || self.last_sid.is_some_and(|last| self.max_id >= last)
    }

    /// The stream is over for the protocol (`h2s_close`).
    pub fn close(&mut self, sid: u32) {
        let Some(stream) = self.streams.get_mut(&sid) else {
            return;
        };
        let releasing = stream.state != State::Closed;
        if releasing {
            stream.state = State::Closed;
            // `h2s_propagate_term_flags` of a stream which is closed.
            if self.config.back {
                if stream.seen.unread {
                } else if stream.flags.end_received || stream.seen.cut {
                    stream.seen.note(event::SHUTR);
                } else if (stream.flags.reset_received || stream.flags.reset_sent)
                    && !stream.seen.untaken
                {
                    stream.seen.note(event::TRUNCATED_SHUTR);
                }
            }
            self.open = self.open.saturating_sub(1);
            self.counts[h2::OPEN_STREAMS] -= 1;
            stream.readable.notify_one();
            stream.writable.notify_one();
        }
        if releasing {
            self.trace(&h2t::IN_CLOSE, Some(sid));
            self.trace(&h2t::RELEASING_STREAM, Some(sid));
        }
        self.done_receiving(sid);
        if releasing {
            self.trace(&h2t::OUT_CLOSE, Some(sid));
        }
    }

    pub fn count_receiving(&mut self, sid: u32) {
        if let Some(stream) = self.streams.get_mut(&sid)
            && !stream.flags.receiving
        {
            stream.flags.receiving = true;
            self.receiving += 1;
            self.trace(&h2t::COUNTING_STREAM_AS_RECEIVING_DATA, Some(sid));
        }
    }

    pub fn done_receiving(&mut self, sid: u32) {
        if let Some(stream) = self.streams.get_mut(&sid)
            && stream.flags.receiving
        {
            stream.flags.receiving = false;
            self.receiving = self.receiving.saturating_sub(1);
            self.trace(&h2t::COUNTING_STREAM_AS_NOT_RECEIVING_DATA, Some(sid));
        }
    }

    /// We have sent END_STREAM.
    pub fn end_sent(&mut self, sid: u32) {
        let Some(stream) = self.streams.get_mut(&sid) else {
            return;
        };
        stream.flags.end_sent = true;
        stream.flags.more_data = false;
        stream.seen.unread |= self.config.back
            && stream.flags.end_received
            && stream.rx.heads.is_empty()
            && stream.rx.length == 0;
        match stream.state {
            State::Open => stream.state = State::HalfClosedLocal,
            _ => self.close(sid),
        }
    }

    /// The client has sent END_STREAM.
    pub fn end_received(&mut self, sid: u32) {
        let Some(stream) = self.streams.get_mut(&sid) else {
            return;
        };
        stream.flags.end_received = true;
        let taken = stream.flags.headers_received && stream.rx.heads.is_empty();
        stream.seen.late = taken && !stream.seen.held;
        stream.readable.notify_one();
        let open = stream.state == State::Open;
        if open {
            stream.state = State::HalfClosedRemote;
        }
        self.done_receiving(sid);
        if !open {
            self.close(sid);
        }
    }

    /// The window of a stream: what it may have ahead of what has arrived, or
    /// of what has been taken for a server.
    fn stream_window_size(&self, stream: &H2s) -> u64 {
        if stream.state >= State::Error {
            return 0;
        }
        let config = &self.config;
        // Streams which may still be opened leave each a buffer.
        let limit = self.server.as_ref().map_or(config.streams, |s| s.limit);
        let mut window = u64::from(config.initial_window);
        let payload = u64::from(config.buffer_payload);
        let mut size = payload;
        if stream.flags.receiving && (!stream.flags.content_length || stream.body_len > window) {
            let not_receiving = self.attached.saturating_sub(self.receiving);
            let allocatable = config.rx_buffers.saturating_sub(not_receiving);
            let reserved = limit.saturating_sub(self.attached).div_ceil(8);
            let share = u64::from(allocatable.saturating_sub(reserved));
            let among = u64::from(self.receiving.max(1));
            size = (payload * share).div_ceil(among);
            // Rounded up for a client and down for a server.
            if config.back {
                size = size / payload * payload;
            } else if size != 0 {
                size = size.div_ceil(payload) * payload;
            }
        }
        window = window.max(size);
        window
    }

    /// The offset up to which `stream` may send now.
    pub fn allowed_offset(&self, stream: &H2s) -> u64 {
        // A server is granted more for what has been taken, one buffer apart.
        // Ours differs from C there.
        let held = if self.config.back {
            (stream.rx.length as u64).saturating_sub(u64::from(self.config.buffer_payload))
        } else {
            0
        };
        stream.received_offset.saturating_sub(held) + self.stream_window_size(stream)
    }

    /// The offset up to which the current stream may send, and the update this
    /// calls for (`h2c_update_strm_rx_win`).
    pub fn update_stream_window(&mut self) -> bool {
        let unacked = std::mem::take(&mut self.unacked_stream);
        let Some(stream) = self.streams.get_mut(&self.current) else {
            self.stream_update = self.stream_update.saturating_add(unacked);
            return self.stream_update != 0;
        };
        stream.received_offset += u64::from(unacked);
        let stream = &self.streams[&self.current];
        let next = self.allowed_offset(stream);
        self.stream_update = next
            .saturating_sub(stream.advertised)
            .try_into()
            .unwrap_or(u32::MAX);
        self.stream_update != 0
    }

    /// Grants the stream `sid` what is due after some of its data was taken.
    pub fn regrant(&mut self, sid: u32) {
        let Some(stream) = self.streams.get(&sid) else {
            return;
        };
        if stream.flags.end_received || stream.state >= State::Error {
            return;
        }
        let next = self.allowed_offset(stream);
        let update = next.saturating_sub(stream.advertised).min((1 << 31) - 1);
        if update != 0 {
            self.window_update(sid, update as u32);
            if let Some(stream) = self.streams.get_mut(&sid) {
                stream.advertised += update;
            }
            self.wake.notify_one();
        }
    }

    /// Sends the update of the current stream (`h2c_send_strm_wu`).
    pub fn send_stream_window(&mut self) {
        if self.stream_update == 0 {
            return;
        }
        let update = self.stream_update.min((1 << 31) - 1);
        self.window_update(self.current, update);
        self.stream_update = 0;
        if let Some(stream) = self.streams.get_mut(&self.current) {
            stream.advertised += u64::from(update);
        }
    }

    /// Sends the update of the connection (`h2c_send_conn_wu`).
    pub fn send_connection_window(&mut self) {
        if self.unacked == 0 {
            return;
        }
        if !self.window_opened {
            self.window_opened = true;
            self.unacked = self.unacked.saturating_add(WINDOW_INCREMENT);
        }
        let update = self.unacked.min((1 << 31) - 1);
        self.window_update(0, update);
        self.unacked = 0;
    }

    /// Data which counts against the windows has arrived.
    pub fn received_data(&mut self, length: u32) {
        self.unacked = self.unacked.saturating_add(length);
        self.unacked_stream = self.unacked_stream.saturating_add(length);
    }

    /// Whether the stream `sid` cannot send data now.
    pub fn would_wait(&self, sid: u32) -> bool {
        let Some(stream) = self.streams.get(&sid) else {
            return false;
        };
        !self.unsendable(stream)
            && self.phase < Phase::Error
            && !matches!(stream.state, State::Error | State::Closed)
            && (i64::from(self.peer_window) + stream.window <= 0
                || self.window <= 0
                || self.data_room() <= hap_http::h2::FRAME_HEADER_SIZE
                || !self.senders.is_empty())
    }

    /// Lets the next of the waiting streams send, if the connection can take
    /// something.
    pub fn wake_sender(&mut self) {
        if self.window <= 0 || self.data_room() == 0 {
            return;
        }
        while let Some(sid) = self.senders.pop_front() {
            if let Some(stream) = self.streams.get(&sid) {
                stream.writable.notify_one();
                break;
            }
        }
    }

    /// Whether the application's stream can see yet that the client has given
    /// `stream` up. It takes `room` bytes of a body before a server is
    /// connected.
    ///
    /// C: the demultiplexer takes in all that one read brought before the
    /// stream runs, and an error of one stream (`RST_STREAM`, a frame it
    /// refuses) or the client's close is only `SE_FL_ERR_PENDING`, or not yet
    /// noted at all, until `h2_rcv_buf()` has emptied the stream's buffers
    /// (`h2s_propagate_term_flags`). Nothing looks at `ERR_PENDING` before the
    /// response is waited for. So:
    ///
    /// - all of the body fits the request's buffer: the stream takes it when
    ///   it next runs and sees the error. One which came before that run
    ///   keeps it from connecting (`CR`); one which came later stops the
    ///   connect (`CC`), unless the server has taken the connection meanwhile,
    ///   which then gets the request.
    /// - more is queued than that: the stream connects and sends what it has,
    ///   and only then fails (`-1 CH`), or, where the client only closed, goes
    ///   on to send all of it.
    /// - trailers: the demultiplexer waits at them until the data has been
    ///   taken, so nothing behind them is read before the stream has run.
    /// - an error of the connection (`GOAWAY` from us) or a reset of it
    ///   promotes `ERR_PENDING` at once (`h2s_wake_one_stream`), but for a
    ///   stream which was closed before, by an error of its own or a reset,
    ///   which is not told again.
    ///
    /// A `GOAWAY` of the client is no error of its streams.
    pub fn gone_seen(&self, stream: &H2s, room: usize) -> bool {
        let failed = stream.errored || stream.state != State::Closed && self.connection_failed();
        stream.gone && (failed || !stream.unparsed && stream.rx.length <= room)
    }

    fn connection_failed(&self) -> bool {
        self.phase >= Phase::Failed || self.goaway_failed || self.broken
    }

    /// Whether nothing more can be sent on a stream which is gone. A server
    /// which has ended its side and then closed the connection cleanly still
    /// reads what follows (`h2s_wake_one_stream`).
    pub fn unsendable(&self, stream: &H2s) -> bool {
        stream.gone
            && !(stream.state == State::HalfClosedRemote
                && !self.broken
                && !self.err_pending
                && self.server.as_ref().is_some_and(|s| s.closed))
    }

    /// The client cannot be heard from any more; `failed` when the
    /// connection is in error, not just closed (`h2s_wake_one_stream`).
    pub fn abort_streams(&mut self, failed: bool) {
        let sids: Vec<u32> = self.streams.keys().copied().collect();
        // C: h2s_wake_one_stream: a clean end closes the streams whose
        // request is over, and nothing more is said of them.
        let clean = self.config.back
            && !failed
            && !self.broken
            && self
                .server
                .as_ref()
                .is_some_and(|s| s.closed && !s.unconnected);
        for sid in sids {
            if clean
                && let Some(stream) = self.streams.get_mut(&sid)
                && stream.state == State::HalfClosedLocal
            {
                stream.flags.reset_sent = true;
            }
            self.abort_stream(sid, failed);
        }
    }

    /// Tells one stream of the end of its connection.
    pub fn abort_stream(&mut self, sid: u32, failed: bool) {
        let connection_failed = self.connection_failed();
        if let Some(stream) = self.streams.get_mut(&sid) {
            stream.gone = true;
            // C's haterm is not answered by a reset where the end of the input
            // comes with data which it has not taken, or behind empty frames
            // only (see `stream::turn`).
            stream.data_framed &= stream.rx.length != 0 || stream.data_read == 0;
            // Also once an answer of ours has closed it.
            stream.errored |= connection_failed && stream.state != State::Closed;
            if self.config.back {
                // The server's end, or a connection never made, is told to
                // each stream which is still there.
                let server = self.server.as_ref();
                let unconnected = server.is_some_and(|s| s.unconnected);
                if unconnected || server.is_some_and(|s| s.closed) {
                    let broken = unconnected || self.broken;
                    let ended = stream.flags.end_received;
                    stream.seen.note(match (broken, ended) {
                        (true, true) => event::RCV_ERR,
                        (true, false) => event::TRUNCATED_RCV_ERR,
                        (false, true) => event::SHUTR,
                        (false, false) => event::TRUNCATED_SHUTR,
                    });
                }
                // What a server has not ended is cut off.
                if !stream.flags.end_received && stream.state < State::Error {
                    stream.state = State::Error;
                    // C: h2_do_shutw
                    if !failed {
                        stream.error = ErrorCode::Cancel;
                    }
                }
            } else if failed {
                if stream.state < State::Error {
                    stream.state = State::Error;
                }
            } else if stream.state == State::Open {
                stream.state = State::HalfClosedRemote;
            } else if stream.state == State::HalfClosedLocal {
                self.close(sid);
            }
            if let Some(stream) = self.streams.get(&sid) {
                stream.readable.notify_one();
                stream.writable.notify_one();
            }
        }
    }
}

/// What the demultiplexer and the streams of a connection share.
pub type Link = Rc<RefCell<Conn>>;

/// The reversal of a connection (`conn->reverse`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Turn {
    #[default]
    No,
    /// At the peer's next SETTINGS.
    Asked,
    /// Its SETTINGS are in: no further frame is looked at before.
    Now,
}
