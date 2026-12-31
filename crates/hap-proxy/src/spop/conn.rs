//! A connection to an agent: the `HELLO`s, the streams which share it, its
//! wait without any and its end. Each stream carries one `NOTIFY` and the
//! `ACK` to it.
//! C: mux_spop.c

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::poll_fn;
use std::rc::Rc;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use hap_net::{Detached, Transport};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::spawn_local;
use tokio::time::Instant;

use super::frame::{self, error};
use crate::h1::read_lent;
use crate::runtime::{Shared, ThreadInfo, discard_arrived};
use crate::server::idle::{self, Claim, Handed, Key, Lease, Place};
use crate::trace::spop::{self as st, Seen, Site, Tracing};

/// `SPOP_MAX_STREAMS` of a connection whose agent may pipeline.
const MAX_STREAMS: u32 = 20;

/// The buffers of what is to be written (`SPOP_C_MBUF_CNT` less the root).
const BUFFERS: usize = 31;

/// What the connection has to say to one of its streams.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Event {
    /// The connection is ready for the `NOTIFY`, which goes as soon as there
    /// is room: until then a failure is one of the attempt to connect.
    Ready,
    /// The `NOTIFY` is among what is to be written.
    Sent,
    /// The actions of the `ACK`, a `NOOP` for none.
    Ack(Vec<u8>),
    /// The stream is in error, with the code of the connection or its own.
    Error(u32),
    /// The agent has closed with no `ACK` given.
    Eos,
}

/// What the agent's section says of the connections.
#[derive(Debug, Clone)]
pub(crate) struct Settings {
    pub max_frame: u64,
    pub pipelining: bool,
    pub engine: Vec<u8>,
}

/// `timeout server` and, once a `DISCONNECT` is out, `timeout server-fin`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timeouts {
    pub idle: Option<Duration>,
    pub shut: Option<Duration>,
}

/// How far the connection has got (`spop_cs`). The order counts.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    /// `AGENT-HELLO` is awaited.
    Hello,
    Running,
    /// A frame which cannot be has come: nothing more is made of it, and its
    /// streams are left to themselves.
    Error,
    /// Our `DISCONNECT` is out.
    Closing,
    #[default]
    Closed,
}

struct Slot {
    token: u64,
    /// The stream id, 0 until the `NOTIFY` is first made.
    id: u64,
    /// The stream has been told that the connection is ready.
    ready: bool,
    /// The messages of the `NOTIFY`, until there is room for it.
    messages: Vec<u8>,
    /// The actions which have come, and whether an `ACK` has.
    acked: Option<Vec<u8>>,
    /// An `ACK` has come, which the traces tell from one not yet seen.
    answered: bool,
    events: mpsc::UnboundedSender<Event>,
}

#[derive(Default)]
struct State {
    phase: Phase,
    /// Why it is in error (`errcode`).
    code: u32,
    /// The longest frame either side takes.
    max_frame: u64,
    /// How many streams it takes at once (`streams_limit`).
    limit: u32,
    /// The streams it has carried (`stream_cnt`).
    carried: u64,
    /// The last stream id given out.
    last_id: u64,
    next_token: u64,
    slots: Vec<Slot>,
    /// What is to be written, in buffers of `bufsize` bytes. A `NOTIFY` which
    /// finds none with room stays with its stream.
    out: VecDeque<Vec<u8>>,
    bufsize: usize,
    /// Among those any stream of the thread may join.
    available: bool,
    /// While it waits without streams: its name on the idle list and what
    /// asks for it there.
    parked: Option<(oneshot::Receiver<Claim>, u64)>,
    /// `None` once the connection has gone to another thread.
    lease: Option<Lease>,
    /// When it ends with no stream on it. It is set when the last one leaves
    /// and none is set, and cleared by what is read or written while there
    /// is one: a stream which joins and gets nothing across leaves it armed.
    deadline: Option<Instant>,
    /// Frames are no more taken off what comes in.
    jammed: bool,
    /// It is to be closed, with what there still is to write.
    done: bool,
    /// The agent has said `DISCONNECT` to a running connection.
    left: bool,
    /// The header of the frame being read, taken off the input (`dsi`, `dfl`):
    /// its length is what of the payload is still to be dropped or taken.
    /// Some errors leave it, and what comes next is read as that payload.
    current: Option<frame::Header>,
    /// The agent has shut its side (`read0`).
    read0: bool,
    tracing: Option<Tracing>,
}

pub(crate) struct Conn {
    shared: Arc<Shared>,
    thread: ThreadInfo,
    place: Place,
    key: Key,
    /// `max-reuse` of the server, negative for none.
    max_reuse: i32,
    timeouts: Timeouts,
    state: RefCell<State>,
    wake: Notify,
}

thread_local! {
    /// The connections of the thread, in the order they were made.
    static CONNS: RefCell<Vec<Rc<Conn>>> = const { RefCell::new(Vec::new()) };
}

/// How far apart two timers of one time may be seen to fire: C's ticks are milliseconds. An
/// exchange which an agent never answers takes a few tens of them, so more would let a time
/// which passed long before the stream left stand, where C has cleared it (`spop_timeout_task`).
const SAME_TICK: Duration = Duration::from_millis(2);

/// A stream of a connection, which leaves it when dropped.
pub(crate) struct Stream {
    conn: Rc<Conn>,
    token: u64,
    events: mpsc::UnboundedReceiver<Event>,
    /// Nobody waited for its exchange any more when it left.
    abandoned: bool,
}

impl Stream {
    pub(crate) fn abandon(&mut self) {
        self.abandoned = true;
    }

    /// Ends the connection with this stream of it, and with it whatever else it carries, without a
    /// `DISCONNECT` (`SE_FL_KILL_CONN`, C: spop_do_shutw).
    pub(crate) fn kill(&self) {
        self.conn.state.borrow_mut().end(false);
        self.conn.unlist();
        self.conn.wake.notify_one();
    }

    pub(crate) async fn event(&mut self) -> Event {
        self.events.recv().await.unwrap_or(Event::Eos)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.conn.detach(self.token, self.abandoned);
    }
}

/// A new connection over `transport`, which is connected, with `HELLO` under
/// way.
pub(crate) fn open(
    shared: &Arc<Shared>,
    thread: ThreadInfo,
    lease: Lease,
    transport: Transport,
    settings: &Settings,
    max_reuse: i32,
    timeouts: Timeouts,
) -> Rc<Conn> {
    let out = frame::hello(settings.max_frame, settings.pipelining, &settings.engine);
    let state = State {
        phase: Phase::Hello,
        code: error::NONE,
        max_frame: settings.max_frame,
        limit: if settings.pipelining { MAX_STREAMS } else { 1 },
        out: VecDeque::from([out]),
        bufsize: shared.global.tune.bufsize as usize,
        lease: Some(lease),
        ..State::default()
    };
    spawn(shared, thread, state, max_reuse, timeouts, transport, None)
}

/// An idle connection on its way to the thread which has claimed it
/// (`spop_takeover`).
pub(crate) struct Moving {
    transport: Detached,
    /// What of a frame has come.
    input: Vec<u8>,
    state: State,
    max_reuse: i32,
    timeouts: Timeouts,
}

impl Moving {
    pub(crate) fn lease(&mut self) -> Option<&mut Lease> {
        self.state.lease.as_mut()
    }
}

/// Takes up on `thread` a connection which was waiting on another.
pub(crate) fn resume(shared: &Arc<Shared>, thread: ThreadInfo, moving: Moving) -> Option<Rc<Conn>> {
    let Moving {
        transport,
        input,
        state,
        max_reuse,
        timeouts,
    } = moving;
    let transport = transport.attach().ok()?;
    Some(spawn(
        shared,
        thread,
        state,
        max_reuse,
        timeouts,
        transport,
        Some(input),
    ))
}

/// Lists the connection on `thread` and starts its task, with what has been
/// read already if it comes from another.
fn spawn(
    shared: &Arc<Shared>,
    thread: ThreadInfo,
    state: State,
    max_reuse: i32,
    timeouts: Timeouts,
    transport: Transport,
    input: Option<Vec<u8>>,
) -> Rc<Conn> {
    let Some((place, key)) = state.lease.as_ref().map(|l| (l.place, l.key.clone())) else {
        unreachable!("a connection with no lease is not spawned");
    };
    let conn = Rc::new(Conn {
        shared: shared.clone(),
        thread,
        place,
        key,
        max_reuse,
        timeouts,
        state: RefCell::new(state),
        wake: Notify::new(),
    });
    CONNS.with_borrow_mut(|list| list.push(conn.clone()));
    {
        let mut state = conn.state.borrow_mut();
        if state.tracing.is_none() {
            state.tracing = Some(Tracing {
                shared: conn.shared.clone(),
                proxy: conn.place.backend,
                connection: Rc::as_ptr(&conn) as usize,
            });
        }
        if input.is_none() {
            let length = state.out.front().map(Vec::len);
            // C tries to send before the connection is ready.
            state.trace_in(&st::MORE_DATA_TO_SEND_SUBSCRIBING, "HHL", None, None);
            state.trace_in(&st::SENDING_HAPROXY_HELLO_FRAAME, "HHL", None, None);
            state.trace_in(&st::HAPROXY_HELLO_FRAME_XFERRED, "HHL", None, length);
            state.trace(&st::WAITING_FOR_AGENT_HELLO_REPLY);
        }
    }
    spawn_local(run(conn.clone(), transport, input.unwrap_or_default()));
    conn
}

/// A connection kept from before which takes another stream for `key`: one
/// with streams and room first, then one which waits. One which is looked at
/// and takes none, having met with an error, is off the list from then on and
/// no other is tried (`be_reuse_connection`).
pub(crate) fn find(place: Place, key: &Key) -> Option<Rc<Conn>> {
    CONNS.with_borrow(|list| {
        // What tells most connections apart is looked at before the key,
        // whose comparison costs with a thousand of them.
        let of = |c: &Rc<Conn>| c.place == place && c.key == *key;
        let available = list.iter().find(|c| c.state.borrow().available && of(c));
        if let Some(found) = available {
            if found.room() > 0 {
                return Some(found.clone());
            }
            found.state.borrow_mut().available = false;
            return None;
        }
        // Of those which wait, the one which has for the longest.
        let since = |c: &&Rc<Conn>| c.state.borrow().parked.as_ref().map(|p| p.1);
        let parked = list.iter().filter(|c| since(c).is_some() && of(c));
        let oldest = parked.min_by_key(since)?;
        (oldest.unpark() && oldest.room() > 0).then(|| oldest.clone())
    })
}

impl Conn {
    /// One claimed from another thread which takes no stream: nobody will
    /// leave it, so its time starts now.
    pub(crate) fn expect_nothing(&self) {
        let idle = self.timeouts.idle.map(|limit| Instant::now() + limit);
        self.state.borrow_mut().deadline = idle;
        self.wake.notify_one();
    }

    /// How many more streams it takes (`spop_avail_streams`).
    pub(crate) fn room(&self) -> u32 {
        let state = self.state.borrow();
        if state.phase >= Phase::Error || state.done {
            return 0;
        }
        let taken = u32::try_from(state.slots.len()).unwrap_or(u32::MAX);
        let mut room = state.limit.saturating_sub(taken);
        if let Ok(most) = u64::try_from(self.max_reuse) {
            let left = (most + 1).saturating_sub(state.carried);
            room = room.min(u32::try_from(left).unwrap_or(u32::MAX));
        }
        room
    }

    /// Takes it off the idle list, for a stream of its thread.
    fn unpark(&self) -> bool {
        let mut state = self.state.borrow_mut();
        let State { parked, lease, .. } = &mut *state;
        let taken = match (parked.as_ref(), lease.as_mut()) {
            (Some((_, id)), Some(lease)) => idle::resume(&self.shared, lease, *id),
            _ => false,
        };
        // Else it has been purged or another thread has claimed it, which the
        // task is about to hear.
        if taken {
            *parked = None;
            self.wake.notify_one();
        }
        taken
    }

    /// A stream which is to send `messages`.
    pub(crate) fn attach(self: &Rc<Conn>, messages: Vec<u8>) -> Stream {
        let (sender, events) = mpsc::unbounded_channel();
        // One which waited is shared from now on, a new one only once a
        // stream has left others on it.
        let waited = self.state.borrow().carried > 0;
        let available = waited && self.room() > 1;
        let token = {
            let mut state = self.state.borrow_mut();
            state.next_token += 1;
            state.carried += 1;
            state.available = available;
            let token = state.next_token;
            state.slots.push(Slot {
                token,
                id: 0,
                ready: false,
                messages,
                acked: None,
                answered: false,
                events: sender,
            });
            state.send();
            token
        };
        self.wake.notify_one();
        Stream {
            conn: self.clone(),
            token,
            events,
            abandoned: false,
        }
    }

    /// A stream leaves (`spop_detach`).
    fn detach(self: &Rc<Conn>, token: u64, abandoned: bool) {
        let room = {
            let mut state = self.state.borrow_mut();
            if let Some(slot) = state.slots.iter().find(|s| s.token == token) {
                state.trace_slot(&st::SWITCHING_TO_CLOSED, slot, None);
            }
            state.slots.retain(|s| s.token != token);
            if state.read0 && state.phase == Phase::Closed && state.slots.is_empty() {
                state.trace(&st::RECEIVING_AGENT_HELLO_DISCONNECT_FRAME_HEADER);
            }
            !state.slots.is_empty()
        };
        // Whether `max-reuse` lets it carry another stream.
        let spent = !room && self.room() == 0;
        if room {
            let available = self.room() > 0;
            self.state.borrow_mut().available = available;
            return;
        }
        let mut state = self.state.borrow_mut();
        state.available = false;
        if state.done {
            return;
        }
        // A time which passed while there was a stream counts for nothing, and
        // it is armed again. Where an abandoned stream ends in the same tick as
        // the time, it ends first and the time stands.
        let now = Instant::now();
        let grace = if abandoned { SAME_TICK } else { Duration::ZERO };
        // With something left to write it is armed anew each time (`spop_conn_update_timeout`).
        let pending = !state.out.is_empty();
        state.deadline = state
            .deadline
            .filter(|at| !pending && !crate::runtime::timer::is_over(*at + grace))
            .or_else(|| self.timeouts.idle.map(|t| now + t));
        if state.phase == Phase::Closed {
            // It stays open for that long, which nothing but the time bounds.
            state.done = state.deadline.is_none();
        } else if state.phase < Phase::Error && spent {
            // C: srv_add_to_idle_list() takes none which has no stream left
            // to give, and spop_detach() releases it at once.
            state.done = true;
        } else if state.phase < Phase::Error {
            state.parked = state
                .lease
                .as_mut()
                .and_then(|lease| idle::park(&self.shared, self.thread, lease));
            state.done = state.parked.is_none();
        }
        drop(state);
        self.wake.notify_one();
    }

    /// A frame has closed it: the streams are told, and C neither reads it
    /// any more nor closes it before its time (`spop_recv_allowed`,
    /// `spop_conn_is_dead`).
    fn hold(&self) {
        let parked = {
            let mut state = self.state.borrow_mut();
            state.available = false;
            state.end(false);
            if state.slots.is_empty() {
                state.done |= state.deadline.is_none();
            }
            state.parked.take()
        };
        if let Some((_, id)) = parked {
            idle::unpark(&self.shared, self.place, id);
        }
    }

    /// The connection takes no more streams and is off all lists.
    fn unlist(&self) {
        let parked = {
            let mut state = self.state.borrow_mut();
            state.done = true;
            state.available = false;
            state.parked.take()
        };
        if let Some((_, id)) = parked {
            idle::unpark(&self.shared, self.place, id);
        }
        CONNS.with_borrow_mut(|list| list.retain(|c| !std::ptr::eq(Rc::as_ptr(c), self)));
    }
}

/// Whether a frame of `length` bytes fits the last buffer, or there is one
/// more to be had.
fn has_room(out: &VecDeque<Vec<u8>>, bufsize: usize, length: usize) -> bool {
    out.back()
        .is_some_and(|last| last.len() + length <= bufsize)
        || out.len() < BUFFERS
}

impl State {
    /// The name of the connection's state (`spop_conn_st_to_str`).
    fn name(&self) -> &'static str {
        match self.phase {
            Phase::Hello => "AHL",
            Phase::Running => "RUN",
            Phase::Error => "ERR",
            Phase::Closing => "CLI",
            Phase::Closed => "CLO",
        }
    }

    #[inline]
    fn trace(&self, site: &'static Site) {
        self.trace_in(site, self.name(), None, None);
    }

    #[inline]
    fn trace_slot(&self, site: &'static Site, slot: &Slot, value: Option<usize>) {
        let state = match slot {
            Slot { id: 0, .. } => "IDL",
            Slot { answered: true, .. } => "CLO",
            _ => "OPN",
        };
        self.trace_in(site, self.name(), Some((slot.id, state)), value);
    }

    #[inline]
    fn trace_in(
        &self,
        site: &'static Site,
        state: &'static str,
        stream: Option<(u64, &'static str)>,
        value: Option<usize>,
    ) {
        let seen = Seen {
            state,
            stream,
            value,
        };
        st::trace(self.tracing.as_ref(), site, seen);
    }

    /// Writes `error` and then where the connection goes.
    fn trace_error(&self, error: &'static Site, then: &'static Site) {
        self.trace(error);
        self.trace(then);
    }

    /// Makes the `NOTIFY`s which are due (`spop_snd_buf`).
    fn send(&mut self) {
        if self.phase != Phase::Running {
            return;
        }
        let mut full = false;
        for at in 0..self.slots.len() {
            let slot = &mut self.slots[at];
            if slot.messages.is_empty() {
                continue;
            }
            if !slot.ready {
                slot.ready = true;
                let _ = slot.events.send(Event::Ready);
            }
            // Those behind one which has no room wait their turn.
            if full {
                continue;
            }
            if slot.id == 0 {
                self.last_id = (self.last_id + 1) | 1;
                slot.id = self.last_id;
            }
            match frame::notify(slot.id, 1, &slot.messages, self.max_frame) {
                Some(frame) if !has_room(&self.out, self.bufsize, frame.len()) => {
                    full = true;
                    let slot = &self.slots[at];
                    self.trace_slot(&st::MBUF_RING_FULL_3312, slot, None);
                }
                Some(frame) => {
                    let slot = &self.slots[at];
                    let length = Some(frame.len());
                    self.trace_slot(&st::HAPROXY_NOTIFY_FRAME_XFERRED, slot, length);
                    let slot = &mut self.slots[at];
                    slot.messages = Vec::new();
                    let _ = slot.events.send(Event::Sent);
                    self.queue(frame);
                }
                None => {
                    let slot = &self.slots[at];
                    self.trace_slot(&st::HAPROXY_NOTIFY_FRAME_TOO_LARGE, slot, None);
                    self.trace_slot(&st::SWITCHING_TO_ERROR, slot, None);
                    let slot = &mut self.slots[at];
                    slot.messages = Vec::new();
                    let _ = slot.events.send(Event::Error(error::TOO_BIG));
                }
            }
        }
    }

    fn queue(&mut self, frame: Vec<u8>) {
        match self.out.back_mut() {
            Some(last) if last.len() + frame.len() <= self.bufsize => {
                last.extend_from_slice(&frame);
            }
            _ => self.out.push_back(frame),
        }
    }

    /// `written` bytes of the first buffer are gone.
    fn sent(&mut self, written: usize) {
        if let Some(head) = self.out.front_mut() {
            head.drain(..written);
            if head.is_empty() {
                self.out.pop_front();
            }
        }
    }

    fn fail(&mut self, code: u32, phase: Phase) {
        self.code = code;
        self.phase = phase;
    }

    /// `DISCONNECT`, with what was wrong.
    fn give_up(&mut self) {
        self.trace(&st::SENDING_HAPROXY_DISCONNECT_FRAME);
        self.disconnect();
    }

    fn disconnect(&mut self) {
        if matches!(self.phase, Phase::Closing) {
            return;
        }
        // There is one only, with or without room.
        let frame = frame::disconnect(self.code);
        let length = Some(frame.len());
        self.queue(frame);
        self.trace_in(
            &st::HAPROXY_DISCONNECT_FRAME_XFERRED,
            self.name(),
            None,
            length,
        );
        self.phase = Phase::Closing;
    }

    /// Takes the frames off `input` (`spop_process_demux`).
    fn receive(&mut self, input: &mut Vec<u8>) {
        let mut at = 0;
        // What held the input up last time is looked at again: its stream may
        // have gone, and then it is skipped like any frame of a gone stream.
        self.jammed = false;
        let greeting = matches!(self.phase, Phase::Hello | Phase::Closing);
        if greeting && !input.is_empty() {
            self.trace(&st::RECEIVING_AGENT_HELLO_DISCONNECT_FRAME_HEADER);
        }
        // The first frame of a connection in either phase has its header
        // announced already.
        let mut first = greeting;
        while self.phase != Phase::Closed && !self.jammed {
            if at == input.len() {
                break;
            }
            let announced = std::mem::take(&mut first);
            let head = match self.current {
                Some(head) => head,
                None => {
                    if !announced {
                        self.trace(&st::RECEIVING_FRAME_HEADER);
                    }
                    let Some((head, used)) = frame::header(&input[at..]) else {
                        break;
                    };
                    let too_long = head.length < 0 || head.length as u64 > self.max_frame;
                    // What comes before the frames of streams must be an
                    // `AGENT-HELLO` or what closes, and end the connection at
                    // once otherwise. That is asked of the first frame only:
                    // one behind a `DISCONNECT` of ours in the same pass is
                    // looked at like any.
                    if announced {
                        let hello_or_bye =
                            matches!(head.kind, frame::AGENT_HELLO | frame::AGENT_DISCONNECT);
                        let fin = head.flags & frame::FIN != 0;
                        let unexpected =
                            self.phase == Phase::Hello && head.kind != frame::AGENT_HELLO;
                        if unexpected
                            || hello_or_bye && (head.stream != 0 || head.frame != 0 || !fin)
                        {
                            at += used;
                            self.fail(error::INVALID, Phase::Closed);
                            let (error, then) = if unexpected {
                                (
                                    &st::UNEXPECTED_FRAME_TYPE_AGENT_HELLO_EXPECTED,
                                    &st::SWITCHING_TO_CLOSED_2083,
                                )
                            } else {
                                (
                                    &st::UNEXPECTED_FRAME_META_DATA,
                                    &st::SWITCHING_TO_CLOSED_2090,
                                )
                            };
                            self.trace_error(error, then);
                            break;
                        }
                        if too_long {
                            at += used;
                            self.fail(error::BAD_FRAME_SIZE, Phase::Closed);
                            self.trace_error(
                                &st::INVALID_AGENT_HELLO_FRAME_LENGTH,
                                &st::SWITCHING_TO_CLOSED_2098,
                            );
                            break;
                        }
                    }
                    at += used;
                    if too_long {
                        self.fail(error::BAD_FRAME_SIZE, Phase::Error);
                        self.trace_error(&st::INVALID_FRAME_LENGTH, &st::SWITCHING_TO_ERROR_2131);
                        break;
                    }
                    self.current = Some(head);
                    self.trace(&st::FRAME_HEADER_RCVD);
                    if head.flags & frame::FIN == 0 {
                        self.fail(error::FRAG_NOT_SUPPORTED, Phase::Error);
                        self.trace_error(
                            &st::FRAME_FRAGMENTATION_NOT_SUPPORTED,
                            &st::SWITCHING_TO_ERROR_2147,
                        );
                        break;
                    }
                    if head.stream == 0 && head.kind == frame::AGENT_ACK {
                        self.fail(error::INVALID, Phase::Error);
                        self.trace_error(
                            &st::INVALID_FRAME_ACK_DSI_0,
                            &st::SWITCHING_TO_ERROR_2153,
                        );
                        break;
                    }
                    if head.stream != 0 && head.frame == 0 {
                        self.fail(error::INVALID, Phase::Error);
                        self.trace_error(
                            &st::INVALID_FRAME_DSI_0_DFI_0,
                            &st::SWITCHING_TO_ERROR_2159,
                        );
                        break;
                    }
                    head
                }
            };
            let hello_or_bye = matches!(head.kind, frame::AGENT_HELLO | frame::AGENT_DISCONNECT);
            let slot = self.slots.iter().position(|s| s.id == head.stream);
            let ignored = if head.stream == 0 {
                if !hello_or_bye {
                    self.fail(error::INVALID, Phase::Error);
                    self.trace_error(&st::INVALID_FRAME_DSI_0, &st::SWITCHING_TO_CLOSED_2195);
                    break;
                }
                false
            } else if slot.is_none() {
                if head.stream > self.last_id {
                    self.fail(error::FRAMEID_NOTFOUND, Phase::Error);
                    self.trace_error(&st::INVALID_FRAME_DSI_MAX_ID, &st::SWITCHING_TO_CLOSED_2183);
                    break;
                }
                // Its stream has gone.
                true
            } else if head.frame > 1 {
                self.fail(error::FRAMEID_NOTFOUND, Phase::Error);
                self.trace_error(
                    &st::INVALID_FRAME_DFI_FRAME_ID,
                    &st::SWITCHING_TO_CLOSED_2206,
                );
                break;
            } else {
                // None has the frame 0: only a header which an error left
                // names it, and what comes next is dropped as its payload.
                head.frame == 0
            };
            // Nothing is made of a `HELLO` or `DISCONNECT` of a stream.
            let skipped = ignored
                || !matches!(head.kind, frame::AGENT_ACK) && !(hello_or_bye && head.stream == 0);
            let jammed = !ignored && head.stream != 0 && hello_or_bye;
            // `length` is not negative here.
            let wanted = head.length as usize;
            let Some(payload) = input[at..].get(..wanted) else {
                // What there is of a frame nobody reads goes as it comes.
                let given_up = self.phase == Phase::Error;
                if given_up {
                    self.give_up();
                }
                if given_up || skipped && !jammed {
                    let there = input.len() - at;
                    at = input.len();
                    self.current = Some(frame::Header {
                        length: (wanted - there) as i64,
                        ..head
                    });
                }
                break;
            };
            // A `HELLO` or `DISCONNECT` of a stream stays where it is, and
            // holds up what is behind it, for as long as the stream is there.
            if jammed && self.phase != Phase::Error {
                self.jammed = true;
                break;
            }
            at += payload.len();
            self.current = None;
            let length = Some(payload.len());
            match head.kind {
                _ if ignored => self.trace(&st::RECEIVING_IGNORED_FRAME),
                frame::AGENT_HELLO if head.stream == 0 => {
                    match frame::agent_hello(payload, self.max_frame) {
                        Ok(hello) => {
                            self.trace_in(&st::AGENT_HELLO_FRAME_RCVD, self.name(), None, length);
                            if !hello.pipelining {
                                self.limit = 1;
                            }
                            self.max_frame = hello.max_frame;
                            self.phase = Phase::Running;
                        }
                        Err(code) => self.fail(code, Phase::Error),
                    }
                }
                frame::AGENT_DISCONNECT if head.stream == 0 => {
                    let code = frame::agent_disconnect(payload);
                    self.trace_in(&st::AGENT_DISCONNECT_FRAME_RCVD, self.name(), None, length);
                    // One which says so while it runs is left at once.
                    self.left = self.phase == Phase::Running;
                    self.fail(code.unwrap_or(error::INVALID), Phase::Closed);
                }
                frame::AGENT_ACK => {
                    if let Some(slot) = slot.and_then(|at| self.slots.get_mut(at)) {
                        let acked = slot.acked.get_or_insert_default();
                        // What a stream has not taken is bounded by a buffer.
                        if acked.len() as u64 + head.length as u64 <= self.max_frame {
                            // An empty one is a `NOOP`, behind which nothing
                            // counts (`spop_conn_handle_ack`).
                            let noop: &[u8] = if payload.is_empty() { &[0] } else { &[] };
                            acked.extend_from_slice(noop);
                            acked.extend_from_slice(payload);
                        }
                    }
                    if let Some(at) = slot {
                        if let Some(slot) = self.slots.get_mut(at) {
                            slot.answered = true;
                        }
                        if let Some(slot) = self.slots.get(at) {
                            let length = Some(payload.len().max(1));
                            self.trace_slot(&st::AGENT_ACK_FRAME_RCVD, slot, length);
                        }
                    }
                }
                _ => self.trace(&st::RECEIVING_IGNORED_FRAME),
            }
            // Once something is wrong, the next frame that is taken is the
            // last: C looks for this after each one.
            if self.phase == Phase::Error {
                self.give_up();
            }
            self.trace(&st::RESET_DSI);
            if self.phase == Phase::Closed && at < input.len() {
                self.trace(&st::END_OF_CONNECTION_REPORTED);
            }
        }
        if self.phase >= Phase::Error {
            input.clear();
        } else {
            input.drain(..at);
        }
    }

    /// Gives the streams what has come for them.
    fn answer(&mut self) {
        for slot in &mut self.slots {
            if let Some(actions) = slot.acked.take() {
                let _ = slot.events.send(Event::Ack(actions));
            }
        }
    }

    /// The connection is over: what its streams are told.
    fn end(&mut self, broken: bool) {
        let event = broken || self.phase == Phase::Closed;
        for slot in &self.slots {
            if self.read0 && !slot.answered && slot.id != 0 {
                self.trace_slot(&st::SWITCHING_TO_HREM, slot, None);
            }
            if event && !slot.answered {
                self.trace_slot(&st::SWITCHING_TO_ERROR_1316, slot, None);
            }
        }
        for slot in &mut self.slots {
            let _ = slot.events.send(if event {
                Event::Error(self.code)
            } else {
                Event::Eos
            });
        }
        self.phase = Phase::Closed;
    }
}

/// What the task of a connection waits for.
enum Woken {
    /// A stream has come or gone.
    Told,
    Read(std::io::Result<usize>),
    Written(std::io::Result<usize>),
    Claimed(Option<Claim>),
    Expired,
}

/// Serves the connection to its end, or until another thread takes it.
async fn run(conn: Rc<Conn>, transport: Transport, mut input: Vec<u8>) {
    let (mut reader, mut writer) = tokio::io::split(transport);
    // A frame and its length fit a buffer.
    let size = conn.state.borrow().max_frame as usize + 4 + frame::HEADER_ROOM;
    // `timeout server-fin` has been applied.
    let mut shutting = false;
    // A frame has closed it, and only its time is left.
    let mut held = false;
    // What is to be written has had to wait for the socket.
    let mut blocked = false;
    // The claim of another thread.
    let mut claimed = None;
    loop {
        let (deadline, done, writing) = {
            let mut state = conn.state.borrow_mut();
            let writing = !state.out.is_empty();
            if state.phase == Phase::Closing && state.slots.is_empty() && !shutting && !writing {
                shutting = true;
                if let Some(limit) = conn.timeouts.shut {
                    let end = Instant::now() + limit;
                    state.deadline = Some(state.deadline.map_or(end, |d| d.min(end)));
                }
            }
            let idle = state.slots.is_empty();
            (state.deadline.filter(|_| idle), state.done, writing)
        };
        if done {
            break;
        }
        let room = size.saturating_sub(input.len());
        let woken = tokio::select! {
            () = conn.wake.notified() => Woken::Told,
            // The buffers of a held one are gone. One which waits holds none.
            read = read_lent(&mut reader, &mut input, room, size), if room > 0 && !held => Woken::Read(read),
            written = poll_fn(|context| match conn.state.borrow().out.front() {
                Some(head) => {
                    let written = Pin::new(&mut writer).poll_write(context, head);
                    blocked |= written.is_pending();
                    written
                }
                None => Poll::Pending,
            }), if writing => Woken::Written(written),
            claim = poll_fn(|context| {
                let mut state = conn.state.borrow_mut();
                match &mut state.parked {
                    Some((claim, _)) => Pin::new(claim).poll(context).map(Result::ok),
                    None => Poll::Pending,
                }
            }) => Woken::Claimed(claim),
            () = async {
                match deadline {
                    Some(at) => crate::runtime::timer::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => Woken::Expired,
        };
        // C: spop_snd_buf writes at once what the socket takes and no
        // `spop_process` follows, so the time stands; only what is written
        // later, from spop_io_cb, clears it as what is read does.
        let clears = match &woken {
            Woken::Read(_) => true,
            Woken::Written(written) => {
                let waited = blocked;
                let left = conn.state.borrow().out.front().map_or(0, Vec::len);
                blocked = matches!(written, Ok(written) if *written < left);
                waited
            }
            _ => false,
        };
        if clears {
            let mut state = conn.state.borrow_mut();
            if !state.slots.is_empty() {
                state.deadline = None;
            }
        }
        match woken {
            // A stream which comes wakes the connection, and what the frames
            // of one which has gone held up is then read.
            Woken::Told if !conn.state.borrow().jammed => {}
            Woken::Read(Ok(0)) => {
                let mut state = conn.state.borrow_mut();
                state.read0 = true;
                if !input.is_empty() && state.phase < Phase::Error && !state.jammed {
                    state.fail(error::INVALID, Phase::Closed);
                    state.trace_error(&st::TRUNCATED_DATA, &st::SWITCHING_TO_CLOSED_2274);
                }
                // C's demultiplexer looks for the greeting with every pass,
                // also the one which sees the end.
                if state.phase == Phase::Hello {
                    state.trace(&st::RECEIVING_AGENT_HELLO_DISCONNECT_FRAME_HEADER);
                }
                state.end(false);
                break;
            }
            Woken::Told | Woken::Read(Ok(_)) => {
                let mut state = conn.state.borrow_mut();
                state.receive(&mut input);
                state.answer();
                state.send();
                if state.left {
                    state.end(false);
                    break;
                }
                if state.phase == Phase::Closed {
                    held = true;
                    drop(state);
                    conn.hold();
                    // Nothing more is read, and what is held is small.
                    input = Vec::new();
                }
            }
            Woken::Written(Ok(written)) if written > 0 => {
                let mut state = conn.state.borrow_mut();
                state.sent(written);
                state.send();
            }
            Woken::Read(Err(_)) | Woken::Written(_) => {
                conn.state.borrow_mut().end(true);
                break;
            }
            // Claimed, or purged.
            Woken::Claimed(claim) => {
                conn.state.borrow_mut().parked = None;
                claimed = claim;
                break;
            }
            Woken::Expired => {
                // `spop_timeout_task`: a last word, without insisting.
                let mut state = conn.state.borrow_mut();
                // None is said behind what the agent has not taken.
                if !state.out.is_empty() {
                    state.out.clear();
                } else if state.phase < Phase::Closing {
                    state.disconnect();
                }
                state.phase = Phase::Closed;
                break;
            }
        }
    }
    conn.unlist();
    if let Some(claim) = claimed {
        let state = std::mem::take(&mut *conn.state.borrow_mut());
        let moving = Moving {
            transport: reader.unsplit(writer).detach(),
            input,
            state: State {
                // C: spop_takeover() gives the task no time, which the next
                // stream to leave arms.
                deadline: None,
                done: false,
                ..state
            },
            max_reuse: conn.max_reuse,
            timeouts: conn.timeouts,
        };
        // Nobody waits any more: the connection goes with the reply.
        let _ = claim.reply.send(Handed::Offloaded(Box::new(moving)));
        return;
    }
    let rest: Vec<u8> = conn.state.borrow_mut().out.drain(..).flatten().collect();
    if !rest.is_empty() {
        let _ = crate::runtime::timer::timeout(Duration::from_millis(100), writer.write_all(&rest))
            .await;
    }
    // What has arrived is taken, so that the end is not one more reset than it
    // has to be.
    discard_arrived(&mut reader.unsplit(writer), &mut [0; 1024], 1);
}
