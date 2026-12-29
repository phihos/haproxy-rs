//! QMux (`proto qmux`, or ALPN `h3` on a TCP line): the streams and HTTP/3 of
//! the QUIC multiplexer on a TCP connection.
//! C: xprt_qmux.c, qcm_qmux.c; mux_quic.c where it is not QUIC's
//!
//! The seam to a QUIC connection is [`Wire`]: both carry one
//! [`Mux`](hap_quic::streams::Mux) of streams, on which HTTP/3 ([`App`]), the
//! requests' tasks and the fetches work alike through [`Conn`]. What differs
//! is below them and in the connection's task: QUIC moves datagrams, has
//! packets to acknowledge and to send again and closes with a frame. QMux
//! takes the frames out of the mux one record at a time as the socket takes
//! them, counts each as acknowledged, and closes TCP; on an error it says
//! nothing.
//!
//! What a peer which does not read can make grow: the records which wait to
//! be written (`BATCH`) and what the mux holds, one buffer for each stream
//! and `MAX_CONTROL` frames. A stream is over, and another one allowed, only
//! once what it has to say has been taken for the socket.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use hap_net::Transport;
use hap_quic::connection::{Connection, Host, Phase, Streams};
use hap_quic::frame::Frame;
use hap_quic::qmux::{self, Invalid};
use hap_quic::streams::Mux;
use hap_quic::transport_params::TransportParameters;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::spawn_local;
use tokio::time::{Instant, sleep, sleep_until, timeout};

use super::Wake;
use super::conn::{self, Conn, Link};
use super::stream;
use super::streams::{App, Head};
use crate::h2::within;
use crate::runtime::Shared;
use crate::server::millis;
use crate::session::{ClientMux, Session};
use crate::watchdog::watched;

/// What carries the streams of a connection.
pub(super) enum Wire<H: Host> {
    Quic(Box<Connection<Mux, H>>),
    /// TCP, which the connection's task has.
    Qmux(Box<Mux>),
}

impl<H: Host> Wire<H> {
    pub(super) fn streams(&mut self) -> &mut Mux {
        match self {
            Wire::Quic(quic) => quic.streams(),
            Wire::Qmux(mux) => mux,
        }
    }

    /// `smp_fetch_fc_http_major()` knows HTTP/3 by the name of the QUIC
    /// multiplexer, so what goes over TCP counts as 1.
    pub(super) fn http_major(&self) -> u8 {
        match self {
            Wire::Quic(_) => 3,
            Wire::Qmux(_) => 1,
        }
    }

    /// Whether the transport still takes streams; TCP's task says it itself
    /// when it does not.
    pub(super) fn is_open(&self) -> bool {
        match self {
            Wire::Quic(quic) => quic.phase() == Phase::Open,
            Wire::Qmux(_) => true,
        }
    }

    pub(super) fn quic_ref(&self) -> Option<&Connection<Mux, H>> {
        match self {
            Wire::Quic(quic) => Some(quic),
            Wire::Qmux(_) => None,
        }
    }

    /// The QUIC connection, for what only that has.
    pub(super) fn quic(&mut self) -> Option<&mut Connection<Mux, H>> {
        match self {
            Wire::Quic(quic) => Some(quic),
            Wire::Qmux(_) => None,
        }
    }

    pub(super) fn streams_ref(&self) -> &Mux {
        match self {
            Wire::Quic(quic) => quic.streams_ref(),
            Wire::Qmux(mux) => mux,
        }
    }
}

/// The records which are taken for the socket before it has taken the last
/// ones.
pub(super) const BATCH: usize = 64 * 1024;

/// What the transport parameters of both sides have been exchanged with: the
/// peer's, and what it has sent behind its own.
pub(crate) struct Opened {
    pub(super) peer: TransportParameters,
    /// Records, the rest of the first one as one of its own.
    pub(super) input: Vec<u8>,
}

/// The streams a client may open at once.
fn client_streams(shared: &Shared) -> u64 {
    let most = u64::from(shared.global.quic.fe.max_concurrent_streams);
    match u64::from(shared.global.quic.max_total_streams) {
        0 => most,
        total => most.min(total),
    }
}

/// Says who we are and waits for the peer to (`xprt_qmux_io_cb()`), with
/// `bidi` streams for it to open. The caller sets the time this may take:
/// a peer which closes its side is waited for like a silent one, unless the
/// connection is reset after that.
pub(super) async fn exchange(
    transport: &mut Transport,
    bufsize: u32,
    bidi: u64,
    mut input: Vec<u8>,
) -> Result<Opened, Invalid> {
    let mut hello = Vec::new();
    qmux::put_parameters(&mut hello, bufsize, &qmux::local_parameters(bufsize, bidi));
    transport.write_all(&hello).await.map_err(|_| Invalid)?;
    let size = bufsize as usize;
    let (prefix, length) = loop {
        match qmux::record(&input, size, true)? {
            Some((prefix, length)) if input.len() >= prefix + length => break (prefix, length),
            _ => {}
        }
        input.reserve(size.saturating_sub(input.len()));
        let room = size.saturating_sub(input.len()) as u64;
        let read = (&mut *transport).take(room).read_buf(&mut input).await;
        if read.map_err(|_| Invalid)? == 0 {
            let _ = transport.failed().await;
            return Err(Invalid);
        }
    };
    let mut record = input.get(prefix..prefix + length).ok_or(Invalid)?;
    let peer = qmux::parameters(&mut record)?;
    let mut rest = Vec::new();
    qmux::put_record(&mut rest, size, record);
    rest.extend_from_slice(input.get(prefix + length..).unwrap_or_default());
    Ok(Opened { peer, input: rest })
}

/// [`exchange`] on a connection from a client.
pub(crate) async fn accept(shared: &Shared, transport: &mut Transport) -> Result<Opened, Invalid> {
    let bufsize = shared.global.tune.bufsize;
    exchange(transport, bufsize, client_streams(shared), Vec::new()).await
}

/// Serves a connection of `mode tcp` which switches to QMux, `received`
/// having been read of it. The client has as long to greet as a new one.
pub(crate) async fn upgraded(
    shared: Arc<Shared>,
    session: Session,
    mut transport: Transport,
    received: Vec<u8>,
) {
    let proxy = &shared.proxies[session.frontend];
    let timeouts = &proxy.timeouts;
    let limit = millis(timeouts.client_hs).or_else(|| millis(timeouts.client));
    let bufsize = shared.global.tune.bufsize;
    let streams = client_streams(&shared);
    let exchange = exchange(&mut transport, bufsize, streams, received);
    let opened = match limit {
        Some(limit) => timeout(limit, exchange).await.unwrap_or(Err(Invalid)),
        None => exchange.await,
    };
    if let Ok(opened) = opened {
        serve(shared, session, transport, opened).await;
    }
}

/// Gives the frames of the records which have arrived whole to the streams
/// (`qcc_qmux_recv()`). Those before a bad one have taken effect.
/// Gives the mux the frames of the record at `at`, which is moved behind it:
/// false if it has not all arrived. What the record brought is decoded before
/// the next one is taken (`qcc_recv()` calls `qcc_decode_qcs()` for each
/// frame), which says how much is read at a time and so when credit is given.
pub(super) fn receive(
    mux: &mut Mux,
    input: &[u8],
    at: &mut usize,
    bufsize: usize,
) -> Result<bool, Invalid> {
    let data = input.get(*at..).unwrap_or_default();
    let Some((prefix, length)) = qmux::record(data, bufsize, false)? else {
        return Ok(false);
    };
    let Some(mut record) = data.get(prefix..prefix + length) else {
        return Ok(false);
    };
    while !record.is_empty() {
        match qmux::frame(&mut record)? {
            Frame::Padding { .. }
            | Frame::DataBlocked { .. }
            | Frame::StreamDataBlocked { .. }
            | Frame::StreamsBlocked { .. }
            | Frame::ConnectionClose { .. }
            | Frame::ConnectionCloseApp { .. } => {}
            frame => {
                // What the mux cannot keep is lost: there is no sending
                // it again, and C does not ask.
                if let Err(hap_quic::connection::Refused::Close(_)) = mux.receive(&frame) {
                    return Err(Invalid);
                }
            }
        }
    }
    *at += prefix + length;
    Ok(true)
}

/// Takes records of what the mux has to say into `out`, as long as there is
/// little of it (`qcc_qmux_send_frames()`). True if there was something.
pub(super) fn fill(mux: &mut Mux, out: &mut Vec<u8>, frame: &mut Vec<u8>, bufsize: usize) -> bool {
    let start = out.len();
    let mut records = Vec::new();
    while out.len() < BATCH {
        frame.clear();
        if !mux.fill_record(qmux::frame_room(bufsize), frame, &mut records) {
            break;
        }
        qmux::put_record(out, bufsize, frame);
        for record in records.drain(..) {
            mux.acked(record);
        }
    }
    hap_net::count_sent(mux.take_sent() as usize);
    out.len() != start
}

/// What a connection waits for.
enum Event {
    Read(Option<usize>),
    Wrote(Option<usize>),
    Woken,
    TimedOut,
}

/// What a turn of a connection's task leaves to be done.
#[derive(Default)]
struct Turn {
    requests: Vec<(Head, Session)>,
    deadline: Option<Instant>,
    end: Option<End>,
}

/// How a connection ends.
#[derive(Clone, Copy)]
enum End {
    /// What has been said is written, as far as the socket takes it.
    Close,
    /// Nothing more is said.
    Abort,
}

/// The task of one connection.
struct Task {
    shared: Arc<Shared>,
    link: Link,
    proxy: usize,
    bufsize: usize,
    /// What has been read and not taken, what waits to be written and how
    /// much of it has been.
    input: Vec<u8>,
    out: Vec<u8>,
    written: usize,
    frame: Vec<u8>,
    /// The peer has closed its side or said what may not be: no more is read
    /// or written, and the connection goes once the requests have left it
    /// (`QC_CF_ERR_CONN`, `QC_CF_ERRL`).
    broken: bool,
    /// When the connection last had something, for `timeout client`.
    active: Instant,
    glitches: u32,
    /// The end of the window of `close-spread-time`.
    spread_end: Option<Instant>,
}

impl Task {
    fn turn(&mut self) -> Turn {
        let shared = self.shared.clone();
        let timeouts = conn::timeouts(&shared, self.proxy);
        let link = self.link.clone();
        let mut conn = link.borrow_mut();
        let conn = &mut *conn;
        let mut turn = Turn::default();
        let (Wire::Qmux(mux), Some(app)) = (&mut conn.quic, conn.app.as_mut()) else {
            turn.end = Some(End::Abort);
            return turn;
        };
        if app.tracing.is_some() || crate::trace::quic::wanted(&shared) {
            let origin = conn::Origin::client(self.proxy, app.session.socket, false);
            app.watch(&shared, origin, mux, conn.gone);
        }
        let mut failed = false;
        let mut at = 0;
        while !self.broken && !failed {
            let more = receive(mux, &self.input, &mut at, self.bufsize);
            failed |= more.is_err();
            match app.process(mux) {
                Ok(any) => {
                    if any || mux.wants_to_send() {
                        self.active = Instant::now();
                    }
                }
                Err(_) => failed = true,
            }
            if more != Ok(true) {
                break;
            }
        }
        self.input.drain(..at);
        // An error of a request's task, or too many glitches.
        failed |= conn.closing.take().is_some();
        if conn::glitches(&shared, app, &mut self.glitches).is_some() {
            if let Some(tracing) = &app.tracing {
                tracing.say(mux, crate::trace::quic::qcm::GLITCHED, None);
            }
            failed = true;
        }
        take_heads(app, &mut turn);
        if failed && !self.broken {
            self.broken = true;
            conn.gone = true;
            app.abandon(mux);
        }
        if conn.silent {
            turn.end = Some(End::Abort);
            return turn;
        }
        if self.broken {
            app.forget_freed(mux);
            // Requests which wait for their head keep the connection as long
            // as they may (`qcc_is_dead()`).
            let waiting = app.opening.values().min().copied();
            if app.attached == 0 {
                turn.deadline = waiting.and_then(|since| {
                    let request = timeouts.request.map(|t| since + t);
                    request.or(timeouts.client.map(|t| self.active + t))
                });
                if waiting.is_none() || turn.deadline.is_some_and(|at| at <= Instant::now()) {
                    turn.end = Some(End::Abort);
                }
            }
            return turn;
        }
        // A frontend which stops says so once. C does not wake the connection
        // for it: it is noticed with what next happens on it.
        if shared.closing(self.proxy) {
            self.spread_end = shared.close_spread_end.lock().map(Into::into);
            if shared.closes_now() {
                app.shut_down(mux);
            }
        }
        let sending = self.written < self.out.len() || mux.wants_to_send();
        if app
            .deadline(&timeouts, sending, self.active)
            .is_some_and(|at| at <= Instant::now())
        {
            app.shut_down(mux);
            turn.end = Some(End::Close);
        }
        if self.written == self.out.len() {
            self.out.clear();
            self.written = 0;
        }
        // What leaves frees the buffers of the streams and may end them,
        // which the requests' tasks and the peer are then told.
        if self.written == 0 && self.out.is_empty() {
            while fill(mux, &mut self.out, &mut self.frame, self.bufsize) {
                if app.process(mux).is_err() {
                    self.broken = true;
                }
                take_heads(app, &mut turn);
                if self.out.len() >= BATCH {
                    break;
                }
            }
        }
        let pending = self.written < self.out.len() || mux.wants_to_send();
        if app.shutting && app.attached == 0 && !pending {
            turn.end = Some(End::Close);
        }
        let now = Instant::now();
        let spread = self
            .spread_end
            .filter(|_| !app.shutting)
            .map(|end| now + within(end.saturating_duration_since(now)));
        turn.deadline = [app.deadline(&timeouts, pending, self.active), spread]
            .into_iter()
            .flatten()
            .min();
        turn
    }
}

fn take_heads(app: &mut App, turn: &mut Turn) {
    for head in std::mem::take(&mut app.heads) {
        turn.requests.push((head, app.session.for_stream()));
    }
}

/// Serves the connection `transport` of `session`, whose client has sent its
/// transport parameters.
pub(crate) async fn serve(
    shared: Arc<Shared>,
    session: Session,
    mut transport: Transport,
    opened: Opened,
) {
    let proxy = session.frontend;
    let global = &shared.global;
    let bufsize = global.tune.bufsize;
    let local = qmux::local_parameters(bufsize, client_streams(&shared));
    let settings = conn::mux_settings(global, conn::elasticity(&shared, session.thread));
    let mut mux = Box::new(Mux::new(hap_quic::Side::Server, &local, settings));
    let origin = conn::Origin::client(proxy, session.socket, false);
    let tracing = crate::trace::quic::wanted(&shared).then(|| origin.tracing(&shared));
    if let Some(tracing) = &tracing {
        tracing.watch(&mut mux);
    }
    mux.peer_parameters(&opened.peer);
    // There is no congestion control: a buffer for each stream is the bound.
    mux.set_reliable();
    let peer_uni = opened.peer.initial_max_streams_uni;
    let frontend = shared.quic.totals(proxy, false);
    // Without our control stream there is no HTTP/3.
    let Ok(mut app) = conn::http3(&shared, session, frontend, peer_uni, false, origin, tracing)
    else {
        return;
    };
    if app.open_control(&mut mux).is_err() {
        return;
    }
    let wake: Rc<Wake> = Rc::default();
    let link: Link = Rc::new(RefCell::new(Conn {
        quic: Wire::Qmux(mux),
        tracing: None,
        app: Some(app),
        wake: wake.clone(),
        gone: false,
        closing: None,
        killed: false,
        silent: false,
        drop_ttl: 0,
        held: None,
        out: Vec::new(),
        pace: None,
        paced: 0,
        account: None,
    }));
    let _listed = crate::cli::muxes::list(-1, &link);
    let sending = conn::sending(&shared, proxy);
    // Unsent data is not waited for with more.
    let _ = transport.more_flag();
    let mut task = Task {
        shared: shared.clone(),
        link: link.clone(),
        proxy,
        bufsize: bufsize as usize,
        input: opened.input,
        out: Vec::new(),
        written: 0,
        frame: Vec::new(),
        broken: false,
        active: Instant::now(),
        glitches: 0,
        spread_end: None,
    };
    // A record and the longest length of one.
    let limit = task.bufsize + 8;
    // What we say first, the control stream, is on its way before anything is
    // made of what the peer has sent (`qcc_io_cb()` sends, then receives).
    if let Wire::Qmux(mux) = &mut link.borrow_mut().quic {
        fill(mux, &mut task.out, &mut task.frame, task.bufsize);
    }
    let (mut reader, mut writer) = tokio::io::split(transport);
    let end = loop {
        let turn = task.turn();
        for (head, mut session) in turn.requests {
            session.mux = ClientMux::Quic(link.clone(), head.id);
            spawn_local(watched(stream::serve(
                link.clone(),
                head,
                shared.clone(),
                session,
                sending,
            )));
        }
        if let Some(end) = turn.end {
            break end;
        }
        let writing = !task.broken && task.written < task.out.len();
        let reading = !task.broken && task.input.len() < limit;
        task.input.reserve(limit.saturating_sub(task.input.len()));
        let room = limit.saturating_sub(task.input.len()) as u64;
        let mut limited = (&mut reader).take(room);
        let deadline = turn.deadline;
        let event = tokio::select! {
            biased;
            wrote = writer.write(&task.out[task.written..]), if writing => {
                Event::Wrote(wrote.ok().filter(|&n| n != 0))
            }
            () = wake.notified() => Event::Woken,
            read = limited.read_buf(&mut task.input), if reading => {
                Event::Read(read.ok().filter(|&n| n != 0))
            }
            () = async {
                match deadline {
                    Some(at) => sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => Event::TimedOut,
        };
        match event {
            Event::Wrote(Some(n)) => {
                task.written += n;
                task.active = Instant::now();
            }
            // What has arrived has been dealt with.
            Event::Read(None) | Event::Wrote(None) => {
                task.broken = true;
                let mut conn = link.borrow_mut();
                conn.gone = true;
                let conn = &mut *conn;
                if let Some(app) = conn.app.as_mut() {
                    app.abandon(conn.quic.streams());
                }
            }
            Event::Read(Some(_)) | Event::Woken | Event::TimedOut => {}
        }
    };
    let (silent, ttl) = {
        let mut conn = link.borrow_mut();
        conn.gone = true;
        let conn = &mut *conn;
        if let Some(app) = conn.app.as_mut() {
            app.abandon(conn.quic.streams());
        }
        (conn.silent, conn.drop_ttl)
    };
    let mut transport = reader.unsplit(writer);
    if silent {
        sleep(timeout_client(&shared, proxy)).await;
        transport.silent_drop(ttl);
        return;
    }
    if let End::Close = end {
        let rest = task.out.get(task.written..).unwrap_or_default();
        drop(timeout(Duration::ZERO, transport.write_all(rest)).await);
    }
    let _ = transport.shutdown().await;
    // What the client has sent already is taken, so that closing does not
    // reset what it has not read yet.
    let mut scratch = [0; 4096];
    for _ in 0..16 {
        match timeout(Duration::ZERO, transport.read(&mut scratch)).await {
            Ok(Ok(n)) if n > 0 => {}
            _ => break,
        }
    }
}

fn timeout_client(shared: &Shared, proxy: usize) -> Duration {
    conn::timeouts(shared, proxy)
        .client
        .unwrap_or(Duration::from_secs(10))
}
