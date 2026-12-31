//! QMux to servers (`proto qmux`, or ALPN `h3` over TCP): the connection is
//! that of QUIC ([`super::Conn`]) with TCP under it, listed, shared and used
//! by the streams in the same way. Where C closes a QUIC connection with an
//! error, it closes this one without a word (see [`crate::quic::qmux`]).
//! C: xprt_qmux.c, qcm_qmux.c, the backend side

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use hap_config::proxy::{Mode, Proxy, Server as ServerLine};
use hap_net::Transport;
use hap_quic::Side;
use hap_quic::connection::Streams;
use hap_quic::qmux::local_parameters;
use hap_quic::streams::{Mux, Settings as MuxSettings};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::{spawn_local, yield_now};
use tokio::time::Instant;

use super::{Conn, Link, Place, forget, new_conn, sleep_to, start_h3};
use crate::filters::load;
use crate::quic::qmux::{self, BATCH, Wire};
use crate::runtime::Shared;
use crate::runtime::at_once;
use crate::server::Failure;
use crate::server::idle::{Claim, Lease};
use crate::server::millis;
use crate::server::mux::Server;

/// The streams a server may open: it can open only unidirectional ones.
const BIDI: u64 = 100;

/// Whether a new connection over `transport` speaks QMux: by `proto`, else by
/// what TLS has agreed on.
pub(crate) fn speaks(backend: &Proxy, server: &ServerLine, transport: &Transport) -> bool {
    if backend.mode != Mode::Http {
        return false;
    }
    match server.settings.mux {
        Some(mux) => mux.name == "qmux",
        None => transport
            .tls()
            .is_some_and(|tls| tls.alpn_protocol() == Some(b"h3")),
    }
}

/// A connection which has been greeted, not yet of any backend's lists.
pub(crate) struct Made {
    conn: Conn,
    transport: Transport,
    input: Vec<u8>,
    /// Our control stream; `None` if the server lets us open none, which
    /// ends the connection under its first stream.
    control: Option<u64>,
}

/// The transport parameters are exchanged on a new connection, which starts
/// HTTP/3. The caller limits the time.
pub(crate) async fn connect(
    shared: &Arc<Shared>,
    place: Place,
    mut transport: Transport,
) -> Result<Made, Failure> {
    let global = &shared.global;
    let bufsize = global.tune.bufsize;
    let opened = qmux::exchange(&mut transport, bufsize, BIDI, Vec::new())
        .await
        .map_err(|_| Failure::Refused)?;
    let settings = MuxSettings {
        bufsize,
        small: global.tune.bufsize_small,
        max_frame_loss: global.quic.be.max_frame_loss,
        max_total_streams: 0,
        elasticity: None,
    };
    let local = local_parameters(bufsize, BIDI);
    let mut mux = Box::new(Mux::new(Side::Client, &local, settings));
    mux.peer_parameters(&opened.peer);
    mux.set_reliable();
    let mut conn = new_conn(shared, place, Wire::Qmux(mux));
    conn.probe = Some(transport.probe());
    let control = start_h3(&mut conn, opened.peer.initial_max_streams_uni);
    Ok(Made {
        conn,
        transport,
        input: opened.input,
        control,
    })
}

impl Made {
    /// Whether the server allows no request at all.
    pub(crate) fn takes_no_stream(&self) -> bool {
        self.conn.quic.streams_ref().openable() == 0
    }

    /// Lists the connection with `lease` and starts its task.
    pub(crate) fn launch(mut self, shared: &Arc<Shared>, lease: Lease) -> Rc<Server> {
        self.conn.listing.lease = Some(lease);
        let link: Link = Rc::new(RefCell::new(self.conn));
        let server = Server::quic(shared, link.clone());
        spawn_local(run(
            server.clone(),
            link,
            self.transport,
            self.input,
            self.control,
        ));
        server
    }
}

/// What waits to be written.
#[derive(Default)]
struct Output {
    records: Vec<u8>,
    written: usize,
    frame: Vec<u8>,
    /// Since when the server has had its time to end the connection.
    armed: Option<Instant>,
}

impl Output {
    fn pending(&self) -> bool {
        self.written < self.records.len()
    }
}

/// The settings of a connection's task.
struct Limits {
    idle: Option<Duration>,
    fin: Option<Duration>,
    bufsize: usize,
}

/// What a turn of the task finds.
struct Turn {
    deadline: Option<Instant>,
    over: bool,
}

/// Does what there is to do with the connection. `broken` is set once it may
/// not be read from or written to again (`QC_CF_ERR_CONN`, `QC_CF_ERRL`).
fn turn(
    shared: &Shared,
    conn: &mut Conn,
    input: &mut Vec<u8>,
    out: &mut Output,
    control: Option<u64>,
    limits: &Limits,
    broken: &mut bool,
) -> Turn {
    if !*broken {
        let mut at = 0;
        loop {
            let more = qmux::receive(conn.quic.streams(), input, &mut at, limits.bufsize);
            *broken |= more.is_err();
            *broken |= conn.process().is_err();
            if *broken || more != Ok(true) {
                break;
            }
        }
        input.drain(..at);
    }
    // `_qcc_report_glitch()`
    let global = &shared.global;
    let most = global.quic.be.glitches_threshold;
    if most != 0
        && conn.h3.glitches() >= most
        && load::idle_percent() <= global.tune.glitch_kill_max_idle
    {
        *broken = true;
    }
    *broken |= conn.closing.take().is_some() || conn.silent;
    let now = Instant::now();
    // An idle connection to a server is left to the lists: C arms no timer
    // for it (`qcc_refresh_timeout()`). One which was armed while something
    // waited to be sent, a reset say, stays until a stream is back.
    if conn.attached > 0 {
        out.armed = None;
    } else if out.pending() || conn.quic.streams().wants_to_send() {
        out.armed = Some(now);
    }
    let timer = match conn.shutting {
        true => limits.fin.map(|limit| conn.active + limit),
        false => out.armed.zip(limits.idle).map(|(at, limit)| at + limit),
    };
    let expired = conn.attached == 0 && timer.is_some_and(crate::runtime::timer::is_over);
    let over;
    if *broken {
        if !conn.gone {
            conn.abandon();
        }
        over = conn.attached == 0;
    } else {
        // Without a stream the connection is left once it is of no more use,
        // or wanted no more.
        let leaving = conn.attached == 0 && (conn.listing.closing || expired || !conn.reusable());
        if leaving && let Some(control) = control {
            conn.shut_down(control);
        }
        if !out.pending() {
            out.records.clear();
            out.written = 0;
            // What leaves frees the buffers of the streams and may end them.
            while qmux::fill(
                conn.quic.streams(),
                &mut out.records,
                &mut out.frame,
                limits.bufsize,
            ) {
                *broken |= conn.process().is_err();
                if out.records.len() >= BATCH {
                    break;
                }
            }
        }
        over = leaving && (!out.pending() && !conn.quic.streams().wants_to_send() || expired);
    }
    let deadline = timer.filter(|_| conn.attached == 0 && !conn.gone);
    Turn { deadline, over }
}

/// What the task waits for.
enum Event {
    Read(Option<usize>),
    Wrote(Option<usize>),
    Woken,
    Claimed(Option<Claim>),
}

/// The task of a connection.
async fn run(
    server: Rc<Server>,
    link: Link,
    mut transport: Transport,
    mut input: Vec<u8>,
    control: Option<u64>,
) {
    let _listed = crate::cli::muxes::list(-1, &link);
    let shared = server.shared().clone();
    let (place, wake) = {
        let conn = link.borrow();
        (conn.listing.place, conn.wake.clone())
    };
    let timeouts = &shared.proxies[place.backend].timeouts;
    let idle = millis(timeouts.server);
    let limits = Limits {
        idle,
        fin: millis(timeouts.server_fin).or(idle),
        bufsize: shared.global.tune.bufsize as usize,
    };
    // A record and the longest length of one.
    let limit = limits.bufsize + 8;
    let _ = transport.more_flag();
    let (mut reader, mut writer) = tokio::io::split(transport);
    let mut out = Output::default();
    let mut broken = control.is_none();
    let mut announced = false;
    let mut closed_first = false;
    loop {
        let (step, parked, gone) = {
            let mut conn = link.borrow_mut();
            let step = turn(
                &shared,
                &mut conn,
                &mut input,
                &mut out,
                control,
                &limits,
                &mut broken,
            );
            (step, conn.listing.parked.take(), conn.gone)
        };
        if gone && !std::mem::replace(&mut announced, true) {
            server.unlist();
            forget(&server, &link);
        }
        let mut parked = parked.filter(|_| !announced);
        if step.over {
            break;
        }
        let writing = !broken && out.pending();
        let reading = !broken && input.len() < limit;
        input.reserve(limit.saturating_sub(input.len()));
        let room = limit.saturating_sub(input.len()) as u64;
        let mut limited = (&mut reader).take(room);
        let event = tokio::select! {
            biased;
            claimed = async {
                match &mut parked {
                    Some((receiver, _)) => receiver.await.ok(),
                    None => std::future::pending::<Option<Claim>>().await,
                }
            } => Event::Claimed(claimed),
            wrote = writer.write(&out.records[out.written..]), if writing => {
                Event::Wrote(wrote.ok().filter(|&n| n != 0))
            }
            () = wake.notified() => Event::Woken,
            read = limited.read_buf(&mut input), if reading => {
                Event::Read(read.ok().filter(|&n| n != 0))
            }
            () = sleep_to(step.deadline) => Event::Woken,
        };
        let claimed = match event {
            Event::Wrote(Some(n)) => {
                out.written += n;
                link.borrow_mut().active = Instant::now();
                None
            }
            failed @ (Event::Read(None) | Event::Wrote(None)) => {
                closed_first |= matches!(failed, Event::Read(None));
                broken = true;
                None
            }
            Event::Read(Some(_)) | Event::Woken => None,
            Event::Claimed(claimed) => Some(claimed),
        };
        {
            let mut conn = link.borrow_mut();
            // A stream of the thread has taken the connection back: what was
            // listened with is stale.
            if !std::mem::take(&mut conn.listing.reclaimed) {
                match claimed {
                    // Purged or cleared, or asked for by another thread, which
                    // the connection cannot go to.
                    Some(_) => conn.listing.closing = true,
                    None => {
                        if let Some(parked) = parked.take() {
                            conn.listing.parked = Some(parked);
                        }
                    }
                }
            }
        }
        yield_now().await;
    }
    server.unlist();
    link.borrow_mut().abandon();
    forget(&server, &link);
    let mut transport = reader.unsplit(writer);
    if link.borrow().silent {
        return;
    }
    if !broken {
        let rest = out.records.get(out.written..).unwrap_or_default();
        drop(at_once(transport.write_all(rest)).await);
    }
    // C resets a connection which it closes, unless the server has closed its
    // side first.
    if closed_first {
        let _ = transport.shutdown().await;
    } else {
        transport.set_linger_risk(true);
    }
}
