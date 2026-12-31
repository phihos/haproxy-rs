//! One request stream of a connection to a server, as the proxy's stream uses
//! it: the request goes to the server and the response comes back.
//! C: mux_quic.c: qcm_strm_snd_buf, qcm_strm_rcv_buf, qcm_strm_shut,
//! qcm_strm_detach; h3.c: h3_req_headers_send, h3_lclose

use crate::trace::quic::{h3 as h3trace, qcm};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::time::Duration;

use crate::runtime::timer::timeout;
use hap_http::h1::Hardening;
use hap_http::h2::head_ends_message;
use hap_http::h3::{self, Code, LocalAction, LocalClose};
use hap_http::message::{Block, LineFlags, Message};
use hap_http::method::Method;
use hap_sample::logformat::LogAddress;
use hap_tls::connection::ConnectionData;
use tokio::sync::Notify;

use super::{Conn, Link};
use crate::h2::backend::Taken;
use crate::runtime::ThreadInfo;
use crate::server::ServerMux;
use crate::server::mux::Server;
use crate::stream::client::SendError;

pub struct Handle {
    server: Rc<Server>,
    /// The connection, which `server` holds too.
    link: Link,
    thread: ThreadInfo,
    id: u64,
    /// The code of the server's STOP_SENDING, kept when the stream goes.
    abort: Rc<Cell<Option<u64>>>,
    /// The head of the request has gone out, or cannot any more.
    head_sent: Cell<bool>,
    /// Our side of the stream has ended.
    end_sent: Cell<bool>,
    /// The request's length is told by its end (`QC_SF_UNKNOWN_PL_LENGTH`).
    unknown_length: Cell<bool>,
    /// Told when the head has gone out, or will not.
    sent: Notify,
    /// Counted for the log.
    glitches: RefCell<Arc<AtomicU32>>,
}

/// Waits for `notify`, at most `inactivity`.
async fn wait(notify: &Notify, inactivity: Option<Duration>) -> Result<(), SendError> {
    match inactivity {
        Some(limit) => timeout(limit, notify.notified())
            .await
            .map_err(|_| SendError::TimedOut),
        None => {
            notify.notified().await;
            Ok(())
        }
    }
}

/// What [`Handle::write`] is given.
#[derive(Clone, Copy)]
enum Kind {
    Raw,
    /// The `HEADERS` frame of the request.
    Head,
    /// Bytes of the body, which the mux frames.
    Body,
}

impl Handle {
    pub(super) fn new(server: Rc<Server>, link: Link, thread: ThreadInfo, id: u64) -> Handle {
        Handle {
            server,
            link,
            thread,
            id,
            abort: Rc::default(),
            head_sent: Cell::new(false),
            end_sent: Cell::new(false),
            unknown_length: Cell::new(false),
            sent: Notify::new(),
            glitches: RefCell::default(),
        }
    }

    pub fn server(&self) -> &Rc<Server> {
        &self.server
    }

    /// The glitches of the connection.
    pub(crate) fn glitches(&self) -> Arc<AtomicU32> {
        let glitches = self.glitches.borrow().clone();
        glitches.store(
            self.link.borrow().h3.glitches(),
            std::sync::atomic::Ordering::Relaxed,
        );
        glitches
    }

    pub(crate) fn mux(&self) -> ServerMux {
        ServerMux::Quic(self.link.clone(), self.id, self.abort.clone())
    }

    pub fn tls(&self) -> Option<Arc<ConnectionData>> {
        let conn = self.link.borrow();
        conn.listing.lease.as_ref().and_then(|l| l.tls.clone())
    }

    pub(crate) fn late(&self) -> Option<crate::server::tls::Late> {
        let conn = self.link.borrow();
        conn.listing.lease.as_ref().and_then(|l| l.late.clone())
    }

    pub fn log_addresses(&self) -> (Option<LogAddress>, Option<LogAddress>) {
        let conn = self.link.borrow();
        conn.listing
            .lease
            .as_ref()
            .map_or((None, None), |l| l.log_addresses)
    }

    /// Whether the streams carry HTTP/0.9.
    fn hq(&self) -> bool {
        self.link.borrow().hq
    }

    /// Gives `data` to the mux, and its end if `fin`, waiting for room.
    async fn write(
        &self,
        data: &mut Vec<u8>,
        fin: bool,
        inactivity: Option<Duration>,
        kind: Kind,
    ) -> Result<(), SendError> {
        // A body's block may be taken over by the mux, which empties it.
        let length = data.len();
        let mut at = 0;
        loop {
            let notify = {
                let mut conn = self.link.borrow_mut();
                let conn = &mut *conn;
                let stream = conn.streams.get(&self.id);
                let Some(stream) = stream.filter(|s| !s.stopped && !s.failed && !conn.gone) else {
                    return Err(SendError::Gone);
                };
                let writable = stream.writable.clone();
                let mux = conn.quic.streams();
                if fin
                    && at == 0
                    && let Some(tracing) = &conn.tracing
                {
                    tracing.say(mux, qcm::FIN, Some(self.id));
                }
                let taken = match kind {
                    Kind::Head if at == 0 => mux.write_head(self.id, data, fin),
                    Kind::Body => mux.write_block(self.id, data, at, fin, false),
                    Kind::Head | Kind::Raw => mux.write(self.id, &data[at..], fin),
                };
                at += taken;
                conn.wake.notify_one();
                if at == length && (taken != 0 || length == 0) {
                    break;
                }
                writable
            };
            wait(&notify, inactivity).await?;
        }
        if fin {
            self.end_sent.set(true);
        }
        Ok(())
    }

    /// Sends the head at the start of `message`, which is taken off it.
    pub async fn send_head(
        &self,
        message: &mut Message,
        max_headers: usize,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        let result = self.head(message, max_headers, inactivity).await;
        self.head_sent.set(true);
        self.sent.notify_waiters();
        result
    }

    async fn head(
        &self,
        message: &mut Message,
        max_headers: usize,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        let (mut frame, fin, kind) = 'head: {
            let mut conn = self.link.borrow_mut();
            let conn = &mut *conn;
            let Some(stream) = conn.streams.get_mut(&self.id) else {
                return Err(SendError::Gone);
            };
            let Some(Block::Request(line)) = message.blocks().next() else {
                return Err(SendError::Unwritable);
            };
            let connect = line.method == Method::Connect;
            if conn.hq {
                let request = super::super::hq::request_line(&line.uri);
                let ends = head_ends_message(message);
                while let Some(block) = message.pop_front() {
                    if block == Block::EndOfHeaders {
                        break;
                    }
                }
                break 'head (request, ends, Kind::Raw);
            }
            self.unknown_length
                .set(!line.flags.has(LineFlags::XFER_LEN));
            let frame = h3::request_head(message, max_headers, conn.capacity, &mut stream.rx);
            let frame = match frame {
                Ok(frame) => frame,
                Err(why) => {
                    conn.trace_h3(self.id, |shared, about| {
                        h3trace::unsendable(shared, &about, h3trace::Encoding::Request, why);
                    });
                    conn.closing = Some(Code::H3_INTERNAL_ERROR);
                    conn.wake.notify_one();
                    return Err(SendError::Unwritable);
                }
            };
            let ends = head_ends_message(message) && !connect;
            conn.trace_h3(self.id, |shared, about| {
                if let Some(Block::Request(line)) = message.blocks().next() {
                    let (scheme, path, authority) = h3::request_pseudo(line);
                    let pseudo = (scheme, path.as_slice(), authority);
                    h3trace::sending(shared, &about, false);
                    h3trace::request_head(shared, &about, message, ends, pseudo);
                    h3trace::sending(shared, &about, true);
                }
            });
            while let Some(block) = message.pop_front() {
                if block == Block::EndOfHeaders {
                    break;
                }
            }
            (frame, ends, Kind::Head)
        };
        self.write(&mut frame, fin, inactivity, kind).await
    }

    /// Sends what follows the head.
    pub async fn send_body(
        &self,
        message: &mut Message,
        drop_trailers: bool,
        max_headers: usize,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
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
                    let Some(Block::Data(mut data) | Block::Tunnel(mut data)) = message.pop_front()
                    else {
                        break;
                    };
                    let end = ended && message.is_empty();
                    if end && !self.hq() {
                        let conn = self.link.borrow_mut();
                        conn.trace_h3(self.id, |shared, about| {
                            h3trace::upload_ends(shared, &about);
                        });
                    }
                    if !data.is_empty() || end {
                        let kind = if self.hq() { Kind::Raw } else { Kind::Body };
                        self.write(&mut data, end, inactivity, kind).await?;
                    }
                }
                // HTTP/0.9 has none.
                Next::Trailers if self.hq() => {
                    while message.pop_front().is_some() {}
                    if ended {
                        self.write(&mut Vec::new(), true, inactivity, Kind::Raw)
                            .await?;
                    }
                }
                Next::Trailers => {
                    let room = self.link.borrow().capacity;
                    let frame = h3::trailers(message, drop_trailers, max_headers, room);
                    let frame = match frame {
                        Ok(frame) => frame,
                        Err(why) => {
                            let mut conn = self.link.borrow_mut();
                            conn.trace_h3(self.id, |shared, about| {
                                let what = h3trace::Encoding::Trailers;
                                h3trace::unsendable(shared, &about, what, why);
                            });
                            conn.closing = Some(Code::H3_INTERNAL_ERROR);
                            conn.wake.notify_one();
                            return Err(SendError::Unwritable);
                        }
                    };
                    while message.pop_front().is_some() {}
                    let mut frame = frame.unwrap_or_default();
                    self.write(&mut frame, true, inactivity, Kind::Raw).await?;
                }
                Next::Other => {
                    message.pop_front();
                }
            }
        }
        // The end came with nothing to carry it.
        if ended && !self.end_sent.get() {
            self.write(&mut Vec::new(), true, inactivity, Kind::Raw)
                .await?;
        }
        Ok(())
    }

    /// Ends our side.
    pub fn finish_writing(&self) {
        if self.end_sent.replace(true) {
            return;
        }
        let mut conn = self.link.borrow_mut();
        conn.quic.streams().write(self.id, &[], true);
        conn.wake.notify_one();
    }

    /// Waits for the head to have gone out, for good or not.
    async fn head_done(&self) {
        loop {
            let sent = self.sent.notified();
            if self.head_sent.get() {
                return;
            }
            sent.await;
        }
    }

    /// Moves what has arrived of the response into `message`, `limit` bytes
    /// of its body at most.
    pub fn take(&self, message: &mut Message, tunnel: bool, limit: usize) -> Taken {
        let mut conn = self.link.borrow_mut();
        let conn = &mut *conn;
        let Some(stream) = conn.streams.get_mut(&self.id) else {
            return Taken::Failed;
        };
        if stream.failed {
            return Taken::Invalid;
        }
        let mut something = false;
        loop {
            if !stream.left.is_empty() {
                let room = limit.saturating_sub(message.used()).min(stream.left.len());
                let taken = message.push_data(&stream.left[..room], tunnel);
                stream.left.drain(..taken);
                something |= taken != 0;
                if !stream.left.is_empty() {
                    break;
                }
            }
            let next = stream.message.blocks().next();
            let Some(next) = next else {
                break;
            };
            // A head which has no room behind what is there goes in the next
            // round; alone it has to fit.
            if !matches!(next, Block::Data(_) | Block::Tunnel(_))
                && stream.message.used() > message.free()
                && !message.is_empty()
            {
                break;
            }
            match stream.message.pop_front() {
                Some(Block::Data(data) | Block::Tunnel(data)) => stream.left = data,
                Some(block) => {
                    if message.push(block).is_err() {
                        return Taken::Invalid;
                    }
                    something = true;
                }
                None => break,
            }
        }
        let drained = stream.left.is_empty() && stream.message.is_empty();
        if drained && stream.ended && !message.eom() && !tunnel {
            message.set_eom();
            something = true;
        }
        if drained && stream.message.eom() && !message.eom() && !tunnel {
            message.set_eom();
            something = true;
        }
        // `STOP_SENDING` while our side is open is an error of the stream,
        // which counts once what has arrived of the response is taken: a
        // response which comes in the same read is had, one which comes later
        // is not (`qcc_reset_stream()`, `qcm_strm_rcv_buf()`).
        let over = stream.reset || stream.stopped || conn.gone;
        let ended = stream.ended;
        if something {
            // The decoding may have waited for the room.
            if let Err(code) = conn.receive(self.id) {
                conn.closing = Some(code);
            }
            conn.wake.notify_one();
            Taken::Something
        } else if over && !ended || ended && tunnel && drained {
            Taken::Failed
        } else {
            Taken::Nothing
        }
    }

    /// Whether something of the response waits to be taken.
    fn waiting(conn: &Conn, id: u64) -> bool {
        conn.streams
            .get(&id)
            .is_some_and(|s| !s.message.is_empty() || !s.left.is_empty())
    }

    /// Waits until there is something to take.
    pub async fn readable(&self) {
        self.head_done().await;
        // What is there and was not taken has no room yet: as with a full
        // buffer, only what comes next is waited for.
        let mut held = Handle::waiting(&self.link.borrow(), self.id);
        loop {
            let notify = {
                let conn = self.link.borrow();
                let Some(stream) = conn.streams.get(&self.id) else {
                    return;
                };
                let nothing = stream.message.is_empty()
                    && stream.left.is_empty()
                    && !stream.ended
                    && !stream.failed
                    && !stream.reset
                    && !stream.stopped
                    && !conn.gone;
                if !(nothing || std::mem::take(&mut held)) {
                    return;
                }
                stream.readable.clone()
            };
            notify.notified().await;
        }
    }

    pub fn has_more(&self) -> bool {
        Handle::waiting(&self.link.borrow(), self.id)
    }

    /// Whether the server, its response sent, has asked for no more of the
    /// request (`qcc_recv_stop_sending()` with the end of input seen): what
    /// was left of it then counts as aborted by the server.
    pub fn aborts_request(&self) -> bool {
        let conn = self.link.borrow();
        conn.streams
            .get(&self.id)
            .is_some_and(|s| s.stopped && s.ended)
    }

    /// Whether the server has said all it will and it was all taken.
    pub fn complete(&self) -> bool {
        let conn = self.link.borrow();
        conn.streams
            .get(&self.id)
            .is_some_and(|s| s.ended && s.message.is_empty() && s.left.is_empty())
    }

    /// Whether the server closed a tunnel cleanly.
    pub fn ended(&self) -> bool {
        let conn = self.link.borrow();
        conn.streams
            .get(&self.id)
            .is_some_and(|s| s.ended && !s.failed)
    }

    /// The server named the length of its body.
    pub fn content_length(&self) -> Option<u64> {
        let conn = self.link.borrow();
        conn.streams
            .get(&self.id)
            .and_then(|s| s.rx.declared_length())
    }

    /// The hardening conditions met in the response.
    pub fn hardening(&self) -> (Hardening, Hardening) {
        let conn = self.link.borrow();
        conn.streams
            .get(&self.id)
            .map_or_else(Default::default, |s| s.rx.hardening())
    }
}

impl Drop for Handle {
    /// The stream of the proxy is over: the server is told how, if it does
    /// not know (`qcm_strm_shut()`, `qcm_strm_detach()`).
    fn drop(&mut self) {
        // A session's own connection whose handshake is not over is closed
        // with its last stream: nothing of the request reaches the server
        // later.
        let private = self.server.private();
        let left = {
            let mut conn = self.link.borrow_mut();
            let conn = &mut *conn;
            let stream = conn.streams.remove(&self.id);
            self.abort.set(stream.as_ref().and_then(|s| s.abort));
            let ended = stream.is_none_or(|s| s.ended);
            if !conn.gone {
                let close = if conn.hq {
                    super::super::hq::local_close
                } else {
                    h3::local_close
                };
                if !self.end_sent.get() {
                    let why = if self.unknown_length.get() {
                        LocalClose::Normal {
                            sent: self.head_sent.get(),
                        }
                    } else {
                        LocalClose::Abort
                    };
                    conn.trace_h3(self.id, |shared, about| {
                        h3trace::local_close(shared, &about, why);
                    });
                    let mux = conn.quic.streams();
                    match close(why) {
                        LocalAction::Finish => {
                            mux.write(self.id, &[], true);
                        }
                        LocalAction::Reset(code) => mux.reset(self.id, code.0),
                        LocalAction::ResetAndClose(code) => {
                            mux.reset(self.id, code.0);
                            conn.closing = Some(code);
                        }
                        LocalAction::StopReading(code) => mux.stop_sending(self.id, code.0),
                    }
                }
                if !ended && let LocalAction::StopReading(code) = close(LocalClose::Read) {
                    conn.trace_h3(self.id, |shared, about| {
                        h3trace::local_close(shared, &about, LocalClose::Read);
                    });
                    conn.quic.streams().stop_sending(self.id, code.0);
                }
            }
            conn.trace_h3(self.id, |shared, about| {
                h3trace::entered(shared, &about, h3trace::DETACH);
                h3trace::left(shared, &about, h3trace::DETACH);
            });
            if let Some(tracing) = &conn.tracing {
                tracing.detached(self.id);
            }
            let mux = conn.quic.streams();
            mux.detach(self.id);
            mux.process();
            conn.attached = conn.attached.saturating_sub(1);
            let unmade = conn
                .quic
                .quic_ref()
                .is_some_and(|q| q.state() < hap_quic::connection::State::Complete);
            if private && unmade && conn.attached == 0 && !conn.gone {
                conn.closing.get_or_insert(hap_http::h3::Code::H3_NO_ERROR);
            }
            conn.active = tokio::time::Instant::now();
            conn.wake.notify_one();
            conn.quic.streams_ref().has(self.id) && conn.reusable()
        };
        // `qcm_strm_detach()`
        if !left {
            self.server.detached(self.thread);
        }
    }
}
