//! One request of a FastCGI connection, as the proxy's stream uses it. The
//! two directions run side by side and share it.
//! C: mux_fcgi.c: fcgi_snd_buf, fcgi_rcv_buf, fcgi_shut, fcgi_detach

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::time::Duration;

use crate::runtime::timer::timeout;
use hap_http::fcgi::{
    Captures, MAX_CONTENT, Request, kind, put_begin_request, put_header, put_record,
    request_params, status,
};
use hap_http::h1::{Hardening, MsgFlags, ParseError, Parser, State};
use hap_http::message::{Block, LineFlags, Message};
use hap_sample::logformat::LogAddress;
use hap_tls::connection::ConnectionData;
use tokio::sync::Notify;

use super::{Buffer, Conn, Link, Phase, Stream};
use crate::cli::errors::BUFFER_OVERHEAD;
use crate::h1::{BUFFER_HEADER, spare};
use crate::h2::backend::Taken;
use crate::runtime::ThreadInfo;
use crate::server::ServerMux;
use crate::server::mux::Server;
use crate::stream::client::SendError;
use crate::trace::fcgi as ft;

/// What an application is told of the client's connection.
#[derive(Debug, Clone, Copy, Default)]
pub struct Client {
    /// The addresses as `src` and `dst` see them; `None` for a unix socket.
    pub source: Option<SocketAddr>,
    pub destination: Option<SocketAddr>,
    pub https: bool,
    /// A health check, which has no client.
    pub check: bool,
}

pub struct Handle {
    server: Rc<Server>,
    /// The connection, which `server` holds too.
    link: Link,
    /// That of the stream and of the connection.
    thread: ThreadInfo,
    ties: Rc<Ties>,
    client: RefCell<Client>,
    /// Told when the head has gone, or will not.
    sent: Notify,
    /// Why the request cannot go out.
    refused: Cell<Option<Refusal>>,
    /// What came of the response so far.
    seen: Cell<(MsgFlags, u64)>,
    /// The response which was just refused.
    invalid: RefCell<Option<Box<Invalid>>>,
    /// The request had ended when it was.
    refused_after_end: Cell<bool>,
    /// The request's body is chunked.
    chunked: Cell<bool>,
    /// The response ended with nothing left to mark.
    ended_alone: Cell<bool>,
    /// The client's side has all of the request, whatever filters have passed on of it.
    whole: Cell<bool>,
    /// The connection was waited for until the application had answered.
    waited: Cell<bool>,
}

/// A response which could not be parsed, as `show errors` has it.
#[derive(Debug)]
pub struct Invalid {
    pub error: ParseError,
    /// What waited to be parsed.
    pub data: Vec<u8>,
    /// Where in the buffer of C it starts.
    pub head: usize,
    /// `FCGI_CF_*` and `FCGI_SF_*`.
    pub connection: u32,
    pub stream: u32,
}

impl Conn {
    /// `FCGI_CF_*` of C's connection when a response on it is refused, but
    /// for what says why the demultiplexer waits.
    fn show_flags(&self) -> u32 {
        let on = |set: bool, bit: u32| if set { bit } else { 0 };
        // FCGI_CF_MPXS_CONNS, _KEEP_CONN, _GET_VALUES, _EOS and _END_REACHED
        on(self.mpxs, 0x100)
            | on(self.keep_conn, 0x1000)
            | on(self.app.get_values, 0x2000)
            | on(self.ended, 0x4000 | 0x4_0000)
    }
}

impl Stream {
    /// What the demultiplexer of C waits for, and `FCGI_SF_*` of the stream.
    fn show_flags(&self, bufsize: usize) -> (u32, u32) {
        let on = |set: bool, bit: u32| if set { bit } else { 0 };
        // FCGI_CF_DEM_SFULL or _DEM_SHORT_READ
        let full = self.rx.len() >= bufsize.saturating_sub(BUFFER_OVERHEAD);
        let waits = if full { 0x40 } else { 0x2_0000 };
        // FCGI_SF_ES_RCVD, _ES_SENT, then _EP_SENT, _BEGIN_SENT and
        // _OUTGOING_DATA which every request has set
        let stream = on(self.received_end, 0x1) | on(self.sent_end, 0x2) | 0x304;
        (waits, stream)
    }
}

/// Why the head of a request has not gone out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Neither the length of the body nor the body itself is at hand.
    NotWhole,
    /// The parameters cannot be made of the request.
    Params,
    /// The connection takes no more.
    Gone,
}

/// The content a STDIN record can have in a buffer of `bufsize` which holds
/// `queued` bytes: C leaves the header's room twice, and that of the empty
/// record which ends the body.
/// C: fcgi_strm_send_stdin
pub(super) fn stdin_room(bufsize: usize, queued: usize, ends: bool) -> usize {
    let kept = 16 + if ends { 8 } else { 0 };
    // Where nothing fits any more C takes another buffer.
    let free = match bufsize.saturating_sub(queued) {
        free if free > kept => free,
        _ => bufsize,
    };
    free.saturating_sub(kept).clamp(1, MAX_CONTENT)
}

/// How much of `len` bytes at hand the next STDIN record takes. C packs a
/// record into what a buffer with something in it has left only where all of it
/// fits there, save the empty record which ends the body, and the buffer is
/// hardly used or the data small; else it takes another buffer.
/// C: fcgi_strm_send_stdin
pub(super) fn stdin_take(bufsize: usize, queued: usize, len: usize, ends: bool) -> usize {
    let whole = len.min(stdin_room(bufsize, 0, ends));
    let small = queued <= bufsize / 4 || whole <= bufsize / 4;
    let needed = whole + 8 + if ends { 8 } else { 0 };
    if queued == 0 || needed > bufsize.saturating_sub(queued) || !small {
        return whole;
    }
    whole.min(stdin_room(bufsize, queued, ends))
}

/// The text and port of an end of the client's connection.
fn end(address: Option<SocketAddr>) -> (Vec<u8>, u16) {
    match address {
        Some(a) => (hap_core::ip::format_ip(a.ip()).into_bytes(), a.port()),
        None => (b"unix".to_vec(), 0),
    }
}

impl Handle {
    pub(super) fn new(server: Rc<Server>, link: Link, thread: ThreadInfo) -> Handle {
        Handle {
            server,
            link,
            thread,
            ties: Rc::default(),
            client: RefCell::default(),
            sent: Notify::new(),
            refused: Cell::new(None),
            waited: Cell::new(false),
            whole: Cell::new(false),
            seen: Cell::new((MsgFlags(0), 0)),
            invalid: RefCell::default(),
            refused_after_end: Cell::new(false),
            chunked: Cell::new(false),
            ended_alone: Cell::new(false),
        }
    }

    /// Says whose request it is, before its head is sent.
    pub fn describe(&self, client: Client) {
        *self.client.borrow_mut() = client;
    }

    pub fn server(&self) -> &Rc<Server> {
        &self.server
    }

    pub(crate) fn glitches(&self) -> Arc<AtomicU32> {
        Arc::default()
    }

    pub(crate) fn mux(&self) -> ServerMux {
        ServerMux::Fcgi(self.link.clone(), self.ties.clone())
    }

    pub(crate) fn probe(&self) -> Option<hap_net::Probe> {
        probe(&self.link)
    }

    pub fn tls(&self) -> Option<Arc<ConnectionData>> {
        self.link
            .borrow()
            .listing
            .as_ref()
            .and_then(|s| s.lease.as_ref())
            .and_then(|l| l.tls.clone())
    }

    /// `ServerConn::late` of the connection.
    pub(crate) fn late(&self) -> Option<crate::server::tls::Late> {
        self.link
            .borrow()
            .listing
            .as_ref()
            .and_then(|s| s.lease.as_ref())
            .and_then(|l| l.late.clone())
    }

    pub fn log_addresses(&self) -> (Option<LogAddress>, Option<LogAddress>) {
        self.link
            .borrow()
            .listing
            .as_ref()
            .and_then(|s| s.lease.as_ref())
            .map_or((None, None), |l| l.log_addresses)
    }

    /// Waits until records may be queued.
    async fn room(&self, inactivity: Option<Duration>) -> Result<(), SendError> {
        loop {
            let notify = {
                let conn = self.link.borrow();
                let unanswered = conn.phase == Phase::Values && conn.ended;
                if conn.phase == Phase::Closed
                    || conn.failed_write
                    || conn.listing.is_none()
                    || unanswered
                {
                    return Err(SendError::Gone);
                }
                let full = conn.out.len() + conn.writing >= conn.bufsize;
                if conn.phase != Phase::Values && !full {
                    return Ok(());
                }
                conn.writable.clone()
            };
            let notified = notify.notified();
            match inactivity {
                Some(limit) => timeout(limit, notified)
                    .await
                    .map_err(|_| SendError::TimedOut)?,
                None => notified.await,
            }
        }
    }

    /// Waits until the application has said what it can, if it was asked, or
    /// the connection has ended. False if what it said made no sense: C
    /// counts that as a connection which failed.
    pub async fn answered(&self) -> bool {
        loop {
            let notify = {
                let conn = self.link.borrow();
                let waiting = conn.phase == Phase::Values && !conn.ended && !conn.failed_write;
                if !waiting || conn.listing.is_none() {
                    return !conn.garbled;
                }
                self.waited.set(true);
                conn.writable.clone()
            };
            notify.notified().await;
        }
    }

    /// Sends the head at the start of `message`, which is taken off it, as
    /// BEGIN_REQUEST and PARAMS.
    pub async fn send_head(
        &self,
        message: &mut Message,
        server_name: Option<(&[u8], &[u8])>,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        let result = match self.room(inactivity).await {
            Ok(()) => self.head(message, server_name),
            Err(error) => Err(error),
        };
        if result.is_err() && self.refused.get().is_none() {
            self.refused.set(Some(Refusal::Gone));
        }
        self.sent.notify_waiters();
        result
    }

    fn head(
        &self,
        message: &mut Message,
        server_name: Option<(&[u8], &[u8])>,
    ) -> Result<(), SendError> {
        let mut conn = self.link.borrow_mut();
        let conn = &mut *conn;
        let id = u16::try_from((conn.max_id + 1) | 1).map_err(|_| SendError::Gone)?;
        let line = message.request_line().ok_or(SendError::Unwritable)?;
        // The application is told the length of what it gets.
        // C looks at whether its buffer has the end, not at what of it may be written.
        if !line.flags.has(LineFlags::CLEN) && !message.eom() && !self.whole.get() {
            self.refused.set(Some(Refusal::NotWhole));
            return Err(SendError::Unwritable);
        }
        let (method, version_11) = (line.method, line.flags.has(LineFlags::VER_11));
        self.chunked.set(line.flags.has(LineFlags::CHNK));
        let client = *self.client.borrow();
        let app = conn.app.clone();
        let name = server_name.map(|(header, _)| header.to_ascii_lowercase());
        let captures = |path: &[u8]| {
            let found = app.path_info.as_ref()?.captures(path)?;
            let group = |n: usize| found[n].map(|(from, to)| from..to);
            Some(Captures {
                script_name: group(1),
                path_info: group(2),
            })
        };
        let with = Request {
            docroot: &app.docroot,
            index: &app.index,
            path_info: app
                .path_info
                .is_some()
                .then_some(&captures as &dyn Fn(&[u8]) -> Option<Captures>),
            server_name: name.as_deref().zip(server_name.map(|(_, server)| server)),
            source: (!client.check).then(|| end(client.source)),
            destination: Some(end(client.destination)),
            https: client.https,
            software: &app.software,
            bufsize: conn.bufsize,
        };
        let (keep_conn, out) = (conn.keep_conn, conn.queue());
        put_begin_request(out, id, keep_conn);
        // The parameters are written where they are to be sent from.
        let begun = out.len();
        put_header(out, kind::PARAMS, id, 0);
        let Ok(length) = request_params(message, &with, out) else {
            // The request has been begun by then, and is given up.
            out.truncate(begun);
            put_record(out, kind::ABORT_REQUEST, id, &[]);
            conn.max_id = i32::from(id);
            conn.wake.notify_one();
            self.refused.set(Some(Refusal::Params));
            return Err(SendError::Unwritable);
        };
        out[begun + 4..begun + 6].copy_from_slice(&length.to_be_bytes());
        put_record(out, kind::PARAMS, id, &[]);
        let ends = message.eom();
        let keep = conn.keep_conn;
        let first = conn.max_id < 0 && conn.phase == Phase::Open;
        let line = conn
            .tracing
            .as_ref()
            .and_then(|_| message.blocks().next().cloned());
        while let Some(block) = message.pop_front() {
            if block == Block::EndOfHeaders {
                break;
            }
        }
        // Nothing follows the headers.
        let ended = ends && message.is_empty();
        if ended {
            put_record(conn.queue(), kind::STDIN, id, &[]);
        }
        let options = options(&self.server, conn);
        let stream = Stream {
            taken: 0,
            rx: Buffer::default(),
            news: false,
            refill: false,
            parser: Parser::fcgi_response(options, method, version_11),
            sent_end: ended,
            received_end: false,
            closed: false,
            error: false,
            status: status::REQUEST_COMPLETE,
            readable: Arc::default(),
        };
        conn.streams.insert(id, Box::new(stream));
        conn.max_id = i32::from(id);
        self.ties.sid.set(u32::from(id));
        let at = Some(id);
        // The first request of a connection comes before it is ready.
        if first {
            conn.trace(&ft::CONNECTION_NOT_READY_LEAVING, at);
            conn.trace(&ft::MORE_DATA_TO_SEND_SUBSCRIBING, None);
            conn.trace(&ft::SWITCHING_TO_RECORD_H_2887, None);
        }
        // What `fcgi_snd_buf` says as it queues the records.
        conn.trace(&ft::SENDING_BEGIN_REQUEST_RECORD, at);
        if keep {
            conn.trace(&ft::KEEP_CONNECTION_OPENED, at);
        }
        conn.trace(&ft::BEGIN_REQUEST_RECORD_XFERRED, at);
        conn.trace(&ft::SWITCHING_TO_OPEN, at);
        conn.trace_head(&ft::SENDING_PARAMS_RECORD, at, line.as_ref());
        if name.is_some() {
            conn.trace(&ft::ADD_SERVER_NAME_HEADER, at);
        }
        conn.trace(&ft::PARAMS_RECORD_XFERRED_2152, at);
        conn.trace(&ft::SENDING_PARAMS_RECORD_4342, at);
        conn.trace(&ft::PARAMS_RECORD_XFERRED, at);
        if ended {
            conn.trace(&ft::SENDING_STDIN_RECORD_4348, at);
            trace_end_of_stdin(conn, at);
        }
        conn.wake.notify_one();
        Ok(())
    }

    fn id(&self) -> u16 {
        u16::try_from(self.ties.sid.get()).unwrap_or_default()
    }

    /// Whether the connection was made only once the application had said what it takes. C has
    /// read the request's body on by then, no longer keeping room for rules.
    pub fn request_is_whole(&self) {
        self.whole.set(true);
    }

    pub fn waited(&self) -> bool {
        self.waited.get()
    }

    pub fn refusal(&self) -> Option<Refusal> {
        self.refused.get()
    }

    /// Sends what follows the head as STDIN. Trailers are dropped.
    pub async fn send_body(
        &self,
        message: &mut Message,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        let id = self.id();
        let ended = message.eom();
        // The end of a chunked body is a block of its own to C.
        let ends_in_data = ended && !self.chunked.get();
        let mut data = Vec::new();
        let mut blocks = 0;
        while let Some(block) = message.pop_front() {
            let (Block::Data(part) | Block::Tunnel(part)) = block else {
                continue;
            };
            blocks += 1;
            if data.is_empty() {
                data = part;
            } else {
                data.extend_from_slice(&part);
            }
        }
        // What is at hand goes into one record, as long as the buffer it is
        // written to takes it.
        let mut rest = &data[..];
        while !rest.is_empty() && self.wanted(id) {
            self.room(inactivity).await?;
            let mut conn = self.link.borrow_mut();
            let queued = conn.out.len() + conn.writing;
            // Data which is in two blocks, or has the end of a chunked body behind it, is not
            // handed over with its buffer: C then fills what the last one has left.
            let alone = blocks <= 1 && !(ended && self.chunked.get());
            let take = if alone {
                stdin_take(conn.bufsize, queued, rest.len(), ends_in_data)
            } else {
                rest.len()
                    .min(stdin_room(conn.bufsize, queued, ends_in_data))
            };
            let (part, left) = rest.split_at(take);
            put_record(conn.queue(), kind::STDIN, id, part);
            conn.trace(&ft::SENDING_STDIN_RECORD_4356, Some(id));
            conn.trace(&ft::SENDING_STDING_DATA, Some(id));
            conn.trace(&ft::STDIN_RECORD_XFERRED_2382, Some(id));
            conn.wake.notify_one();
            rest = left;
        }
        if ended && self.wanted(id) {
            self.room(inactivity).await?;
            let mut conn = self.link.borrow_mut();
            put_record(conn.queue(), kind::STDIN, id, &[]);
            if let Some(stream) = conn.streams.get_mut(&id) {
                stream.sent_end = true;
            }
            conn.trace(&ft::SENDING_STDIN_RECORD, Some(id));
            trace_end_of_stdin(&conn, Some(id));
            conn.wake.notify_one();
        }
        Ok(())
    }

    /// Whether the application still takes the request.
    fn wanted(&self, id: u16) -> bool {
        let conn = self.link.borrow();
        conn.streams
            .get(&id)
            .is_some_and(|s| !s.closed && !s.sent_end)
    }

    /// Waits for the head to have gone out, for good or not.
    async fn head_sent(&self) {
        loop {
            let sent = self.sent.notified();
            if self.ties.sid.get() != 0 || self.refused.get().is_some() {
                return;
            }
            sent.await;
        }
    }

    /// Moves what has arrived of the response into `message`, `limit` bytes
    /// in it at most.
    pub fn take(&self, message: &mut Message, limit: usize) -> Taken {
        let id = self.id();
        if id == 0 {
            // The side which sends the request says what is wrong with it.
            return if self.refused.get() == Some(Refusal::Gone) {
                Taken::Failed
            } else {
                Taken::Nothing
            };
        }
        let mut conn = self.link.borrow_mut();
        let conn = &mut *conn;
        // Where the parser was before this call, if anyone is to be told.
        let before = conn.tracing.as_ref().and_then(|_| {
            let stream = conn.streams.get(&id)?;
            let waits = !stream.rx.is_empty() && !stream.parser.is_done();
            waits.then(|| stream.parser.state())
        });
        if before.is_some_and(|at| at < State::ChunkSize) {
            conn.trace(&ft::PARSING_RESPONSE_HEADERS, Some(id));
        }
        let (over, connection, bufsize) = (conn.over(), conn.show_flags(), conn.bufsize);
        let held_up = conn.held_up;
        let Some(stream) = conn.streams.get_mut(&id) else {
            return Taken::Failed;
        };
        // The buffer is being filled up first.
        if stream.refill && !over {
            return Taken::Nothing;
        }
        let held = message.used();
        stream.news = false;
        if !stream.parser.is_done() && !stream.rx.is_empty() {
            let room = limit.saturating_sub(held);
            let parsed = match stream.parser.parse(&mut stream.rx, message, room) {
                Ok(parsed) => parsed,
                Err(mut error) => {
                    // C's mux reads these heads with `H1_MF_NO_PHDR` set.
                    error.at.flags.0 |= 0x800;
                    self.refused_after_end.set(stream.closed);
                    let (waits, flags) = stream.show_flags(bufsize);
                    *self.invalid.borrow_mut() = Some(Box::new(Invalid {
                        error,
                        data: stream.rx.to_vec(),
                        head: BUFFER_HEADER + stream.taken,
                        connection: connection | waits,
                        stream: flags,
                    }));
                    return Taken::Invalid;
                }
            };
            stream.rx.consume(parsed.consumed);
            stream.taken += parsed.consumed;
            if stream.rx.is_empty() {
                spare::give(spare::Use::Read, stream.rx.take_empty());
            }
            let stuck = parsed.consumed == 0 && !parsed.congested;
            stream.news = !stuck && !stream.rx.is_empty();
            if parsed.consumed != 0 {
                // There is nothing else for the task to do with the room.
                if held_up || conn.unread > 0 {
                    conn.wake.notify_one();
                }
                // As in C the buffer is filled up again, from what has been
                // read, before the stream looks at it the next time.
                if held_up && !stream.parser.is_done() {
                    stream.refill = true;
                    conn.refilling = true;
                    stream.news = false;
                }
            }
        }
        let done = stream.parser.is_done();
        // Nothing may follow a response.
        if done && !stream.rx.is_empty() {
            self.refused_after_end.set(stream.closed);
            conn.trace(&ft::TOO_MUCH_DATA_PARSING_ERROR, Some(id));
            return Taken::Invalid;
        }
        let mut something = message.used() != held;
        if !done && stream.received_end && stream.rx.is_empty() {
            let alone = message.used() == 0;
            let ended = stream.parser.end_of_input(message);
            something |= ended;
            if ended && alone {
                self.ended_alone.set(true);
            }
        }
        self.seen
            .set((stream.parser.flags(), stream.parser.body_len()));
        let after = stream.parser.state();
        let taken = if something {
            Taken::Something
        } else if !done && (stream.error || stream.rx.is_empty() && (stream.closed || over)) {
            // As in C part of a head or of a chunk which is left keeps the
            // end from the stream, which waits for its `timeout server`.
            Taken::Failed
        } else {
            Taken::Nothing
        };
        if let Some(before) = before {
            trace_parsed(conn, id, before, after, message);
        }
        taken
    }

    /// What the end of a response which only the application's end frames
    /// counts for as received: C adds a block of one byte to a buffer which
    /// holds nothing else to mark (`htx_set_eom`). Once.
    pub fn take_bare_end(&self) -> u64 {
        u64::from(self.ended_alone.replace(false))
    }

    /// Whether what was parsed of the refused response counts as received.
    /// C: a stream which END_REQUEST has closed cannot be put in error any
    /// more, so `fcgi_strm_parse_response` returns what it parsed.
    pub fn counts_refused(&self) -> bool {
        self.refused_after_end.get()
    }

    /// What `take` has just refused, once.
    pub fn take_invalid(&self) -> Option<Box<Invalid>> {
        self.invalid.borrow_mut().take()
    }

    /// Whether something of the response waits to be taken, or nothing more
    /// will come.
    fn arrived(&self) -> Option<Arc<Notify>> {
        let conn = self.link.borrow();
        let stream = conn.streams.get(&self.id())?;
        let waiting = !stream.news && !(stream.rx.is_empty() && conn.over());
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
        // What is there and was not taken has no room yet, or is not whole.
        if self.has_more() {
            let readable = self
                .link
                .borrow()
                .streams
                .get(&self.id())
                .map(|s| s.readable.clone());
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

    /// Whether the buffer is about to be filled up again, after which there may be more to take.
    pub fn refills(&self) -> bool {
        let conn = self.link.borrow();
        !conn.over() && conn.streams.get(&self.id()).is_some_and(|s| s.refill)
    }

    pub fn has_more(&self) -> bool {
        let conn = self.link.borrow();
        conn.streams
            .get(&self.id())
            .is_some_and(|s| !s.rx.is_empty() && s.news)
    }

    /// Whether the response is through.
    pub fn complete(&self) -> bool {
        let conn = self.link.borrow();
        conn.streams
            .get(&self.id())
            .is_some_and(|s| s.parser.is_done() && s.rx.is_empty())
    }

    pub fn parser_flags(&self) -> MsgFlags {
        self.seen.get().0
    }

    /// The length of the body, as named or as seen.
    pub fn body_len(&self) -> u64 {
        self.seen.get().1
    }

    pub fn hardening(&self) -> (Hardening, Hardening) {
        let conn = self.link.borrow();
        conn.streams
            .get(&self.id())
            .map_or_else(Default::default, |s| s.parser.hardening_report())
    }
}

/// How the response is parsed: as leniently as `global` ever allows, with no
/// hardening.
/// What `fcgi_strm_parse_response` says, from where the parser was to where it
/// is now.
fn trace_parsed(conn: &Conn, id: u16, before: State, after: State, message: &Message) {
    let head = message.blocks().next();
    let at = Some(id);
    let headed = before >= State::ChunkSize;
    if !headed && after < State::ChunkSize {
        return;
    }
    let mut at_body = before;
    if !headed {
        // The state the head led to, which the body may have left already.
        let began = if after == State::Done && conn.trace_chunked(id) {
            State::ChunkSize
        } else if after == State::Done {
            State::Data
        } else {
            after
        };
        conn.trace_at(&ft::RCVD_H1_RESPONSE_HEADERS, at, head, began.name());
        at_body = began;
    }
    if at_body < State::Trailers {
        conn.trace_at(&ft::PARSING_RESPONSE_PAYLOAD, at, None, at_body.name());
        // A body which only the application's end frames.
        if after == State::Done && !conn.trace_framed(id) {
            conn.trace_head(&ft::H1_RESPONSE_FULLY_RCVD, at, head);
        }
        if after < State::Trailers {
            return;
        }
        conn.trace_head(&ft::RCVD_RESPONSE_PAYLOAD_DATA, at, head);
    }
    if after == State::Done {
        conn.trace_head(&ft::H1_RESPONSE_FULLY_RCVD_3693, at, head);
    }
}

/// What `fcgi_strm_send_empty_stdin` says.
fn trace_end_of_stdin(conn: &Conn, id: Option<u16>) {
    conn.trace(&ft::STDIN_RECORD_XFERRED, id);
    conn.trace(&ft::REQUEST_FULLY_XFERRED, id);
    conn.trace(&ft::STDIN_DATA_FULLY_SENT, id);
}

fn options(server: &Server, conn: &Conn) -> hap_http::h1::Options {
    let shared = server.shared();
    hap_http::h1::Options {
        accept: shared.global.accept_response_violations,
        hardening: Hardening::NONE,
        buffer_size: conn.bufsize,
        ..shared.server_parser
    }
}

impl Drop for Handle {
    /// The stream of the proxy is over: an application which still waits for
    /// the request is told to give it up.
    fn drop(&mut self) {
        let id = self.id();
        {
            let mut conn = self.link.borrow_mut();
            let conn = &mut *conn;
            let usable = conn.phase != Phase::Closed && !conn.failed_write && !conn.ended;
            if let Some((closed, sent_end)) = conn.streams.get(&id).map(|s| (s.closed, s.sent_end))
                && !closed
            {
                conn.trace(&ft::NO_HEADERS_SENT_YET_TRYING_A_RETRYABLE_ABORT, Some(id));
                if usable && !sent_end {
                    conn.trace(&ft::ABORT_RECORD_XFERRED, Some(id));
                    conn.trace(&ft::REQUEST_ABORTED, Some(id));
                    conn.trace(&ft::ABORT_SENT, Some(id));
                }
                conn.trace(&ft::SWITCHING_TO_CLOSED, Some(id));
            }
            self.ties.left.set(conn.seen(id));
            if let Some(mut stream) = conn.streams.remove(&id) {
                stream.rx.consume(stream.rx.len());
                spare::give(spare::Use::Read, stream.rx.take_empty());
                if stream.status == status::CANT_MPX_CONN {
                    conn.mpxs = false;
                    conn.limit = 1;
                } else if matches!(stream.status, status::OVERLOADED | status::UNKNOWN_ROLE) {
                    conn.keep_conn = false;
                    conn.phase = Phase::Closed;
                }
                let usable = conn.phase != Phase::Closed && !conn.failed_write && !conn.ended;
                if usable && !stream.closed && !stream.sent_end {
                    put_record(conn.queue(), kind::ABORT_REQUEST, id, &[]);
                }
            }
            conn.attached = conn.attached.saturating_sub(1);
            // A request which was never begun as a stream was sent for good.
            conn.left_over = self.refused.get() == Some(Refusal::Params);
            conn.writable.notify_waiters();
            // The task looks at the connection if something is left to it: C's
            // mux is not woken either by a stream which leaves nothing behind.
            let stopping = conn
                .listing
                .as_ref()
                .is_none_or(|l| l.closing || self.server.shared().closing(l.place.backend));
            if !conn.settled() || conn.is_done_for() || stopping {
                conn.wake.notify_one();
            }
            // The connection may have waited for this stream to take.
            conn.held_up = false;
        }
        self.server.detached(self.thread);
    }
}

/// What a stream and the handle of its request share.
#[derive(Debug, Default)]
pub(crate) struct Ties {
    /// 0 until the request head has gone out.
    pub(crate) sid: Cell<u32>,
    /// [`Seen`] as the handle let go of the stream.
    left: Cell<Option<Seen>>,
}

/// What the connection knows of the end of a stream's exchange, which C's mux
/// tells the stream connector and `term_events`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Seen {
    /// The application has ended the request with END_REQUEST; `true` if its
    /// response was whole by then (`fcgi_strm_propagate_term_flags`).
    pub(crate) ended: Option<bool>,
    /// The application is told to give the request up as the stream lets go of
    /// it (`fcgi_strm_send_abort`).
    pub(crate) aborts: bool,
}

pub(crate) fn seen(link: &Link, ties: &Ties) -> Option<Seen> {
    ties.left.get().or_else(|| {
        let conn = link.try_borrow().ok()?;
        conn.seen(u16::try_from(ties.sid.get()).ok()?)
    })
}

impl Conn {
    fn seen(&self, id: u16) -> Option<Seen> {
        let stream = self.streams.get(&id)?;
        let usable = self.phase != Phase::Closed && !self.failed_write && !self.ended;
        Some(Seen {
            ended: stream
                .closed
                .then(|| !stream.error && stream.parser.is_done()),
            aborts: usable && !stream.closed && !stream.sent_end,
        })
    }
}

/// To ask the system about the connection, once there is one.
pub(crate) fn probe(link: &Link) -> Option<hap_net::Probe> {
    let conn = link.try_borrow().ok()?;
    let lease = conn.listing.as_ref().and_then(|s| s.lease.as_ref());
    lease.and_then(|l| l.probe.clone())
}
