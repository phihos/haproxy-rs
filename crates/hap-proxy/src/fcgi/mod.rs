//! FastCGI to servers: a connection carries the requests of one or several
//! streams at once, each a sequence of records with an identifier. A task
//! reads and writes them ([`task`]); the streams of the proxy use it through
//! a [`Handle`]. Connections are listed, shared and kept as those of HTTP/2
//! are.
//! C: mux_fcgi.c, fcgi-app.c

mod buffer;
mod demux;
mod filter;
mod handle;
mod show;
mod task;
#[cfg(test)]
mod tests;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Arc;

use hap_config::proxy::Proxy;
use hap_config::sections::fcgi_app::FcgiApps;
use hap_config::{filters::FilterConfig, proxy::logging::Logger};
use hap_http::fcgi::HEADER;
use hap_http::h1::Parser;
use hap_sample::regex::Regex;
use tokio::sync::Notify;

use crate::cli::errors::BUFFER_OVERHEAD;
use crate::h1::spare;
use crate::runtime::{Shared, ThreadInfo};
use crate::server::idle::{Lease, Place};
use crate::server::mux::{Listing, Multiplexed, Server};
use crate::session::MuxFacts;
use crate::trace::fcgi::{self as ft, Tracing};
use buffer::Buffer;

pub(crate) use filter::attach as attach_filter;
pub use handle::{Client, Handle, Invalid, Refusal};
pub(crate) use handle::{Seen, Ties, probe, seen};
pub use task::{Parked, Pending, resume, start_check};

/// An `fcgi-app` section as the connections of a backend use it.
#[derive(Debug)]
pub struct App {
    pub name: Vec<u8>,
    pub docroot: Vec<u8>,
    /// `SERVER_SOFTWARE`
    software: Vec<u8>,
    pub index: Vec<u8>,
    pub path_info: Option<Arc<Regex>>,
    /// `option keep-conn`
    pub keep_conn: bool,
    /// `option get-values`
    pub get_values: bool,
    /// `option mpxs-conns`
    pub mpxs: bool,
    /// The requests a connection starts out with (`max-reqs`).
    pub max_reqs: u32,
    /// `log-stderr`
    pub loggers: Vec<Logger>,
}

/// The application of each backend, by its index.
pub(crate) fn of_backends<'a>(
    proxies: impl Iterator<Item = &'a Proxy>,
    apps: &FcgiApps,
) -> Vec<Option<Arc<App>>> {
    proxies
        .map(|proxy| {
            let name = proxy.filters.all.iter().find_map(|f| match &f.config {
                FilterConfig::Fcgi(filter) => Some(&filter.app),
                _ => None,
            })?;
            let app = apps.find(name)?;
            // Without a way to learn better, one request at a time.
            let max_reqs = if app.mpxs_conns || app.get_values {
                app.max_reqs
            } else {
                1
            };
            Some(Arc::new(App {
                name: app.name.clone(),
                software: [b"HAProxy ", hap_core::version::version().as_bytes()].concat(),
                docroot: app.docroot.clone().unwrap_or_default(),
                index: app.index.clone().unwrap_or_default(),
                path_info: app.path_info.clone(),
                keep_conn: app.keep_conn,
                get_values: app.get_values,
                mpxs: app.mpxs_conns,
                max_reqs,
                loggers: app.loggers.clone(),
            }))
        })
        .collect()
}

/// A connection, shared by its task and the streams on it.
pub type Link = Rc<RefCell<Conn>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The application has not answered GET_VALUES.
    Values,
    Open,
    /// Nothing more is read or sent.
    Closed,
}

/// One request on the connection.
struct Stream {
    /// What the application wrote and the stream has not taken yet.
    rx: Buffer,
    /// Bytes the parser has taken since `rx` was last empty, which C's buffer
    /// keeps in front of the rest (`show errors`).
    taken: usize,
    /// Something has happened since the stream last looked, or it has more
    /// than it could take.
    news: bool,
    /// The stream has made room and waits for the demultiplexer.
    refill: bool,
    parser: Parser,
    /// The empty STDIN record has been queued.
    sent_end: bool,
    /// STDOUT has ended, or the request has.
    received_end: bool,
    /// END_REQUEST has come: records for it are ignored.
    closed: bool,
    /// The application's END_REQUEST could not be read.
    error: bool,
    /// The protocol status of END_REQUEST.
    status: u8,
    readable: Arc<Notify>,
}

pub struct Conn {
    app: Arc<App>,
    /// `None` once the connection has been given away.
    pub(crate) listing: Option<Listing>,
    /// `tune.bufsize`
    bufsize: usize,
    phase: Phase,
    keep_conn: bool,
    mpxs: bool,
    /// Streams which may be open at once (`streams_limit`).
    limit: u32,
    /// The highest identifier used, -1 before the first.
    max_id: i32,
    /// Boxed: a node of the tree has room for eleven, and an idle connection
    /// keeps one.
    streams: BTreeMap<u16, Box<Stream>>,
    /// Streams attached, with a request or not (`nb_sc`).
    attached: u32,
    /// Streams the connection has had (`stream_cnt`).
    stream_count: u32,
    /// `max-reuse`
    max_reuse: i32,
    /// The answer to GET_VALUES made no sense.
    garbled: bool,
    /// The stream of the last record (`dsi`), -1 before the first.
    current: i32,
    /// What `show sess` and `show fd` say which the task of the connection
    /// has at hand: the bytes not yet demultiplexed and its timer.
    unread: usize,
    expires: Option<tokio::time::Instant>,
    /// Records waiting to be written, and the bytes of those on their way.
    out: Vec<u8>,
    writing: usize,
    /// The read side has ended or writing has failed.
    ended: bool,
    failed_write: bool,
    /// The record being read.
    record: Option<demux::Record>,
    /// The demultiplexer waits for a stream to make room.
    held_up: bool,
    /// A stream has `refill` set, or had when it left.
    refilling: bool,
    /// The requests of a stopping proxy have been given up.
    aborted: bool,
    /// What waits to be written was queued for a stream which has gone.
    left_over: bool,
    /// Has the task look at the connection.
    wake: Arc<Notify>,
    /// Told when there may be room to write, or never will be.
    writable: Arc<Notify>,
    /// Whose connection it is, for the source `fcgi`.
    pub(crate) tracing: Option<Tracing>,
}

/// What the lines of the source `fcgi` show of a connection and a request.
pub(crate) struct TraceState {
    pub connection: usize,
    pub state: &'static str,
    /// Where the parser of the response is.
    pub response: &'static str,
    pub stream: &'static str,
}

/// GET_VALUES with the two settings asked for.
fn get_values() -> Vec<u8> {
    let mut pairs = Vec::new();
    hap_http::fcgi::put_param(&mut pairs, b"FCGI_MAX_REQS", b"");
    hap_http::fcgi::put_param(&mut pairs, b"FCGI_MPXS_CONNS", b"");
    let mut out = Vec::new();
    hap_http::fcgi::put_record(&mut out, hap_http::fcgi::kind::GET_VALUES, 0, &pairs);
    out
}

impl Conn {
    fn new(app: Arc<App>, bufsize: usize, max_reuse: i32, listing: Listing) -> Conn {
        let (phase, out) = if app.get_values {
            (Phase::Values, get_values())
        } else {
            (Phase::Open, Vec::new())
        };
        Conn {
            keep_conn: app.keep_conn,
            mpxs: app.mpxs,
            limit: app.max_reqs,
            app,
            listing: Some(listing),
            bufsize,
            phase,
            max_id: -1,
            streams: BTreeMap::new(),
            attached: 0,
            stream_count: 0,
            current: -1,
            unread: 0,
            expires: None,
            max_reuse,
            garbled: false,
            out,
            writing: 0,
            ended: false,
            failed_write: false,
            record: None,
            held_up: false,
            refilling: false,
            aborted: false,
            left_over: false,
            wake: Arc::default(),
            writable: Arc::default(),
            tracing: None,
        }
    }

    /// Whether the response says where its body ends.
    fn trace_framed(&self, id: u16) -> bool {
        self.streams
            .get(&id)
            .is_some_and(|s| s.parser.flags().has(hap_http::h1::MsgFlags::XFER_LEN))
    }

    fn trace_chunked(&self, id: u16) -> bool {
        self.streams
            .get(&id)
            .is_some_and(|s| s.parser.flags().has(hap_http::h1::MsgFlags::CHNK))
    }

    pub(crate) fn trace_state(&self, id: Option<u16>) -> TraceState {
        let state = match (self.phase, &self.record) {
            (Phase::Values, _) => "STG",
            (Phase::Open, None) => "RDH",
            (Phase::Open, Some(_)) => "RDD",
            (Phase::Closed, _) => "CLO",
        };
        let stream = id.and_then(|id| self.streams.get(&id));
        // C's parser stays where it was until a head is all there, and that of
        // the stream which stands for an unknown request was never started.
        let response = match stream.map(|s| s.parser.state()) {
            None => "MSG_RQBEFORE",
            Some(at) if at < hap_http::h1::State::ChunkSize => "MSG_RPBEFORE",
            Some(at) => at.name(),
        };
        TraceState {
            connection: std::ptr::from_ref(self).addr(),
            state,
            response,
            stream: match stream {
                Some(s) if s.error => "ERR",
                Some(s) if s.closed => "CLO",
                Some(s) if s.received_end => "HREM",
                Some(s) if s.sent_end => "HLOC",
                Some(_) => "OPN",
                None => "CLO",
            },
        }
    }

    /// How many streams the identifiers still allow. C: `fcgi_streams_left`,
    /// which keeps to fifteen bits: a connection carries 16384 requests. There a
    /// stream sends its head as soon as it is attached, as a rule; here it may wait
    /// for it, and then both it will use are kept for it.
    fn ids_left(&self) -> u32 {
        let begun = u32::try_from(self.streams.len()).unwrap_or(u32::MAX);
        let reserved = self.attached.saturating_sub(begun);
        u32::try_from(i32::from(i16::MAX) - self.max_id - 1)
            .map_or(0, |left| left.saturating_sub(reserved.saturating_mul(2)))
    }

    /// How many more streams it takes (`fcgi_avail_streams`).
    fn available(&self) -> u32 {
        let closing = self.listing.as_ref().is_none_or(|l| l.closed || l.closing);
        if closing || self.phase == Phase::Closed || self.failed_write {
            return 0;
        }
        let mut free = self
            .limit
            .saturating_sub(self.attached)
            .min(self.ids_left());
        if free > 0 && self.max_reuse >= 0 {
            let max = self.max_reuse.unsigned_abs();
            let left = if self.stream_count <= max {
                max - self.stream_count + 1
            } else {
                0
            };
            free = free.min(left);
        }
        free
    }

    /// Whether it is of no more use once its streams are gone
    /// (`fcgi_conn_is_dead`).
    fn is_done_for(&self) -> bool {
        self.listing.as_ref().is_some_and(|l| l.closed)
            || self.ended
            || self.failed_write
            || self.phase == Phase::Closed
            || !self.keep_conn
            || self.ids_left() == 0
            // Part of a record for nobody: the task releases it when it looks, which in C it
            // has done before another request is here.
            || self.attached == 0 && self.unread > 0
    }

    /// Whether nothing more will come from the application.
    fn over(&self) -> bool {
        self.phase == Phase::Closed || self.ended && !self.held_up
    }

    /// Where records are queued, with the room of a buffer written before.
    fn queue(&mut self) -> &mut Vec<u8> {
        if self.out.capacity() == 0 {
            self.out = spare::take(spare::Use::Output);
        }
        &mut self.out
    }

    /// The most to read behind the `len` bytes of the buffer. C starts an empty one where
    /// the content of a record is as far in as that of the stream's buffer, a header which is
    /// still to come in front of it, so that the two can change places.
    /// C: fcgi_recv
    fn read_room(&self, len: usize) -> usize {
        if len > 0 {
            return self.bufsize.saturating_sub(len);
        }
        let header = if self.record.is_none() { HEADER } else { 0 };
        self.bufsize.saturating_sub(BUFFER_OVERHEAD) + header
    }

    /// Nothing waits to be written or demultiplexed.
    fn settled(&self) -> bool {
        self.out.is_empty() && self.writing == 0 && self.unread == 0 && !self.held_up
    }

    /// Both are asked at every turn of the connection's task, so the streams,
    /// of which there may be many, are only walked when one of them waits.
    fn wants_refill(&self) -> bool {
        self.refilling && self.streams.values().any(|s| s.refill)
    }

    /// Tells the streams which wait for their buffers to be filled up again.
    fn refilled(&mut self) {
        if !std::mem::take(&mut self.refilling) {
            return;
        }
        for stream in self.streams.values_mut() {
            if std::mem::take(&mut stream.refill) {
                stream.news = true;
                stream.readable.notify_one();
            }
        }
    }

    fn wake_streams(&mut self) {
        for stream in self.streams.values() {
            stream.readable.notify_one();
        }
        self.writable.notify_waiters();
    }

    /// Tells the application to give up every request it has not answered,
    /// once: the proxy of the connection is stopping.
    /// C: fcgi_conn_send_aborts
    fn abort_all(&mut self) {
        // C says so each time it looks, and sends the aborts once.
        self.trace(&ft::PROXY_STOPPED_SENDING_ABORT_TO_ALL_STREAMS, None);
        if std::mem::replace(&mut self.aborted, true) {
            return;
        }
        for (&id, stream) in &self.streams {
            if !stream.closed && !stream.received_end {
                hap_http::fcgi::put_record(
                    &mut self.out,
                    hap_http::fcgi::kind::ABORT_REQUEST,
                    id,
                    &[],
                );
            }
        }
    }

    /// Ends the protocol on a connection whose answer to GET_VALUES made no
    /// sense.
    fn garble(&mut self) {
        self.garbled = true;
        self.close();
    }

    /// Ends the protocol on the connection.
    fn close(&mut self) {
        self.phase = Phase::Closed;
        self.wake_streams();
    }
}

impl Multiplexed for Conn {
    fn listing(&self) -> Option<&Listing> {
        self.listing.as_ref()
    }

    fn listing_mut(&mut self) -> Option<&mut Listing> {
        self.listing.as_mut()
    }

    fn room(&self) -> u32 {
        self.available()
    }

    fn done_for(&self) -> bool {
        self.is_done_for()
    }

    fn attached(&self) -> usize {
        self.attached as usize
    }

    fn is_unconnected(&self) -> bool {
        false
    }

    fn fail_silently(&mut self) {
        self.failed_write = true;
    }

    fn wake(&self) {
        self.wake.notify_one();
    }

    /// The task has nothing to do for a stream which takes the connection:
    /// with records left to write it would have to end their timer.
    fn keeps_claim(&self) -> bool {
        self.listing
            .as_ref()
            .is_some_and(|l| l.connecting.is_none())
            && self.settled()
    }
}

/// Takes a stream of the connection (`fcgi_attach`).
pub fn attach(server: &Rc<Server>, link: &Link, thread: ThreadInfo) -> Option<Handle> {
    {
        let mut conn = link.borrow_mut();
        if conn.available() < 1 {
            return None;
        }
        conn.attached += 1;
        conn.stream_count += 1;
    }
    Some(Handle::new(server.clone(), link.clone(), thread))
}

/// What a connection of `place` starts from.
fn connection(
    shared: &Arc<Shared>,
    place: Place,
    lease: Option<Lease>,
    max_reuse: i32,
) -> Option<Conn> {
    let app = shared.fcgi.get(place.backend)?.clone()?;
    let bufsize = shared.global.tune.bufsize as usize;
    let listing = Listing::new(place, lease);
    let mut conn = Conn::new(app, bufsize, max_reuse, listing);
    conn.tracing = Some(Tracing {
        shared: shared.clone(),
        proxy: place.backend,
    });
    Some(conn)
}

/// What the fetches ask of the connection and of its request `id`
/// (`fcgi_ctl`, `fcgi_sctl`).
pub(crate) fn facts(link: &Link, id: u32) -> MuxFacts {
    let conn = link.try_borrow();
    // C counts the streams which are not closed.
    let (streams, limit) = conn.map_or((0, 0), |c| {
        let closed = c.streams.values().filter(|s| s.closed).count();
        let closed = u32::try_from(closed).unwrap_or(u32::MAX);
        (c.attached.saturating_sub(closed), c.limit)
    });
    MuxFacts {
        http: Some(1),
        id: id.into(),
        abort: None,
        streams,
        limit,
    }
}
