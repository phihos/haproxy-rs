//! What a stream records for its log line. C: stream.h: struct strm_logs

use std::cell::Cell;
use std::sync::atomic::{AtomicU32, Ordering};

use hap_http::message::{BLOCK_OVERHEAD, Block, Message};
use hap_sample::logformat::LogAddress;

use crate::server::Failure;
use crate::session::Session;

/// The bytes of the blocks of a message (`htx->data`).
pub(crate) fn payload(message: &Message) -> u64 {
    message
        .blocks()
        // It only tells the writer that a message is torn (`filters::torn_trailers`).
        .filter(|b| !matches!(b, Block::Trailer(f) if f.name.as_slice() == b":"))
        .map(|b| (b.size() - BLOCK_OVERHEAD) as u64)
        .sum()
}

/// Which of the byte counts the sample fetches see (`stream_process_counters`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Counted {
    /// While the stream runs.
    Nothing,
    /// For a log of the response head (`logasap`), which notes its size.
    ResponseHead,
    All,
}

/// The times are milliseconds since the start, -1 for what was not reached.
#[derive(Debug)]
pub(crate) struct Record {
    /// Seconds and microseconds.
    pub accept: (i64, u32),
    pub handshake: i64,
    pub idle: i64,
    pub request: i64,
    pub queue: i64,
    pub connect: i64,
    pub data: i64,
    pub close: i64,
    /// What `strm_log` may show of the byte counts, which the stream only
    /// adds up at its end.
    pub counted: Counted,
    /// The server connection served an exchange before (`SF_SRV_REUSED`).
    pub reused: bool,
    /// `%U`: of the request, from the client.
    pub bytes_in: u64,
    /// `%B`: of the response, from the server.
    pub bytes_out: u64,
    pub retries: u32,
    /// Why the first attempt to connect failed, which the end of the stream
    /// tells of (`conn_err_type`).
    pub failure: Option<Failure>,
    /// The stream has gone to another server than it was given.
    pub redispatched: bool,
    /// `%sq` and `%bq`: how many left the queues while it waited in them.
    pub server_queue: u64,
    pub backend_queue: u64,
    /// `set-priority-class` and `set-priority-offset`, here because an
    /// upgrade to HTTP keeps them with the record.
    pub priority: (i32, i32),
    /// The status the server sent.
    pub server_status: Option<u16>,
    /// `%rt`
    pub number: u32,
    /// The log of the end is still to be written (`logwait`).
    pub pending: bool,
    /// The line being made is that of a request the reply has wiped.
    pub wiped: bool,
    /// The proxy has answered in place of a server.
    pub answered: bool,
    /// Where the line being built was asked for (`%OG`).
    pub origin: &'static str,
    pub unique_id: Option<Vec<u8>>,
    /// The level `set-log-level` has set, `Some(None)` for `silent`.
    pub level: Option<Option<u8>>,
    /// `%si`
    pub server_address: Option<LogAddress>,
    /// `%bi`
    pub source_address: Option<LogAddress>,
    /// The line of `log-steps accept` is being built, before the stream has its transaction.
    pub accepting: bool,
    /// A fetch of HTTP has made one since (`smp_prefetch_htx`).
    pub prefetched: Cell<bool>,
}

impl Record {
    pub fn new(session: &Session, number: &AtomicU32) -> Record {
        Record {
            accept: session.accepted,
            handshake: session.handshake,
            idle: session.idle.unwrap_or(-1),
            request: -1,
            queue: -1,
            connect: -1,
            data: -1,
            close: 0,
            counted: Counted::Nothing,
            reused: false,
            bytes_in: 0,
            bytes_out: 0,
            retries: 0,
            failure: None,
            redispatched: false,
            server_queue: 0,
            backend_queue: 0,
            priority: (0, 0),
            server_status: None,
            number: number.fetch_add(1, Ordering::Relaxed),
            pending: true,
            wiped: false,
            answered: false,
            origin: "unspec",
            accepting: false,
            prefetched: Cell::new(false),
            unique_id: None,
            level: None,
            server_address: None,
            source_address: None,
        }
    }
}
