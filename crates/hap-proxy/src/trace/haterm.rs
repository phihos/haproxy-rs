//! The lines of the source `haterm`: what `process_hstream()` of C does with
//! one request. A [`Hs`] keeps what C's lines say of the haterm stream; the
//! caller names the steps.
//! C: haterm.c: hterm_trace()

use std::io::Write as _;

use super::{Context, Place, level, source, write};
use crate::runtime::Shared;

pub(crate) const SOURCE: usize = source::HATERM;

/// `HS_ST_*`
pub(crate) mod flag {
    pub const CONN_ERROR: u32 = 0x0004;
    pub const GOT_HDRS: u32 = 0x0008;
    pub const HELP: u32 = 0x0010;
    pub const EXPECT: u32 = 0x0020;
    pub const SL_SENT: u32 = 0x0040;
    pub const CHUNKED: u32 = 0x0080;
    pub const REQ_AFTER_RES: u32 = 0x0100;
    pub const RANDOM: u32 = 0x0200;
    pub const NO_CACHE: u32 = 0x0400;
    pub const NO_SPLICING: u32 = 0x0800;
    pub const EOM_RCVD: u32 = 0x1000;
    pub const EOM_SENT: u32 = 0x2000;
    pub const ETAG: u32 = 0x4000;
    pub const QUIET: u32 = 0x8000;
    pub const ABORT: u32 = 0x1_0000;
    pub const ABORT_CONN: u32 = 0x2_0000;
}

const NEW: u64 = 1;
const PROCESS: u64 = 1 << 1;
const SEND: u64 = 1 << 2;
const RECV: u64 = 1 << 3;
const IO_CB: u64 = 1 << 4;
const RESP: u64 = 1 << 5;
const ADD_DATA: u64 = 1 << 6;

/// `HS_MAX_WINDOWS`
const WINDOWS: u32 = 8;

/// The size C's lines give of a buffer which holds anything of HTX.
const BUFFER: u32 = 16384;

/// `HS_COMMON_RESPONSE_LINE_SZ`
const LINE: u64 = 50;

type At = (usize, u64, &'static str, Option<&'static str>);

const fn error(events: u64, at: &'static str) -> At {
    (level::ERROR, events, at, None)
}

const fn state(events: u64, at: &'static str) -> At {
    (level::STATE, events, at, None)
}

const fn devel(events: u64, at: &'static str, function: &'static str) -> At {
    (level::DEVELOPER, events, at, Some(function))
}

/// What C's lines say of one haterm stream.
#[derive(Default)]
pub(crate) struct Hs {
    pub flags: u32,
    pub req_size: u64,
    pub to_write: u64,
    /// The response buffer holds something, which the lines give as the
    /// size of both buffers.
    res: bool,
    /// Pieces since the last turn of the fast forwarding began.
    window: u32,
    /// A turn has been entered and not left.
    open: bool,
    /// The stream is gone, though ours still reads for its connection.
    pub released: bool,
}

impl Hs {
    #[inline]
    fn on(shared: &Shared) -> bool {
        shared.logs.trace.on(SOURCE)
    }

    /// Writes one line; `of` says whether it is about this stream or none.
    fn line(&self, shared: &Shared, at: At, of: bool, message: &str) {
        if !Self::on(shared) || self.released {
            return;
        }
        let (level, events, at, function) = at;
        let place = Place {
            source: SOURCE,
            level,
            events,
            at,
            function,
        };
        let id = std::ptr::from_ref(self).addr();
        let context = Context {
            own: if of { id } else { 0 },
            ..Context::default()
        };
        write(shared, &place, &context, |shown, line| {
            line.extend_from_slice(message.as_bytes());
            if shown.verbosity == 0 {
                return;
            }
            if !of {
                line.extend_from_slice(b" hs@(nil) ");
                return;
            }
            let res = if self.res { BUFFER } else { 0 };
            let _ = write!(
                line,
                " hs@{id:#x}  flags=0x{:04x} res={res} req={res} req_size={} to_write={}",
                self.flags, self.req_size, self.to_write
            );
        });
    }

    /// The line of `TRACE_PRINTF()`, which says nothing else.
    fn printed(
        &self,
        shared: &Shared,
        events: u64,
        at: &'static str,
        function: &'static str,
        text: std::fmt::Arguments<'_>,
    ) {
        let place = Place {
            source: SOURCE,
            level: level::PROTO,
            events,
            at,
            function: Some(function),
        };
        let context = Context {
            own: std::ptr::from_ref(self).addr(),
            ..Context::default()
        };
        write(shared, &place, &context, |_, line| {
            let _ = line.write_fmt(text);
        });
    }

    /// `hstream_new()`
    pub fn new_stream(&self, shared: &Shared) {
        if !Self::on(shared) {
            return;
        }
        let name = "hstream_new";
        self.line(
            shared,
            devel(NEW, "src/haterm.c:1852", name),
            false,
            "entering",
        );
        let id = std::ptr::from_ref(self).addr();
        self.printed(
            shared,
            NEW,
            "src/haterm.c:1910",
            name,
            format_args!("stream initialized @{id:#x}"),
        );
        self.line(
            shared,
            devel(NEW, "src/haterm.c:1925", name),
            true,
            "leaving",
        );
    }

    /// A turn of `process_hstream()` begins.
    pub fn enter(&mut self, shared: &Shared) {
        self.open = true;
        let at = devel(PROCESS, "src/haterm.c:1630", "process_hstream");
        self.line(shared, at, true, "entering");
    }

    /// A turn which the stream survives ends.
    pub fn leave(&mut self, shared: &Shared) {
        self.open = false;
        let at = devel(PROCESS, "src/haterm.c:1836", "process_hstream");
        self.line(shared, at, true, "leaving");
    }

    /// `hstream_must_drain()`
    pub fn must_drain(&self, shared: &Shared) {
        let name = "hstream_must_drain";
        self.line(
            shared,
            devel(PROCESS, "src/haterm.c:1580", name),
            true,
            "entering",
        );
        self.line(
            shared,
            devel(PROCESS, "src/haterm.c:1583", name),
            true,
            "leaving",
        );
    }

    pub fn no_more_data(&self, shared: &Shared) {
        let at = state(RESP, "src/haterm.c:1686");
        self.line(shared, at, true, "no more expected data");
    }

    /// The first turn leaves the body to the next one.
    pub fn wake_to_drain(&self, shared: &Shared) {
        self.wake(shared, "src/haterm.c:1697");
    }

    /// The response is out and the body is still to come (`?A=1`).
    pub fn wake_after_response(&self, shared: &Shared) {
        self.wake(shared, "src/haterm.c:1795");
    }

    fn wake(&self, shared: &Shared, at: &'static str) {
        self.line(shared, state(IO_CB, at), true, "waking up task");
    }

    /// `?t=`: on the first turn or a later one.
    pub fn scheduled(&self, shared: &Shared, first: bool) {
        let at = if first {
            "src/haterm.c:1703"
        } else {
            "src/haterm.c:1734"
        };
        self.line(shared, state(IO_CB, at), true, "task scheduled");
    }

    pub fn timed_out(&self, shared: &Shared) {
        let at = error(PROCESS, "src/haterm.c:1647");
        self.line(shared, at, true, "connection timed out");
    }

    /// `sc_hstream_io_cb()`, which wakes the stream for what arrived.
    pub fn io_cb(&self, shared: &Shared) {
        let name = "sc_hstream_io_cb";
        self.line(
            shared,
            devel(IO_CB, "src/haterm.c:422", name),
            true,
            "entering",
        );
        self.wake(shared, "src/haterm.c:433");
        self.line(
            shared,
            devel(IO_CB, "src/haterm.c:436", name),
            true,
            "leaving",
        );
    }

    /// `hstream_htx_buf_rcv()` begins.
    pub fn receiving(&self, shared: &Shared) {
        let at = devel(RECV, "src/haterm.c:470", "hstream_htx_buf_rcv");
        self.line(shared, at, true, "entering");
    }

    /// And ends with `read` bytes of body: the request is over, or more is
    /// waited for, or it cannot be had.
    pub fn received(&mut self, shared: &Shared, read: u64, end: Received) {
        let name = "hstream_htx_buf_rcv";
        match end {
            Received::All => self.flags |= flag::EOM_RCVD,
            Received::Failed => {
                self.flags |= flag::CONN_ERROR;
                let at = error(RECV, "src/haterm.c:524");
                self.line(shared, at, true, "connection error during recv");
            }
            Received::More => {
                let at = devel(RECV, "src/haterm.c:528", name);
                self.line(shared, at, true, "subscribing for read data");
            }
        }
        if Self::on(shared) && !self.released {
            let (ret, fin, last) = match end {
                Received::All => (1, 1, read),
                Received::Failed => (2, 0, 0),
                Received::More => (3, 0, 0),
            };
            let text = format_args!("data received ({read}) ret={ret} read={last} fin={fin}");
            self.printed(shared, RECV, "src/haterm.c:536", name, text);
        }
        let at = devel(RECV, "src/haterm.c:539", name);
        self.line(shared, at, true, "leaving");
        if matches!(end, Received::More) {
            self.waiting(shared);
        }
    }

    pub fn waiting(&self, shared: &Shared) {
        let at = state(RESP, "src/haterm.c:1728");
        self.line(shared, at, true, "waiting for more data or error");
    }

    /// `hstream_build_http_100_continue_resp()` and its sending.
    pub fn continued(&mut self, shared: &Shared) {
        let name = "hstream_build_http_100_continue_resp";
        self.line(
            shared,
            devel(SEND, "src/haterm.c:778", name),
            true,
            "entering",
        );
        self.res = true;
        self.line(
            shared,
            devel(SEND, "src/haterm.c:804", name),
            true,
            "leaving",
        );
        self.sent(shared);
    }

    /// `hstream_htx_buf_snd()` of what is in the buffer, all of which goes.
    pub fn sent(&mut self, shared: &Shared) {
        let name = "hstream_htx_buf_snd";
        self.res = true;
        self.line(
            shared,
            devel(SEND, "src/haterm.c:660", name),
            true,
            "entering",
        );
        self.res = false;
        if self.flags & flag::EOM_SENT == 0 {
            self.wake(shared, "src/haterm.c:694");
        }
        let at = devel(SEND, "src/haterm.c:702", name);
        self.line(shared, at, true, "releasing underlying buffer");
        self.line(
            shared,
            devel(SEND, "src/haterm.c:706", name),
            true,
            "leaving",
        );
    }

    /// `hstream_add_htx_data()` of `taken` bytes.
    pub fn added(&mut self, shared: &Shared, taken: u64) {
        let name = "hstream_add_htx_data";
        self.res = true;
        let at = devel(ADD_DATA, "src/haterm.c:874", name);
        self.line(shared, at, true, "entering");
        let at = devel(ADD_DATA, "src/haterm.c:901", name);
        self.line(shared, at, true, "leaving");
        self.to_write = self.to_write.saturating_sub(taken);
    }

    /// The head of the response is built with its first piece and sent.
    pub fn head(&mut self, shared: &Shared, taken: u64, ended: bool) {
        let name = "hstream_build_http_resp";
        self.line(
            shared,
            devel(RESP, "src/haterm.c:942", name),
            true,
            "entering",
        );
        self.res = true;
        if self.to_write > 0 {
            self.added(shared, taken);
        }
        if ended {
            self.flags |= flag::EOM_SENT;
        }
        self.line(
            shared,
            devel(RESP, "src/haterm.c:1139", name),
            true,
            "leaving",
        );
        self.sent(shared);
        self.flags |= flag::SL_SENT;
    }

    /// The help page instead.
    pub fn help(&mut self, shared: &Shared) {
        let name = "hstream_build_http_help_resp";
        self.line(
            shared,
            devel(SEND, "src/haterm.c:721", name),
            true,
            "entering",
        );
        self.res = true;
        self.flags |= flag::EOM_SENT;
        self.line(
            shared,
            devel(SEND, "src/haterm.c:759", name),
            true,
            "leaving",
        );
        self.sent(shared);
        self.flags |= flag::SL_SENT;
    }

    /// A later turn begins to send.
    pub fn next_turn(&mut self, shared: &Shared) {
        self.window = 0;
        self.enter(shared);
        self.must_drain(shared);
    }

    /// `?p=`: a turn finds that the next piece is not due.
    pub fn pausing(&mut self, shared: &Shared) {
        if self.open {
            self.leave(shared);
        }
        self.next_turn(shared);
        self.leave(shared);
    }

    /// A later piece of the payload, sent from the buffer.
    pub fn piece(&mut self, shared: &Shared, taken: u64, ended: bool) {
        if !self.open {
            self.next_turn(shared);
        }
        if self.to_write > 0 {
            self.added(shared, taken);
        }
        if ended {
            self.flags |= flag::EOM_SENT;
        }
        self.sent(shared);
    }

    /// The multiplexer takes no payload of a response which has none.
    pub fn not_forwarded(&mut self, shared: &Shared) {
        if !self.open {
            self.next_turn(shared);
        }
        let at = devel(RESP, "src/haterm.c:592", "hstream_ff_snd");
        let message = "Fast-forwarding not supported by endpoint, disable it";
        self.line(shared, at, true, message);
    }

    /// The payload up to `added` bytes is handed to the multiplexer, in the
    /// steps C takes: a buffer at a time, ending with a whole line of the
    /// pattern, eight of them in one turn.
    pub fn forwarded(&mut self, shared: &Shared, total: u64, added: u64, ended: bool) {
        loop {
            let before = total.saturating_sub(self.to_write);
            if self.to_write == 0 || (before >= added && !ended) {
                break;
            }
            if !self.open {
                self.next_turn(shared);
            }
            if self.window == WINDOWS {
                self.wake(shared, "src/haterm.c:643");
                self.leave(shared);
                self.next_turn(shared);
            }
            self.window += 1;
            let name = "hstream_add_ff_data";
            let at = devel(ADD_DATA, "src/haterm.c:819", name);
            self.line(shared, at, true, "entering");
            let at = devel(ADD_DATA, "src/haterm.c:860", name);
            self.line(shared, at, true, "leaving");
            let mut length = self.to_write.min(u64::from(BUFFER));
            if self.flags & flag::RANDOM == 0 && length < self.to_write {
                length -= (before + length) % LINE;
            }
            self.to_write -= length;
            if self.to_write == 0 && self.flags & flag::ABORT == 0 {
                self.flags |= flag::EOM_SENT;
            }
        }
    }

    /// The client has reset the connection, which the multiplexer tells of
    /// and the next turn finds.
    pub fn reset(&mut self, shared: &Shared) {
        let name = "sc_hstream_io_cb";
        self.line(
            shared,
            devel(IO_CB, "src/haterm.c:422", name),
            true,
            "entering",
        );
        let at = error(IO_CB, "src/haterm.c:426");
        self.line(shared, at, true, "connection error");
        self.flags |= flag::CONN_ERROR;
        self.wake(shared, "src/haterm.c:433");
        self.line(
            shared,
            devel(IO_CB, "src/haterm.c:436", name),
            true,
            "leaving",
        );
        self.enter(shared);
        let at = error(PROCESS, "src/haterm.c:1634");
        self.line(shared, at, true, "connection error");
        self.over(shared);
    }

    /// The stream is over.
    pub fn over(&mut self, shared: &Shared) {
        if !Self::on(shared) {
            return;
        }
        let aborted = self.flags & (flag::ABORT | flag::SL_SENT | flag::CONN_ERROR)
            == flag::ABORT | flag::SL_SENT
            && self.to_write == 0;
        if aborted {
            let at = state(SEND, "src/haterm.c:1811");
            self.line(shared, at, true, "aborting the response");
        }
        let at = devel(SEND, "src/haterm.c:1815", "process_hstream");
        self.line(shared, at, true, "shutting down stream");
        let at = state(PROCESS, "src/haterm.c:1818");
        self.line(shared, at, true, "releasing hstream");
        let at = devel(PROCESS, "src/haterm.c:1836", "process_hstream");
        self.line(shared, at, false, "leaving");
    }
}

/// How a call of [`Hs::receiving`] ends.
#[derive(Clone, Copy)]
pub(crate) enum Received {
    All,
    More,
    Failed,
}
