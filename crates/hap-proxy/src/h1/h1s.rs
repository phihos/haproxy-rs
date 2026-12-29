//! What one request on a client connection needs beside the connection itself: made with its first byte
//! and handed back with its response, so that a connection which waits holds none of it.
//! C: mux_h1.c: h1s_new, h1c_frt_stream_new, h1s_destroy

use std::cell::{Cell, RefCell};

use hap_http::h1::Parser;
use hap_http::message::Message;

use super::{Exchange, Glitched, Refused, Writer};
use crate::runtime::Shared;
use crate::runtime::counters::H1Stream;
use crate::trace::h1::Traced;
use std::sync::Arc;

/// How many a thread keeps for the next requests, as of the futures which run them.
const KEPT: usize = 32;

thread_local! {
    // The box is what is kept.
    #[expect(clippy::vec_box, reason = "who takes one takes the box")]
    static SPARE: RefCell<Vec<Box<H1s>>> = const { RefCell::new(Vec::new()) };
}

/// C: struct h1s
pub(crate) struct H1s {
    /// Of the request being read.
    pub parser: Parser,
    /// The head of it, until the stream takes it.
    pub message: Message,
    pub exchange: Exchange,
    /// Of the response being written.
    pub output: Writer,
    /// The stream, for `h1_open_streams`.
    pub counted: Option<H1Stream>,
    /// The parser has refused the body of the request, which the mux counts as a
    /// glitch of the client and `show errors` keeps.
    pub refused_body: Option<Box<Refused>>,
    /// What the glitches of the request head make of the connection.
    pub head_glitched: Glitched,
    /// The backend of the stream.
    pub backend: usize,
    /// [`Writer::stream_flags`] as last known before a body was refused: the
    /// answer to that is not to show in them.
    pub sent_flags: Cell<u32>,
    /// Set once `refused_body` is, for the side which writes while the other
    /// has it borrowed.
    pub refused: Cell<bool>,
    /// `option http-no-delay`, or an answer which streams events: every part
    /// goes out at once.
    pub no_delay: bool,
    /// `no option abortonclose`: a client which closes its side while the
    /// response is awaited is waited for no further.
    pub ignore_close: bool,
    /// State of the request's wait for its server (see
    /// [`crate::stream::client::Request::gone_or_idle`]). C: h1_rcv_buf, CO_RFL_BUF_FLUSH
    pub unclocked: bool,
    /// The frontend, whose stopping ends the connection.
    pub closing: Option<(Arc<Shared>, usize)>,
}

impl H1s {
    fn new(parser: Parser, message: Message, trace: Traced) -> H1s {
        let mut output = Writer::new(true);
        output.trace = trace;
        H1s {
            parser,
            message,
            exchange: Exchange::default(),
            output,
            counted: None,
            refused_body: None,
            head_glitched: Glitched::Tolerated,
            backend: 0,
            sent_flags: Cell::new(0),
            refused: Cell::new(false),
            no_delay: false,
            ignore_close: false,
            unclocked: false,
            closing: None,
        }
    }

    /// One in a box of the thread, or in a new one.
    pub fn take(parser: Parser, message: Message, trace: Traced) -> Box<H1s> {
        match SPARE.with_borrow_mut(Vec::pop) {
            Some(mut h1s) => {
                *h1s = H1s::new(parser, message, trace);
                h1s
            }
            None => Box::new(H1s::new(parser, message, trace)),
        }
    }

    /// Gives the box of a request which is over to the next one. What the request held of others goes with it.
    pub fn give(mut self: Box<H1s>) {
        self.counted = None;
        self.refused_body = None;
        self.closing = None;
        self.output.trace = None;
        self.output.case_map = None;
        self.output.server_name = None;
        SPARE.with_borrow_mut(|spare| {
            if spare.len() < KEPT {
                spare.push(self);
            }
        });
    }
}
