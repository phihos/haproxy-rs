//! Services of the proxy's own, which answer a stream in place of a server (C: applets, applet.c).
//!
//! A [`Service`] is a state machine which the stream runs: it takes what has come of the request from its
//! [`Io`], puts its response there and says what it waits for. The stream takes the response through the phases
//! a server's takes (response rules, filters, logs, keep-alive; `stream::service`), or for a `mode tcp` stream
//! passes the bytes on (`tcp::service`), and runs the service again. A client which takes nothing keeps the
//! service from running once the buffer is full.

use hap_http::message::Message;
use tokio::time::Instant;

use crate::http_rules::Target;

/// What a service waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// Its turn again once others had theirs.
    Yield,
    /// More of the request, room for more of the response, or this time.
    Wait(Option<Instant>),
    /// The response is whole. An HTTP service which has made none gets a `500`.
    Done,
    /// It cannot go on. What it has produced goes out and the connection is closed; without a response the
    /// client gets a `500`.
    Failed,
}

pub(crate) trait Service {
    /// What logs show in the server's place.
    fn name(&self) -> &[u8];

    /// Whether the `http-response` rules leave its response alone, as they do
    /// that of the statistics page (`http_process_res_common`).
    fn skips_response_rules(&self) -> bool {
        false
    }

    /// What a client is told which is silent for `timeout client` while its
    /// request is awaited.
    fn silence_status(&self) -> u16 {
        400
    }

    /// Whether C's applet in its place writes a buffer at a time, so that what
    /// one call computes here is not what the watchdog would warn of. A Lua
    /// service is left to be warned of: its script is what takes long.
    fn made_in_pieces(&self) -> bool {
        true
    }

    /// Whether C's applet in its place hands its response to the client's
    /// multiplexer without the stream, once the first buffer has gone
    /// (`SE_FL_MAY_FASTFWD_PROD`).
    fn forwards(&self) -> bool {
        false
    }

    /// Of a service which [forwards](Service::forwards): whether it knows the length of its body
    /// from the start (`appctx->to_forward`).
    fn knows_length(&self) -> bool {
        false
    }

    /// Of a service which [forwards](Service::forwards): the bytes of the body it has not written yet. C
    /// announces them to the client's multiplexer, so that one chunk holds them all.
    fn to_forward(&self) -> u64 {
        0
    }

    /// Of a service which [forwards](Service::forwards): what lies together of the body it has not
    /// written yet, once the head is written.
    fn body(&self) -> &[u8] {
        &[]
    }

    /// Appends the next `count` bytes of the body to `into`, where [`Service::body`] has not as many
    /// together.
    fn gather(&self, _count: usize, _into: &mut Vec<u8>) {}

    /// That many of [`Service::body`] have gone to the client without the stream's response.
    fn passed(&mut self, _count: usize) {}

    /// Goes on as far as it can. `stream` answers what it asks about its stream.
    fn run(&mut self, io: &mut Io, stream: &mut dyn Target) -> Step;
}

/// The buffers between a service and its stream.
pub(crate) struct Io {
    /// The head of the request, of an HTTP service.
    pub head: Message,
    /// The request's body, or a TCP client's bytes: `input[taken..]` is still to be taken.
    input: Vec<u8>,
    taken: usize,
    /// No more input will come.
    pub input_ended: bool,
    /// The service has what it read and asks for no more yet (`applet_wont_consume`).
    pub declined: bool,
    /// Not all that was written since the stream last cleared this found room.
    pub held_up: bool,
    /// What may be held of the input.
    pub limit: usize,
    /// The response of an HTTP service.
    pub response: Message,
    /// What the data of the response leaves free for the rules (`tune.maxrewrite`).
    pub reserve: usize,
    /// No filter looks at the response's body, so the stream takes all that the response holds at once.
    pub taken_whole: bool,
    /// What the service writes in this turn goes, in C, past the stream into the buffer of a
    /// client of HTTP/1, whose room and fill are a buffer's and not a message's (`h1_nego_ff`).
    pub past_stream: bool,
    /// What a TCP service has written, and how much more of it there is room for.
    pub output: Vec<u8>,
    pub room: usize,
    pub http: bool,
}

impl Io {
    /// `limit` bounds the input and `capacity` the response.
    pub fn new(http: bool, limit: usize, capacity: usize) -> Io {
        Io {
            head: Message::new(capacity),
            input: Vec::new(),
            taken: 0,
            input_ended: false,
            declined: false,
            held_up: false,
            limit,
            response: Message::new(capacity),
            reserve: capacity.saturating_sub(limit),
            taken_whole: false,
            past_stream: false,
            output: Vec::new(),
            room: 0,
            http,
        }
    }

    pub fn input(&self) -> &[u8] {
        &self.input[self.taken..]
    }

    pub fn consume(&mut self, count: usize) {
        self.taken = (self.taken + count).min(self.input.len());
        if self.taken == self.input.len() {
            self.input.clear();
            self.taken = 0;
        }
    }

    /// Whether what the client sends stays with the stream: the service has read what it asked for and cannot
    /// say all it has to say.
    pub fn leaves_input(&self) -> bool {
        self.declined && self.held_up
    }

    pub fn input_full(&self) -> bool {
        self.input().len() >= self.limit
    }

    /// Adds to the input.
    pub fn receive(&mut self, bytes: &[u8]) {
        if self.taken > self.input.len() / 2 {
            self.input.drain(..self.taken);
            self.taken = 0;
        }
        self.input.extend_from_slice(bytes);
    }

    /// [`Io::write`] of an HTTP service which holds `len` bytes in pieces.
    pub fn write_pieces<'a>(
        &mut self,
        len: usize,
        pieces: impl Iterator<Item = &'a [u8]>,
    ) -> usize {
        debug_assert!(self.http);
        let count = len.min(self.response.free());
        if count == 0 {
            return 0;
        }
        self.response.push_pieces(count, pieces, false)
    }

    /// Takes as much of `data` for the response as there is room for.
    pub fn write(&mut self, data: &[u8]) -> usize {
        if self.http {
            // C: applet_htx_output_room: the service's own buffer is filled to its end.
            // Behind a block of data it needs no block of its own, which `push_data` knows.
            let room = self.response.free();
            let count = data.len().min(room);
            if count == 0 {
                return 0;
            }
            return self.response.push_data(&data[..count], false);
        }
        let count = data.len().min(self.room);
        self.held_up |= count < data.len();
        self.output.extend_from_slice(&data[..count]);
        self.room -= count;
        count
    }
}

#[cfg(test)]
mod tests {
    use super::Io;

    #[test]
    fn input_is_taken_in_pieces() {
        let mut io = Io::new(false, 8, 16);
        io.receive(b"abcd");
        io.consume(3);
        io.receive(b"efgh");
        assert_eq!(io.input(), b"defgh");
        assert!(!io.input_full());
        io.receive(b"ijk");
        assert!(io.input_full());
        io.consume(100);
        assert_eq!(io.input(), b"");
    }

    #[test]
    fn output_is_bounded() {
        let mut io = Io::new(false, 8, 16);
        io.room = 3;
        assert_eq!(io.write(b"abcde"), 3);
        assert_eq!(io.write(b"de"), 0);
        assert_eq!(io.output, b"abc");
    }
}
