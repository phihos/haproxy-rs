//! The client as a stream sees it, whatever version of HTTP it speaks:
//! messages in, messages out. Each mux implements these; HTTP/1 does in
//! [`crate::h1`].

use std::cell::Cell;
use std::task::{Context, Poll};
use std::time::Duration;

use hap_http::h1::Hardening;
use hap_http::message::Message;
use hap_net::SpliceHandle;

/// What stops the request from being read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestError {
    Closed,
    /// The connection broke rather than ended.
    Reset,
    TimedOut,
    /// Refused with this status.
    Invalid(u16),
}

/// Why something could not be sent to the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// The message cannot be written as it is.
    Unwritable,
    /// The body ended short of its `content-length`, all of it sent, while it
    /// was copied straight through ([`crate::h1::WriteError::Short`]).
    Short,
    /// The client takes no more.
    Gone,
    /// It took nothing for the time allowed.
    TimedOut,
}

/// What of a message's room a block of data of C's buffer does not reach.
pub const APPLICATION_KEEPS: usize = 8;

/// The receiving half of one exchange.
pub trait Request {
    /// Adds to `message` more of the request, waiting at most `inactivity`
    /// for the client. Once [`Request::tunnel`] was called it is the bytes of
    /// the tunnel, and `Closed` their end.
    async fn receive(
        &mut self,
        message: &mut Message,
        inactivity: Option<Duration>,
    ) -> Result<(), RequestError>;

    /// Adds to `message` what has arrived of the request's body, without waiting for more.
    async fn receive_held(&mut self, message: &mut Message) {
        tokio::select! {
            biased;
            _ = self.receive(message, None) => {}
            () = std::future::ready(()) => {}
        }
    }

    /// The status for a body which a read has found to be no body; it is not one from then on.
    fn found_bad(&self) -> Option<u16> {
        None
    }

    /// Whether the whole request has been given out.
    fn complete(&self) -> bool;

    /// Whether C's multiplexer has by now taken all the client has sent, or had
    /// to wait for the request's body; its channel is then filled to the end.
    async fn all_taken(&mut self) -> bool {
        false
    }

    /// Has [`Request::receive`] leave `bytes` of a message free, which rules
    /// may need (`tune.maxrewrite`). HTTP/1 always does.
    fn keep_free(&mut self, _bytes: usize) {}

    /// Whether an end which comes by itself, after all else was taken from the
    /// message, takes a byte of it and is counted (C: htx_set_eom() adds a
    /// block to an empty message). The streams of HTTP/2 and HTTP/3 do.
    fn counts_bare_end(&self) -> bool {
        false
    }

    /// The request's body is filtered and `held` bytes of it are kept back, which take up the buffer C has
    /// for it: [`Request::receive`] gives that much less, and reads on behind a rest before it parses it.
    /// Only HTTP/1 does.
    fn filtered(&mut self, _held: usize) {}

    /// Has [`Request::receive`] take what a FastCGI application is sent: all
    /// that the buffer of C holds of a body, and as much in one read.
    ///
    /// Returns what of the body, or of a chunk, is announced and yet to come.
    fn fill_for_application(&mut self) -> u64 {
        self.keep_free(APPLICATION_KEEPS);
        self.announced()
    }

    /// How many of the bytes which come next are all body, where the client's multiplexer can
    /// pass them on as it reads them (C: h1_fastfwd). Only HTTP/1 can.
    fn body_left(&self) -> Option<u64> {
        None
    }

    /// Has the next [`Request::receive`] read for the server's multiplexer, which has `room` bytes
    /// for one piece: no more than that is read and given out.
    fn receive_for(&mut self, _room: usize) {}

    /// Bytes the client has announced and not sent yet, which keep a chunk in
    /// one piece.
    fn announced(&self) -> u64;

    /// What is left of the data under way of a connection of HTTP/1 which
    /// has not been read either: what [`crate::stream::count::Forwarding::read`] takes.
    fn unbuffered_body_left(&self) -> Option<u64> {
        None
    }

    /// Whether all that is left of the request has been read from the client.
    fn all_arrived(&self) -> bool {
        self.complete()
    }

    /// The length of the body as announced so far: `content-length`, or the
    /// chunks begun (`sedesc->kip`).
    fn body_size(&self) -> u64;

    /// Waits for the client to leave, keeping what it sends for later.
    /// `sent` is set once there is something of it.
    async fn gone(&mut self, sent: Option<&Cell<bool>>);

    /// Whether nothing of the body waits, so that what comes is written apart
    /// from the head also by the reference.
    fn nothing_waits(&self) -> bool {
        false
    }

    /// Whether the client has given up with more of its body queued than the
    /// stream could take, which to C leaves the request unfinished.
    fn overtaken(&self) -> bool {
        false
    }

    /// Waits for the client's connection to fail, which over HTTP/1 a reset does also behind a close of its
    /// side. A stream of its own over HTTP/2 or HTTP/3 has nothing to fail once its response has ended.
    async fn reset(&mut self) {
        std::future::pending().await
    }

    /// Like [`Request::gone`], for a request which will never be read further: over HTTP/1 the client's
    /// leaving is seen although what it sent before is still unread.
    async fn gone_unread(&mut self) {
        self.gone(None).await;
    }

    /// Waits, while the request is moved on without the client being read, until the client has given it up:
    /// its connection has failed, or over HTTP/1 under `abortonclose` it has closed its side and what is
    /// left of its bytes fits a read's buffer and `room`, which the message has. The look at the latter is
    /// taken with each poll, which the caller sees to by itself.
    async fn given_up(&mut self, _room: &dyn Fn() -> usize) {
        self.gone_unread().await;
    }

    /// Like [`Request::gone`], but over HTTP/1 a request which is not whole
    /// waits no longer than `limit` after the client was last heard, and true
    /// says that this time has passed. `used` is what the stream holds of the
    /// message, and `attached` that a connection of HTTP/1 to a server is
    /// being made.
    async fn gone_or_idle(
        &mut self,
        _limit: Option<Duration>,
        _used: usize,
        _attached: bool,
    ) -> bool {
        self.gone(None).await;
        false
    }

    /// Bytes of the tunnel a whole request asks for which have arrived with it,
    /// before any response. Only a multiplexed client delivers them then: what
    /// follows the request on an HTTP/1 connection is not read as its own.
    fn early(&self) -> usize {
        0
    }

    /// Waits until [`Request::early`] is no longer `seen`, or the client
    /// leaves; false then.
    async fn sends_more(&mut self, _seen: usize) -> bool {
        self.gone(None).await;
        false
    }

    /// What follows the request belongs to another protocol.
    fn tunnel(&mut self);

    /// The `http-hardening` conditions met in the request so far, and the
    /// rules applied to it.
    fn hardening(&self) -> (Hardening, Hardening);

    /// Where the body comes from and how many bytes of it may be taken there
    /// past this reader, which holds none of them. Only HTTP/1 has any.
    fn splice_from(&self) -> Option<(SpliceHandle, u64)> {
        None
    }

    /// The body is to go past this reader once what it holds is out, so that
    /// nothing more is read behind that.
    fn empties(&mut self, _on: bool) {}

    /// That many have been.
    fn pass_body(&mut self, _n: u64) {}

    /// How many bytes of the body may be read straight into the buffer of who passes it on,
    /// with [`Request::poll_lend`]. Only HTTP/1 has any.
    fn lendable(&self) -> Option<u64> {
        None
    }

    /// Appends to `out` what has arrived of the body, `room` bytes at most: what was read
    /// already, and behind it what one read gives. The body is then past this reader. Gives how
    /// many bytes; nothing appended, the buffer is given back. C: h1_fastfwd
    fn poll_lend(
        &mut self,
        _context: &mut Context<'_>,
        _out: &mut Vec<u8>,
        _room: usize,
    ) -> Poll<Result<usize, RequestError>> {
        Poll::Pending
    }

    /// Whether the connection is this stream's alone, which then sends what it
    /// has read after the others have read. The streams of a multiplexed one
    /// are handed what was read together, and send in a run by themselves.
    fn takes_turns(&self) -> bool {
        false
    }

    /// The most one read has taken since this was last asked, 0 without a
    /// read. `option splice-auto` watches it.
    fn take_read(&mut self) -> usize {
        0
    }

    /// Whether a read inside one [`Request::receive`] has brought the rest of data which was
    /// under way after its framing, since this was last asked.
    fn take_ended_data(&mut self) -> bool {
        false
    }
}

/// The sending half of one exchange.
pub trait Response {
    /// The next message is the head of a switched protocol and the first
    /// bytes behind it are about to be written: C hands both to the socket at
    /// once.
    fn more_follows(&mut self) {}

    /// [`Response::send`], except that a multiplexed client may leave in `message` what of the
    /// data it takes no now: the caller goes on reading behind it (C: the response's channel
    /// holds what `h2_snd_buf` has not taken).
    fn send_available(
        &mut self,
        message: &mut Message,
        announced: u64,
        inactivity: Option<Duration>,
    ) -> impl Future<Output = Result<(), SendError>> {
        self.send(message, announced, inactivity)
    }

    /// Waits until what was left is wanted, `inactivity` from when it was left at most.
    async fn writable(&mut self, _inactivity: Option<Duration>) -> Result<(), SendError> {
        Ok(())
    }

    /// Where the response's multiplexer is to have a body of which `left` bytes are announced read
    /// into its own buffer: how many of them it takes in one piece now, once it takes any.
    /// C: h2_nego_ff
    async fn reserve(
        &mut self,
        _left: u64,
        _inactivity: Option<Duration>,
    ) -> Result<Option<usize>, SendError> {
        Ok(None)
    }

    /// Whether what [`Response::reserve`] has said there is room for may be read straight into the
    /// buffer of the client's connection, with [`Response::forward`].
    fn lends(&self) -> bool {
        false
    }

    /// One piece of the body, of at most `room` bytes, which `fill` appends to what is to be
    /// written; it says whether the body ends with them. Nothing appended, nothing is sent.
    /// C: h2_done_ff
    fn forward(
        &mut self,
        _room: usize,
        _fill: impl FnOnce(&mut Vec<u8>) -> bool,
    ) -> Result<(), SendError> {
        Ok(())
    }

    /// The server's mux hands a body on without HTX where its length is told
    /// (C's zero-copy forwarding), which HTTP/3 shows on the wire.
    fn fast_forwards(&mut self) {}

    /// Whether what [`Response::send`] is given next is handed past the stream by a service which
    /// does not know its length, which shows in how HTTP/1 writes a chunk size.
    fn forwards_unsized(&mut self, _unsized: bool) {}

    /// Where the body goes and how many bytes of it may be written there past
    /// this writer, which has none left to send. Only HTTP/1 has any.
    fn splice_to(&self) -> Option<(SpliceHandle, u64)> {
        None
    }

    /// That many are on their way.
    fn pass_body(&mut self, _n: u64) {}

    /// How many bytes of the body [`Response::send_body`] takes now; `None` where all of it has to
    /// go through a message. Only HTTP/1 has any.
    fn body_room(&self) -> Option<u64> {
        None
    }

    /// Of a multiplexed client: how many of the `left` bytes of the body the next frame takes, once
    /// it takes any.
    /// C: h2_nego_ff
    async fn body_frame(
        &mut self,
        _left: u64,
        _inactivity: Option<Duration>,
    ) -> Result<Option<usize>, SendError> {
        Ok(None)
    }

    /// Writes bytes of the body from where they lie, no more than [`Response::body_room`].
    /// C: the `fastfwd` of an applet into `h1_nego_ff` and `h1_done_ff`
    async fn send_body(
        &mut self,
        _data: &[u8],
        _inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        Err(SendError::Gone)
    }

    /// Gives back the room of what has gone out, for one which waits long
    /// for the next: a tunnel. Only HTTP/1 keeps any.
    fn release_output(&mut self) {}

    /// Writes what `message` holds, which is left empty. `announced` is as
    /// [`Request::announced`], for the sender of the response.
    async fn send(
        &mut self,
        message: &mut Message,
        announced: u64,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError>;

    /// Whether the response is out, or has turned into a tunnel.
    fn complete(&self) -> bool;

    fn is_tunnel(&self) -> bool;

    /// Whether the stream is one of several on its connection.
    fn multiplexed(&self) -> bool {
        false
    }

    /// Whether that connection is one of QUIC.
    fn over_quic(&self) -> bool {
        false
    }

    /// Whether `1xx` responses may be sent.
    fn takes_interim(&self) -> bool;

    /// Parts of the response are not to be held back (`http-no-delay`).
    fn no_delay(&mut self);

    /// The client sent more than its request while the response was awaited.
    /// After a `CONNECT` or an upgrade that belongs to the tunnel, so the
    /// connection does not outlive a refusal (`h1s_is_tunnel_attempt`).
    fn early_data(&mut self);

    /// The body does not go straight from the server to the client, as it
    /// does where no filter looks at it.
    fn no_fast_forward(&mut self) {}

    /// What is sent from now on is the proxy's answer to an error.
    fn failed(&mut self) {}

    /// Ends the sending direction.
    async fn finish(&mut self);
}

/// What the two halves of [`Client::split`] know beyond what the client itself holds: what a
/// tunnel which is run on its own needs to take over from the exchange.
#[derive(Debug, Default)]
pub struct Kept {
    pub(crate) read: usize,
    pub(crate) ended_data: bool,
    pub(crate) held: Option<usize>,
    pub(crate) empties: bool,
    pub(crate) room: Option<usize>,
    pub(crate) failed: bool,
    pub(crate) follows: bool,
}

/// A client connection for the time of one stream.
pub trait Client {
    type Request<'a>: Request
    where
        Self: 'a;
    type Response<'a>: Response
    where
        Self: 'a;

    fn split(&mut self) -> (Self::Request<'_>, Self::Response<'_>);

    /// Whether a tunnel is run on its own once the exchange which made it has ended
    /// (`stream::run_tunnel`): the caller of `Stream::run_prepared` then has to run it.
    const PARKS: bool = false;

    /// What the halves know which [`Client::resumed`] is to have.
    fn kept(_request: &Self::Request<'_>, _response: &Self::Response<'_>) -> Kept {
        Kept::default()
    }

    /// The halves again, as they were when `kept` was taken.
    fn resumed(&mut self, _kept: Kept) -> (Self::Request<'_>, Self::Response<'_>) {
        self.split()
    }

    /// The stream is over, with `backend` as the last it had.
    fn served_by(&mut self, _backend: usize) {}

    /// Takes note of what has arrived behind a request which asks for a
    /// tunnel, so that an answer of the proxy's own closes the connection:
    /// those bytes are the tunnel's and not a next request.
    async fn notice_early(&mut self) {}

    /// Returns once that handshake has ended, false if it is known to have
    /// failed. The connection of a multiplexed stream is read all the while.
    async fn handshake_done(&mut self, early: &hap_net::EarlyData) -> bool {
        early.completed().await;
        true
    }

    /// Whether another request may follow on the connection.
    fn keeps_alive(&self) -> bool;

    /// No more requests on this connection.
    fn close_after(&mut self);

    /// A rule rejected the request: where the connection carries more than
    /// this stream, it is closed too.
    fn kill(&mut self) {}

    /// The stream cannot be made: a connection over QUIC is closed for an
    /// internal error (`h3_attach`).
    fn fail_connection(&mut self) {}

    /// Whether what is left of a request is read after the proxy's own
    /// response, to keep the connection. A multiplexed stream is reset.
    ///
    /// Where true, a stream answered early is logged and gives up what it holds
    /// first; `Stream::run` then reads the rest of the request from this client
    /// (`split()` and `receive`, with the frontend's `timeout client`), so
    /// both must still work once the response has been sent.
    fn drains(&self) -> bool {
        true
    }
}
