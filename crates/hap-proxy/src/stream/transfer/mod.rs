//! The server side of a stream: connecting, forwarding the request, waiting for
//! the response, its rules, and forwarding it, both directions at once.
//! C: http_ana.c: http_wait_for_response, http_process_res_common,
//! http_{request,response}_forward_body, http_return_srv_error

mod connect;
mod connect_mux;
mod drive;
mod failure;
mod forward;
mod replay;
mod reply;
mod request;
mod response;
mod server_side;
mod signal;

use connect::{Connected, connected, describe, obtain_server, preferred_server};
use forward::forward;
use signal::{Signal, Signals};

pub(super) use connect::count_arrived;
pub(super) use reply::{Local, answer, refuse};

pub(crate) use connect::connect_options;
pub(crate) use server_side::Parting;

pub(super) use request::{client_has_left, drain_request};

use std::cell::Cell;
use std::time::Duration;

use hap_config::proxy::connections::RetryOn;
use hap_http::h1::Hardening;
use tokio::time::Instant;

use super::client::{Client, RequestError, SendError};
use super::phases::Intercept;
use super::{Outcome, Stream};
use crate::filters::Failed;
use hap_http::message::{Block, Message};

/// What stops the response.
#[derive(Debug)]
enum ResponseError<'a> {
    ServerClosed,
    ServerTimeout,
    Invalid,
    /// The response cannot be written as it is.
    Unwritable,
    /// Its body ended short of the announced length on the way to the client.
    Short,
    /// The server closed inside the head, which is a bad one.
    Truncated,
    ClientGone,
    /// Its status is one of `retry-on`.
    Status,
    /// The client took nothing for `timeout client`; `true` once the whole
    /// response was in.
    ClientTimeout(bool),
    /// A multiplexed client gave the stream up with the whole response in.
    ClientGoneLast,
    /// A rule replaces the response.
    Rule(Intercept<'a>),
    /// A filter ends the stream, at this stage of the response.
    Filter(Failed, Stage),
}

/// Where the filters of a response were when one failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// `channel_start_analyze`
    Start,
    /// `http_headers`
    Headers,
    /// The body and what follows it.
    Body,
}

impl From<SendError> for ResponseError<'_> {
    fn from(error: SendError) -> Self {
        match error {
            SendError::Unwritable => ResponseError::Unwritable,
            SendError::Short => ResponseError::Short,
            SendError::Gone => ResponseError::ClientGone,
            SendError::TimedOut => ResponseError::ClientTimeout(false),
        }
    }
}

/// What stops the request on its way to the server.
#[derive(Debug)]
enum UploadError {
    Client(RequestError),
    /// The body is found bad, with this status, while the server which was waited for has
    /// nothing of the request.
    Refused(u16),
    /// The server took nothing for `timeout server`.
    ServerStalled,
    /// Writing to the server has failed, with its response through.
    ServerGone,
    /// The request cannot be written as it is; `short` as
    /// [`WriteError::Short`].
    Unwritable {
        short: bool,
    },
    /// An application is to be told the length of the body, which neither
    /// the request nor what has arrived of it gives.
    NotWhole,
    /// A filter ends the stream once the server has the request (`http_request_forward_body`).
    Filter(Failed),
}

impl From<RequestError> for UploadError {
    fn from(error: RequestError) -> Self {
        UploadError::Client(error)
    }
}

/// What both directions tell each other.
#[derive(Default)]
struct Progress {
    /// What [`Signal`] tells of.
    signals: Signals,
    request_done: Cell<bool>,
    /// What is written to the server does not wait for more (`SC_FL_SND_NEVERWAIT`).
    no_delay: Cell<bool>,
    /// The end of a chunk of the request has been forwarded past the stream. C's multiplexer then
    /// takes the client to wait for the server, whose time runs from there on although the request
    /// goes on (`h1_fastfwd`: `se_expect_data`).
    server_expected: Cell<bool>,
    /// The end of the request has gone out to an HTTP/1 server.
    request_sent: Cell<bool>,
    /// The request is all here and its filters hold some of it, during which the server's time runs.
    request_held: Cell<bool>,
    response_done: Cell<bool>,
    /// The end of the response had come when its head was taken. Where it
    /// comes later, C has shut the connection before it asks for a reset
    /// (`http_end_response` ahead of `http_end_request`).
    response_whole: Cell<bool>,
    /// Set where an `http-response` rule has ended the stream.
    ruled_out: Cell<bool>,
    /// The response's filters are full and have no time of their own: only the client can end it.
    response_stuck: Cell<bool>,
    /// The response's head waits for its turn to be sent. It is here, and goes
    /// out before anything more is looked for of the client: its end, seen
    /// meanwhile, must not take the response's place.
    head_waits: Cell<bool>,
    /// The request's head waits for its turn to be sent.
    request_waits: Cell<bool>,
    /// Writing to an HTTP/1 server has failed, before its response was through.
    server_failed: Cell<bool>,
    /// The multiplexer did not take the request's head within `timeout server`.
    head_unsent: Cell<bool>,
    /// The final response head is going, or has gone, to the client.
    head_sent: Cell<bool>,
    /// The final response head has been accepted: what fails now no longer fails the wait for it.
    head_taken: Cell<bool>,
    /// The response was refused for what its head says, which leaves the server's connection as it is.
    head_refused: Cell<bool>,
    /// The request as sent to the server asks for an upgrade.
    upgrade_asked: bool,
    /// The client is multiplexed: what arrived with its request head is not yet
    /// in the head sent to the server, as it is for HTTP/1.
    body_follows_head: bool,
    /// What the head takes of the buffer in which C has it, until it goes.
    head_used: usize,
    /// [`crate::filters::Chain::script_look_due`], the request not having arrived whole.
    look_due: bool,
    /// The client has sent more than its request.
    client_sent: Cell<bool>,
    /// Part of the request was not passed on, or not as announced.
    request_cut: Cell<bool>,
    /// The server had closed when an interim response of it went on to the
    /// client: with `empty-response` C then neither sends the request again
    /// nor answers.
    closed_with_interim: Cell<bool>,
    /// `H1S_F_*` of what has been written of the request to an HTTP/1 server.
    request_flags: u32,
    /// The bytes of the request read after its head.
    received: Cell<u64>,
    /// What of the body has gone to the server, where filters stand between.
    written: Cell<u64>,
    /// What [`Request::hardening`] says, trailers included.
    client_hardening: Cell<Option<(Hardening, Hardening)>>,
    /// `tcp-response content close` has run.
    server_closed: Cell<bool>,
    /// `lra` of the server's side, which its `timeout server` counts from.
    ///
    /// The one rule of the server's read timeout (C: `sc_ep_rcv_ex`,
    /// `sc_rcv_may_expire`): it expires `timeout server` after the later of
    /// the connection's establishment, the last time the response gave the
    /// stream something (bytes which do not complete anything, such as part of
    /// a head, a chunk size line or part of the trailers, give nothing), and
    /// the last write to the server, unless `option independent-streams`. It
    /// does not run while the request is still to be received from the client.
    server_active: Cell<Option<Instant>>,
    /// `option independent-streams` of the backend.
    independent: bool,
    /// `timeout server` as it applies to what is sent to the server, which a
    /// response rule may change while the upload goes on.
    server_timeout: Cell<Option<Duration>>,
    /// A Lua function of the response rules waits: it is told when the client fails, and has one more turn.
    script_waits: Cell<bool>,
    /// Why the client's side ended while a function waited: `C` or `c`.
    client_left: Cell<Option<u8>>,
    /// The end of the client's side does not end the exchange any more.
    client_unheard: Cell<bool>,
    /// The response waits for its client's time, its end being lost (see [`filtering::end_unseen`]).
    end_lost: Cell<bool>,
    /// The client has its whole response while the server's side stays a tunnel: its leaving ends
    /// the exchange without an abort. Told through [`Signal::ClientGone`].
    client_over: Cell<bool>,
    /// A filter waits with the whole head of the response here: it goes on without what it waits for when the
    /// client leaves, and the response's status is the server's.
    filter_holds_head: Cell<bool>,
    /// When the client last took something.
    client_took: Cell<Option<Instant>>,
    /// What `retry-on` may still send the request again for.
    retry_on: Option<RetryOn>,
}

impl Progress {
    /// Something of the response has come.
    fn server_read(&self) {
        self.server_active.set(Some(crate::clock::now()));
    }

    /// Whether the server's time to answer runs.
    fn server_waited_for(&self) -> bool {
        self.request_done.get() || self.server_expected.get()
    }

    /// The server has taken something.
    fn server_wrote(&self) {
        if !self.independent {
            self.server_read();
        }
    }

    /// When a server's side with `limit` as its `timeout server` expires.
    fn server_due(&self, limit: Option<Duration>) -> Option<Instant> {
        Some(self.server_active.get()? + limit?)
    }

    /// Whether a wait which was to end with the server's time has ended too soon: what has gone to the
    /// server meanwhile started the time anew.
    fn server_has_time(&self, limit: Option<Duration>) -> bool {
        self.server_due(limit)
            .is_some_and(|due| !crate::runtime::timer::is_over(due))
    }
}

pub(super) async fn run<C: Client>(stream: &mut Stream<'_>, client: &mut C) -> Outcome {
    if stream.client_left {
        // A stream reset before anything was looked at has no status.
        stream.status = if stream.unanswered { 0 } else { 400 };
        stream.end(b"CR");
        return Outcome::Close;
    }
    // C: process_stream: asking for a server turns the request's variables
    // into the response's, ahead of the balancing which may read them.
    stream.enter_response_scope();
    let preferred = preferred_server(stream);
    let mut server = match obtain_server(stream, client, preferred).await {
        Ok(server) => server,
        Err(outcome) => return outcome,
    };
    stream.record.queue = stream.elapsed();
    // What a layer 7 retry sends again.
    let mut replay = None;
    loop {
        let choose = match connected(stream, client, server).await {
            Connected::To(mut upstream, reused) => {
                // A reused connection's is not at hand.
                stream.server_fd.get_or_insert(0);
                describe(stream, &mut upstream);
                let reused = reused || stream.record.reused;
                // Built where it is pinned: moved there, the whole of the span its
                // arguments lie in would be copied, over a kilobyte.
                let outcome = {
                    let forwarded =
                        std::pin::pin!(forward(stream, client, upstream, reused, &mut replay));
                    forwarded.await
                };
                match outcome {
                    Some(outcome) => return outcome,
                    None => stream.l7_retry(),
                }
            }
            Connected::Again(choose) => choose,
            Connected::Ended(outcome) => return outcome,
        };
        if choose {
            server = match obtain_server(stream, client, None).await {
                Ok(server) => server,
                Err(outcome) => return outcome,
            };
            // C: sess_prepare_conn_req() notes it at every choice.
            stream.record.queue = stream.elapsed();
        }
    }
}

/// The first `n` bytes of the data in `message`, to go out as they are: in
/// the chunk whose size has gone out, with no line end behind it.
fn rest_of_chunk(message: &mut Message, mut n: u64) -> Message {
    let mut rest = Message::new(usize::MAX);
    while n != 0 {
        let Some(Block::Data(mut data)) = message.pop_front() else {
            break;
        };
        data.truncate(usize::try_from(n).unwrap_or(usize::MAX));
        n -= data.len() as u64;
        // There is room for any: the message has no limit.
        let _ = rest.push(Block::Tunnel(data));
    }
    rest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_which_gives_the_request_up_has_aborted() {
        let progress = Progress::default();
        // It still reads, or has only stopped reading.
        assert!(request::given_up(true, true, &progress).is_ok());
        assert!(request::given_up(false, false, &progress).is_ok());
        assert!(!progress.server_failed.get());
        // Noted, and left to the response side while it is running.
        assert!(request::given_up(true, false, &progress).is_ok());
        assert!(progress.server_failed.get() && progress.request_sent.get());
        progress.response_done.set(true);
        let after = request::given_up(true, false, &progress);
        assert!(matches!(after, Err(UploadError::ServerGone)));
    }

    #[test]
    fn server_timeout_counts_from_activity() {
        let second = Duration::from_secs(1);
        let long_ago = Instant::now();
        std::thread::sleep(Duration::from_millis(2));
        let mut progress = Progress::default();
        progress.server_active.set(Some(long_ago));
        assert_eq!(progress.server_due(Some(second)), Some(long_ago + second));
        assert_eq!(progress.server_due(None), None);
        progress.server_wrote();
        assert!(progress.server_due(Some(second)) > Some(long_ago + second));
        // `option independent-streams`: only what the server says counts.
        progress.independent = true;
        progress.server_active.set(Some(long_ago));
        progress.server_wrote();
        assert_eq!(progress.server_due(Some(second)), Some(long_ago + second));
        progress.server_read();
        assert!(progress.server_due(Some(second)) > Some(long_ago + second));
    }
}
