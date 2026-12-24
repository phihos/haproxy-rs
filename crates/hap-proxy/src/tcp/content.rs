//! `tcp-request content` and `tcp-response content` in HTTP streams, where the
//! rules see parsed messages and wait while more of them arrives.
//! C: tcp_rules.c: tcp_inspect_request, tcp_inspect_response

use std::time::Duration;

use hap_config::proxy::Proxy;
use hap_sample::Direction;
use tokio::time::{Instant, sleep_until};

use super::handshake::lists;
use super::rules::{self, Expect, Finality, Lists, Position, Verdict};
use crate::server::millis;
use crate::stream::Stream;
use crate::stream::client::{Client, Request, RequestError};

/// How the rules ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Accept,
    /// Refused: the connection is closed (`PR`).
    Reject,
    /// `silent-drop`
    Drop(u8),
    /// The client failed or ran out of time while the rules waited.
    ClientGone,
    ClientTimeout,
}

/// Runs the rules of `lists` for `proxy` over the request of `stream`.
pub async fn inspect_request<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    lists: Lists<'_>,
    proxy: &Proxy,
) -> Decision {
    if lists.iter().all(|rules| rules.is_empty()) {
        return Decision::Accept;
    }
    let shared = stream.shared.clone();
    let timeout = millis(shared.proxies[stream.session.frontend].timeouts.client);
    let reserve = shared.global.tune.max_rewrite.max(0) as usize;
    let delay = millis(proxy.tcp.request_inspect_delay);
    let mut deadline = None;
    let mut failed = None;
    let mut at = Position::default();
    loop {
        let expired = deadline.is_some_and(|d| d <= Instant::now());
        let last = delay.is_none() || expired;
        let finality = Finality {
            conditions: last || failed.is_some() || stream.request.free_data() <= reserve,
            actions: last,
        };
        let verdict = rules::run(
            lists,
            &proxy.name,
            Direction::Request,
            finality,
            stream,
            &mut Expect::default(),
            &mut at,
        );
        match verdict {
            Verdict::Reject => return Decision::Reject,
            Verdict::Drop(ttl) => return Decision::Drop(ttl),
            Verdict::Wait => {}
            // The stream is HTTP already.
            Verdict::Accept | Verdict::SwitchToHttp | Verdict::CloseServer => {
                return failed.unwrap_or(Decision::Accept);
            }
        }
        if let Some(failed) = failed {
            return failed;
        }
        if deadline.is_none() {
            deadline = delay.map(|d| Instant::now() + d);
        }
        let (mut request, _) = client.split();
        let expiry = async {
            match deadline {
                Some(at) => sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(expiry);
        if request.complete() || stream.request.free_data() <= reserve {
            tokio::select! {
                () = &mut expiry => {}
                () = request.gone() => failed = Some(Decision::ClientGone),
            }
        } else {
            tokio::select! {
                () = &mut expiry => {}
                received = request.receive(&mut stream.request, timeout) => match received {
                    Ok(()) => {}
                    Err(RequestError::TimedOut) => failed = Some(Decision::ClientTimeout),
                    Err(_) => failed = Some(Decision::ClientGone),
                },
            }
        }
    }
}

/// What the response rules want done before anything else happens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    /// Nothing: they have accepted, or wait for more of the response.
    Go,
    Reject,
    Drop(u8),
    CloseServer,
}

/// Where the `tcp-response content` rules of an HTTP stream stand. They run
/// once as the server is connected and again as its response arrives.
pub struct ResponseContent<'a> {
    lists: Lists<'a>,
    proxy: &'a [u8],
    delay: Option<Duration>,
    /// When what there is has to do.
    pub deadline: Option<Instant>,
    at: Position,
    done: bool,
}

impl<'a> ResponseContent<'a> {
    pub fn new(proxy: &'a Proxy) -> ResponseContent<'a> {
        let lists = lists(proxy, |p| &p.tcp.response);
        ResponseContent {
            done: lists.iter().all(|rules| rules.is_empty()),
            lists,
            proxy: &proxy.name,
            delay: millis(proxy.tcp.response_inspect_delay),
            deadline: None,
            at: Position::default(),
        }
    }

    /// Whether the rules are through, so that the response may go on.
    pub fn done(&self) -> bool {
        self.done
    }

    pub fn expired(&self) -> bool {
        !self.done && self.deadline.is_some_and(|d| d <= Instant::now())
    }

    /// Runs the rules on what there is of the response. `finished` says that
    /// nothing more will come or fit.
    pub fn look(&mut self, stream: &mut Stream<'_>, finished: bool) -> Look {
        if self.done {
            return Look::Go;
        }
        let last = self.delay.is_none() || self.expired();
        let finality = Finality {
            conditions: last || finished,
            actions: last,
        };
        let verdict = rules::run(
            self.lists,
            self.proxy,
            Direction::Response,
            finality,
            stream,
            &mut Expect::default(),
            &mut self.at,
        );
        match verdict {
            Verdict::Reject => Look::Reject,
            Verdict::Drop(ttl) => Look::Drop(ttl),
            Verdict::CloseServer => {
                self.done = true;
                Look::CloseServer
            }
            Verdict::Accept | Verdict::SwitchToHttp => {
                // Without a head the fetches do not know yet that they are
                // early, so the rules have another look once it is there.
                if last || finished || stream.response.status_line().is_some() {
                    self.done = true;
                } else {
                    self.at = Position::default();
                    self.wait();
                }
                Look::Go
            }
            Verdict::Wait => {
                self.wait();
                Look::Go
            }
        }
    }

    fn wait(&mut self) {
        if self.deadline.is_none() {
            self.deadline = self.delay.map(|d| Instant::now() + d);
        }
    }
}
