//! `tcp-request content` and `tcp-response content` in HTTP streams, where the
//! rules see parsed messages and wait while more of them arrives.
//! C: tcp_rules.c: tcp_inspect_request, tcp_inspect_response

use std::time::Duration;

use crate::runtime::timer::sleep_until;
use hap_config::proxy::Proxy;
use hap_sample::Direction;
use tokio::time::Instant;

use super::handshake::lists;
use super::rules::{self, Expect, Finality, Lists, Position, Verdict};
use crate::lua::Wake;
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
    /// A Lua action's `act.ABORT` alone.
    Abandon,
    /// A Lua action's `txn:done`.
    Scripted,
    /// A Lua action failed or found the request wrong.
    Broken {
        internal: bool,
    },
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
    // The client left while the rules waited for a name.
    let mut abandoned = false;
    let mut at = Position::default();
    loop {
        let expired = deadline.is_some_and(crate::runtime::timer::is_over);
        let last = delay.is_none() || expired;
        // As much of it as the buffer would hold.
        let most = stream.request.free_data().saturating_sub(reserve);
        stream.early = client.split().0.early().min(most);
        let room = stream.request.free_data() - stream.early;
        let finality = Finality {
            conditions: last || failed.is_some() || room <= reserve,
            // A client which failed lets no function wait.
            actions: last || abandoned || matches!(failed, Some(Decision::ClientGone)),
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
            Verdict::Abandon => return Decision::Abandon,
            Verdict::Scripted => return Decision::Scripted,
            Verdict::Broken { internal } => return Decision::Broken { internal },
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
            stream.publish_wait(
                crate::stream::registry::Wait::Inspect,
                delay,
                stream.record.bytes_in,
            );
            deadline = delay.map(|d| Instant::now() + d);
        }
        let (mut request, _) = client.split();
        let woken = match at.wake {
            Some(Wake::Now) => {
                tokio::select! {
                    biased;
                    () = request.gone(None) => failed = Some(Decision::ClientGone),
                    () = crate::lua::turn() => {}
                }
                continue;
            }
            Some(Wake::After(millis)) => Some(Instant::now() + Duration::from_millis(millis)),
            _ => None,
        };
        let until = deadline.into_iter().chain(woken).min();
        let resolved = at.resolved();
        let signal = stream.lua_signal.clone();
        // What ends a wait without the client: a time, a name's address, or what a function waits for.
        let expiry = async {
            let timer = async {
                match until {
                    Some(at) => sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = timer => {}
                () = resolved => {}
                () = crate::lua::signalled(signal) => {}
            }
        };
        tokio::pin!(expiry);
        let poke = stream.filters.as_ref().map(|f| f.poke());
        if room <= reserve {
            tokio::select! {
                () = &mut expiry => {}
                () = crate::filters::poked(poke.clone()) => {}
                () = request.gone(None) => failed = Some(Decision::ClientGone),
            }
        } else if request.complete() {
            tokio::select! {
                () = &mut expiry => {}
                () = crate::filters::poked(poke.clone()) => {}
                open = request.sends_more(stream.early) => {
                    if !open {
                        failed = Some(Decision::ClientGone);
                    }
                }
            }
        } else {
            tokio::select! {
                () = &mut expiry => {}
                () = crate::filters::poked(poke.clone()) => {}
                received = request.receive(&mut stream.request, timeout) => match received {
                    Ok(()) => {}
                    Err(RequestError::TimedOut) => failed = Some(Decision::ClientTimeout),
                    Err(_) => failed = Some(Decision::ClientGone),
                },
            }
        }
        // C gives the name up with its client and lets the rules go on as
        // though it were there.
        if failed == Some(Decision::ClientGone) && at.resolving() {
            failed = None;
            abandoned = true;
            stream.client_left = true;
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
    /// A Lua action's `txn:done`.
    Scripted,
    /// A Lua action failed or found the response wrong.
    Broken {
        internal: bool,
    },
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
    /// The server has failed with the response cut short, so no action may wait.
    refused: bool,
    /// When a Lua function which waits for a time is to go on.
    wake: Option<Instant>,
    /// What had come from the server when the rules last looked.
    seen: (u64, usize, bool),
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
            refused: false,
            wake: None,
            seen: Default::default(),
        }
    }

    /// Whether the rules are through, so that the response may go on.
    pub fn done(&self) -> bool {
        self.done
    }

    /// The server has closed although the response was not all there (`ACT_OPT_FINAL_EARLY`).
    pub fn refuse(&mut self) {
        self.refused = true;
    }

    /// What the function which waits has been waiting for has happened: the next look runs the rules.
    pub fn rouse(&mut self) {
        self.wake = Some(Instant::now());
    }

    /// When the rules want another look without anything having come.
    pub fn wake(&self) -> Option<Instant> {
        self.wake.filter(|_| !self.done)
    }

    pub fn expired(&self) -> bool {
        !self.done && self.deadline.is_some_and(crate::runtime::timer::is_over)
    }

    /// Runs the rules on what there is of the response. `finished` says that
    /// nothing more will come or fit.
    pub fn look(&mut self, stream: &mut Stream<'_>, finished: bool) -> Look {
        if self.done {
            return Look::Go;
        }
        let seen = (stream.record.bytes_out, stream.response.used(), finished);
        // A waiting function is woken by the server and by its time, not by what the client does.
        if self.at.wake.is_some()
            && !self.refused
            && seen == self.seen
            && !self.expired()
            && !self.wake.is_some_and(crate::runtime::timer::is_over)
        {
            return Look::Go;
        }
        self.seen = seen;
        let last = self.delay.is_none() || self.expired() || self.refused;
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
            Verdict::Scripted => Look::Scripted,
            Verdict::Broken { internal } => Look::Broken { internal },
            Verdict::Abandon => {
                self.done = true;
                stream.abandoned[1] = true;
                stream.left_by_script = true;
                // C does not come to log such a stream.
                stream.unlogged = true;
                Look::Go
            }
            Verdict::CloseServer => {
                self.done = true;
                Look::CloseServer
            }
            Verdict::Accept | Verdict::SwitchToHttp => {
                // Without a head the fetches do not know yet that they are
                // early, so the rules have another look once it is there.
                if last || finished || self.at.ran_script || stream.response.status_line().is_some()
                {
                    self.done = true;
                } else {
                    self.at = Position::default();
                    self.wait();
                }
                Look::Go
            }
            Verdict::Wait => {
                self.wait();
                self.wake = match self.at.wake {
                    Some(Wake::Now) => Some(Instant::now()),
                    Some(Wake::After(millis)) => {
                        Some(Instant::now() + Duration::from_millis(millis))
                    }
                    _ => None,
                };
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
