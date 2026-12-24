//! A stream: one request and its response, taken through the analysers in C's
//! order (`process_stream()`, stream.c).
//!
//! Request: filters start (FE), `tcp-request content` (FE), wait for the
//! request (done by the session), wait for the body, HTTP processing (FE),
//! `use_backend`, filters start (BE), `tcp-request content` (BE), HTTP
//! processing (BE), tarpit, `use-server`, inner processing, RDP cookie,
//! stickiness rules, filter headers, body forwarding.
//!
//! Response: filters start, `tcp-response content`, wait for the response,
//! `stick store-response`, HTTP processing (BE then FE), filter headers, body
//! forwarding.
//!
//! The phases that nothing fills yet are empty functions in [`phases`], where
//! their items plug in.

mod captures;
pub mod client;
pub mod context;
mod phases;
mod transfer;
mod tunnel;

use std::sync::Arc;

use hap_http::message::Message;
use hap_sample::vars::Vars;

use captures::Captured;

use crate::errors::Sources;
use crate::runtime::Shared;
use crate::session::Session;
use client::Client;

/// Whether the client connection goes on after the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    KeepAlive,
    Close,
    /// Closed without telling the client (`silent-drop`), with the TTL of
    /// `rst-ttl`.
    Drop(u8),
}

/// The state of one transaction.
pub struct Stream<'a> {
    pub shared: Arc<Shared>,
    pub session: &'a mut Session,
    /// The request as far as the proxy still holds it, then the response.
    pub request: Message,
    pub response: Message,
    /// The frontend until a backend is chosen.
    pub backend: usize,
    pub server: Option<usize>,
    /// `txn` variables.
    pub vars: Vars,
    /// `req` and then `res` variables.
    pub message_vars: Vars,
    pub captured: Captured,
    /// The announced length of the request's body and of the response's.
    pub body_sizes: [u64; 2],
    /// Whether `message_vars` holds `res` variables.
    response_scope: bool,
    /// Whether this is the first request of the connection.
    pub first: bool,
    /// The request line for logs.
    pub uri: Option<Vec<u8>>,
    /// The status the client gets.
    pub status: u16,
    /// Cause and state of the end, as logs show them.
    pub termination: [u8; 2],
}

impl<'a> Stream<'a> {
    pub fn new(
        shared: Arc<Shared>,
        session: &'a mut Session,
        request: Message,
        first: bool,
    ) -> Stream<'a> {
        let capacity = shared.message_capacity();
        let backend = session.frontend;
        let uri = request
            .request_line()
            .map(|line| context::format_request_line(line, shared.uri_length));
        Stream {
            shared,
            session,
            request,
            response: Message::new(capacity),
            backend,
            server: None,
            vars: Vars::default(),
            message_vars: Vars::default(),
            response_scope: false,
            captured: Captured::default(),
            body_sizes: [0; 2],
            first,
            uri,
            status: 0,
            termination: *b"--",
        }
    }

    /// Notes how the stream ends; the first cause stays.
    pub fn end(&mut self, termination: &[u8; 2]) {
        if self.termination == *b"--" {
            self.termination = *termination;
        }
    }

    /// Where the responses of the proxy come from.
    pub fn reply_sources<'s>(&self, shared: &'s Shared) -> Sources<'s> {
        Sources {
            http_errors: &shared.http_errors,
            backend: &shared.proxies[self.backend],
            frontend: &shared.proxies[self.session.frontend],
            capacity: shared.message_capacity(),
            limits: shared.limits,
        }
    }

    /// The `req` variables are gone once the response is processed.
    pub fn enter_response_scope(&mut self) {
        if !self.response_scope {
            self.response_scope = true;
            self.message_vars = Vars::default();
        }
    }

    /// Runs the stream to its end.
    pub async fn run<C: Client>(mut self, client: &mut C) -> Outcome {
        phases::run(&mut self, client).await
    }
}
