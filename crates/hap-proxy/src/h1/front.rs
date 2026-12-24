//! The client side of HTTP/1: a connection, and for each request a parser and
//! the connection mode.

use std::cell::Cell;
use std::sync::Arc;
use std::time::Duration;

use hap_http::h1::serialize::CaseMap;
use hap_http::h1::{Hardening, MsgFlags, Parser};
use hap_http::message::Message;
use hap_net::Transport;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};

use super::{Exchange, ReadError, Reader, Want, Writer, announced, write_all};
use crate::runtime::Shared;
use crate::stream::client::{Client, Request, RequestError, Response, SendError};

/// The client connection, as sessions and streams use it.
pub struct Front {
    /// `no option abortonclose`: a client which closes its side while the
    /// response is awaited is waited for no further.
    pub ignore_close: bool,
    pub reader: Reader<ReadHalf<Transport>>,
    pub writer: WriteHalf<Transport>,
    /// Of the request being read.
    pub parser: Parser,
    pub exchange: Exchange,
    /// Of the response being written.
    output: Writer,
    /// What parsing may add to a message.
    limit: usize,
    /// The frontend, whose stopping ends the connection.
    closing: Option<(Arc<Shared>, usize)>,
}

impl Front {
    pub fn new(
        reader: Reader<ReadHalf<Transport>>,
        writer: WriteHalf<Transport>,
        parser: Parser,
        limit: usize,
    ) -> Front {
        Front {
            ignore_close: false,
            reader,
            writer,
            parser,
            exchange: Exchange::default(),
            output: Writer::new(true),
            limit,
            closing: None,
        }
    }

    /// Makes ready for the next request.
    /// Leaves the trailers of the next response out.
    pub fn drop_trailers(&mut self) {
        self.output.drop_trailers = true;
    }

    /// Writes the headers of the next response as `map` spells them.
    pub fn adjust_case(&mut self, map: Arc<CaseMap>) {
        self.output.case_map = Some(map);
    }

    pub fn reset(&mut self, parser: Parser) {
        self.parser = parser;
        self.exchange = Exchange::default();
        self.output = Writer::new(true);
    }

    /// The connection, for what only the transport can do.
    pub fn into_transport(self) -> Transport {
        self.reader.into_inner().unsplit(self.writer)
    }

    /// Keeps the connection no longer than the frontend at `proxy` runs, as
    /// seen when a response head goes out.
    pub fn close_with(&mut self, shared: Arc<Shared>, proxy: usize) {
        self.closing = Some((shared, proxy));
    }
}

impl Client for Front {
    type Request<'a> = H1Request<'a>;
    type Response<'a> = H1Response<'a>;

    fn split(&mut self) -> (H1Request<'_>, H1Response<'_>) {
        if let Some(key) = self.parser.websocket_key() {
            self.output.ws_key = key;
        }
        let request = H1Request {
            reader: &mut self.reader,
            parser: &mut self.parser,
            limit: self.limit,
            ignore_close: self.ignore_close,
        };
        let response = H1Response {
            io: &mut self.writer,
            exchange: &mut self.exchange,
            writer: &mut self.output,
            closing: self.closing.as_ref(),
            buffer: Vec::new(),
        };
        (request, response)
    }

    fn keeps_alive(&self) -> bool {
        self.exchange.want == Want::KeepAlive
    }

    fn close_after(&mut self) {
        self.exchange.want = Want::Close;
    }
}

pub struct H1Request<'a> {
    reader: &'a mut Reader<ReadHalf<Transport>>,
    parser: &'a mut Parser,
    limit: usize,
    ignore_close: bool,
}

impl Request for H1Request<'_> {
    async fn receive(
        &mut self,
        message: &mut Message,
        inactivity: Option<Duration>,
    ) -> Result<(), RequestError> {
        loop {
            if !self.reader.buffer.is_empty() {
                let parsed = self
                    .parser
                    // What is left of the room the message may fill.
                    .parse(
                        &mut self.reader.buffer,
                        message,
                        self.limit.saturating_sub(message.used()),
                    )
                    .map_err(|error| RequestError::Invalid(error.status))?;
                self.reader.buffer.drain(..parsed.consumed);
                if parsed.consumed != 0 {
                    return Ok(());
                }
            }
            if self.parser.is_done() {
                return Ok(());
            }
            match self.reader.fill_before(inactivity, None).await {
                Ok(_) => {}
                Err(ReadError::TimedOut) => return Err(RequestError::TimedOut),
                Err(ReadError::Closed) => return Err(RequestError::Closed),
                Err(ReadError::Failed) => return Err(RequestError::Reset),
            }
        }
    }

    fn complete(&self) -> bool {
        self.parser.is_done()
    }

    fn announced(&self) -> u64 {
        announced(self.parser)
    }

    fn body_size(&self) -> u64 {
        self.parser.body_len()
    }

    async fn gone(&mut self, sent: Option<&Cell<bool>>) {
        loop {
            if let Some(sent) = sent {
                sent.set(!self.reader.buffer.is_empty());
            }
            match self.reader.fill().await {
                Ok(_) => {}
                Err(ReadError::Closed) if self.ignore_close && self.parser.is_done() => {
                    std::future::pending::<()>().await;
                }
                Err(_) => break,
            }
        }
    }

    fn tunnel(&mut self) {
        self.parser.set_tunnel();
    }

    fn hardening(&self) -> (Hardening, Hardening) {
        self.parser.hardening_report()
    }
}

pub struct H1Response<'a> {
    io: &'a mut WriteHalf<Transport>,
    exchange: &'a mut Exchange,
    writer: &'a mut Writer,
    closing: Option<&'a (Arc<Shared>, usize)>,
    buffer: Vec<u8>,
}

impl Response for H1Response<'_> {
    async fn send(
        &mut self,
        message: &mut Message,
        announced: u64,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        self.buffer.clear();
        let stopping = self
            .closing
            .is_some_and(|(shared, proxy)| shared.closing(*proxy));
        let written = self.writer.write(
            self.exchange,
            message,
            announced,
            stopping,
            &mut self.buffer,
        );
        // What could be formatted before an error still goes out.
        write_all(self.io, &self.buffer, inactivity)
            .await
            .map_err(|_| SendError::Gone)?;
        written.map_err(|_| SendError::Unwritable)
    }

    fn complete(&self) -> bool {
        self.writer.is_done() || self.writer.is_tunnel()
    }

    fn is_tunnel(&self) -> bool {
        self.writer.is_tunnel()
    }

    fn takes_interim(&self) -> bool {
        self.exchange.request_flags & MsgFlags::VER_11 != 0
    }

    fn early_data(&mut self) {
        self.exchange.early_data();
    }

    async fn finish(&mut self) {
        let _ = self.io.shutdown().await;
    }
}
