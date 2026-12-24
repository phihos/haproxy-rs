//! What load balancing asks of a stream.

use std::borrow::Cow;
use std::net::IpAddr;

use hap_http::message::Block;
use hap_http::method::Method;
use hap_sample::expr::Expr;
use hap_sample::{Buffer, Context, Direction, SmpType, opt};

use crate::stream::Stream;

pub trait Request {
    /// The client's address, `None` if it has none.
    fn source(&self) -> Option<IpAddr>;

    /// The target of an HTTP request and whether it is a `POST`.
    fn target(&self) -> Option<(&[u8], bool)>;

    /// The first value of the first header of this name.
    fn header(&self, name: &[u8]) -> Option<&[u8]>;

    /// The payload that is in.
    fn body(&self) -> Cow<'_, [u8]>;

    fn rdp_cookie(&mut self, name: &[u8]) -> Option<Vec<u8>>;

    fn sample(&mut self, expression: &Expr, kind: SmpType) -> Option<Vec<u8>>;

    /// Streams per second `server` has had.
    fn session_rate(&self, server: usize) -> u64;

    fn random(&mut self) -> u32;
}

impl Request for Stream<'_> {
    fn source(&self) -> Option<IpAddr> {
        self.client.source.map(|address| address.ip())
    }

    fn target(&self) -> Option<(&[u8], bool)> {
        let line = self.request.request_line()?;
        Some((&line.uri, line.method == Method::Post))
    }

    fn header(&self, name: &[u8]) -> Option<&[u8]> {
        let position = self.request.find_header(name, None, false)?;
        Some(self.request.header_value(&position))
    }

    fn body(&self) -> Cow<'_, [u8]> {
        // C keeps what has come in one block.
        let mut parts = self.request.blocks().filter_map(|block| match block {
            Block::Data(data) => Some(data.as_slice()),
            _ => None,
        });
        let first = parts.next().unwrap_or_default();
        match parts.next() {
            None => Cow::Borrowed(first),
            Some(second) => {
                let mut all = [first, second].concat();
                parts.for_each(|part| all.extend_from_slice(part));
                Cow::Owned(all)
            }
        }
    }

    fn rdp_cookie(&mut self, name: &[u8]) -> Option<Vec<u8>> {
        // Only the bytes of a TCP stream have one.
        let Some(Buffer::Raw { data, .. }) = Context::buffer(self, Direction::Request) else {
            return None;
        };
        hap_sample::find_rdp_cookie(data, name)
            .ok()
            .flatten()
            .map(<[u8]>::to_vec)
    }

    fn sample(&mut self, expression: &Expr, kind: SmpType) -> Option<Vec<u8>> {
        expression
            .fetch_as(opt::DIR_REQ | opt::FINAL, kind, self)
            .map(|sample| sample.data.bytes().to_vec())
    }

    fn session_rate(&self, server: usize) -> u64 {
        let run = &self.shared.states[self.backend].servers[server];
        let counters = run.counters.lock();
        counters.session_rate.now.read(self.shared.clock.now())
    }

    fn random(&mut self) -> u32 {
        crate::runtime::random()
    }
}
