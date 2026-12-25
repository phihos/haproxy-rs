//! How filters see a stream while it runs: the filters of its frontend and of
//! its backend, what they are told and what they may change. A stream whose
//! proxies have none does not have a [`Chain`] at all.
//! C: filters.c: flt_stream_add_proxy_filters, flt_post_analyze,
//! flt_analyze_http_headers, flt_http_payload, flt_http_end

pub(crate) mod cache;
mod compression;
pub(crate) mod load;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use hap_config::filters::FilterConfig;
use hap_http::message::{Block, Message};
use hap_http::method::Method;
use hap_sample::Direction;

use crate::runtime::Shared;
pub(crate) use compression::Rates;

/// What a filter is told about the exchange besides the message at hand.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Facts {
    pub method: Method,
    /// The request is HTTP/1.1 or newer.
    pub request_11: bool,
    /// Of the response; 0 before there is one.
    pub status: u16,
    /// The length of the body as announced so far (`sedesc->kip`).
    pub body_size: u64,
    /// Another filter compresses the response (`HTTP_MSGF_COMPRESSING`).
    pub compressing: bool,
}

/// A filter could not go on; the stream ends with an internal error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Failed;

/// One filter of one stream. The callbacks are in the order in which C has
/// them; a filter leaves out what it has no use for.
pub(crate) trait Filter {
    /// The request is about to go to a server (`AN_REQ_HTTP_INNER`).
    fn request_selected(&mut self, _request: &mut Message) {}

    /// The head of the response has arrived, before its rules
    /// (`AN_RES_WAIT_HTTP`).
    fn response_received(&mut self, _response: &Message, _facts: Facts) {}

    /// The head of `direction` is about to be forwarded, after its rules.
    /// True if the filter wants to see the body.
    fn headers(&mut self, direction: Direction, message: &mut Message, facts: Facts) -> bool;

    /// A piece of the body, which the result replaces. `flush` says that no
    /// more data is at hand, `last` that the message ends with this.
    fn data(
        &mut self,
        direction: Direction,
        data: Vec<u8>,
        flush: bool,
        last: bool,
    ) -> Result<Vec<u8>, Failed>;

    /// The body is over and trailers or nothing follow: what is still to be
    /// added to it.
    fn finish(&mut self, direction: Direction) -> Result<Vec<u8>, Failed>;

    /// A block of the message which is not data has gone past.
    fn passed(&mut self, _direction: Direction, _block: &Block) {}

    /// The last of the message has come to the filter.
    fn ended(&mut self, _direction: Direction) {}

    /// This as the cache's filter, if it is one.
    fn as_cache(&mut self) -> Option<&mut cache::CacheFilter> {
        None
    }

    /// The whole message has been forwarded (`http_end`).
    fn completed(&mut self, _direction: Direction) {}

    /// Whether the response is being compressed, and how (`res.comp`,
    /// `res.comp_algo`).
    fn response_compression(&self) -> Option<&'static str> {
        None
    }
}

/// The filters of a stream, shared by its two directions. It is borrowed for
/// one call at a time, never across a wait.
pub(crate) type Filters = Rc<RefCell<Chain>>;

pub(crate) struct Chain {
    filters: Vec<Box<dyn Filter>>,
    /// The order requests pass them in, and the one of responses.
    order: [Vec<usize>; 2],
    /// Those which see the body of each direction.
    data: [Vec<usize>; 2],
    /// How many of `filters` are the frontend's; they come first.
    frontend: usize,
    /// The exchange is over, and the backend's filters have left.
    released: bool,
}

fn side(direction: Direction) -> usize {
    match direction {
        Direction::Request => 0,
        Direction::Response => 1,
    }
}

/// The filters of a stream of `frontend` which `backend` serves, if there are
/// any. Those of the backend come after the frontend's for the request and
/// before them for the response.
pub(crate) fn attach(shared: &Arc<Shared>, frontend: usize, backend: usize) -> Option<Filters> {
    let mut proxies = vec![frontend];
    if backend != frontend {
        proxies.push(backend);
    }
    if proxies
        .iter()
        .all(|&at| shared.proxies[at].filters.all.is_empty())
    {
        return None;
    }
    let mut chain = Chain {
        filters: Vec::new(),
        order: [Vec::new(), Vec::new()],
        data: [Vec::new(), Vec::new()],
        frontend: 0,
        released: false,
    };
    for at in proxies {
        let proxy = &shared.proxies[at];
        // Where each of the proxy's filters is in the chain, if attached.
        let attached: Vec<Option<usize>> = proxy
            .filters
            .all
            .iter()
            .map(|filter| {
                if !filter.enabled {
                    return None;
                }
                let filter = match &filter.config {
                    FilterConfig::Cache(name) => cache::filter(&shared.caches, &proxy.name, name),
                    FilterConfig::CompRequest => {
                        compression::request(shared, at, frontend, backend)
                    }
                    FilterConfig::CompResponse => {
                        compression::response(shared, at, frontend, backend)
                    }
                    // They refuse the start.
                    FilterConfig::Trace(_) | FilterConfig::Bwlim(_) => None,
                }?;
                chain.filters.push(filter);
                Some(chain.filters.len() - 1)
            })
            .collect();
        let of = |order: &[usize]| {
            order
                .iter()
                .filter_map(|&i| attached.get(i).copied().flatten())
                .collect::<Vec<_>>()
        };
        chain.order[0].extend(of(&proxy.filters.request));
        chain.order[1].splice(0..0, of(&proxy.filters.response));
        if at == frontend {
            chain.frontend = chain.filters.len();
        }
    }
    (!chain.filters.is_empty()).then(|| Rc::new(RefCell::new(chain)))
}

impl Chain {
    pub fn request_selected(&mut self, request: &mut Message) {
        for &at in &self.order[0] {
            self.filters[at].request_selected(request);
        }
    }

    pub fn response_received(&mut self, response: &Message, mut facts: Facts) {
        for &at in &self.order[1] {
            self.filters[at].response_received(response, facts);
            facts.compressing |= self.filters[at].response_compression().is_some();
        }
    }

    pub fn headers(&mut self, direction: Direction, message: &mut Message, facts: Facts) {
        let side = side(direction);
        for &at in &self.order[side] {
            if self.filters[at].headers(direction, message, facts) {
                self.data[side].push(at);
            }
        }
    }

    pub fn filters_data(&self, direction: Direction) -> bool {
        !self.data[side(direction)].is_empty()
    }

    /// Takes the blocks of `message` through the filters which see the body,
    /// if there are any. What is to be sent in their place is returned, and
    /// `message` is left empty then.
    pub fn payload(
        &mut self,
        direction: Direction,
        message: &mut Message,
    ) -> Result<Option<Message>, Failed> {
        if !self.filters_data(direction) {
            return Ok(None);
        }
        let ended = message.eom();
        // Nothing but the writer takes it, which has no limit.
        let mut out = Message::new(u32::MAX as usize);
        let mut finished = false;
        while let Some(block) = message.pop_front() {
            match block {
                Block::Data(data) => {
                    let flush = !matches!(message.blocks().next(), Some(Block::Data(_)));
                    let last = ended && message.is_empty();
                    finished |= last;
                    let data = self.data(direction, data, flush, last)?;
                    push_data(&mut out, data)?;
                }
                Block::Trailer(_) | Block::EndOfTrailers => {
                    if !std::mem::replace(&mut finished, true) {
                        let data = self.finish(direction)?;
                        push_data(&mut out, data)?;
                    }
                    for &at in &self.data[side(direction)] {
                        self.filters[at].passed(direction, &block);
                    }
                    out.push(block).map_err(|_| Failed)?;
                }
                other => out.push(other).map_err(|_| Failed)?,
            }
        }
        if ended {
            out.set_eom();
            for &at in &self.data[side(direction)] {
                self.filters[at].ended(direction);
            }
        }
        Ok(Some(out))
    }

    fn data(
        &mut self,
        direction: Direction,
        mut data: Vec<u8>,
        flush: bool,
        last: bool,
    ) -> Result<Vec<u8>, Failed> {
        for &at in &self.data[side(direction)] {
            data = self.filters[at].data(direction, data, flush, last)?;
        }
        Ok(data)
    }

    /// What each filter adds at the end goes through those after it.
    fn finish(&mut self, direction: Direction) -> Result<Vec<u8>, Failed> {
        let mut carried = Vec::new();
        for &at in &self.data[side(direction)] {
            let filter = &mut self.filters[at];
            if !carried.is_empty() {
                carried = filter.data(direction, carried, true, false)?;
            }
            carried.extend(filter.finish(direction)?);
        }
        Ok(carried)
    }

    pub fn completed(&mut self, direction: Direction) {
        for &at in &self.order[side(direction)] {
            self.filters[at].completed(direction);
        }
    }

    /// The cache filter which the rules of `proxy` store with.
    pub fn cache(
        &mut self,
        proxy: &[u8],
        cache: &Arc<hap_cache::Cache>,
    ) -> Option<&mut cache::CacheFilter> {
        self.filters
            .iter_mut()
            .filter_map(|filter| filter.as_cache())
            .find(|filter| filter.is(proxy, cache))
    }

    /// Both messages are through: what is asked from now on, by the log,
    /// only finds the frontend's filters (`flt_end_analyze()`).
    pub fn release_backend(&mut self) {
        self.released = true;
    }

    /// `res.comp`, which outlives the filters.
    pub fn response_compressed(&self) -> bool {
        let mut filters = self.filters.iter();
        filters.any(|f| f.response_compression().is_some())
    }

    /// `res.comp_algo`, if the response is compressed.
    pub fn response_compression(&self) -> Option<&'static str> {
        self.order[1]
            .iter()
            .filter(|&&at| !self.released || at < self.frontend)
            .find_map(|&at| self.filters[at].response_compression())
    }
}

fn push_data(out: &mut Message, data: Vec<u8>) -> Result<(), Failed> {
    if data.is_empty() {
        return Ok(());
    }
    out.push(Block::Data(data)).map_err(|_| Failed)
}
