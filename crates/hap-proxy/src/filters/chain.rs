//! The filters of one stream and what they are called for, in the order of C's analysers.
//!
//! Body data passes the filters as it does in C: it stays in one buffer per direction, and each data filter has
//! a position in it, up to which it has let the data through. A filter sees what those before it have passed
//! and it has not (its [`Window`]), may change it, and passes as much of it as it likes; what the last one has
//! passed goes out. One which passes less is asked again when more has come, when something has gone out, or at
//! the time it asked for. C: filters.c: flt_http_payload, flt_tcp_payload, flt_update_offsets
//!
//! A chain is never borrowed as a whole while a filter runs, so that what a script asks of its stream can look
//! at the other filters.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use hap_config::filters::FilterConfig;
use hap_http::message::{Block, Message};
use hap_sample::Direction;
use tokio::time::Instant;

use super::{Facts, Failed, Filter, Step, Window, body::Body, cache, compression, lua};
use crate::http_rules::Target;
use crate::runtime::Shared;

/// The filters of a stream, shared by its two directions.
pub(crate) type Filters = Rc<Chain>;

type Slot = Rc<RefCell<Box<dyn Filter>>>;

/// Which filters a direction's `channel_start_analyze` is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Which {
    /// Those of the frontend, at the start of the request.
    Frontend,
    /// Those of the backend, once it is chosen.
    Backend,
    /// The response's: all, then those of the backend once more.
    Response,
}

/// What one direction of the stream has of its filters.
#[derive(Default)]
struct Flow {
    body: Body,
    /// How far each filter has passed the body on.
    passed: Vec<usize>,
    /// The filter a callback which is to be asked again stopped at.
    resume: usize,
    /// The body is being filtered.
    in_body: bool,
    /// The last call passed something on, if only within a trailer field which is not all passed yet.
    moved: bool,
    /// The end of the message has been passed on.
    sent_end: bool,
    /// And every data filter has been told of it (`http_end`).
    done: bool,
    /// The direction's analysis is over.
    closed: bool,
}

#[derive(Default)]
struct State {
    /// The order requests pass them in, and the one of responses.
    order: [Vec<usize>; 2],
    /// How many of the filters are the frontend's; they come first.
    frontend: usize,
    /// The exchange is over, and the backend's filters have left.
    released: bool,
    /// A backend has been set, after which the response's side is analysed (`CF_FLT_ANALYZE`).
    response: bool,
    flows: [Flow; 2],
}

pub(crate) struct Chain {
    filters: RefCell<Vec<Slot>>,
    state: RefCell<State>,
    /// A script's filter is among them: its callbacks need the stream.
    scripted: std::cell::Cell<bool>,
}

fn side(direction: Direction) -> usize {
    match direction {
        Direction::Request => 0,
        Direction::Response => 1,
    }
}

fn has_filters(shared: &Shared, proxy: usize) -> bool {
    !shared.proxies[proxy].filters.all.is_empty()
}

/// The chain of a new stream of `frontend`, if it has filters. An error is one of a script's `new`, which
/// ends the stream.
pub(crate) fn attach(
    shared: &Arc<Shared>,
    frontend: usize,
    target: &mut dyn Target,
) -> Result<Option<Filters>, Failed> {
    if !has_filters(shared, frontend) {
        return Ok(None);
    }
    let chain = Chain::new();
    chain.add(shared, frontend, (frontend, frontend), target)?;
    let count = chain.filters.borrow().len();
    chain.state.borrow_mut().frontend = count;
    Ok((count > 0).then(|| Rc::new(chain)))
}

/// Adds the filters of `backend`, which the stream of `frontend` has been given, to what it has
/// (`flt_set_stream_backend`).
pub(crate) fn attach_backend(
    shared: &Arc<Shared>,
    filters: &mut Option<Filters>,
    frontend: usize,
    backend: usize,
    target: &mut dyn Target,
) -> Result<(), Failed> {
    let wanted = backend != frontend && has_filters(shared, backend);
    if filters.is_none() && !wanted {
        return Ok(());
    }
    let chain = match filters {
        Some(chain) => chain.clone(),
        None => Rc::new(Chain::new()),
    };
    for filter in chain.filters.borrow().iter() {
        filter.borrow_mut().set_backend(backend);
    }
    if wanted {
        chain.add(shared, backend, (frontend, backend), target)?;
    }
    chain.state.borrow_mut().response = true;
    if !chain.filters.borrow().is_empty() {
        *filters = Some(chain);
    }
    Ok(())
}

impl Chain {
    fn new() -> Chain {
        Chain {
            filters: RefCell::default(),
            state: RefCell::default(),
            scripted: std::cell::Cell::new(false),
        }
    }

    fn add(
        &self,
        shared: &Arc<Shared>,
        at: usize,
        (frontend, backend): (usize, usize),
        target: &mut dyn Target,
    ) -> Result<(), Failed> {
        let proxy = &shared.proxies[at];
        let http = target.is_http();
        // Where each of the proxy's filters is in the chain, if attached.
        let mut attached: Vec<Option<usize>> = Vec::new();
        for (number, filter) in proxy.filters.all.iter().enumerate() {
            let made: Option<Box<dyn Filter>> = if !filter.enabled {
                None
            } else {
                // Only scripts have filters for streams which are not of HTTP messages here.
                match &filter.config {
                    FilterConfig::Lua(config) if !http || config.htx => {
                        let made = lua::attach(shared, (at, number), config, target)?;
                        if made.is_some() {
                            self.scripted.set(true);
                        }
                        made
                    }
                    _ if !http => None,
                    FilterConfig::Lua(_) => None,
                    FilterConfig::Cache(name) => cache::filter(&shared.caches, &proxy.name, name),
                    FilterConfig::CompRequest => {
                        compression::request(shared, at, frontend, backend)
                    }
                    FilterConfig::CompResponse => {
                        compression::response(shared, at, frontend, backend)
                    }
                    // They refuse the start.
                    FilterConfig::Trace(_) | FilterConfig::Bwlim(_) => None,
                }
            };
            attached.push(made.map(|made| {
                let mut filters = self.filters.borrow_mut();
                filters.push(Rc::new(RefCell::new(made)));
                filters.len() - 1
            }));
        }
        let of = |order: &[usize]| {
            order
                .iter()
                .filter_map(|&i| attached.get(i).copied().flatten())
                .collect::<Vec<_>>()
        };
        let mut state = self.state.borrow_mut();
        state.order[0].extend(of(&proxy.filters.request));
        state.order[1].splice(0..0, of(&proxy.filters.response));
        Ok(())
    }

    /// Whether the callbacks may look at the stream.
    pub fn scripted(&self) -> bool {
        self.scripted.get()
    }

    fn filter(&self, at: usize) -> Option<Slot> {
        self.filters.borrow().get(at).cloned()
    }

    fn order(&self, direction: Direction) -> Vec<usize> {
        self.state.borrow().order[side(direction)].clone()
    }

    /// Calls `f` for the filters `list` from where the last call stopped; a filter which waits is where the
    /// next one starts.
    fn resumable(
        &self,
        direction: Direction,
        list: &[usize],
        mut f: impl FnMut(&mut dyn Filter, usize) -> Result<Step, Failed>,
    ) -> Result<Step, Failed> {
        let side = side(direction);
        let from = self.state.borrow().flows[side].resume;
        for (number, &at) in list.iter().enumerate().skip(from) {
            let Some(filter) = self.filter(at) else {
                continue;
            };
            let step = f(filter.borrow_mut().as_mut(), at);
            if !matches!(step, Ok(Step::Done)) {
                self.state.borrow_mut().flows[side].resume = if step.is_ok() { number } else { 0 };
                return step;
            }
        }
        self.state.borrow_mut().flows[side].resume = 0;
        Ok(Step::Done)
    }

    /// `flt_start_analyze`
    pub fn start(&self, which: Which, target: &mut dyn Target) -> Result<Step, Failed> {
        let direction = match which {
            Which::Response => Direction::Response,
            _ => Direction::Request,
        };
        let order = self.order(direction);
        let frontend = self.state.borrow().frontend;
        let list: Vec<usize> = match which {
            Which::Frontend => order.into_iter().filter(|&at| at < frontend).collect(),
            Which::Backend => order.into_iter().filter(|&at| at >= frontend).collect(),
            Which::Response => {
                let backend = order.iter().copied().filter(|&at| at >= frontend);
                let all = order.iter().copied().filter(|_| frontend > 0);
                all.chain(backend).collect()
            }
        };
        self.resumable(direction, &list, |filter, _| {
            filter.start(direction, target)
        })
    }

    /// `flt_analyze_http_headers`: of the message of `direction` which the stream has.
    pub fn headers(
        &self,
        direction: Direction,
        facts: Facts,
        target: &mut dyn Target,
    ) -> Result<Step, Failed> {
        let list = self.order(direction);
        self.resumable(direction, &list, |filter, _| {
            filter.headers(direction, facts, target)
        })
    }

    pub fn request_selected(&self, request: &mut Message) {
        for at in self.order(Direction::Request) {
            if let Some(filter) = self.filter(at) {
                filter.borrow_mut().request_selected(request);
            }
        }
    }

    pub fn response_received(&self, response: &Message, mut facts: Facts) {
        for at in self.order(Direction::Response) {
            if let Some(filter) = self.filter(at) {
                let mut filter = filter.borrow_mut();
                filter.response_received(response, facts);
                facts.compressing |= filter.response_compression().is_some();
            }
        }
    }

    /// Those which see the body of `direction`, in its order.
    fn data_filters(&self, direction: Direction) -> Vec<usize> {
        let mut order = self.order(direction);
        order.retain(|&at| {
            self.filter(at)
                .is_some_and(|f| f.borrow().wants_body(direction))
        });
        order
    }

    pub fn filters_data(&self, direction: Direction) -> bool {
        !self.data_filters(direction).is_empty()
    }

    /// The bytes of the body which are held back.
    pub fn held(&self, direction: Direction) -> usize {
        self.state.borrow().flows[side(direction)].body.len()
    }

    /// Whether the last [`Chain::payload`] passed anything on, for which C forwards and then calls the
    /// filters again.
    pub fn moved(&self, direction: Direction) -> bool {
        self.state.borrow().flows[side(direction)].moved
    }

    /// Whether the end of the message has gone through.
    pub fn sent_end(&self, direction: Direction) -> bool {
        self.state.borrow().flows[side(direction)].sent_end
    }

    /// When the first filter of `direction` wants to be asked again.
    pub fn wake(&self, direction: Direction) -> Option<Instant> {
        let filters = self.filters.borrow();
        filters
            .iter()
            .filter_map(|f| f.try_borrow().ok()?.wake(direction))
            .min()
    }

    /// Takes what `message` holds of the body through the data filters, with what they have held back so
    /// far. What is to be sent in its place is returned, and `message` is left empty then; `None` if no
    /// filter looks at the body. `closed` says that no more will come from where it came.
    pub fn payload(
        &self,
        direction: Direction,
        message: &mut Message,
        mut target: Option<&mut dyn Target>,
        closed: bool,
    ) -> Result<Option<Message>, Failed> {
        let list = self.data_filters(direction);
        let side = side(direction);
        let held = self.state.borrow().flows[side].body.len();
        if list.is_empty() && held == 0 {
            return Ok(None);
        }
        // Nothing is left to look at once the end has gone on.
        if self.sent_end(direction) {
            return Ok(Some(std::mem::replace(message, Message::new(0))));
        }
        // Nothing but the writer takes it, which has no limit.
        let mut out = Message::new(u32::MAX as usize);
        let ended = message.eom();
        let (mut body, mut passed, first) = {
            let mut state = self.state.borrow_mut();
            let count = self.filters.borrow().len();
            let flow = &mut state.flows[side];
            flow.passed.resize(count, 0);
            let first = !std::mem::replace(&mut flow.in_body, true);
            (
                std::mem::take(&mut flow.body),
                std::mem::take(&mut flow.passed),
                first,
            )
        };
        // The head goes on at once; the first call of a filter has it in front of what it sees.
        let mut headers = 0;
        while let Some(block) = message.pop_front() {
            match block {
                Block::Data(data) => body.push_data(data),
                Block::Trailer(_) | Block::EndOfTrailers => body.push_trailer(block),
                block => {
                    headers += block.size() - hap_http::message::BLOCK_OVERHEAD;
                    out.push(block).map_err(|_| Failed::Error)?;
                }
            }
        }
        body.ended |= ended;
        let headers = if first { headers } else { 0 };
        // How far the last filter had come.
        let before = list.last().map_or(0, |&at| passed[at]);
        let mut upto = body.len();
        let mut failed = None;
        // The fetches of the first call still find the head in the stream.
        let shown = match &mut target {
            Some(target) if headers > 0 => Some(std::mem::replace(
                target.message_mut(direction),
                out.clone(),
            )),
            _ => None,
        };
        for (number, &at) in list.iter().enumerate() {
            let Some(filter) = self.filter(at) else {
                continue;
            };
            let from = passed[at].min(upto);
            let window = Window {
                offset: from,
                len: upto - from,
            };
            let before = body.len();
            let result = filter.borrow_mut().payload(
                direction,
                &mut body,
                window,
                super::Cx {
                    target: match &mut target {
                        Some(target) => Some(&mut **target),
                        None => None,
                    },
                    headers,
                    closed,
                },
            );
            match result {
                Ok(end) => {
                    // What it has added or removed moves all which those before it have passed.
                    let delta = body.len() as isize - before as isize;
                    for &earlier in &list[..number] {
                        passed[earlier] = passed[earlier].saturating_add_signed(delta);
                    }
                    upto = end.min(body.len());
                    passed[at] = upto;
                }
                Err(error) => {
                    failed = Some(error);
                    break;
                }
            }
        }
        if let Some(taken) = shown
            && let Some(target) = target
        {
            *target.message_mut(direction) = taken;
        }
        let gone = if failed.is_some() {
            0
        } else {
            body.forward(upto, &mut out).map_err(|_| Failed::Error)?
        };
        for passed in &mut passed {
            *passed = passed.saturating_sub(gone);
        }
        let moved = failed.is_none() && upto > before;
        let complete = body.ended && body.len() == 0 && failed.is_none();
        let already = {
            let mut state = self.state.borrow_mut();
            let flow = &mut state.flows[side];
            flow.body = body;
            flow.passed = passed;
            flow.moved = moved;
            let already = flow.sent_end;
            flow.sent_end |= complete;
            already
        };
        if let Some(error) = failed {
            return Err(error);
        }
        if complete {
            out.set_eom();
            if !already {
                for &at in &list {
                    if let Some(filter) = self.filter(at) {
                        filter.borrow_mut().ended(direction);
                    }
                }
            }
        }
        Ok(Some(out))
    }

    /// The bytes a `mode tcp` stream has from one side and has not sent on, of which `ended` says that no
    /// more will come: how many may go now.
    pub fn tcp_payload(
        &self,
        direction: Direction,
        target: &mut dyn Target,
        (held, ended): (usize, bool),
    ) -> Result<usize, Failed> {
        let list = self.data_filters(direction);
        let side = side(direction);
        let mut passed = {
            let mut state = self.state.borrow_mut();
            let count = self.filters.borrow().len();
            let flow = &mut state.flows[side];
            flow.passed.resize(count, 0);
            flow.in_body = true;
            std::mem::take(&mut flow.passed)
        };
        let mut upto = held;
        let mut total = held;
        let mut result = Ok(());
        for (number, &at) in list.iter().enumerate() {
            let Some(filter) = self.filter(at) else {
                continue;
            };
            let from = passed[at].min(upto);
            let window = Window {
                offset: from,
                len: upto - from,
            };
            let answer = filter
                .borrow_mut()
                .tcp_payload(direction, window, target, ended);
            match answer {
                Ok((end, delta)) => {
                    total = total.saturating_add_signed(delta);
                    for &earlier in &list[..number] {
                        passed[earlier] = passed[earlier].saturating_add_signed(delta);
                    }
                    upto = end.min(total);
                    passed[at] = upto;
                }
                Err(error) => {
                    result = Err(error);
                    break;
                }
            }
        }
        // Without data filters everything goes.
        if result.is_ok() {
            for passed in &mut passed {
                *passed = passed.saturating_sub(upto);
            }
        }
        self.state.borrow_mut().flows[side].passed = passed;
        result.map(|()| upto)
    }

    /// `flt_http_end`: the message has been passed on.
    pub fn http_end(&self, direction: Direction, target: &mut dyn Target) -> Result<Step, Failed> {
        if self.state.borrow().flows[side(direction)].done {
            return Ok(Step::Done);
        }
        let list = self.data_filters(direction);
        let step = self.resumable(direction, &list, |filter, _| {
            filter.http_end(direction, target)
        })?;
        self.state.borrow_mut().flows[side(direction)].done = step == Step::Done;
        Ok(step)
    }

    /// `flt_end_analyze`
    pub fn end_analyze(
        &self,
        direction: Direction,
        target: &mut dyn Target,
    ) -> Result<Step, Failed> {
        {
            let state = self.state.borrow();
            let unseen = direction == Direction::Response && !state.response;
            if unseen || state.flows[side(direction)].closed {
                return Ok(Step::Done);
            }
        }
        let list = self.order(direction);
        self.resumable(direction, &list, |filter, _| {
            filter.end_analyze(direction, target)
        })
    }

    /// Every filter has been told that the analysis of `direction` is over: none is told again.
    pub fn close(&self, direction: Direction) {
        self.state.borrow_mut().flows[side(direction)].closed = true;
    }

    pub fn completed(&self, direction: Direction) {
        for at in self.order(direction) {
            if let Some(filter) = self.filter(at) {
                filter.borrow_mut().completed(direction);
            }
        }
    }

    /// The cache filter which the rules of `proxy` store with.
    pub fn with_cache(
        &self,
        proxy: &[u8],
        cache: &Arc<hap_cache::Cache>,
        f: impl FnOnce(&mut cache::CacheFilter),
    ) {
        let filters = self.filters.borrow().clone();
        for filter in filters {
            let mut filter = filter.borrow_mut();
            if let Some(found) = filter.as_cache()
                && found.is(proxy, cache)
            {
                return f(found);
            }
        }
    }

    /// Both messages are through: what is asked from now on, by the log,
    /// only finds the frontend's filters (`flt_end_analyze()`).
    pub fn release_backend(&self) {
        self.state.borrow_mut().released = true;
    }

    /// `res.comp`, which outlives the filters.
    pub fn response_compressed(&self) -> bool {
        let filters = self.filters.borrow();
        filters.iter().any(|f| {
            f.try_borrow()
                .is_ok_and(|f| f.response_compression().is_some())
        })
    }

    /// `res.comp_algo`, if the response is compressed.
    pub fn response_compression(&self) -> Option<&'static str> {
        let state = self.state.borrow();
        let filters = self.filters.borrow();
        state.order[1]
            .iter()
            .filter(|&&at| !state.released || at < state.frontend)
            .find_map(|&at| filters.get(at)?.try_borrow().ok()?.response_compression())
    }
}
