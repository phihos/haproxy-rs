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

use std::cell::{Cell, OnceCell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use hap_config::filters::FilterConfig;
use hap_config::proxy::options::Flags;
use hap_config::proxy::{Mode, Proxy};
use hap_http::message::{BLOCK_OVERHEAD, Block, Field, LineFlags, Message};
use hap_sample::Direction;
use smallvec::SmallVec;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::analysers::{self as ana, Brought, StreamInfo};
use super::body::Body;
use super::sends::Sends;
use super::{
    Event, Facts, Failed, Filter, Step, Window, bwlim, cache, compression, decompression, lua,
    spoe, trace,
};
use crate::http_rules::Target;
use crate::runtime::Shared;
use crate::stream::context::Entities;
use hap_sample::Entity;

/// Whether the request's body is waited for before the rules of `proxy`:
/// `option http-buffer-request` says so, and so does an `fcgi-app`, whose
/// application is told the length.
pub(crate) fn buffers_requests(proxy: &Proxy) -> bool {
    proxy.options.on.contains(Flags::HTTP_BUFFER_REQUEST)
        || proxy.mode == Mode::Http
            && proxy
                .filters
                .all
                .iter()
                .any(|f| matches!(f.config, FilterConfig::Fcgi(_)))
}

/// The filters of a stream, shared by its two directions.
pub(crate) type Filters = Rc<Chain>;

/// What an HTTP/1 writer is given behind a torn message ([`Chain::torn`]): C's has written the last chunk
/// when it fails on the fields.
pub(crate) fn torn_trailers() -> Block {
    Block::Trailer(Field {
        // A name no trailer field can have.
        name: b":".into(),
        value: Vec::new().into(),
    })
}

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
    /// The peer which is written to is one of HTTP/2 or HTTP/3.
    multiplexed: bool,
    /// What the removed blocks of a head still take of C's buffer while data which came with that head is
    /// held: C clamps to the free space before it packs the message (`htx_add_data`).
    holes: usize,
    /// The bytes which have left the front of C's buffer since it was last empty: a data block gets no room
    /// back for them (`htx_cut_data_blk`), and what is read is appended behind it.
    spent: usize,
    /// Of those, what has left at each of the last two looks which passed something on.
    recent: [usize; 2],
    /// How an HTTP/1 message said how long it is, before any filter changed that.
    framing: Option<Framing>,
    /// What is held keeps a block of its own in C's buffer, and what is read next pays for its own.
    apart: bool,
    /// How far each filter has passed the body on.
    passed: SmallVec<[usize; 4]>,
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
    /// What goes out when.
    sends: Sends,
    /// Bytes of blocks which carry no body, which the next write takes along (see [`Body::emptied`]).
    bare: u64,
}

/// How the parser finds the end of a body (`h1_parse_msg_data`).
#[derive(Clone, Copy, PartialEq)]
enum Framing {
    Length,
    Chunked,
    Close,
}

impl Framing {
    fn of(message: &Message) -> Option<Self> {
        let (flags, version) = match message.status_line() {
            Some(line) => (line.flags, &line.version),
            None => {
                let line = message.request_line()?;
                (line.flags, &line.version)
            }
        };
        if !version.starts_with(b"HTTP/1") {
            return None;
        }
        Some(if flags.has(LineFlags::CHNK) {
            Framing::Chunked
        } else if flags.has(LineFlags::XFER_LEN) {
            Framing::Length
        } else {
            Framing::Close
        })
    }
}

/// Which filters, by their places in the chain.
type Order = SmallVec<[usize; 4]>;

#[derive(Default)]
struct State {
    /// The order requests pass them in, and the one of responses. Each look at it copies the list, which
    /// a few filters leave in place.
    order: [Order; 2],
    /// How many of the filters are the frontend's; they come first.
    frontend: usize,
    /// The exchange is over, and the backend's filters have left.
    released: bool,
    /// A backend has been set, after which the response's side is analysed (`CF_FLT_ANALYZE`).
    response: bool,
    flows: [Flow; 2],
}

pub(crate) struct Chain {
    entities: Rc<Entities>,
    /// A proxy rarely has more than a few, and each stream makes its list.
    filters: RefCell<SmallVec<[Slot; 2]>>,
    state: RefCell<State>,
    /// A script's filter is among them: its callbacks need the stream.
    scripted: Cell<bool>,
    /// A `trace` filter is among them, which is to be told of the analysers.
    traced: Cell<bool>,
    looked_again: Cell<bool>,
    /// The server's side is shut, as the filters are asked a last time.
    shut: Cell<bool>,
    /// `tune.maxrewrite`, which is kept free of what is read.
    rewrite: usize,
    /// A fault of the look which C has after it has written the request's head (see [`Chain::fail_later`]).
    failed_later: Cell<Option<Failed>>,
    info: Rc<StreamInfo>,
    /// What the response's analysers are to be once a server is connected.
    response_analysers: std::cell::Cell<u32>,
    /// A filter has analysers of its own.
    hooked: Cell<bool>,
    /// Told when what a filter waits for has come by itself. Made for the first who asks.
    poke: OnceCell<Rc<Notify>>,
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
    let chain = Chain::new(shared, frontend, target);
    let brought = ana::of_frontend(&shared.proxies[frontend]);
    chain.info.analysers.add(brought.request);
    chain.add(shared, frontend, (frontend, frontend), target)?;
    let count = chain.filters.borrow().len();
    chain.state.borrow_mut().frontend = count;
    chain.tell_all(Event::StreamStart);
    Ok((count > 0).then_some(chain))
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
        None => Chain::new(shared, frontend, target),
    };
    // The switching rules are through before the backend is set.
    chain.info.analysers.remove(ana::REQ_SWITCHING_RULES);
    let proxy = &shared.proxies[backend];
    chain.info.backend_http.set(Some(proxy.mode == Mode::Http));
    for filter in chain.filters.borrow().iter() {
        filter.borrow_mut().set_backend(backend);
    }
    if wanted {
        chain.add(shared, backend, (frontend, backend), target)?;
    }
    chain.tell_all(Event::SetBackend(&proxy.name));
    chain.backend_analysers(&shared.proxies[frontend], proxy, frontend == backend);
    chain.state.borrow_mut().response = true;
    if !chain.filters.borrow().is_empty() {
        *filters = Some(chain);
    }
    Ok(())
}

fn entity(filter: &Slot) -> Entity {
    Entity::Filter(filter.borrow().id())
}

impl Chain {
    fn new(shared: &Shared, frontend: usize, target: &mut dyn Target) -> Rc<Chain> {
        let info = StreamInfo {
            number: target.stream_number(),
            frontend_http: shared.proxies[frontend].mode == Mode::Http,
            ..StreamInfo::default()
        };
        Rc::new(Chain {
            entities: target.entities().clone(),
            filters: RefCell::default(),
            state: RefCell::default(),
            scripted: Cell::new(false),
            traced: Cell::new(false),
            looked_again: Cell::new(false),
            shut: Cell::new(false),
            rewrite: shared.global.tune.max_rewrite.max(0) as usize,
            failed_later: Cell::new(None),
            info: Rc::new(info),
            response_analysers: std::cell::Cell::new(0),
            hooked: Cell::new(false),
            poke: OnceCell::new(),
        })
    }

    /// What the choice of the backend adds to the analysers (`stream_set_backend`, `flt_set_stream_backend`).
    fn backend_analysers(&self, frontend: &Proxy, backend: &Proxy, same: bool) {
        let fe: Brought = ana::of_frontend(frontend);
        let be = ana::of_backend(backend);
        let analysers = &self.info.analysers;
        // What the listener has had run already is not run again.
        analysers.add(be.request & !fe.request);
        if same {
            analysers
                .remove(ana::REQ_INSPECT_BE | ana::REQ_HTTP_PROCESS_BE | ana::REQ_FLT_START_BE);
        }
        if !buffers_requests(frontend) && buffers_requests(backend) {
            analysers.add(ana::REQ_HTTP_BODY);
        }
        let response = fe.response | be.response;
        if response & (ana::RES_FLT_START_FE | ana::RES_FLT_START_BE) != 0 {
            analysers.add(ana::RES_FLT_END);
        }
        self.response_analysers.set(response);
    }

    /// A server is connected: the response's analysers are there (`back_establish`).
    pub fn connected(&self) {
        self.info.analysers.add(self.response_analysers.take());
    }

    fn tell(&self, list: &[usize], event: Event<'_>) {
        if !self.traced.get() {
            return;
        }
        for &at in list {
            if let Some(filter) = self.filter(at) {
                filter.borrow_mut().event(event);
            }
        }
    }

    /// Tells every filter, in the order they were attached.
    fn tell_all(&self, event: Event<'_>) {
        if !self.traced.get() {
            return;
        }
        let all: Vec<usize> = (0..self.filters.borrow().len()).collect();
        self.tell(&all, event);
    }

    fn analyser_order(&self, bit: u32) -> Order {
        self.order(match ana::side_of(bit) {
            0 => Direction::Request,
            _ => Direction::Response,
        })
    }

    /// The analyser `bit` is about to run, if the stream has it to run.
    pub fn before(&self, bit: u32) {
        if self.traced.get() && self.info.analysers.has(bit) {
            let order = self.analyser_order(bit);
            self.tell(&order, Event::Analyze { bit, post: false });
        }
    }

    /// The analyser `bit` is through.
    pub fn after(&self, bit: u32) {
        if self.info.analysers.has(bit) {
            self.info.analysers.remove(bit);
            if self.traced.get() {
                let order = self.analyser_order(bit);
                self.tell(&order, Event::Analyze { bit, post: true });
            }
        }
    }

    /// The switching rules are through, whose bit the choice of the backend has taken.
    pub fn switched(&self) {
        if !self.traced.get() {
            return;
        }
        let bit = ana::REQ_SWITCHING_RULES;
        let order = self.analyser_order(bit);
        self.tell(&order, Event::Analyze { bit, post: true });
    }

    /// The analyser `bit` runs without waiting.
    pub fn passes(&self, bit: u32) {
        self.before(bit);
        self.after(bit);
    }

    /// Whether the analyser `bit` is still to run.
    pub fn pending(&self, bit: u32) -> bool {
        self.info.analysers.has(bit)
    }

    /// The stream is to run these too, if it does not wait for them already.
    pub fn expects(&self, bits: u32) {
        self.info.analysers.add(bits);
    }

    /// And these no more.
    pub fn drops(&self, bits: u32) {
        self.info.analysers.remove(bits);
    }

    pub fn reset(&self, direction: Direction) {
        let order = self.order(direction);
        self.tell(&order, Event::Reset(direction));
    }

    /// The exchange is over (`flt_stream_release` of the backend's filters, then `flt_stream_stop` and the
    /// release of the others).
    pub fn release(&self) {
        self.info.analysers.remove(u32::MAX);
        if !self.traced.get() {
            return;
        }
        let frontend = self.state.borrow().frontend;
        let count = self.filters.borrow().len();
        let of_backend: Vec<usize> = (frontend..count).collect();
        let of_frontend: Vec<usize> = (0..frontend).collect();
        self.tell(&of_backend, Event::Detached);
        self.tell(&of_frontend, Event::StreamStop);
        self.tell(&of_frontend, Event::Detached);
    }

    /// The filter which is the bandwidth limit `name` of `proxy`.
    pub fn bandwidth_limit(
        &self,
        proxy: &[u8],
        name: &[u8],
    ) -> Option<Rc<RefCell<Box<dyn Filter>>>> {
        let filters = self.filters.borrow();
        let mut found = filters.iter().filter(|filter| {
            let mut filter = filter.borrow_mut();
            filter.as_bwlim().is_some_and(|b| b.is(proxy, name))
        });
        found.next().cloned()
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
        // As the filters of the backend (`FLT_FL_IS_BACKEND_FILTER`).
        let of_backend = at != frontend;
        // Where each of the proxy's filters is in the chain, if attached.
        let mut attached: SmallVec<[Option<usize>; 4]> = SmallVec::new();
        for (number, filter) in proxy.filters.all.iter().enumerate() {
            let made: Option<Box<dyn Filter>> = if !filter.enabled {
                None
            } else {
                match &filter.config {
                    FilterConfig::Lua(config) if !http || config.htx => {
                        let made = lua::attach(shared, (at, number), config, target)?;
                        if made.is_some() {
                            self.scripted.set(true);
                        }
                        made
                    }
                    FilterConfig::Lua(_) => None,
                    FilterConfig::Trace(config) => {
                        self.traced.set(true);
                        let info = self.info.clone();
                        Some(Box::new(trace::TraceFilter::new(
                            config,
                            &proxy.name,
                            info,
                            of_backend,
                        )))
                    }
                    FilterConfig::Bwlim(config) => bwlim::attach(config, &proxy.name, shared),
                    FilterConfig::DecompRequest => proxy.decompression.as_ref().and_then(|d| {
                        decompression::attach(shared, Direction::Request, &d.request)
                    }),
                    FilterConfig::DecompResponse => proxy.decompression.as_ref().and_then(|d| {
                        decompression::attach(shared, Direction::Response, &d.response)
                    }),
                    FilterConfig::Spoe(config) => {
                        spoe::attach(shared, config, &proxy.name, &self.poke())
                    }
                    _ if !http => None,
                    FilterConfig::Fcgi(config) => Some(crate::fcgi::attach_filter(config)),
                    FilterConfig::Cache(name) => cache::filter(&shared.caches, at, name),
                    FilterConfig::CompRequest => {
                        compression::request(shared, at, frontend, backend)
                    }
                    FilterConfig::CompResponse => {
                        compression::response(shared, at, frontend, backend)
                    }
                }
            };
            attached.push(made.map(|mut made| {
                if self.traced.get() {
                    made.event(Event::Attached);
                }
                if made.analysers() != 0 {
                    self.hooked.set(true);
                }
                let mut filters = self.filters.borrow_mut();
                filters.push(Rc::new(RefCell::new(made)));
                filters.len() - 1
            }));
        }
        let mut state = self.state.borrow_mut();
        let made = |i: &usize| attached.get(*i).copied().flatten();
        // The backend's come after for the request and before for the response.
        for at in proxy.filters.request.iter().filter_map(made) {
            state.order[0].push(at);
        }
        let response = proxy.filters.response.iter().filter_map(made);
        for (before, at) in response.enumerate() {
            state.order[1].insert(before, at);
        }
        Ok(())
    }

    /// Whether a script is to see the request looked at again once its head is written, the body
    /// not being through: C has that look in front of the response's filters.
    pub fn script_look_due(&self) -> bool {
        self.scripted() && !self.looked_again.get() && !self.sent_end(Direction::Request)
    }

    /// Whether the callbacks may look at the stream.
    pub fn scripted(&self) -> bool {
        self.scripted.get()
    }

    fn filter(&self, at: usize) -> Option<Slot> {
        self.filters.borrow().get(at).cloned()
    }

    fn order(&self, direction: Direction) -> Order {
        Order::from_slice(&self.state.borrow().order[side(direction)])
    }

    /// The place of the filter which `direction` passes `number`th. Who goes through them this way copies
    /// no list; nothing changes the order while a filter runs.
    fn nth(&self, direction: Direction, number: usize) -> Option<usize> {
        self.state.borrow().order[side(direction)]
            .get(number)
            .copied()
    }

    /// The filters in the order of `direction`, none of them borrowed.
    fn in_order(&self, direction: Direction) -> impl Iterator<Item = Slot> {
        (0..)
            .map_while(move |number| self.nth(direction, number))
            .filter_map(|at| self.filter(at))
    }

    /// Calls `f` for the filters `list` from where the last call stopped, the order of `direction` if there
    /// is no list; a filter which waits is where the next one starts.
    fn resumable(
        &self,
        direction: Direction,
        list: Option<&[usize]>,
        mut f: impl FnMut(&mut dyn Filter, usize) -> Result<Step, Failed>,
    ) -> Result<Step, Failed> {
        let side = side(direction);
        let from = self.state.borrow().flows[side].resume;
        self.entities.resume_filters();
        for number in from.. {
            let at = match list {
                Some(list) => list.get(number).copied(),
                None => self.nth(direction, number),
            };
            let Some(at) = at else {
                break;
            };
            let Some(filter) = self.filter(at) else {
                continue;
            };
            let step = f(filter.borrow_mut().as_mut(), at);
            match step {
                Ok(Step::Done) => {}
                Ok(Step::Wait) => self.entities.waits(entity(&filter)),
                Err(_) => self.entities.interrupted(entity(&filter)),
            }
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
        let (frontend, count, of_frontend) = {
            let state = self.state.borrow();
            let order = &state.order[side(direction)];
            let of_frontend = order.iter().filter(|&&at| at < state.frontend).count();
            (state.frontend, order.len(), of_frontend)
        };
        let part = |wanted: fn(usize, usize) -> bool| {
            let order = self.order(direction);
            order.into_iter().filter(move |&at| wanted(at, frontend))
        };
        // `None` for the direction's whole order, which is all there is to it as a rule.
        let (list, first, ends): (Option<Order>, usize, u32) = match which {
            Which::Frontend => {
                let list = (of_frontend < count).then(|| part(|at, fe| at < fe).collect());
                (list, 0, ana::REQ_FLT_END)
            }
            Which::Backend => {
                let list = (of_frontend > 0).then(|| part(|at, fe| at >= fe).collect());
                (list, 0, ana::REQ_FLT_END)
            }
            Which::Response => {
                self.connected();
                // Without filters of the backend's own the two passes are one.
                if frontend > 0 && of_frontend == count {
                    (None, count, ana::RES_FLT_END)
                } else if frontend > 0 {
                    let list = part(|_, _| true).chain(part(|at, fe| at >= fe)).collect();
                    (Some(list), count, ana::RES_FLT_END)
                } else {
                    (None, 0, ana::RES_FLT_END)
                }
            }
        };
        self.info.analysers.add(ends);
        let mut called = 0;
        let resumed = self.state.borrow().flows[side(direction)].resume;
        let step = self.resumable(direction, list.as_deref(), |filter, _| {
            // The response's filters are all told, and then the backend's once more.
            if resumed + called == first {
                self.info.analysers.remove(ana::RES_FLT_START_FE);
            }
            called += 1;
            let step = filter.start(direction, target);
            if matches!(step, Ok(Step::Done)) {
                self.info.analysers.add(filter.analysers());
            }
            step
        })?;
        if step == Step::Done {
            self.info.analysers.remove(match which {
                Which::Frontend => ana::REQ_FLT_START_FE,
                Which::Backend => ana::REQ_FLT_START_BE,
                Which::Response => ana::RES_FLT_START_FE | ana::RES_FLT_START_BE,
            });
        }
        Ok(step)
    }

    /// Whether a filter may look at the client's first bytes at once.
    pub fn receives_first(&self) -> bool {
        self.filters
            .borrow()
            .iter()
            .any(|f| f.borrow().receives_first())
    }

    /// Whether any filter has analysers of its own, for [`Chain::pre_analyze`].
    pub fn hooked(&self) -> bool {
        self.hooked.get()
    }

    /// `flt_pre_analyze`: what the filters do before the analyser `bit`.
    pub fn pre_analyze(&self, bit: u32, target: &mut dyn Target) -> Result<Step, Failed> {
        if !self.hooked() {
            return Ok(Step::Done);
        }
        let direction = match ana::side_of(bit) {
            0 => Direction::Request,
            _ => Direction::Response,
        };
        self.resumable(direction, None, |filter, _| filter.pre_analyze(bit, target))
    }

    /// The stream ends while filters may wait.
    pub fn interrupt(&self, target: &mut dyn Target) {
        let count = self.filters.borrow().len();
        for filter in (0..count).filter_map(|at| self.filter(at)) {
            filter.borrow_mut().interrupted(target);
        }
    }

    /// Told when what a filter waits for has come.
    pub fn poke(&self) -> Rc<Notify> {
        self.poke.get_or_init(Rc::default).clone()
    }

    /// [`Chain::poke`] if it has been asked for: without a filter which holds it, nothing is ever told
    /// and there is nothing to listen for.
    pub fn poke_asked_for(&self) -> Option<Rc<Notify>> {
        self.poke.get().cloned()
    }

    /// The SPOE filter which `send-spoe-group` rules of `proxy` mean.
    pub fn spoe(&self, proxy: &[u8], engine: &[u8]) -> Option<Rc<RefCell<Box<dyn Filter>>>> {
        let filters = self.filters.borrow();
        let mut found = filters.iter().filter(|filter| {
            let mut filter = filter.borrow_mut();
            filter.as_spoe().is_some_and(|s| s.is(proxy, engine))
        });
        found.next().cloned()
    }

    /// `flt_analyze_http_headers`: of the message of `direction` which the stream has.
    pub fn headers(
        &self,
        direction: Direction,
        facts: Facts,
        target: &mut dyn Target,
    ) -> Result<Step, Failed> {
        let framing = Framing::of(target.message_mut(direction));
        self.state.borrow_mut().flows[side(direction)]
            .framing
            .get_or_insert(match framing {
                Some(framing) => framing,
                None => Framing::Length,
            });
        let step = self.resumable(direction, None, |filter, _| {
            filter.headers(direction, facts, target)
        })?;
        if step == Step::Done {
            self.info.analysers.remove(match direction {
                Direction::Request => ana::REQ_FLT_HTTP_HDRS,
                Direction::Response => ana::RES_FLT_HTTP_HDRS,
            });
        }
        Ok(step)
    }

    pub fn request_selected(&self, request: &mut Message) {
        for filter in self.in_order(Direction::Request) {
            filter.borrow_mut().request_selected(request);
        }
    }

    pub fn response_received(
        &self,
        response: &mut Message,
        mut facts: Facts,
    ) -> Result<(), Failed> {
        for slot in self.in_order(Direction::Response) {
            let mut filter = slot.borrow_mut();
            if let Err(failed) = filter.analyze_response(response, facts) {
                drop(filter);
                self.entities.interrupted(entity(&slot));
                return Err(failed);
            }
            filter.response_received(response, facts);
            facts.compressing |= filter.response_compression().is_some();
        }
        Ok(())
    }

    /// Whether one of those which see the body of `direction` is as `test` says.
    fn any_data_filter(&self, direction: Direction, test: impl Fn(&dyn Filter) -> bool) -> bool {
        // Borrowed as a whole, not cloned one by one: nothing a filter runs is called here.
        let (state, filters) = (self.state.borrow(), self.filters.borrow());
        state.order[side(direction)].iter().any(|&at| {
            filters.get(at).is_some_and(|f| {
                let f = f.borrow();
                f.wants_body(direction) && test(f.as_ref())
            })
        })
    }

    /// Whether a data filter of `direction` may give more than it takes.
    pub fn expands(&self, direction: Direction) -> bool {
        self.any_data_filter(direction, |f| f.expands(direction))
    }

    /// Whether a filter of `direction` still has something of its body.
    pub fn holds_end(&self, direction: Direction) -> bool {
        self.any_data_filter(direction, |f| f.holds_end(direction))
    }

    /// Those which see the body of `direction`, in its order. Asked several times for each piece of a body.
    fn data_filters(&self, direction: Direction) -> SmallVec<[usize; 4]> {
        let (state, filters) = (self.state.borrow(), self.filters.borrow());
        state.order[side(direction)]
            .iter()
            .copied()
            .filter(|&at| {
                filters
                    .get(at)
                    .is_some_and(|f| f.borrow().wants_body(direction))
            })
            .collect()
    }

    pub fn filters_data(&self, direction: Direction) -> bool {
        self.any_data_filter(direction, |_| true)
    }

    /// Whether nothing comes of calling the filters `list` with nothing, once their bodies are under way.
    fn idles(&self, direction: Direction, list: &[usize]) -> bool {
        let flow = &self.state.borrow().flows[side(direction)];
        let filters = self.filters.borrow();
        flow.in_body
            && !flow.body.ended
            && list.iter().all(|&at| {
                filters
                    .get(at)
                    .is_some_and(|f| f.borrow().idles_on_nothing())
            })
    }

    /// Whether the call of [`Chain::payload`] which follows a write would find nothing and do nothing:
    /// nothing is held back or waits to be written, and no filter minds an empty window.
    pub fn idle_behind_write(&self, direction: Direction) -> bool {
        {
            let flow = &self.state.borrow().flows[side(direction)];
            if flow.body.len() > 0 || flow.sends.holds() {
                return false;
            }
        }
        self.idles(direction, &self.data_filters(direction))
    }

    /// After a write of the request's body: whether its filters are to be called again, for the room it has
    /// made. Where that call would find nothing and do nothing, it counts as made and is spared.
    pub fn again(&self, direction: Direction) -> bool {
        if !self.moved(direction) || self.sent_end(direction) {
            return false;
        }
        if !self.idle_behind_write(direction) {
            return true;
        }
        let flow = &mut self.state.borrow_mut().flows[side(direction)];
        flow.moved = false;
        flow.sends.rest();
        (flow.spent, flow.holes) = (0, 0);
        false
    }

    /// Whether C's stream has used up the writes of its wake: what has arrived is taken in before the
    /// filters are asked again.
    pub fn wake_over(&self, direction: Direction) -> bool {
        self.state.borrow().flows[side(direction)].sends.holds()
    }

    /// Whether what is held counts an entry of its own already (see [`Chain::held`]).
    pub fn apart(&self, direction: Direction) -> bool {
        self.state.borrow().flows[side(direction)].apart
    }

    /// The bytes of the buffer which what is held back takes: those of the body and what a head which
    /// came with it has left there, or, if that is more, all that has come since the buffer was empty, less
    /// the room which is kept free anyway: C's reads end where the buffer does (`htx_add_data`), and have
    /// all of it again only once it is empty.
    pub fn held(&self, direction: Direction) -> usize {
        let flow = &self.state.borrow().flows[side(direction)];
        let block = match flow.apart && flow.body.len() > 0 {
            true => BLOCK_OVERHEAD,
            false => 0,
        };
        let used = flow.body.len() + flow.holes + block;
        match flow.body.len() {
            0 => used,
            // Where the data behind what has left reaches the end of the buffer, that limits the read
            // and no longer what is used of it.
            len => used.max(len + flow.holes + flow.spent.saturating_sub(self.rewrite)),
        }
    }

    /// Whether the last [`Chain::payload`] passed anything on, for which C forwards and then calls the
    /// filters again.
    pub fn moved(&self, direction: Direction) -> bool {
        self.state.borrow().flows[side(direction)].moved
    }

    /// The request's filters have been asked again for what they had made room for, which C does once the
    /// server is connected to: nothing of it is left to do then.
    pub fn looked_again(&self) {
        self.looked_again.set(true);
    }

    /// Whether [`Chain::looked_again`] was said since this was last asked.
    pub fn take_looked_again(&self) -> bool {
        self.looked_again.take()
    }

    /// Keeps a fault of the request's second look, which C has once the server has what the first gave.
    pub fn fail_later(&self, failed: Failed) {
        self.failed_later.set(Some(failed));
    }

    pub fn take_failed(&self) -> Option<Failed> {
        self.failed_later.take()
    }

    /// For a caller which calls [`Chain::payload`] again while it is [`Chain::moved`]: of what that has given,
    /// what is to be written now (see [`Sends`]).
    pub fn pace(&self, direction: Direction, given: Message) -> Message {
        let last = self.sent_end(direction);
        let idle = given.is_empty() && self.idles(direction, &self.data_filters(direction));
        let flow = &mut self.state.borrow_mut().flows[side(direction)];
        // A trailer field passed in part moves on with nothing to write.
        let unwritten = flow.moved && given.is_empty();
        let (now, writes) = flow.sends.pace(given, last, idle, flow.body.torn);
        // C packs the request's buffer at the first read it makes with the head and what has been
        // passed on so far written (`sc_conn_recv`), which gives that room back.
        // What the last two writes of that wake take is still in front of it then.
        if flow.sends.first_wake_over() && direction == Direction::Request {
            (flow.spent, flow.holes) = (flow.recent.iter().sum(), 0);
        }
        flow.moved = writes || unwritten;
        // The wake is over with nothing to be written: a read which C makes then finds its buffer
        // unwritten and packs it (`sc_conn_recv`, `htx_defrag`).
        if !writes && !flow.sends.holds() {
            (flow.spent, flow.holes) = (0, 0);
        }
        // What waits has not met the multiplexer, and the end may pass with it.
        if flow.sends.holds() && !flow.multiplexed {
            (flow.body.unending, flow.body.lost) = (false, 0);
        }
        now
    }

    /// What `direction` passes on goes to a peer of HTTP/2 or HTTP/3.
    pub fn multiplexed(&self, direction: Direction) {
        self.state.borrow_mut().flows[side(direction)].multiplexed = true;
    }

    /// The request goes to a connection which is new, over HTTP/1.
    pub fn fresh_server(&self) {
        self.state.borrow_mut().flows[0].sends.fresh();
    }

    /// Whether what [`Chain::payload`] has passed on cannot be written to an HTTP/1 peer (see [`Body::torn`]).
    pub fn torn(&self, direction: Direction) -> bool {
        let flow = &self.state.borrow().flows[side(direction)];
        // What waits for the next wake has not met the multiplexer yet, and the rest may join it.
        flow.body.torn && !flow.sends.holds()
    }

    /// Whether the end of the message of `direction` is not told (see [`Body::unending`]).
    pub fn unending(&self, direction: Direction) -> bool {
        let flow = &self.state.borrow().flows[side(direction)];
        flow.body.unending && !(flow.multiplexed && flow.sends.holds())
    }

    /// Whether the request's end can no longer be told: the writing of it has emptied C's buffer before
    /// the filters had passed all of it on (see [`Body::unending`]).
    pub fn end_lost(&self) -> bool {
        let flow = &self.state.borrow().flows[0];
        flow.body.unending && !flow.closed
    }

    /// The last look which C has at a request whose end is lost: what ends the stream has shut the
    /// server's side, so nothing can be passed on any more.
    pub fn last_look(&self, target: &mut dyn Target) {
        if self.end_lost() {
            self.shut.set(true);
            // It ends the stream whatever the filters say.
            let _ = self.payload(
                Direction::Request,
                &mut Message::new(0),
                Some(target),
                false,
            );
        }
    }

    /// What a write of `direction` takes besides head and body, to be counted once.
    pub fn take_bare(&self, direction: Direction) -> u64 {
        std::mem::take(&mut self.state.borrow_mut().flows[side(direction)].bare)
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
        mut target: Option<&mut (dyn Target + '_)>,
        closed: bool,
    ) -> Result<Option<Message>, Failed> {
        // A request whose end is lost keeps its analyser, which C runs in each wake that the stream has
        // asked for itself, in front of the response's.
        if direction == Direction::Response
            && self.end_lost()
            && self.state.borrow().flows[1].sends.asked()
        {
            let target = target.as_deref_mut();
            self.payload(Direction::Request, &mut Message::new(0), target, false)?;
        }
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
        // Nothing to look at, and no filter which does anything about that: most of the calls which follow
        // a write.
        if held == 0 && message.is_empty() && !message.eom() && self.idles(direction, &list) {
            self.state.borrow_mut().flows[side].moved = false;
            return Ok(Some(std::mem::replace(message, Message::new(0))));
        }
        let ended = message.eom();
        let (mut body, mut passed, first) = {
            let mut state = self.state.borrow_mut();
            let count = self.filters.borrow().len();
            let flow = &mut state.flows[side];
            flow.passed.resize(count, 0);
            if flow.body.len() == 0 {
                flow.spent = 0;
            }
            let first = !std::mem::replace(&mut flow.in_body, true);
            (
                std::mem::take(&mut flow.body),
                std::mem::take(&mut flow.passed),
                first,
            )
        };
        // Of the head, if there is one: what its removed blocks leave behind.
        let removed = if first {
            message.positions().len() - message.blocks().count()
        } else {
            0
        };
        for block in message.take_body() {
            match block {
                Block::Data(data) => {
                    body.push_data(data);
                }
                block => body.push_trailer(block),
            }
        }
        // The head goes on at once; the first call of a filter has it in front of what it sees. What is left
        // of the message is what is given, and nothing but the writer takes that, which has no limit.
        let headers: usize = message
            .blocks()
            .map(|block| block.size() - BLOCK_OVERHEAD)
            .sum();
        let mut out = std::mem::replace(message, Message::new(0));
        out.lift_limit();
        body.ended |= ended;
        {
            let flow = &mut self.state.borrow_mut().flows[side];
            let with_head = headers > 0 && first && body.len() > 0;
            if with_head {
                flow.holes = removed * BLOCK_OVERHEAD;
            }
            // Only the chunk parser, and the read behind the head of a body which the close ends, leave
            // the block of what is held out of the room.
            flow.apart |= flow.framing == Some(Framing::Chunked)
                || with_head && flow.framing == Some(Framing::Close);
        }
        let head_blocks = match first && headers > 0 {
            true => out.blocks().map(Block::size).sum(),
            false => 0,
        };
        let headers = if first { headers } else { 0 };
        // How far the last filter had come.
        let before = list.last().map_or(0, |&at| passed[at]);
        let mut upto = body.len();
        let mut failed = None;
        // The end is hidden from the filters behind one which holds it.
        let ends = body.ended;
        let (mut held_end, mut again) = (false, false);
        // The fetches of a script's first call still find the head in the stream.
        let shown = match &mut target {
            Some(target) if headers > 0 && self.scripted.get() => Some(std::mem::replace(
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
            body.ended = ends && !held_end && !body.unending;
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
                    shut: self.shut.get(),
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
                    let filter = filter.borrow();
                    held_end |= filter.holds_end(direction);
                    again |= filter.again(direction);
                }
                Err(error) => {
                    self.entities.interrupted(entity(&filter));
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
        let starts = !body.resumes;
        let gone = if failed.is_some() {
            0
        } else {
            let flow = &self.state.borrow().flows[side];
            let peer = (flow.sends.waiting(), flow.multiplexed);
            body.forward(upto, peer, &mut out)
                .map_err(|_| Failed::Error)?
        };
        for passed in &mut passed {
            *passed = passed.saturating_sub(gone);
        }
        body.ended = ends;
        let moved = failed.is_none() && (upto > before || again);
        // An end which is lost holds back a request's. A response's has gone to the client with the
        // trailers, which an HTTP/2 one is told by this; that the filters never learn of it ends the
        // stream late ([`Chain::unending`]).
        let lost = body.unending && direction == Direction::Request;
        // Where the write waits, the multiplexer has not met the trailers yet, and the filters are asked
        // for the rest of them first.
        let waits = !lost && body.unending && {
            let flow = &self.state.borrow().flows[side];
            flow.multiplexed && flow.sends.would_hold()
        };
        if !lost && !waits {
            body.lost = 0;
        }
        let complete = ends && !held_end && body.len() == 0 && failed.is_none() && !lost;
        let already = {
            let mut state = self.state.borrow_mut();
            let flow = &mut state.flows[side];
            if body.len() == 0 {
                flow.holes = 0;
            }
            // A request gets the head back: C packs its message once it has edited it.
            // With the head its blocks leave the front, whose entries in C's table stay too.
            flow.spent += gone + head_blocks;
            if gone > 0 {
                flow.recent = [flow.recent[1], gone];
            }
            flow.body = body;
            flow.sends.starts_block(starts);
            flow.passed = passed;
            flow.moved = moved;
            // A head in front, data which waits, or the block which ends a chunked body leaves C's
            // buffer something else to carry the end.
            if std::mem::take(&mut flow.body.emptied)
                && headers == 0
                && flow.sends.waiting() == 0
                && flow.framing != Some(Framing::Chunked)
            {
                flow.bare += 1;
            }
            let already = flow.sent_end;
            flow.sent_end |= complete;
            already
        };
        if let Some(error) = failed {
            return Err(error);
        }
        if complete {
            out.set_eom();
        }
        if complete && !already {
            for &at in list.iter() {
                if let Some(filter) = self.filter(at) {
                    filter.borrow_mut().ended(direction);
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
                    self.entities.interrupted(entity(&filter));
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
        let step = self.resumable(direction, Some(&list), |filter, _| {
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
        // Nothing else is left of this direction.
        let ends = match direction {
            Direction::Request => ana::REQ_FLT_END,
            Direction::Response => ana::RES_FLT_END,
        };
        self.info.analysers.keep(side(direction), ends);
        self.resumable(direction, None, |filter, _| {
            filter.end_analyze(direction, target)
        })
    }

    /// Every filter has been told that the analysis of `direction` is over: none is told again.
    pub fn close(&self, direction: Direction) {
        self.state.borrow_mut().flows[side(direction)].closed = true;
    }

    pub fn completed(&self, direction: Direction, assigned: bool) {
        for filter in self.in_order(direction) {
            filter.borrow_mut().completed(direction, assigned);
        }
    }

    /// The cache filter which the rules of `proxy` store with.
    pub fn with_cache(
        &self,
        shared: &Shared,
        proxy: &[u8],
        cache: &Arc<hap_cache::Cache>,
        f: impl FnOnce(&mut cache::CacheFilter),
    ) {
        let filters = self.filters.borrow().clone();
        for filter in &filters {
            let mut filter = filter.borrow_mut();
            if let Some(found) = filter.as_cache()
                && found.is(proxy, cache, |at| &shared.proxies[at].name)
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
