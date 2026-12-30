//! How filters see a stream while it runs: the filters of its frontend and of
//! its backend, what they are told and what they may change. A stream whose
//! proxies have none does not have a [`Chain`] at all.
//! C: filters.c

pub(crate) mod analysers;
pub(crate) mod body;
pub(crate) mod bwlim;
pub(crate) mod cache;
mod chain;
mod compression;
mod decompression;
pub(crate) mod load;
pub(crate) mod lua;
mod sends;
pub(crate) mod spoe;
pub(crate) mod trace;

use std::rc::Rc;

use hap_config::filters::bwlim::{Amount, SetBandwidthLimit};
use hap_http::message::{Block, Message};
use hap_http::method::Method;
use hap_sample::{Context, Data, Direction, SmpType, opt};
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::http_rules::Target;
use body::Body;
pub(crate) use chain::{Filters, Which, attach, attach_backend};
pub(crate) use chain::{buffers_requests, torn_trailers};
pub(crate) use compression::Rates;

/// Resolves when what a filter of the stream waits for has come, and never for
/// a stream without filters.
pub(crate) async fn poked(poke: Option<Rc<Notify>>) {
    match poke {
        Some(poke) => poke.notified().await,
        None => std::future::pending().await,
    }
}

/// `send-spoe-group`, a rule of `proxy`. With `last` it cannot be asked again;
/// [`Step::Wait`] says that it is to be otherwise.
pub(crate) fn send_spoe_group(
    proxy: &[u8],
    (engine, group): (&[u8], &[u8]),
    direction: Direction,
    last: bool,
    target: &mut dyn Target,
) -> Step {
    let filter = target.filters().and_then(|f| f.spoe(proxy, engine));
    let Some(filter) = filter else {
        return Step::Done;
    };
    let mut filter = filter.borrow_mut();
    match filter.as_spoe() {
        Some(spoe) => spoe.send_group(group, direction, last, target),
        None => Step::Done,
    }
}

/// `set-bandwidth-limit`, a rule of `proxy` (`bwlim_set_limit`): a limit per
/// stream takes the rule's values or what its expressions give now, 0 being the
/// filter's default; a shared one takes the entry of the key as it is now.
/// Expressions are evaluated with `options`.
pub(crate) fn set_bandwidth_limit(
    proxy: &[u8],
    rule: &SetBandwidthLimit,
    options: u32,
    target: &mut dyn Target,
) {
    let Some(filters) = target.filters() else {
        return;
    };
    let Some(filter) = filters.bandwidth_limit(proxy, &rule.name) else {
        return;
    };
    // Not held while expressions look at the stream.
    let shared = filter.borrow_mut().as_bwlim().and_then(|b| b.shared());
    if let Some((table, key, clock)) = shared {
        let context: &mut dyn Context = target;
        let wanted = hap_sample::table::key_sample_type(table.settings().key_type);
        let Some(mut sample) = key.fetch_as(options | opt::FINAL, wanted, context) else {
            return;
        };
        let Some(key) = hap_sample::table::key_of(&table, &mut sample.data) else {
            return;
        };
        let Some(entry) = table.entry(&key, crate::stick::now(clock)) else {
            return;
        };
        if let Some(found) = filter.borrow_mut().as_bwlim() {
            found.share(entry);
        }
        return;
    }
    let mut value = |amount: &Option<Amount>| match amount {
        None => 0,
        Some(Amount::Constant(value)) => *value,
        Some(Amount::Expression(expr)) => {
            let context: &mut dyn Context = target;
            match expr.fetch_as(options, SmpType::Sint, context) {
                Some(sample) => match sample.data {
                    Data::Sint(value) if value > 0 => value as u32,
                    _ => 0,
                },
                None => 0,
            }
        }
    };
    let (limit, period) = (value(&rule.limit), value(&rule.period));
    if let Some(found) = filter.borrow_mut().as_bwlim() {
        found.set(limit, period);
    }
}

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

/// A filter ends the stream.
#[derive(Debug)]
pub(crate) enum Failed {
    /// It could not go on: the error answer of the stream's phase, if one can still be given.
    Error,
    /// The same, asked for by `txn:done` without a response.
    Refused,
    /// `txn:done` has made this response.
    Reply(Box<Message>),
    /// `txn:done` has closed without one.
    Closed,
}

/// Whether a callback is through, or wants to be asked again (`filter.WAIT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    Done,
    Wait,
}

/// The part of the body a filter has in front of it: positions in the buffer of its direction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Window {
    pub offset: usize,
    pub len: usize,
}

impl Window {
    pub fn end(self) -> usize {
        self.offset + self.len
    }
}

/// What a filter's payload callback has besides the body.
pub(crate) struct Cx<'a> {
    /// The stream, if the chain has filters which ask for it ([`Chain::scripted`]).
    pub target: Option<&'a mut dyn Target>,
    /// The size of the head which is in front of the body for the first call.
    pub headers: usize,
    /// No more will come from where the message comes from.
    pub closed: bool,
    /// Where the message goes to takes nothing any more.
    pub shut: bool,
}

/// What happens to a stream that only an observer of filters is told (`trace`).
#[derive(Debug, Clone, Copy)]
pub(crate) enum Event<'a> {
    Attached,
    Detached,
    StreamStart,
    StreamStop,
    /// The stream has a backend of this name (`stream_set_backend`).
    SetBackend(&'a [u8]),
    /// Before an analyser runs, or after (`channel_pre_analyze`, `channel_post_analyze`).
    Analyze {
        bit: u32,
        post: bool,
    },
    /// The message is begun anew (`http_reset`).
    Reset(Direction),
}

/// One filter of one stream. The callbacks are in the order in which C has
/// them; a filter leaves out what it has no use for.
pub(crate) trait Filter {
    /// What `last_entity` and `waiting_entity` call it (`FLT_ID`).
    fn id(&self) -> Vec<u8>;

    fn event(&mut self, _: Event<'_>) {}

    /// The stream has been given the backend.
    fn set_backend(&mut self, _backend: usize) {}

    /// The direction begins to be analysed (`channel_start_analyze`).
    fn start(&mut self, _: Direction, _: &mut dyn Target) -> Result<Step, Failed> {
        Ok(Step::Done)
    }

    /// The analysers it has the stream run, whatever the rules say
    /// (`pre_analyzers`).
    fn analysers(&self) -> u32 {
        0
    }

    /// Whether it may look at what the client sends as soon as a stream
    /// starts.
    fn receives_first(&self) -> bool {
        false
    }

    /// Before the analyser `bit` runs (`channel_pre_analyze`).
    fn pre_analyze(&mut self, _bit: u32, _: &mut dyn Target) -> Result<Step, Failed> {
        Ok(Step::Done)
    }

    /// The stream ends while it waits (`ret == 0` with an error of a
    /// channel).
    fn interrupted(&mut self, _: &mut dyn Target) {}

    /// The request is about to go to a server (`AN_REQ_HTTP_INNER`).
    fn request_selected(&mut self, _request: &mut Message) {}

    /// The head of the response has arrived, before its rules
    /// (`AN_RES_WAIT_HTTP`).
    fn response_received(&mut self, _response: &Message, _facts: Facts) {}

    /// The same, for one which changes the head then
    /// (`channel_post_analyze` of `decomp-res`).
    fn analyze_response(&mut self, _: &mut Message, _: Facts) -> Result<(), Failed> {
        Ok(())
    }

    /// Whether it still has something of the body of `direction`, without which
    /// the message does not end.
    fn holds_end(&self, _direction: Direction) -> bool {
        false
    }

    /// Whether it wants to be called again as soon as what it passed on is out.
    fn again(&self, _direction: Direction) -> bool {
        false
    }

    /// Whether it may give more than it takes, up to the room there is.
    fn expands(&self, _direction: Direction) -> bool {
        false
    }

    /// The head of the message of `direction` which the stream has is about to be forwarded, after its rules.
    fn headers(
        &mut self,
        direction: Direction,
        facts: Facts,
        target: &mut dyn Target,
    ) -> Result<Step, Failed>;

    /// Whether it sees the body of `direction`.
    fn wants_body(&self, direction: Direction) -> bool;

    /// Whether a call of [`Filter::payload`] with an empty window of a body which has not ended does
    /// nothing anyone could see.
    fn idles_on_nothing(&self) -> bool {
        false
    }

    /// Looks at the window of the body and may change it; the position up to which it passes it on is
    /// returned. A filter which replaces each piece at once has [`Filter::data`] and [`Filter::finish`]
    /// called for it here.
    fn payload(
        &mut self,
        direction: Direction,
        body: &mut Body,
        window: Window,
        _cx: Cx<'_>,
    ) -> Result<usize, Failed> {
        let data_end = body.data_len();
        let (from, to) = (window.offset.min(data_end), window.end().min(data_end));
        let mut delta = 0;
        let mut last = false;
        if to > from {
            let taken = body.data(from, to).to_vec();
            last = body.ended && window.end() == body.len();
            let given = self.data(direction, taken, true, last)?;
            delta = given.len() as isize - (to - from) as isize;
            body.splice(from, to, &given);
        }
        let data_end = body.data_len();
        let end = window.end().saturating_add_signed(delta);
        if last || end > data_end {
            let added = self.finish(direction)?;
            let at = end.min(data_end);
            body.splice(at, at, &added);
            delta = added.len() as isize;
        } else {
            delta = 0;
        }
        for block in body.trailers(window.offset, end.saturating_add_signed(delta)) {
            self.passed(direction, block);
        }
        Ok(end.saturating_add_signed(delta))
    }

    /// The same for the bytes of a `mode tcp` stream: the position passed, and by how much the bytes held
    /// have grown.
    fn tcp_payload(
        &mut self,
        _: Direction,
        window: Window,
        _: &mut dyn Target,
        _ended: bool,
    ) -> Result<(usize, isize), Failed> {
        Ok((window.end(), 0))
    }

    /// A piece of the body, which the result replaces. `flush` says that no
    /// more data is at hand, `last` that the message ends with this.
    fn data(
        &mut self,
        _: Direction,
        data: Vec<u8>,
        _flush: bool,
        _last: bool,
    ) -> Result<Vec<u8>, Failed> {
        Ok(data)
    }

    /// The body is over and trailers or nothing follow: what is still to be
    /// added to it.
    fn finish(&mut self, _: Direction) -> Result<Vec<u8>, Failed> {
        Ok(Vec::new())
    }

    /// A block of the message which is not data has gone past.
    fn passed(&mut self, _direction: Direction, _block: &Block) {}

    /// The last of the message has come to the filter.
    fn ended(&mut self, _direction: Direction) {}

    /// The message of `direction` has been passed on (`http_end`).
    fn http_end(&mut self, _: Direction, _: &mut dyn Target) -> Result<Step, Failed> {
        Ok(Step::Done)
    }

    /// The analysis of `direction` is over (`channel_end_analyze`).
    fn end_analyze(&mut self, _: Direction, _: &mut dyn Target) -> Result<Step, Failed> {
        Ok(Step::Done)
    }

    /// When it wants to be asked again (`filter.wake_time`).
    fn wake(&self, _: Direction) -> Option<Instant> {
        None
    }

    /// This as a bandwidth limit, if it is one.
    fn as_bwlim(&mut self) -> Option<&mut dyn bwlim::Settable> {
        None
    }

    /// This as an SPOE filter, if it is one.
    fn as_spoe(&mut self) -> Option<&mut spoe::SpoeContext> {
        None
    }

    /// This as the cache's filter, if it is one.
    fn as_cache(&mut self) -> Option<&mut cache::CacheFilter> {
        None
    }

    /// The whole response has gone to the client. `assigned`: a backend counts the stream.
    fn completed(&mut self, _direction: Direction, _assigned: bool) {}

    /// Whether the response is being compressed, and how (`res.comp`,
    /// `res.comp_algo`).
    fn response_compression(&self) -> Option<&'static str> {
        None
    }
}
