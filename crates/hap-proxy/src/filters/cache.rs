//! The HTTP cache at work: the `cache-use` and `cache-store` rules, the filter
//! which takes the body of what is stored, and the service which answers a hit.
//! What may be stored and served is [`hap_cache`]'s.
//! C: cache.c: http_action_req_cache_use, http_action_store_cache,
//! cache_store_*, http_cache_io_handler

use std::sync::Arc;

use hap_cache::{
    Cache, Found, Hit, Meta, Settings, Stored, Txn, Writer, has_vary, last_modified, lifetime,
    link_hints, not_modified, reduce, set_encoding, signature, stored_age,
};
use hap_config::sections::cache::{CacheSection, EarlyHints};
use hap_http::message::{
    BLOCK_OVERHEAD, BUFFER_HEADER_SIZE, Block, Field, LineFlags, Message, StatusLine,
};
use hap_http::method::Method;
use hap_sample::Direction;

use super::{self as filters, Body, Facts, Failed, Filter, Window};
use crate::http_rules::Target;
use crate::runtime::counters::epoch_seconds;
use crate::service::{Io, Service, Step};
use crate::stream::Stream;

/// One `cache` section as it runs.
struct Entry {
    config: CacheSection,
    cache: Arc<Cache>,
}

/// The caches of the configuration.
#[derive(Default)]
pub(crate) struct Caches {
    list: Vec<Entry>,
    /// Of the keys, so that nobody can tell them in advance.
    seed: u64,
}

impl Caches {
    pub fn new(
        sections: Vec<CacheSection>,
        buffer_size: usize,
        max_rewrite: usize,
        seed: u64,
    ) -> Caches {
        let list = sections
            .into_iter()
            .map(|config| {
                let settings = Settings {
                    blocks: config.max_blocks,
                    max_object_size: config.max_object_size,
                    max_secondary_entries: config.max_secondary_entries,
                    early_hints: config.early_hints != EarlyHints::Off,
                    early_hints_ratio: config.early_hints_ratio,
                    hint_room: buffer_size,
                    data_block: buffer_size.saturating_sub(BUFFER_HEADER_SIZE + max_rewrite),
                };
                let cache = Cache::new(config.name.clone(), settings);
                Entry { config, cache }
            })
            .collect();
        Caches { list, seed }
    }

    /// The stores, in the order of their sections.
    pub fn all(&self) -> impl Iterator<Item = &Arc<Cache>> {
        self.list.iter().map(|entry| &entry.cache)
    }

    fn find(&self, name: &[u8]) -> Option<&Entry> {
        self.list.iter().find(|entry| entry.config.name == name)
    }
}

fn now() -> u32 {
    epoch_seconds() as u32
}

/// The filter of the proxy `owner`, which declares the cache `name`, if there is one.
pub(super) fn filter(caches: &Caches, owner: usize, name: &[u8]) -> Option<Box<dyn Filter>> {
    let entry = caches.find(name)?;
    Some(Box::new(CacheFilter {
        cache: entry.cache.clone(),
        owner,
        disabled: false,
        writer: None,
    }))
}

/// The `cache-store` filter of one stream. It sees the body of a response once
/// a rule has begun to store it.
pub(crate) struct CacheFilter {
    cache: Arc<Cache>,
    /// The place of the proxy which declares it.
    owner: usize,
    /// The response is being compressed by a filter before this one.
    disabled: bool,
    /// The response being stored; dropped unless the whole of it comes.
    writer: Option<Writer>,
}

impl Filter for CacheFilter {
    fn id(&self) -> Vec<u8> {
        b"cache store filter".to_vec()
    }

    fn response_received(&mut self, _: &Message, facts: Facts) {
        self.disabled |= facts.compressing;
    }

    fn headers(
        &mut self,
        _: Direction,
        _: Facts,
        _: &mut dyn Target,
    ) -> Result<filters::Step, Failed> {
        Ok(filters::Step::Done)
    }

    fn wants_body(&self, direction: Direction) -> bool {
        direction == Direction::Response && self.writer.is_some()
    }

    /// The data is stored from where it lies and passes as it is. C: cache_store_http_payload
    fn payload(
        &mut self,
        direction: Direction,
        body: &mut Body,
        window: Window,
        _: filters::Cx<'_>,
    ) -> Result<usize, Failed> {
        let end = window.end();
        let data = body.data(window.offset, end);
        if direction == Direction::Response
            && !data.is_empty()
            && let Some(writer) = &mut self.writer
            && !writer.data(data)
        {
            self.writer = None;
        }
        body.handed_back(window.offset, end);
        if direction == Direction::Response {
            for block in body.trailers(window.offset, end) {
                let Some(writer) = &mut self.writer else {
                    break;
                };
                let kept = match block {
                    Block::Trailer(field) => writer.trailer(&field.name, &field.value),
                    Block::EndOfTrailers => writer.end_of_trailers(),
                    _ => true,
                };
                if !kept {
                    self.writer = None;
                }
            }
        }
        Ok(end)
    }

    fn ended(&mut self, direction: Direction) {
        if direction == Direction::Response
            && let Some(writer) = self.writer.take()
        {
            writer.complete();
        }
    }

    fn as_cache(&mut self) -> Option<&mut CacheFilter> {
        Some(self)
    }
}

impl CacheFilter {
    /// Whether this is the instance for the rules of `proxy` and `cache`, `name_of` telling the name of
    /// the proxy at a place.
    pub(super) fn is<'a>(
        &self,
        proxy: &[u8],
        cache: &Arc<Cache>,
        name_of: impl Fn(usize) -> &'a [u8],
    ) -> bool {
        Arc::ptr_eq(&self.cache, cache) && name_of(self.owner) == proxy
    }

    pub(super) fn disabled(&self) -> bool {
        self.disabled
    }

    pub(super) fn store(&mut self, writer: Writer) {
        self.writer = Some(writer);
    }
}

#[derive(Clone, Copy)]
enum Counter {
    Lookups,
    Hits,
    HintHits,
}

/// Counts in the frontend, or in the backend once it is another.
fn count_one(stream: &Stream<'_>, counter: Counter) {
    let state = &stream.shared.states;
    if stream.backend == stream.session.frontend {
        let mut front = state[stream.session.frontend].front.lock();
        *match counter {
            Counter::Lookups => &mut front.cache_lookups,
            Counter::Hits => &mut front.cache_hits,
            Counter::HintHits => &mut front.cache_hint_hits,
        } += 1;
    } else {
        stream.back(|back| {
            *match counter {
                Counter::Lookups => &mut back.cache_lookups,
                Counter::Hits => &mut back.cache_hits,
                Counter::HintHits => &mut back.cache_hint_hits,
            } += 1;
        });
    }
}

/// A `103` with the hints of an entry which cannot be served.
fn early_hints(links: Vec<Vec<u8>>, capacity: usize) -> Option<Box<Message>> {
    let mut message = Box::new(Message::new(capacity));
    let flags = LineFlags::IS_RESP | LineFlags::VER_11 | LineFlags::XFER_LEN | LineFlags::BODYLESS;
    let line = StatusLine {
        flags: LineFlags(flags),
        status: 103,
        version: b"HTTP/1.1".into(),
        code: b"103".into(),
        reason: b"Early Hints".into(),
    };
    message.push(Block::Response(line)).ok()?;
    for link in links {
        let field = Field {
            name: b"link".into(),
            value: link.into(),
        };
        message.push(Block::Header(field)).ok()?;
    }
    message.push(Block::EndOfHeaders).ok()?;
    Some(message)
}

/// `http-request cache-use`: makes the stream's answer come from the cache
/// `name` if it has one, else returns the `103` to send if it has hints.
pub(crate) fn use_rule(
    stream: &mut Stream<'_>,
    name: &[u8],
    no_early_hints: bool,
) -> Option<Box<Message>> {
    // A service answers already, a hit of an earlier rule included.
    if stream.service.is_some() {
        return None;
    }
    let shared = stream.shared;
    let entry = shared.caches.find(name)?;
    let seed = shared.caches.seed;
    let txn = &mut stream.cache;
    txn.check_request(&stream.request);
    if !txn.hash_request(&stream.request, seed) || txn.ignores() {
        return None;
    }
    let key = txn.key?;
    count_one(stream, Counter::Lookups);
    let vary = entry.config.process_vary;
    let found = {
        let (txn, request) = (&mut stream.cache, &mut stream.request);
        let mut secondary = || {
            txn.build_secondary(request, u32::MAX, seed)
                .then_some(txn.secondary)
        };
        entry
            .cache
            .lookup(&key, now(), &mut secondary, !no_early_hints)
    };
    match found {
        Found::Hit(hit) => {
            serve(stream, hit);
            None
        }
        Found::Miss(miss) => {
            // The key is needed to store the response.
            if vary {
                stream
                    .cache
                    .build_secondary(&mut stream.request, u32::MAX, seed);
            }
            if miss.hints.is_empty() || !stream.cache.version_11 {
                return None;
            }
            let message = early_hints(miss.hints.links, shared.message_capacity())?;
            count_one(stream, Counter::HintHits);
            Some(message)
        }
    }
}

fn serve(stream: &mut Stream<'_>, hit: Hit) {
    let not_modified = not_modified(&stream.request, hit.stored.etag(), hit.last_modified);
    count_one(stream, Counter::Hits);
    stream.cached = Some(hit.cache().clone());
    stream.use_service(Box::new(Delivery {
        hit,
        not_modified,
        sent: None,
    }));
}

/// Whether the content length announced is beyond `most`.
fn too_long(response: &Message, most: u32) -> Option<bool> {
    let line = response.status_line()?;
    if !line.flags.has(LineFlags::CLEN) {
        return Some(false);
    }
    let at = response.find_header(b"content-length", None, false)?;
    let length = hap_core::number::read_u64(response.header_value(&at)).0;
    Some(most > 0 && length > u64::from(most))
}

/// The head of the response as it is stored, `Age` fields left out, with what
/// C counts for it in the message and in the cache. `None` if it is too large
/// to be served from one buffer (`limit`).
fn stored_head(response: &Message, limit: usize) -> Option<(Stored, usize)> {
    let mut stored = Stored::new(response.status_line()?.clone());
    let headers = response.blocks().filter_map(|block| match block {
        Block::Header(field) if field.name != b"age" => Some(field.name.len() + field.value.len()),
        _ => None,
    });
    let (count, bytes) = headers.fold((0, 0), |(n, sum), length| (n + 1, sum + length));
    stored.expect_headers(count, bytes);
    let (mut in_message, mut in_cache) = (0, 0);
    for block in response.blocks() {
        match block {
            Block::Header(field) if field.name == b"age" => continue,
            Block::Header(field) => stored.add_header(&field.name, &field.value),
            _ => {}
        }
        let size = block.size();
        in_message += size;
        in_cache += size - 4;
        if matches!(block, Block::EndOfHeaders) {
            break;
        }
    }
    (in_message <= limit).then_some((stored, in_cache))
}

/// `http-response cache-store`, of the rules of `proxy`.
pub(crate) fn store_rule(stream: &mut Stream<'_>, proxy: &[u8], name: &[u8]) {
    // What came from a cache is not stored again.
    if stream.cached.is_some() || !stream.cache.version_11 {
        return;
    }
    let shared = stream.shared;
    let Some(entry) = shared.caches.find(name) else {
        return;
    };
    let cache = &entry.cache;
    let Some(status) = stream.response.status_line().map(|line| line.status) else {
        return;
    };
    let now = now();
    let method = stream.cache.method;
    if method != Method::Get {
        // A successful unsafe request drops what is stored (RFC 7234#4.4).
        let safe = matches!(method, Method::Options | Method::Head | Method::Trace);
        if (200..400).contains(&status)
            && !safe
            && let Some(key) = stream.cache.key
        {
            cache.invalidate(&key, now);
        }
        return;
    }
    let Some(key) = stream.cache.key else {
        return;
    };
    if status != 200 {
        return;
    }
    let filters = stream.filters.clone();
    let mut disabled = false;
    if let Some(chain) = &filters {
        chain.with_cache(shared, proxy, cache, |filter| disabled = filter.disabled());
    }
    if disabled {
        return;
    }
    let hints_only = entry.config.early_hints == EarlyHints::Only;
    let response = &stream.response;
    if !hints_only && too_long(response, entry.config.max_object_size) != Some(false) {
        return;
    }
    // Only the variants whose headers the cache knows can be told apart.
    let mut vary = 0;
    if entry.config.process_vary {
        let Some(found) = signature(response) else {
            return;
        };
        vary = found;
        if vary != 0 {
            if !stream.cache.has_secondary {
                return;
            }
            reduce(&mut stream.cache.secondary, vary);
        }
    } else if has_vary(response) {
        return;
    }
    stream.cache.check_response(response, status);
    if !stream.cache.storable() {
        return;
    }
    let mut secondary = stream.cache.secondary;
    let Some(mut writer) = cache.begin(&key, vary, &secondary, now) else {
        return;
    };
    // From here on, what is not stored leaves the entry it replaced gone.
    let mut life = lifetime(response, entry.config.max_age, i64::from(now));
    let Some(age) = stored_age(response, &mut life) else {
        return;
    };
    let Ok(seconds) = u32::try_from(life.effective) else {
        return;
    };
    if seconds == 0 {
        return;
    }
    let meta = Meta {
        age,
        last_modified: last_modified(response, i64::from(now)),
        lifetime: seconds,
    };
    if hints_only {
        let links = response.blocks().filter_map(|block| match block {
            Block::Header(field) if field.name == b"link" => Some(field.value.as_slice()),
            _ => None,
        });
        let hints = link_hints(links, shared.global.tune.bufsize as usize);
        if !hints.is_empty() {
            writer.hints(hints, meta, now);
        }
        return;
    }
    let max_rewrite = shared.global.tune.max_rewrite.max(0) as usize;
    let limit = shared.message_capacity().saturating_sub(max_rewrite);
    let Some((head, length)) = stored_head(response, limit) else {
        return;
    };
    if vary != 0 {
        if !set_encoding(response, vary, &mut secondary) {
            return;
        }
        writer.set_secondary(&secondary);
    }
    if !writer.head(head, length, meta, now) {
        return;
    }
    let announced = stream.body_sizes[1];
    writer.expect(usize::try_from(announced).unwrap_or(0));
    // A response cut short by a rule is complete in form only.
    let cut = stream.server_cut;
    if let Some(chain) = filters.filter(|_| !cut) {
        chain.with_cache(shared, proxy, cache, |filter| filter.store(writer));
    }
}

/// The service which answers with a stored response (`<CACHE>`).
struct Delivery {
    hit: Hit,
    /// The request is conditional and the client has this one.
    not_modified: bool,
    /// How much of the body is out, once the head is.
    sent: Option<usize>,
}

impl Delivery {
    /// Puts the head into the response.
    fn head(&self, response: &mut Message) -> Option<()> {
        let stored = &self.hit.stored;
        // The status, `age`, the end of the head and the first data beside the stored headers.
        response.expect_blocks(stored.headers().count() + 4);
        response.push(Block::Response(stored.status.clone())).ok()?;
        for (name, value) in stored.headers() {
            let field = Field {
                name: name.into(),
                value: value.into(),
            };
            response.push(Block::Header(field)).ok()?;
        }
        let age = Field {
            name: b"age".into(),
            value: self.hit.age(now()).to_string().into_bytes().into(),
        };
        response.push(Block::Header(age)).ok()?;
        response.push(Block::EndOfHeaders).ok()?;
        if self.not_modified {
            response
                .replace_response_status(b"304", Some(b"Not Modified"))
                .ok()?;
        }
        Some(())
    }
}

impl Service for Delivery {
    fn forwards(&self) -> bool {
        true
    }

    fn name(&self) -> &[u8] {
        b"<CACHE>"
    }

    fn knows_length(&self) -> bool {
        true
    }

    fn to_forward(&self) -> u64 {
        let sent = self.sent.unwrap_or(0);
        (self.hit.stored.body().len() - sent) as u64
    }

    fn body(&self) -> &[u8] {
        self.sent
            .map_or(&[], |sent| self.hit.stored.body().piece(sent))
    }

    fn gather(&self, count: usize, into: &mut Vec<u8>) {
        let mut left = count;
        for piece in self.hit.stored.body().from(self.sent.unwrap_or(0)) {
            let take = left.min(piece.len());
            into.extend_from_slice(&piece[..take]);
            left -= take;
            if left == 0 {
                break;
            }
        }
    }

    fn passed(&mut self, count: usize) {
        self.sent = self.sent.map(|sent| sent + count);
    }

    fn run(&mut self, io: &mut Io, _: &mut dyn Target) -> Step {
        // The request's body is of no interest.
        let unread = io.input().len();
        io.consume(unread);
        let sent = match self.sent {
            Some(sent) => sent,
            None => {
                if self.head(&mut io.response).is_none() {
                    return Step::Failed;
                }
                let head = io
                    .head
                    .request_line()
                    .is_some_and(|line| line.method == Method::Head);
                if head || self.not_modified {
                    return Step::Done;
                }
                0
            }
        };
        let body = self.hit.stored.body();
        let left = body.len() - sent;
        let piece = body.piece(sent);
        // C appends a stored response to its message a block of the cache at a time, and each
        // time the room of one more block of the message is kept free. That shows behind the
        // head, where nothing but the client's side takes what was appended.
        // C: htx_cache_dump_data_blk, htx_add_data_type
        let room = match self.sent {
            Some(_) if io.taken_whole => io.response.free_data().saturating_sub(BLOCK_OVERHEAD),
            _ => io.response.free(),
        };
        let count = left.min(room);
        let taken = match count {
            0 => 0,
            // All that is left lies together, or all there is room for does.
            _ if piece.len() >= count => io.write(&piece[..count]),
            _ => io.write_pieces(count, body.from(sent)),
        };
        self.sent = Some(sent + taken);
        if taken < left {
            return Step::Wait(None);
        }
        for (name, value) in self.hit.stored.trailers() {
            let field = Field {
                name: name.into(),
                value: value.into(),
            };
            if io.response.push(Block::Trailer(field)).is_err() {
                return Step::Failed;
            }
        }
        if self.hit.stored.end_of_trailers && io.response.push(Block::EndOfTrailers).is_err() {
            return Step::Failed;
        }
        Step::Done
    }
}

/// What `stream.cache` starts as for a request.
pub(crate) fn transaction(request: &Message) -> Txn {
    request.request_line().map_or_else(Txn::default, |line| {
        Txn::new(line.method, line.flags.has(LineFlags::VER_11))
    })
}
