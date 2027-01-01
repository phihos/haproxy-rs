//! The HTTP compression filters, one for requests and one for responses.
//! C: flt_http_comp.c, compression.c

use std::sync::Arc;

use hap_config::filters::compression::{Algorithm, Compression};
use hap_core::slz::{ContentType, Format, Stream};
use hap_http::chars::{is_lws, is_token};
use hap_http::header::parse_qvalue;
use hap_http::message::{BLOCK_OVERHEAD, HeaderPos, LineFlags, Message};
use hap_http::method::Method;
use hap_sample::Direction;
use parking_lot::Mutex;
use smallvec::SmallVec;

use super::body::Body;
use super::{Cx, Facts, Failed, Filter, Step, Window, load};
use crate::http_rules::Target;
use crate::runtime::Shared;
use crate::runtime::counters::FreqCounter;

/// The bytes a second which compression has taken and given.
#[derive(Debug, Default)]
pub(crate) struct Rates {
    pub input: Mutex<FreqCounter>,
    pub output: Mutex<FreqCounter>,
}

/// The compressor of one message.
struct Encoder {
    /// `None` for `identity`, which copies.
    stream: Option<Stream>,
    level: u8,
}

struct CompressionFilter {
    shared: Arc<Shared>,
    frontend: usize,
    backend: usize,
    /// The direction it compresses.
    direction: Direction,
    algorithm: Option<Algorithm>,
    encoder: Option<Encoder>,
    /// The body has not ended.
    processing: bool,
    /// The response was chosen to be compressed (`HTTP_MSGF_COMPRESSING`).
    compressing: bool,
    /// The head has been rewritten: the body passes through here.
    sees_body: bool,
    /// The head said that no body follows.
    bodyless: bool,
    /// What the call under way has taken and given.
    taken: u64,
    given: u64,
}

impl CompressionFilter {
    fn boxed(
        shared: &Arc<Shared>,
        frontend: usize,
        backend: usize,
        direction: Direction,
    ) -> Box<dyn Filter> {
        Box::new(CompressionFilter {
            shared: shared.clone(),
            frontend,
            backend,
            direction,
            algorithm: None,
            encoder: None,
            processing: false,
            compressing: false,
            sees_body: false,
            bodyless: false,
            taken: 0,
            given: 0,
        })
    }
}

/// The request filter of the proxy at `owner`, if it has something to do.
pub(super) fn request(
    shared: &Arc<Shared>,
    owner: usize,
    frontend: usize,
    backend: usize,
) -> Option<Box<dyn Filter>> {
    let comp = shared.proxies[owner].compression.as_ref()?;
    (comp.requests && comp.request_algorithm.is_some())
        .then(|| CompressionFilter::boxed(shared, frontend, backend, Direction::Request))
}

/// The response filter.
pub(super) fn response(
    shared: &Arc<Shared>,
    owner: usize,
    frontend: usize,
    backend: usize,
) -> Option<Box<dyn Filter>> {
    let comp = shared.proxies[owner].compression.as_ref()?;
    (comp.responses && !comp.algorithms.is_empty())
        .then(|| CompressionFilter::boxed(shared, frontend, backend, Direction::Response))
}

/// The settings of the backend, then those of the frontend.
fn both(shared: &Shared, backend: usize, frontend: usize) -> [Option<&Compression>; 2] {
    [backend, frontend].map(|at| shared.proxies[at].compression.as_ref())
}

/// What the backend says of a setting, or else the frontend.
fn prefer<'a, T: ?Sized>(
    proxies: [Option<&'a Compression>; 2],
    get: impl Fn(&'a Compression) -> Option<&'a T>,
) -> Option<&'a T> {
    proxies.into_iter().flatten().find_map(get)
}

fn list<T>(values: &[T]) -> Option<&[T]> {
    (!values.is_empty()).then_some(values)
}

/// Whether `value` begins with `prefix`, whatever the case.
fn begins(value: &[u8], prefix: &[u8]) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

/// Whether `value` is `word`, whatever the case, and blanks (`word_match`).
fn word_match(value: &[u8], word: &[u8]) -> bool {
    begins(value, word) && value[word.len()..].iter().all(|&c| c == b' ' || c == b'\t')
}

/// Every value of `name`; with `full` each field is one.
fn values<'a>(
    message: &'a Message,
    name: &'a [u8],
    full: bool,
) -> impl Iterator<Item = HeaderPos> + 'a {
    std::iter::successors(message.find_header(name, None, full), move |at| {
        message.find_header(name, Some(at), full)
    })
}

fn first<'a>(message: &'a Message, name: &[u8]) -> Option<&'a [u8]> {
    let at = message.find_header(name, None, true)?;
    Some(message.header_value(&at))
}

/// Old browsers which say they take compressed responses and cannot.
fn broken_browser(agent: &[u8]) -> bool {
    agent.starts_with(b"Mozilla/4")
        && (agent.len() < 31
            || &agent[25..30] != b"MSIE "
            || agent[30] < b'6'
            || agent[30] == b'6' && agent.get(51..54) != Some(b"SV1"))
}

/// The quality of a value of `Accept-Encoding`, after its token.
fn quality(rest: &[u8]) -> u32 {
    let mut at = 0;
    let lws = |at: &mut usize| {
        while rest.get(*at).is_some_and(|&c| is_lws(c)) {
            *at += 1;
        }
    };
    loop {
        lws(&mut at);
        if rest.get(at) != Some(&b';') {
            return 1000;
        }
        at += 1;
        lws(&mut at);
        if at >= rest.len() {
            return 1000;
        }
        if rest[at..].starts_with(b"q=") {
            return parse_qvalue(&rest[at + 2..]).0;
        }
        while rest.get(at).is_some_and(|&c| c != b';') {
            at += 1;
        }
    }
}

/// The algorithm of `algorithms` which the values of `Accept-Encoding` like
/// best.
fn negotiate<'a>(
    accepted: impl Iterator<Item = &'a [u8]>,
    algorithms: &[Algorithm],
) -> Option<Algorithm> {
    let mut best = (0, None);
    for value in accepted {
        let token = value.iter().take_while(|&&c| is_token(c)).count();
        let q = quality(&value[token..]);
        if q <= best.0 {
            continue;
        }
        let found = algorithms.iter().find(|algorithm| {
            value.first() == Some(&b'*')
                || word_match(&value[..token], algorithm.token().as_bytes())
        });
        if let Some(&algorithm) = found {
            best = (q, Some(algorithm));
        }
    }
    best.1
}

/// Chooses how the response will be compressed from what the request
/// accepts, and hides that from the server under `offload`
/// (`select_compression_request_header`).
fn select_for_request(
    request: &mut Message,
    proxies: [Option<&Compression>; 2],
) -> Option<Algorithm> {
    if first(request, b"user-agent").is_some_and(broken_browser) {
        return None;
    }
    let algorithms = prefer(proxies, |c| list(&c.algorithms))?;
    let accepted = values(request, b"accept-encoding", false).map(|at| request.header_value(&at));
    let chosen = negotiate(accepted, algorithms);
    if chosen.is_some() {
        if proxies.iter().flatten().any(|c| c.offload) {
            let mut after = None;
            while let Some(mut at) = request.find_header(b"accept-encoding", after.as_ref(), true) {
                request.remove_header_value(&mut at);
                after = Some(at);
            }
        }
        return chosen;
    }
    // Nobody has to ask for `identity`.
    algorithms
        .contains(&Algorithm::Identity)
        .then_some(Algorithm::Identity)
}

/// Whether a strong or weak entity tag is well formed (`http_get_etag_type`).
fn etag_is_valid(etag: &[u8]) -> bool {
    etag.len() >= 2
        && etag.ends_with(b"\"")
        && (etag.starts_with(b"\"") || etag.starts_with(b"W/\""))
}

/// Whether `Content-Type` allows compressing under the `type` list, which
/// wants one if there is a list.
fn type_allowed(content_type: Option<&[u8]>, types: Option<&[Vec<u8>]>) -> bool {
    match (content_type, types) {
        (_, None) => true,
        (Some(value), Some(types)) => types.iter().any(|t| begins(value, t)),
        (None, Some(_)) => false,
    }
}

/// What kind of contents the compressor is told to expect.
fn kind(content_type: Option<&[u8]>, direction: Direction) -> ContentType {
    match content_type {
        Some(value) if begins(value, b"text/") => {
            if direction == Direction::Response && begins(&value[5..], b"event-stream") {
                ContentType::Event
            } else {
                ContentType::Text
            }
        }
        _ => ContentType::Generic,
    }
}

impl CompressionFilter {
    /// Whether the rate and CPU limits allow one more message.
    fn within_limits(&self) -> bool {
        let shared = &self.shared;
        let limit = u64::from(
            shared
                .compression_rate_limit
                .load(std::sync::atomic::Ordering::Relaxed),
        );
        let over = limit > 0 && shared.compression.input.lock().read(shared.clock.now()) > limit;
        !over && load::idle_percent() >= shared.global.comp_min_idle
    }

    fn begin(&self, algorithm: Algorithm, content: ContentType) -> Encoder {
        let tune = &self.shared.global.tune;
        let level = tune.comp_max_level;
        let format = match algorithm {
            Algorithm::Identity => None,
            Algorithm::Deflate => Some(Format::Zlib),
            Algorithm::RawDeflate => Some(Format::Deflate),
            Algorithm::Gzip => Some(Format::Gzip),
        };
        let stream = format.map(|format| {
            let mut stream = Stream::new(format, level);
            match content {
                ContentType::Event => {
                    // Without its history the hint would cost more than none.
                    if tune.comp_res_ring && level > 0 {
                        stream.keep_history();
                        stream.set_content_type(ContentType::Event);
                    }
                }
                ContentType::Text => {
                    stream.set_content_type(ContentType::Text);
                }
                ContentType::Generic => {}
            }
            stream
        });
        // `identity` has no level, which the counters go by.
        let level = if stream.is_some() { level } else { 0 };
        Encoder { stream, level }
    }

    /// `comp_prepare_compress_request`
    fn prepare_request(&mut self, request: &Message, facts: Facts) {
        let proxies = both(&self.shared, self.backend, self.frontend);
        // Compressed already, or by the other filter of this kind.
        if first(request, b"content-encoding").is_some() {
            return;
        }
        let Some(line) = request.request_line() else {
            return;
        };
        if !line.flags.has(LineFlags::VER_11) || !facts.request_11 {
            return;
        }
        let announced = line.flags.has(LineFlags::CLEN) || request.eom();
        let minimum = prefer(proxies, |c| {
            (c.request_min_size > 0).then_some(&c.request_min_size)
        });
        if announced && minimum.is_some_and(|&m| facts.body_size < u64::from(m)) {
            return;
        }
        let content_type = first(request, b"content-type");
        let types = prefer(proxies, |c| list(&c.request_types));
        if !type_allowed(content_type, types) || !self.within_limits() {
            return;
        }
        if facts.method == Method::Head {
            return;
        }
        let algorithm = prefer(proxies, |c| c.request_algorithm.as_ref()).copied();
        if let Some(algorithm) = algorithm {
            let content = kind(content_type, Direction::Request);
            self.encoder = Some(self.begin(algorithm, content));
            self.algorithm = Some(algorithm);
        }
    }

    /// `select_compression_response_header`; false if the response is left
    /// alone.
    fn prepare_response(&mut self, response: &Message, facts: Facts) -> bool {
        let Some(algorithm) = self.algorithm else {
            return false;
        };
        let proxies = both(&self.shared, self.backend, self.frontend);
        let Some(line) = response.status_line() else {
            return false;
        };
        let flags = line.flags;
        if !flags.has(LineFlags::VER_11)
            || !facts.request_11
            || facts.method == Method::Head
            || !(200..=203).contains(&facts.status)
            || !flags.has(LineFlags::XFER_LEN)
            || flags.has(LineFlags::BODYLESS)
        {
            return false;
        }
        let announced = flags.has(LineFlags::CLEN) || response.eom();
        let minimum = prefer(proxies, |c| (c.min_size > 0).then_some(&c.min_size));
        if announced && minimum.is_some_and(|&m| facts.body_size < u64::from(m)) {
            return false;
        }
        let no_transform = values(response, b"cache-control", false)
            .any(|at| word_match(response.header_value(&at), b"no-transform"));
        if first(response, b"content-encoding").is_some() || no_transform {
            return false;
        }
        let mut etags = values(response, b"etag", true);
        if let Some(etag) = etags.next()
            && (!etag_is_valid(response.header_value(&etag)) || etags.next().is_some())
        {
            return false;
        }
        drop(etags);
        let content_type = first(response, b"content-type");
        if content_type.is_some_and(|v| begins(v, b"multipart")) {
            return false;
        }
        let types = prefer(proxies, |c| list(&c.types));
        if !type_allowed(content_type, types) || !self.within_limits() {
            return false;
        }
        let content = kind(content_type, Direction::Response);
        self.encoder = Some(self.begin(algorithm, content));
        true
    }

    /// Feeds the rates and the counters with what one call did.
    fn count(&mut self) {
        let (taken, given) = (
            std::mem::take(&mut self.taken),
            std::mem::take(&mut self.given),
        );
        let compressed = self.encoder.as_ref().is_some_and(|e| e.level > 0);
        if compressed {
            let now = self.shared.clock.now();
            self.shared.compression.input.lock().add(now, taken);
            self.shared.compression.output.lock().add(now, given);
        }
        // Only those of responses are shown.
        if self.direction != Direction::Response {
            return;
        }
        let states = &self.shared.states;
        let mut front = states[self.frontend].front.lock();
        let mut back = states[self.backend].back.lock();
        if compressed {
            front.compressed_in += taken;
            front.compressed_out += given;
            back.compressed_in += taken;
            back.compressed_out += given;
        } else {
            front.bypassed += taken;
            back.bypassed += taken;
        }
    }

    /// Lowers the level under load and raises it again after each flush
    /// (`comp_rfc195x_flush_or_finish`).
    fn adapt(&mut self) {
        let shared = &self.shared;
        let limit = u64::from(
            shared
                .compression_rate_limit
                .load(std::sync::atomic::Ordering::Relaxed),
        );
        let over = limit > 0 && shared.compression.output.lock().read(shared.clock.now()) > limit;
        let busy = over || load::idle_percent() < shared.global.comp_min_idle;
        let most = shared.global.tune.comp_max_level;
        if let Some(Encoder {
            stream: Some(stream),
            level,
        }) = &mut self.encoder
        {
            let next = if busy {
                level.saturating_sub(1)
            } else {
                most.min(*level + 1)
            };
            if next != *level {
                *level = next;
                stream.set_level(next);
            }
        }
    }

    /// `set_compression_header`; false if the message has no room.
    fn rewrite_head(&self, message: &mut Message, algorithm: Algorithm) -> bool {
        let flags = message
            .request_line()
            .map(|l| l.flags)
            .or_else(|| message.status_line().map(|l| l.flags))
            .unwrap_or_default();
        if !flags.has(LineFlags::CHNK) {
            if message
                .add_header(b"transfer-encoding", b"chunked", false)
                .is_err()
            {
                return false;
            }
            message.change_line_flags(LineFlags::XFER_ENC | LineFlags::CHNK, 0);
        }
        if flags.has(LineFlags::CLEN) {
            let mut after = None;
            while let Some(mut at) = message.find_header(b"content-length", after.as_ref(), true) {
                message.remove_header_value(&mut at);
                after = Some(at);
            }
            message.change_line_flags(0, LineFlags::CLEN);
        }
        if let Some(mut at) = message.find_header(b"etag", None, true) {
            let etag = message.header_value(&at);
            if etag.starts_with(b"\"") {
                let weak = [b"W/", etag].concat();
                if message.replace_header_value(&mut at, &weak, false).is_err() {
                    return false;
                }
            }
        }
        let mut last = None;
        let mut listed = false;
        for at in values(message, b"vary", false) {
            listed = message
                .header_value(&at)
                .eq_ignore_ascii_case(b"accept-encoding");
            last = Some(at);
            if listed {
                break;
            }
        }
        if !listed {
            let added = match last {
                None => message.add_header(b"vary", b"Accept-Encoding", false),
                Some(mut at) => message.append_header_value(&mut at, b"Accept-Encoding"),
            };
            if added.is_err() {
                return false;
            }
        }
        algorithm == Algorithm::Identity
            || message
                .add_header(b"content-encoding", algorithm.token().as_bytes(), false)
                .is_ok()
    }

    /// Rewrites the head if the body is to be compressed.
    fn prepare(&mut self, direction: Direction, message: &mut Message, facts: Facts) -> bool {
        if direction != self.direction {
            return false;
        }
        let proxies = both(&self.shared, self.backend, self.frontend);
        let enabled = proxies.into_iter().flatten().any(|c| match direction {
            Direction::Request => c.requests,
            Direction::Response => c.responses,
        });
        if !enabled {
            return false;
        }
        if direction == Direction::Request {
            self.prepare_request(message, facts);
        }
        let Some(algorithm) = self.algorithm else {
            return false;
        };
        self.bodyless = message
            .request_line()
            .map(|l| l.flags)
            .or_else(|| message.status_line().map(|l| l.flags))
            .is_some_and(|flags| flags.has(LineFlags::BODYLESS));
        if !self.rewrite_head(message, algorithm) {
            (self.algorithm, self.encoder) = (None, None);
            return false;
        }
        self.processing = true;
        true
    }

    fn end_stream(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(stream) = self.encoder.as_mut().and_then(|e| e.stream.as_mut()) {
            stream.finish(&mut out);
        }
        self.adapt();
        out
    }
}

impl Filter for CompressionFilter {
    fn id(&self) -> Vec<u8> {
        match self.direction {
            Direction::Request => b"comp-req filter".to_vec(),
            Direction::Response => b"comp-res filter".to_vec(),
        }
    }

    fn request_selected(&mut self, request: &mut Message) {
        if self.direction == Direction::Response {
            let proxies = both(&self.shared, self.backend, self.frontend);
            self.algorithm = select_for_request(request, proxies);
        }
    }

    fn response_received(&mut self, response: &Message, facts: Facts) {
        if self.direction != Direction::Response {
            return;
        }
        // The first of two response filters takes it.
        if !facts.compressing && self.prepare_response(response, facts) {
            self.compressing = true;
        } else {
            self.algorithm = None;
        }
    }

    fn set_backend(&mut self, backend: usize) {
        self.backend = backend;
    }

    fn headers(
        &mut self,
        direction: Direction,
        facts: Facts,
        target: &mut dyn Target,
    ) -> Result<Step, Failed> {
        self.sees_body = self.prepare(direction, target.message_mut(direction), facts);
        Ok(Step::Done)
    }

    fn wants_body(&self, direction: Direction) -> bool {
        direction == self.direction && self.sees_body
    }

    fn works_per_byte(&self, direction: Direction) -> bool {
        direction == self.direction && self.encoder.as_ref().is_some_and(|e| e.stream.is_some())
    }

    /// An empty piece is neither given to the encoder nor ends it.
    fn idles_on_nothing(&self) -> bool {
        true
    }

    /// Block by block, each of which stays a block: a chunked message shows
    /// them. The encoder is flushed with the last data block of the window,
    /// and a message which ends behind its data gets the end of the stream as
    /// a block of its own.
    // C: comp_http_payload
    fn payload(
        &mut self,
        _direction: Direction,
        body: &mut Body,
        window: Window,
        cx: Cx<'_>,
    ) -> Result<usize, Failed> {
        let data_end = body.data_len();
        let (from, to) = (window.offset.min(data_end), window.end().min(data_end));
        let fields: SmallVec<[u64; 8]> = body
            .trailers(window.offset, window.end())
            .map(|block| (block.size() - BLOCK_OVERHEAD) as u64)
            .collect();
        // The end of the message is marked on the last data block only if no
        // trailer block follows it.
        // Nor if a filter in front has replaced all there was of a buffer which
        // had no head (see [`Body::emptied`]), nor if the end comes by itself,
        // unless the head has said it: C's mark has a block of its own then,
        // where it ends the stream.
        let by_itself = body.ended && !self.bodyless && data_end == 0 && fields.is_empty();
        let emptied = body.emptied && cx.headers == 0;
        let ends_with_data =
            body.ended && !emptied && body.trailers(0, usize::MAX).next().is_none();
        let noop = window.end() == body.len()
            && (emptied
                || by_itself
                    && self.processing
                    && self.encoder.as_ref().is_some_and(|e| e.stream.is_some()));
        let lengths: SmallVec<[usize; 4]> = body.blocks(from, to).map(<[u8]>::len).collect();
        let (mut at, mut end) = (from, window.end());
        for (number, &length) in lengths.iter().enumerate() {
            self.taken += length as u64;
            let Some(stream) = self
                .encoder
                .as_mut()
                .and_then(|e| e.stream.as_mut())
                .filter(|_| self.processing)
            else {
                self.given += length as u64;
                at += length;
                continue;
            };
            let last = ends_with_data && at + length == body.data_len();
            let mut out = Vec::new();
            stream.encode(body.data(at, at + length), &mut out, true);
            if last {
                out.extend(self.end_stream());
                self.processing = false;
            } else if number + 1 == lengths.len() {
                stream.flush(&mut out);
                self.adapt();
            }
            self.given += out.len() as u64;
            body.replace(at, at + length, &out);
            at += out.len();
            end = end + out.len() - length;
        }
        // `identity` copies.
        if self.processing && (!fields.is_empty() || noop) {
            let added = self.end_stream();
            self.processing = false;
            let data_end = body.data_len();
            body.splice(data_end, data_end, &added);
            self.given += added.len() as u64;
            end += added.len();
        }
        let size: u64 = fields.iter().sum::<u64>() + u64::from(noop);
        self.taken += size;
        self.given += size;
        self.count();
        Ok(end)
    }

    fn completed(&mut self, direction: Direction, assigned: bool) {
        if direction != Direction::Response
            || direction != self.direction
            || self.algorithm.is_none()
        {
            return;
        }
        self.shared.states[self.frontend]
            .front
            .lock()
            .compressed_responses += 1;
        // A service of the frontend's rules answers: no backend was chosen (`SF_BE_ASSIGNED`).
        if assigned {
            self.shared.states[self.backend]
                .back
                .lock()
                .compressed_responses += 1;
        }
    }

    fn response_compression(&self) -> Option<&'static str> {
        self.compressing
            .then(|| self.algorithm.map(Algorithm::name))
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn choose(accepted: &[&str], algorithms: &[Algorithm]) -> Option<Algorithm> {
        negotiate(accepted.iter().map(|a| a.as_bytes()), algorithms)
    }

    #[test]
    fn quality_picks_the_algorithm() {
        use Algorithm::{Deflate, Gzip, RawDeflate};
        let both = [Deflate, Gzip];
        assert_eq!(choose(&["gzip"], &both), Some(Gzip));
        assert_eq!(choose(&["*"], &both), Some(Deflate));
        assert_eq!(choose(&["gzip;q=0"], &both), None);
        assert_eq!(choose(&["deflate;q=0.5", "gzip;q=0.8"], &both), Some(Gzip));
        assert_eq!(
            choose(&["deflate;q=0.8", "gzip;q=0.8"], &both),
            Some(Deflate)
        );
        assert_eq!(
            choose(&["gzip ;  level=1;q=0.2", "deflate;q=0.1"], &both),
            Some(Gzip)
        );
        assert_eq!(choose(&["deflate"], &[RawDeflate, Gzip]), Some(RawDeflate));
        assert_eq!(choose(&["gzipx", "br"], &both), None);
    }

    #[test]
    fn old_browsers_are_left_alone() {
        for broken in [
            &b"Mozilla/4.0"[..],
            b"Mozilla/4.0 (compatible; MSIE 5.5; Windows NT)",
            b"Mozilla/4.0 (compatible; MSIE 6.0; Windows NT)",
        ] {
            assert!(broken_browser(broken));
        }
        for fine in [
            &b"Mozilla/5.0"[..],
            b"Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)",
            b"Mozilla/4.0 (compatible; MSIE 7.0; Windows NT)",
        ] {
            assert!(!broken_browser(fine));
        }
    }

    #[test]
    fn type_lists_want_a_prefix() {
        let types = [b"text/".to_vec()];
        assert!(type_allowed(Some(b"TEXT/html"), Some(&types)));
        assert!(!type_allowed(Some(b"image/png"), Some(&types)));
        assert!(!type_allowed(None, Some(&types)));
        assert!(type_allowed(None, None));
        assert_eq!(
            kind(Some(b"text/event-stream"), Direction::Response),
            ContentType::Event
        );
        assert_eq!(
            kind(Some(b"text/event-stream"), Direction::Request),
            ContentType::Text
        );
        assert!(etag_is_valid(b"W/\"a\""));
        assert!(!etag_is_valid(b"w/\"a\""));
    }
}
