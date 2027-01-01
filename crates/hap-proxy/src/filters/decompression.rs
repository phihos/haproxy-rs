//! The filters `decomp-req` and `decomp-res`.
//! C: flt_decomp.c, compression.c: decomp_uslz_*
//!
//! What a filter decodes goes into the room the stream's buffer has, so that
//! what one call produces is bounded whatever the ratio of the data. The rest
//! waits in the decoder's window, and the input behind it where it is.

use std::ops::Range;
use std::sync::Arc;

use hap_config::filters::decompression::{Algorithm, DecompressionMode, Direction as Settings};
use hap_core::inflate::{Format, Inflater, Status};
use hap_http::message::{BLOCK_OVERHEAD, LineFlags, Message};
use hap_http::method::Method;
use hap_sample::Direction;

use super::body::Body;
use super::{Cx, Facts, Failed, Filter, Step, Window};
use crate::http_rules::Target;
use crate::runtime::Shared;

/// The data of one message being decompressed.
struct Decoder {
    stream: Inflater,
    /// What is decoded and not yet in the stream (`drain`).
    pending: Range<usize>,
    /// The end of the compressed stream has been decoded.
    done: bool,
}

impl Decoder {
    fn new(algorithm: Algorithm) -> Decoder {
        let format = match algorithm {
            Algorithm::Auto => Format::Auto,
            Algorithm::Deflate => Format::Zlib,
            Algorithm::RawDeflate => Format::Raw,
            Algorithm::Gzip => Format::Gzip,
        };
        Decoder {
            stream: Inflater::new(format),
            pending: 0..0,
            done: false,
        }
    }

    /// `decomp_uslz_add_data`: how much of `data` is done with.
    fn add(&mut self, data: &[u8]) -> Result<usize, Failed> {
        let decoded = self.stream.decode(data).map_err(|_| Failed::Error)?;
        self.pending = decoded.output;
        self.done |= decoded.status == Status::Done;
        Ok(decoded.consumed)
    }

    /// The first `count` pending bytes, which are pending no more.
    fn take(&mut self, count: usize) -> &[u8] {
        let from = self.pending.start;
        self.pending.start += count;
        self.stream.output(from..self.pending.start)
    }

    /// All is decoded and handed on.
    fn finished(&self) -> bool {
        self.done && self.pending.is_empty()
    }
}

struct DecompressionFilter {
    shared: Arc<Shared>,
    /// The direction it decompresses.
    direction: Direction,
    /// The one written last first.
    algorithms: Vec<Algorithm>,
    mode: DecompressionMode,
    /// Present once it sees the body.
    decoder: Option<Decoder>,
    /// Some payload has been seen.
    data_seen: bool,
    /// The last call did something.
    again: bool,
    /// The last call on a `mode tcp` stream left something to be done once
    /// what it gave has gone.
    holds: bool,
    /// The stream is a `mode tcp` one.
    tcp: bool,
}

/// The filter of `direction` as `settings` say, if it has something to do
/// (`decomp_strm_init`).
pub(super) fn attach(
    shared: &Arc<Shared>,
    direction: Direction,
    settings: &Settings,
) -> Option<Box<dyn Filter>> {
    if settings.mode == DecompressionMode::None || settings.algorithms.is_empty() {
        return None;
    }
    Some(Box::new(DecompressionFilter {
        shared: shared.clone(),
        direction,
        algorithms: settings.algorithms.clone(),
        mode: settings.mode,
        decoder: None,
        data_seen: false,
        again: false,
        holds: false,
        tcp: false,
    }))
}

impl DecompressionFilter {
    /// The algorithm a `Content-Encoding` of `message` names, if the body is to
    /// be decompressed. `Err` if it is encoded otherwise and must not be.
    fn chosen(&self, message: &Message) -> Result<Option<Algorithm>, Failed> {
        let mut after = None;
        let mut encoded = false;
        while let Some(at) = message.find_header(b"content-encoding", after.as_ref(), false) {
            encoded = true;
            let value = message.header_value(&at);
            let named = |a: &&Algorithm| a.token().as_bytes().eq_ignore_ascii_case(value);
            if let Some(&algorithm) = self.algorithms.iter().find(named) {
                return Ok(Some(algorithm));
            }
            after = Some(at);
        }
        if encoded && self.mode == DecompressionMode::Always {
            return Err(Failed::Error);
        }
        Ok(None)
    }

    /// `decomp_strm_http_headers`: rewrites the head of a message whose body is
    /// to be decompressed.
    fn prepare(&mut self, message: &mut Message, response: Option<Facts>) -> Result<(), Failed> {
        let flags = (message.request_line().map(|l| l.flags))
            .or_else(|| message.status_line().map(|l| l.flags))
            .unwrap_or_default();
        if flags.has(LineFlags::BODYLESS) || !flags.has(LineFlags::XFER_LEN) {
            return Ok(());
        }
        let bodyless = |facts: Facts| {
            facts.status < 200
                || matches!(facts.status, 204 | 304)
                || matches!(facts.method, Method::Head | Method::Connect)
        };
        if response.is_some_and(bodyless) {
            return Ok(());
        }
        let Some(algorithm) = self.chosen(message)? else {
            return Ok(());
        };
        rewrite(message, flags, response.is_some()).ok_or(Failed::Error)?;
        self.decoder = Some(Decoder::new(algorithm));
        Ok(())
    }

    /// Puts as much of what is pending in place of the `consumed` bytes at `at`
    /// as the buffer has room for (`decomp_stream_blk_drain`), and returns how
    /// much that is.
    fn drain(&mut self, body: &mut Body, at: usize, consumed: usize, head: usize) -> usize {
        let used = head + body.len() + 2 * BLOCK_OVERHEAD;
        let reserve = self.shared.global.tune.max_rewrite.max(0) as usize / 3;
        let room = (self.shared.message_capacity() + consumed).saturating_sub(used + reserve);
        let Some(decoder) = &mut self.decoder else {
            return 0;
        };
        let count = room.min(decoder.pending.len());
        body.splice(at, at + consumed, decoder.take(count));
        count
    }

    fn pending(&self) -> bool {
        self.decoder.as_ref().is_some_and(|d| !d.pending.is_empty())
    }

    fn done(&self) -> bool {
        self.decoder.as_ref().is_some_and(|d| d.done)
    }

    /// `decomp_stream_blk`: decompresses the data of the window in place, as far
    /// as there is room, and returns where it ends.
    fn blocks(&mut self, body: &mut Body, window: Window, head: usize) -> Result<usize, Failed> {
        let data_end = body.data_len();
        let mut at = window.offset.min(data_end);
        let mut left = window.end().min(data_end) - at;
        // How much of the trailers the window holds.
        let behind = window.end().saturating_sub(data_end);
        let mut used = false;
        while left > 0 {
            self.data_seen = true;
            let block = body.blocks(at, at + left).next().map_or(left, <[u8]>::len);
            if self.pending() {
                let drained = self.drain(body, at, 0, head);
                at += drained;
                used |= drained > 0;
                if self.pending() {
                    return Ok(self.stopped(used, at));
                }
            }
            if self.done() {
                // Whatever follows the compressed stream is dropped.
                body.splice(at, at + block, &[]);
                left -= block;
                used = true;
                continue;
            }
            let Some(decoder) = &mut self.decoder else {
                break;
            };
            let consumed = decoder.add(body.data(at, at + block))?;
            left -= consumed;
            used |= consumed > 0;
            if self.pending() {
                let drained = self.drain(body, at, consumed, head);
                at += drained;
                used |= drained > 0;
                if self.pending() {
                    return Ok(self.stopped(used, at));
                }
            } else {
                body.splice(at, at + consumed, &[]);
            }
            if consumed < block {
                return Ok(self.stopped(used, at));
            }
        }
        let mut end = at;
        if (behind > 0 || body.ended && !self.data_seen)
            && !self.pending()
            && let Some(decoder) = &mut self.decoder
        {
            // Nothing to decompress is not a stream cut short.
            decoder.done |= !self.data_seen;
            if !decoder.done {
                decoder.add(&[])?;
            }
            if decoder.finished() {
                end = body.data_len() + behind;
            }
        }
        if end == window.offset {
            // Nothing is passed on: what is pending goes behind the data, and
            // the decoder is asked for what it still holds.
            end += self.drain(body, end, 0, head);
            if !self.pending() && !self.done() {
                if let Some(decoder) = &mut self.decoder {
                    decoder.add(&[])?;
                }
                // Truncated, which is only said once nothing is left to send.
                if body.ended && !self.pending() && !self.done() && end == window.offset {
                    return Err(Failed::Error);
                }
                end += self.drain(body, end, 0, head);
            }
        }
        used |= end > window.offset;
        Ok(self.stopped(used, end))
    }

    /// Notes whether to call again, which a call that did something asks for.
    fn stopped(&mut self, used: bool, end: usize) -> usize {
        self.again = used;
        end
    }
}

/// The head of a message whose body will be decompressed; `None` if it has no
/// room.
fn rewrite(message: &mut Message, flags: LineFlags, response: bool) -> Option<()> {
    if !flags.has(LineFlags::CHNK) {
        message
            .add_header(b"transfer-encoding", b"chunked", false)
            .ok()?;
        message.change_line_flags(LineFlags::XFER_ENC | LineFlags::CHNK, 0);
    }
    if flags.has(LineFlags::CLEN) {
        remove_all(message, b"content-length");
        message.change_line_flags(0, LineFlags::CLEN);
    }
    remove_all(message, b"content-encoding");
    if response {
        let mut after = None;
        while let Some(mut at) = message.find_header(b"vary", after.as_ref(), false) {
            if message
                .header_value(&at)
                .eq_ignore_ascii_case(b"accept-encoding")
            {
                message.remove_header_value(&mut at);
            }
            after = Some(at);
        }
    }
    if let Some(mut at) = message.find_header(b"etag", None, true) {
        let etag = message.header_value(&at);
        if etag.starts_with(b"\"") {
            let weak = [b"W/", etag].concat();
            message.replace_header_value(&mut at, &weak, false).ok()?;
        }
    }
    Some(())
}

fn remove_all(message: &mut Message, name: &[u8]) {
    let mut after = None;
    while let Some(mut at) = message.find_header(name, after.as_ref(), true) {
        message.remove_header_value(&mut at);
        after = Some(at);
    }
}

impl Filter for DecompressionFilter {
    fn id(&self) -> Vec<u8> {
        match self.direction {
            Direction::Request => b"decomp-req filter".to_vec(),
            Direction::Response => b"decomp-res filter".to_vec(),
        }
    }

    /// A `mode tcp` stream does not say how it is compressed: the algorithm
    /// written last is taken.
    fn start(&mut self, direction: Direction, target: &mut dyn Target) -> Result<Step, Failed> {
        if direction == self.direction && !target.is_http() && self.decoder.is_none() {
            self.decoder = self.algorithms.first().map(|&a| Decoder::new(a));
            self.tcp = true;
            if let Some(pipe) = target.tcp_pipe() {
                pipe.reserve_room(crate::lua::pipe_side(direction));
            }
        }
        Ok(Step::Done)
    }

    fn headers(
        &mut self,
        direction: Direction,
        _: Facts,
        target: &mut dyn Target,
    ) -> Result<Step, Failed> {
        if direction != Direction::Request {
            return Ok(Step::Done);
        }
        let request = target.message_mut(Direction::Request);
        if self.direction == Direction::Request {
            self.prepare(request, None)?;
        } else {
            // The server is told what can be decompressed.
            if self.mode == DecompressionMode::Always {
                remove_all(request, b"accept-encoding");
            }
            for algorithm in &self.algorithms {
                request
                    .add_header(b"accept-encoding", algorithm.token().as_bytes(), false)
                    .map_err(|_| Failed::Error)?;
            }
        }
        Ok(Step::Done)
    }

    fn analyze_response(&mut self, response: &mut Message, facts: Facts) -> Result<(), Failed> {
        if self.direction == Direction::Response {
            self.prepare(response, Some(facts))?;
        }
        Ok(())
    }

    fn wants_body(&self, direction: Direction) -> bool {
        direction == self.direction && self.decoder.is_some()
    }

    fn works_per_byte(&self, direction: Direction) -> bool {
        self.wants_body(direction)
    }

    fn payload(
        &mut self,
        _: Direction,
        body: &mut Body,
        window: Window,
        cx: Cx<'_>,
    ) -> Result<usize, Failed> {
        self.blocks(body, window, cx.headers)
    }

    fn holds_end(&self, direction: Direction) -> bool {
        // A `mode tcp` stream ends once all which was given has gone and
        // nothing more was to be had, whether or not the data was complete.
        direction == self.direction
            && self.decoder.as_ref().is_some_and(
                |d| {
                    if self.tcp { self.holds } else { !d.finished() }
                },
            )
    }

    fn again(&self, direction: Direction) -> bool {
        self.holds_end(direction) && self.again
    }

    fn expands(&self, direction: Direction) -> bool {
        self.wants_body(direction)
    }

    /// `decomp_strm_tcp_payload`, `decomp_add_data`
    fn tcp_payload(
        &mut self,
        direction: Direction,
        window: Window,
        target: &mut dyn Target,
        _ended: bool,
    ) -> Result<(usize, isize), Failed> {
        if target.is_http() {
            return Ok((window.end(), 0));
        }
        let reserve = self.shared.global.tune.max_rewrite.max(0) as usize / 3;
        let side = crate::lua::pipe_side(direction);
        let (Some(pipe), Some(decoder)) = (target.tcp_pipe(), &mut self.decoder) else {
            return Ok((window.end(), 0));
        };
        let (mut left, mut total, mut taken) = (window.len, 0, 0);
        loop {
            let at = window.offset + total;
            let mut consumed = 0;
            if decoder.pending.is_empty() && !decoder.done {
                let data = pipe.received(side).get(at..at + left).unwrap_or_default();
                consumed = decoder.add(data)?;
            }
            let room = (pipe.room(side) + consumed).saturating_sub(reserve);
            let count = room.min(decoder.pending.len());
            if count == 0 && consumed == 0 {
                break;
            }
            pipe.rewrite(side, at, consumed, decoder.take(count));
            total += count;
            taken += consumed;
            left -= consumed;
        }
        // Whatever follows the compressed stream is dropped.
        if left > 0 && decoder.finished() {
            pipe.rewrite(side, window.offset + total, left, &[]);
            taken += left;
        }
        // Once what went out is gone the decoder is asked again, also for what
        // it has not handed out.
        self.holds = !decoder.pending.is_empty() || total > 0;
        let delta = total as isize - taken as isize;
        Ok((window.offset + total, delta))
    }
}

#[cfg(test)]
mod tests {
    use hap_http::message::{Block, StatusLine};

    use super::*;

    #[test]
    fn a_decompressed_response_says_nothing_of_how_it_was_encoded() {
        let mut flags = LineFlags::default();
        flags.set(LineFlags::CLEN | LineFlags::XFER_LEN);
        let mut message = Message::new(1000);
        let line = StatusLine {
            flags,
            status: 200,
            code: b"200".into(),
            version: b"HTTP/1.1".into(),
            reason: b"OK".into(),
        };
        message.push(Block::Response(line)).expect("fits");
        for (name, value) in [
            ("content-length", "7"),
            ("content-encoding", "gzip"),
            ("vary", "Accept-Encoding"),
            ("vary", "accept"),
            ("etag", "\"a\""),
        ] {
            message
                .add_header(name.as_bytes(), value.as_bytes(), false)
                .expect("fits");
        }
        message.push(Block::EndOfHeaders).expect("fits");
        rewrite(&mut message, flags, true).expect("fits");
        let fields: Vec<_> = message
            .blocks()
            .filter_map(|block| match block {
                Block::Header(field) => Some((&field.name[..], &field.value[..])),
                _ => None,
            })
            .collect();
        let expected: [(&[u8], &[u8]); 3] = [
            (b"vary", b"accept"),
            (b"etag", b"W/\"a\""),
            (b"transfer-encoding", b"chunked"),
        ];
        assert_eq!(fields, expected);
        let flags = message.status_line().expect("a response").flags;
        assert!(flags.has(LineFlags::CHNK) && !flags.has(LineFlags::CLEN));
    }
}
