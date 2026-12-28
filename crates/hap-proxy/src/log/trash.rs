//! What the converters of a `log-hash` do to a message of a `log-forward`
//! section. C reads such a message into one of its two trash chunks, which
//! the converters and casts take in turn for their output: the message, and
//! the header fields which point into it, are then what was written there.
//! C: chunk.c: get_trash_chunk(), and the converters' use of it

use std::ops::Range;

use hap_sample::args::Args;
use hap_sample::expr::{Converter, Expr};
use hap_sample::{Context, Data, Sample, SmpType, flag};

use super::Metadata;

/// A received message in the buffer it was read into.
pub(super) struct Received<'a> {
    bytes: &'a mut [u8],
    /// Whether the chunk taken next is the one which holds `bytes`. It
    /// lasts from one message of a read to the next, as the buffer does.
    taken_next: &'a mut bool,
    message: Range<usize>,
    /// Where time, host, tag, pid, msgid and structured data lie, those of
    /// them which were read from the buffer.
    fields: Fields,
}

pub(super) type Fields = [Option<Range<usize>>; 6];

/// Where `part` lies in `whole`, `None` if it is no part of it.
fn range_in(whole: &[u8], part: &[u8]) -> Option<Range<usize>> {
    let start = (part.as_ptr() as usize).checked_sub(whole.as_ptr() as usize)?;
    let end = start + part.len();
    (!part.is_empty() && end <= whole.len()).then_some(start..end)
}

/// Where the message and the fields of `meta` lie in `buffer`.
pub(super) fn places(buffer: &[u8], message: &[u8], meta: &Metadata<'_>) -> (Range<usize>, Fields) {
    let fields = [
        meta.time,
        meta.host,
        meta.tag,
        meta.pid,
        meta.msgid,
        meta.structured,
    ];
    let message = range_in(buffer, message).unwrap_or(0..0);
    (message, fields.map(|field| range_in(buffer, field)))
}

impl<'a> Received<'a> {
    pub fn new(
        bytes: &'a mut [u8],
        taken_next: &'a mut bool,
        (message, fields): (Range<usize>, Fields),
    ) -> Received<'a> {
        Received {
            bytes,
            taken_next,
            message,
            fields,
        }
    }

    /// The message as the buffer has it now.
    pub fn message(&self) -> &[u8] {
        &self.bytes[self.message.clone()]
    }

    /// `meta` with the fields as the buffer has them now.
    pub fn meta<'b>(&'b self, meta: &Metadata<'b>) -> Metadata<'b> {
        let mut meta = *meta;
        let fields = [
            &mut meta.time,
            &mut meta.host,
            &mut meta.tag,
            &mut meta.pid,
            &mut meta.msgid,
            &mut meta.structured,
        ];
        for (field, place) in fields.into_iter().zip(&self.fields) {
            if let Some(place) = place {
                *field = &self.bytes[place.clone()];
            }
        }
        meta
    }

    /// What the converters of `expr` make of the message as binary, `None` if
    /// they give nothing. What they write into the buffer stays there.
    pub fn convert(&mut self, expr: &Expr, ctx: &mut dyn Context) -> Option<Vec<u8>> {
        let mut run = Run {
            size: ctx.bufsize(),
            held: self.bytes.to_vec(),
            other: Vec::new(),
            taken_next: *self.taken_next,
            at: Some(Place {
                held: true,
                from: self.message.start,
            }),
            constant: true,
            sample: Sample::new(0),
        };
        run.sample.data = Data::Str(self.message().to_vec());
        let done = expr
            .convs
            .iter()
            .all(|c| run.cast(c.conv.input) && run.converter(c, ctx))
            && run.cast(SmpType::Bin);
        *self.taken_next = run.taken_next;
        let len = self.bytes.len();
        self.bytes.copy_from_slice(&run.held[..len]);
        done.then(|| run.sample.data.take_bytes())
    }
}

/// A place in a chunk: in the one which holds the message, or in the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    held: bool,
    from: usize,
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

/// How a converter goes through a value which its output lands on.
struct Stream<'a> {
    group: usize,
    every: usize,
    separator: &'a [u8],
    nul: bool,
}

/// One run of the converters.
struct Run {
    /// `tune.bufsize`
    size: usize,
    held: Vec<u8>,
    other: Vec<u8>,
    taken_next: bool,
    /// Where the value lies, if it is in a chunk.
    at: Option<Place>,
    /// `SMP_F_CONST`: what changes the value in place has to copy it first.
    constant: bool,
    sample: Sample,
}

impl Run {
    /// `get_trash_chunk()`: the chunks in turn, emptied by a zero at their
    /// start.
    fn take(&mut self) -> Place {
        let place = Place {
            held: self.taken_next,
            from: 0,
        };
        self.taken_next = !self.taken_next;
        self.write(place, 0, &[0]);
        place
    }

    fn chunk(&mut self, place: Place) -> &mut Vec<u8> {
        if place.held {
            &mut self.held
        } else {
            &mut self.other
        }
    }

    fn write(&mut self, place: Place, offset: usize, bytes: &[u8]) {
        let from = place.from + offset;
        let chunk = self.chunk(place);
        if chunk.len() < from + bytes.len() {
            chunk.resize(from + bytes.len(), 0);
        }
        chunk[from..from + bytes.len()].copy_from_slice(bytes);
    }

    /// The bytes of the value, read again from where they lie.
    fn refresh(&mut self) {
        let (Some(place), len) = (self.at, self.sample.data.bytes().len()) else {
            return;
        };
        let chunk = self.chunk(place);
        if let Some(there) = chunk.get(place.from..place.from + len) {
            let there = there.to_vec();
            if let Some(value) = self.sample.data.bytes_mut() {
                *value = there;
            }
        }
    }

    /// Writes the value into a new chunk and moves it there.
    fn store(&mut self, nul: bool) {
        let place = self.take();
        self.fill(place, nul);
    }

    fn fill(&mut self, place: Place, nul: bool) {
        let mut out = self.sample.data.bytes().to_vec();
        let len = out.len();
        if nul {
            out.push(0);
        }
        // What a chunk cannot hold is never written.
        out.truncate(self.size.max(len));
        self.write(place, 0, &out);
        self.at = Some(place);
    }

    /// The cast to the type a converter or the hash wants.
    fn cast(&mut self, to: SmpType) -> bool {
        use SmpType::{Addr, Bin, Ipv4, Ipv6, Str};
        let from = self.sample.data.kind();
        if from == to || !self.sample.data.convert(to) {
            return from == to;
        }
        match (from, self.sample.data.kind()) {
            (SmpType::Sint | SmpType::Bool, Str) => {
                // Written from the end of the chunk.
                let place = self.take();
                let len = self.sample.data.bytes().len();
                let from = self.size.saturating_sub(1 + len);
                self.fill(Place { from, ..place }, true);
                self.constant = false;
            }
            (Ipv4 | Ipv6, Str) if matches!(to, Str) => {
                self.store(true);
                self.constant = false;
            }
            (SmpType::Sint | SmpType::Bool | Ipv4 | Ipv6, Bin) => self.store(false),
            (_, Ipv4 | Ipv6 | Addr | SmpType::Sint | SmpType::Bool) => self.at = None,
            // Between strings, binary and methods nothing is copied.
            _ => {}
        }
        true
    }

    fn converter(&mut self, c: &Converter, ctx: &mut dyn Context) -> bool {
        let name = c.conv.name;
        match name {
            "lower" | "upper" | "tr" | "host_only" => self.in_place(c, ctx),
            // Those which end their output with a zero.
            "base64" | "ub64enc" | "be2dec" | "le2dec" | "url_enc" | "reverse" | "reverse_dom"
            | "ltime" | "utime" | "ms_ltime" | "ms_utime" | "us_ltime" | "us_utime"
            | "http_date" | "x509_v_err_str" | "concat" | "add_item" => self.output(c, ctx, true),
            // `hmac`, `aes_*` and `jwt_decrypt_*` copy binary data with
            // `smp_dup()`.
            "b64dec" | "ub64dec" | "sha1" | "sha2" | "digest" | "htonl" | "ip.fp"
            | "tcp.options_list" | "be_sort" | "be2hex" | "hex" | "base2" | "json" | "hmac"
            | "aes_gcm_enc" | "aes_gcm_dec" | "aes_cbc_enc" | "aes_cbc_dec"
            | "jwt_decrypt_secret" | "jwt_decrypt_cert" | "jwt_decrypt_jwk" | "regsub"
            | "json_query" | "rfc7239_field" | "rfc7239_nn" | "rfc7239_np" => {
                self.output(c, ctx, false)
            }
            "url_dec" => self.url_decode(c, ctx),
            "bytes" | "field" | "word" | "param" | "ltrim" | "rtrim" | "cut_crlf" => {
                self.refresh();
                let start = hap_sample::cut_start(name, &c.args, self.sample.data.bytes());
                let kept = self.apply(c, ctx);
                if let Some(place) = &mut self.at {
                    place.from += start;
                }
                kept
            }
            _ => {
                self.refresh();
                // `debug` casts a copy of a number to text to show it.
                if name == "debug" && self.sample.data.kind() != SmpType::Str {
                    let value = self.sample.data.clone();
                    let (at, constant) = (self.at, self.constant);
                    self.cast(SmpType::Str);
                    self.sample.data = value;
                    (self.at, self.constant) = (at, constant);
                }
                let before = self.sample.data.clone();
                // Some of them clear `SMP_F_CONST`.
                self.sample.flags |= flag::CONST;
                let done = self.apply(c, ctx);
                self.constant &= self.sample.flags & flag::CONST != 0;
                if self.sample.data != before {
                    self.at = None;
                }
                done
            }
        }
    }

    fn apply(&mut self, c: &Converter, ctx: &mut dyn Context) -> bool {
        (c.conv.run)(&c.args, &mut self.sample, ctx)
    }

    /// A converter which writes its output into a chunk.
    fn output(&mut self, c: &Converter, ctx: &mut dyn Context, nul: bool) -> bool {
        let name = c.conv.name;
        // These build their output elsewhere and copy it in the end: the
        // input is read before the chunk is taken.
        let copied = matches!(name, "concat" | "add_item" | "hmac")
            || name.starts_with("aes_")
            || name.starts_with("jwt_");
        if copied {
            self.refresh();
        }
        let place = self.take();
        // Input and output in the same chunk: C reads what it has written
        // for the bytes before.
        // `be2hex` and `*2dec` write a separator between their groups.
        let separator = c.args.str_at(0).unwrap_or_default().to_vec();
        let chunk = c.args.sint_at(1).and_then(|n| usize::try_from(n).ok());
        let whole_groups = c.args.sint_at(2).is_none_or(|truncate| truncate == 0);
        // How many bytes C reads before it writes, and after how many a
        // separator comes.
        let every = chunk.filter(|&n| n != 0).filter(|_| whole_groups);
        let group = match name {
            "hex" | "base2" | "url_enc" | "reverse" => Some((1, usize::MAX)),
            "json" if c.args.sint_at(0) == Some(0) => Some((1, usize::MAX)),
            "base64" | "ub64enc" => Some((3, usize::MAX)),
            "reverse_dom" => Some((0, usize::MAX)),
            "be2hex" if separator.is_empty() && whole_groups => Some((1, usize::MAX)),
            "be2hex" => every.map(|every| (1, every)),
            "be2dec" | "le2dec" => every.map(|every| (every, every)),
            _ => None,
        };
        let overlaps = self.at.is_some_and(|at| at.held == place.held);
        if !copied {
            self.refresh();
        }
        let done = match group {
            Some((group, every)) if overlaps => {
                let how = Stream {
                    group,
                    every,
                    separator: &separator,
                    nul,
                };
                self.stream(c, ctx, place, &how)
            }
            _ => {
                let refused = match name {
                    "b64dec" | "ub64dec" => {
                        decoded_groups(self.sample.data.bytes(), name == "ub64dec")
                    }
                    _ => None,
                };
                let junk = match name {
                    "b64dec" | "ub64dec" => padding(self.sample.data.bytes(), name == "ub64dec"),
                    _ => Vec::new(),
                };
                let done = self.apply(c, ctx);
                if done && matches!(self.sample.data, Data::Str(_) | Data::Bin(_)) {
                    self.fill(place, nul);
                    let len = self.sample.data.bytes().len();
                    self.write(place, len, &junk);
                } else {
                    // A decoder stores the groups before what it refuses.
                    if let Some(stored) = refused {
                        self.write(place, 0, &stored);
                    }
                    self.at = None;
                }
                done
            }
        };
        // Some leave the flag of their input.
        if !matches!(
            name,
            "url_enc" | "regsub" | "htonl" | "http_date" | "x509_v_err_str"
        ) && !name.ends_with("time")
            && !name.starts_with("rfc7239")
        {
            self.constant = false;
        }
        done
    }

    /// `output()` group by group.
    fn stream(
        &mut self,
        c: &Converter,
        ctx: &mut dyn Context,
        to: Place,
        how: &Stream<'_>,
    ) -> bool {
        let &Stream {
            group,
            every,
            separator,
            nul,
        } = how;
        let Some(from) = self.at.map(|at| at.from) else {
            return false;
        };
        let len = self.sample.data.bytes().len();
        // Whether it takes the value at all.
        let mut whole = self.sample.clone();
        if !(c.conv.run)(&c.args, &mut whole, ctx) {
            return false;
        }
        let base64 = matches!(c.conv.name, "base64" | "ub64enc");
        if c.conv.name == "reverse_dom" {
            return self.reverse_domain(to, (from, len));
        }
        // C stops when the chunk is full: `*2dec` by what its numbers have
        // taken of it, the others by what they have read.
        let numbers = matches!(c.conv.name, "be2dec" | "le2dec");
        let most = if numbers {
            self.size.saturating_sub(2 + separator.len())
        } else if matches!(c.conv.name, "hex" | "base2" | "be2hex") {
            whole.data.bytes().len().saturating_sub(1)
        } else {
            usize::MAX
        };
        let mut written = 0;
        let mut read = 0;
        while read < len && written <= most {
            if base64 {
                written += self.base64_group(c, ctx, to, (from + read, len - read), written);
                read += group;
                continue;
            }
            if read > 0 && read.is_multiple_of(every) {
                self.write(to, written, separator);
                written += separator.len();
            }
            let taken = group.min(len - read);
            let start = from
                + if c.conv.name == "reverse" {
                    len - read - taken
                } else {
                    read
                };
            let part = self.chunk(to).get(start..start + taken).map(<[u8]>::to_vec);
            self.sample.set_str(part.unwrap_or_default());
            if !self.apply(c, ctx) {
                return false;
            }
            let out = self.sample.data.take_bytes();
            if numbers && written + out.len() >= self.size {
                written -= if read > 0 { separator.len() } else { 0 };
                break;
            }
            // `encode_chunk()` reads the byte again for each digit.
            if c.conv.name == "url_enc" && out.len() == 3 {
                self.write(to, written, b"%");
                for (digit, shift) in [(1, 4), (2, 0)] {
                    let byte = self.chunk(to).get(start).copied().unwrap_or_default();
                    let hex = HEX[usize::from(byte >> shift & 15)];
                    self.write(to, written + digit, &[hex]);
                }
            } else {
                self.write(to, written, &out);
            }
            written += out.len();
            read += taken;
        }
        if nul {
            self.write(to, written, &[0]);
        }
        self.sample = whole;
        let out = self.chunk(to)[..written].to_vec();
        if let Some(value) = self.sample.data.bytes_mut() {
            *value = out;
        }
        self.at = Some(to);
        true
    }

    /// `reverse_dom` of the `len` bytes at `from`, label by label from the
    /// end, each looked for in the chunk as it then is.
    fn reverse_domain(&mut self, to: Place, (from, mut len): (usize, usize)) -> bool {
        let byte = |run: &mut Run, at: usize| run.chunk(to).get(from + at).copied();
        if len > 0 && byte(self, len - 1) == Some(b'.') {
            len -= 1;
        }
        if len == 0 || byte(self, 0) == Some(b'.') {
            return false;
        }
        let mut written = 0;
        let mut end = len;
        while end > 0 {
            let mut start = end - 1;
            while byte(self, start) != Some(b'.') && start > 0 {
                start -= 1;
            }
            if byte(self, start) == Some(b'.') {
                start += 1;
            }
            if start == end {
                return false;
            }
            let Some(label) = self.chunk(to).get(from + start..from + end) else {
                return false;
            };
            let label = label.to_vec();
            self.write(to, written, &label);
            written += label.len();
            if start == 0 {
                break;
            }
            self.write(to, written, b".");
            written += 1;
            end = start - 1;
        }
        self.write(to, written, &[0]);
        let out = self.chunk(to)[..written].to_vec();
        self.sample.set_str(out);
        self.at = Some(to);
        true
    }

    /// The four characters of up to three bytes, the `left` at `start`: each
    /// is stored before the next is made, from the chunk as it then is.
    fn base64_group(
        &mut self,
        c: &Converter,
        ctx: &mut dyn Context,
        to: Place,
        (start, left): (usize, usize),
        written: usize,
    ) -> usize {
        let taken = left.min(3);
        let mut stored = 0;
        for at in 0..4 {
            let part = self.chunk(to).get(start..start + taken).map(<[u8]>::to_vec);
            self.sample.set_str(part.unwrap_or_default());
            if !self.apply(c, ctx) {
                break;
            }
            if let Some(&byte) = self.sample.data.bytes().get(at) {
                self.write(to, written + at, &[byte]);
                stored += 1;
            }
        }
        stored
    }

    /// `smp_prepare_out()` and a change of the value where it then lies.
    fn in_place(&mut self, c: &Converter, ctx: &mut dyn Context) -> bool {
        let rw = self.at.filter(|_| !self.constant);
        let to = rw.unwrap_or_else(|| self.take());
        self.refresh();
        let last = self.sample.data.bytes().last().copied();
        let len = self.sample.data.bytes().len();
        if !self.apply(c, ctx) {
            return false;
        }
        let mut out = self.sample.data.bytes().to_vec();
        // `tr` which deletes has put the byte there before leaving it.
        if c.conv.name == "tr" && out.len() < len {
            out.extend(last);
        }
        // `smp_is_rw()` ends a string it may write to with a zero.
        if rw.is_some() && self.sample.data.kind() == SmpType::Str {
            self.write(to, out.len(), &[0]);
        }
        self.write(to, 0, &out);
        self.at = Some(to);
        self.constant = false;
        true
    }

    fn url_decode(&mut self, c: &Converter, ctx: &mut dyn Context) -> bool {
        self.refresh();
        let copy = self.constant || self.at.is_none();
        let to = match self.at {
            Some(at) if !copy => at,
            _ => {
                let place = self.take();
                self.refresh();
                self.fill(place, false);
                self.constant = false;
                place
            }
        };
        let len = self.sample.data.bytes().len();
        self.write(to, len, &[0]);
        if !self.apply(c, ctx) {
            return false;
        }
        self.fill(to, true);
        true
    }
}

/// What C's base64 decoders have stored when they meet a character they
/// refuse: the groups of four before it. `None` if they refuse the length, or
/// nothing.
fn decoded_groups(text: &[u8], url: bool) -> Option<Vec<u8>> {
    let whole = if url {
        text.len() % 4 != 1
    } else {
        text.len().is_multiple_of(4)
    };
    let decode = if url {
        hap_core::base64::decode_url
    } else {
        hap_core::base64::decode
    };
    if !whole || decode(text).is_ok() {
        return None;
    }
    let groups = text.chunks_exact(4).map_while(|group| decode(group).ok());
    Some(groups.flatten().collect())
}

/// What C's base64 decoders write after their output: they store whole
/// groups of three, and count the padding off the length afterwards.
fn padding(text: &[u8], url: bool) -> Vec<u8> {
    let six = |at: usize| {
        let c = at.checked_sub(1).and_then(|_| text.get(at - 1));
        u32::from(match c.copied().unwrap_or_default() {
            c @ b'A'..=b'Z' => c - b'A',
            c @ b'a'..=b'z' => c - b'a' + 26,
            c @ b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            _ => 63,
        })
    };
    let len = text.len();
    let (pad, last) = match url {
        true => match len % 4 {
            2 => (2, len),
            3 => (1, len),
            _ => (0, 0),
        },
        false => {
            let pad = text.iter().rev().take_while(|&&c| c == b'=').count();
            (pad, len.saturating_sub(pad))
        }
    };
    // The value of `=` as C counts it.
    const PAD: u32 = 64;
    let bits = six(last);
    match pad {
        1 => vec![((bits << 6) + PAD) as u8],
        2 => vec![((bits << 4) + (PAD >> 2)) as u8, ((PAD << 6) + PAD) as u8],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_of_a_message() {
        let buffer = b"<13>x y".to_vec();
        let meta = Metadata {
            tag: &buffer[4..5],
            host: b"elsewhere",
            ..Metadata::default()
        };
        let (message, fields) = places(&buffer, &buffer[6..], &meta);
        assert_eq!(message, 6..7);
        assert_eq!(fields, [None, None, Some(4..5), None, None, None]);
    }

    #[test]
    fn chunks_in_turn() {
        let mut run = Run {
            size: 100,
            held: b"abcdef".to_vec(),
            other: Vec::new(),
            taken_next: false,
            at: None,
            constant: true,
            sample: Sample::new(0),
        };
        assert!(!run.take().held);
        assert_eq!(run.held, b"abcdef");
        assert!(run.take().held);
        assert_eq!(run.held, b"\0bcdef");
    }
}
