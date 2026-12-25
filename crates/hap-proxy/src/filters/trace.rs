//! The `trace` filter, which prints every call a filter can get. C: flt_trace.c

use std::fmt::Write as _;
use std::io::Write as _;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use hap_config::filters::FilterConfig;
use hap_config::filters::trace::TraceFilter as Config;
use hap_config::proxy::Proxy;
use hap_http::message::{Block, Message};
use hap_sample::Direction;
use tokio::time::Instant;

use super::analysers::{self as ana, StreamInfo};
use super::body::Body;
use super::{Cx, Event, Facts, Failed, Filter, Step, Window};
use crate::http_rules::Target;
use crate::runtime;

/// A line on standard error, in one write as C's `fprintf` to an unbuffered stream is.
fn print(name: &[u8], text: &[u8]) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let mut line = format!("{}.{:06} [", now.as_secs(), now.subsec_micros()).into_bytes();
    line.extend_from_slice(name);
    line.resize(line.len() + 20usize.saturating_sub(name.len()), b' ');
    line.extend_from_slice(b"] ");
    line.extend_from_slice(text);
    line.push(b'\n');
    // Nothing can be done if nobody reads it.
    let _ = std::io::stderr().write_all(&line);
}

/// The configured traces of `proxies` which print, in the order they are configured.
fn configured<'a>(
    proxies: impl IntoIterator<Item = &'a Proxy>,
) -> impl Iterator<Item = (&'a Proxy, &'a Config)> {
    proxies.into_iter().flat_map(|proxy| {
        let filters = proxy.filters.all.iter();
        filters.filter_map(move |filter| match &filter.config {
            FilterConfig::Trace(config) if !config.quiet => Some((proxy, config)),
            _ => None,
        })
    })
}

/// The name once the filter is initialized (`trace_init`).
fn full_name(proxy: &Proxy, config: &Config) -> Vec<u8> {
    let given = config.name.as_deref().unwrap_or(b"TRACE");
    [given, b"/", &proxy.name].concat()
}

/// `filter initialized`, after the configuration is checked (`trace_init`). Disabled proxies have none.
pub(crate) fn initialized<'a>(proxies: impl IntoIterator<Item = &'a Proxy>) {
    for (proxy, config) in configured(proxies).filter(|(p, _)| !p.disabled) {
        let yes = |set: bool| if set { "true" } else { "false" };
        let text = format!(
            "filter initialized [quiet={} - fwd random={} - hexdump={} - max fwd={}]",
            yes(config.quiet),
            yes(config.random_forwarding),
            yes(config.hexdump),
            config.max_forward
        );
        print(&full_name(proxy, config), text.as_bytes());
    }
}

/// Each serving thread begins or ends (`trace_init_per_thread`, `trace_deinit_per_thread`).
pub(crate) fn thread<'a>(proxies: impl IntoIterator<Item = &'a Proxy>, tid: usize, begins: bool) {
    for (proxy, config) in configured(proxies).filter(|(p, _)| !p.disabled) {
        let done = if begins {
            "initialized"
        } else {
            "deinitialized"
        };
        let text = format!("filter {done} for thread tid {tid}");
        print(&full_name(proxy, config), text.as_bytes());
    }
}

/// `filter deinitialized`, as the process ends or the backend is removed (`trace_deinit`).
pub(crate) fn deinitialized<'a>(proxies: impl IntoIterator<Item = &'a Proxy>) {
    for (proxy, config) in configured(proxies) {
        // Only a start has initialized it, and given it its full name.
        print(&full_name(proxy, config), b"filter deinitialized");
    }
}

/// The same after `-c`, which initializes none.
pub(crate) fn checked(proxies: &[Proxy]) {
    for (_, config) in configured(proxies) {
        print(
            config.name.as_deref().unwrap_or(b"(null)"),
            b"filter deinitialized",
        );
    }
}

/// The filter of one stream.
pub(super) struct TraceFilter {
    config: Config,
    name: Vec<u8>,
    info: Rc<StreamInfo>,
    /// Attached for the backend (`FLT_FL_IS_BACKEND_FILTER`).
    backend: bool,
    /// The analysers it still is to be told of, before and after.
    before: u32,
    after: u32,
    /// It passed less than it was offered and is to be asked again.
    again: [bool; 2],
}

fn side(direction: Direction) -> usize {
    match direction {
        Direction::Request => 0,
        Direction::Response => 1,
    }
}

fn label(direction: Direction) -> &'static str {
    match direction {
        Direction::Request => "REQUEST",
        Direction::Response => "RESPONSE",
    }
}

fn analyser_name(bit: u32) -> &'static str {
    match bit {
        ana::REQ_INSPECT_FE => "AN_REQ_INSPECT_FE",
        ana::REQ_WAIT_HTTP => "AN_REQ_WAIT_HTTP",
        ana::REQ_HTTP_BODY => "AN_REQ_HTTP_BODY",
        ana::REQ_HTTP_PROCESS_FE => "AN_REQ_HTTP_PROCESS_FE",
        ana::REQ_SWITCHING_RULES => "AN_REQ_SWITCHING_RULES",
        ana::REQ_INSPECT_BE => "AN_REQ_INSPECT_BE",
        ana::REQ_HTTP_PROCESS_BE => "AN_REQ_HTTP_PROCESS_BE",
        ana::REQ_SRV_RULES => "AN_REQ_SRV_RULES",
        ana::REQ_HTTP_INNER => "AN_REQ_HTTP_INNER",
        ana::REQ_HTTP_TARPIT => "AN_REQ_HTTP_TARPIT",
        ana::REQ_STICKING_RULES => "AN_REQ_STICKING_RULES",
        ana::REQ_PRST_RDP_COOKIE => "AN_REQ_PRST_RDP_COOKIE",
        ana::REQ_HTTP_XFER_BODY => "AN_REQ_HTTP_XFER_BODY",
        ana::RES_INSPECT => "AN_RES_INSPECT",
        ana::RES_WAIT_HTTP => "AN_RES_WAIT_HTTP",
        ana::RES_HTTP_PROCESS => "AN_RES_HTTP_PROCESS_FE/BE",
        ana::RES_STORE_RULES => "AN_RES_STORE_RULES",
        ana::RES_HTTP_XFER_BODY => "AN_RES_HTTP_XFER_BODY",
        _ => "unknown",
    }
}

/// Rows of 16 bytes, the last one padded (`trace_hexdump`).
fn hexdump(data: &[u8], out: &mut Vec<u8>) {
    for (row, bytes) in data.chunks(16).enumerate() {
        let mut line = format!("\t0x{:06x}: ", row * 16);
        for i in 0..16 {
            if i == 8 {
                line.push_str("  ");
            }
            match bytes.get(i) {
                Some(byte) => {
                    let _ = write!(line, "{byte:02x} ");
                }
                None => line.push_str("   "),
            }
        }
        line.push_str("  |");
        out.extend_from_slice(line.as_bytes());
        let printable = |&c: &u8| if (0x20..0x7f).contains(&c) { c } else { b'.' };
        out.extend(bytes.iter().map(printable));
        out.extend_from_slice(b"|\n");
    }
}

impl TraceFilter {
    pub fn new(config: &Config, proxy: &[u8], info: Rc<StreamInfo>, backend: bool) -> TraceFilter {
        let given = config.name.as_deref().unwrap_or(b"TRACE");
        TraceFilter {
            config: config.clone(),
            name: [given, b"/", proxy].concat(),
            info,
            backend,
            before: 0,
            after: 0,
            again: [false; 2],
        }
    }

    /// A line about the stream (`FLT_STRM_TRACE`).
    fn say(&self, text: &[u8]) {
        if self.config.quiet {
            return;
        }
        let analysers = &self.info.analysers;
        let mut line = format!(
            "[strm {:p}({:x}) 0x{:08x} 0x{:08x}] ",
            Rc::as_ptr(&self.info),
            self.info.number,
            analysers.get(0),
            analysers.get(1)
        )
        .into_bytes();
        line.extend_from_slice(text);
        print(&self.name, &line);
    }

    /// `mode=... (...)`
    fn place(&self) -> String {
        let backend = self.info.backend_http.get();
        let mode = if backend.unwrap_or(self.info.frontend_http) {
            "HTTP"
        } else {
            "TCP"
        };
        let position = if backend.is_some() {
            "backend"
        } else {
            "frontend"
        };
        format!("mode={mode:<5} ({position})")
    }

    fn call(&self, what: &str, direction: Direction, rest: &str) {
        let channel = label(direction);
        let line = format!("{what:<25}: channel={channel:<10} - {}{rest}", self.place());
        self.say(line.as_bytes());
    }

    fn kind(&self) -> &'static str {
        if self.backend { "backend" } else { "frontend" }
    }

    /// The head's lines: the start line behind a tab, then every header.
    fn head(&self, direction: Direction, message: &Message) {
        if self.config.quiet {
            return;
        }
        let parts: [&[u8]; 3] = match (message.request_line(), message.status_line()) {
            (Some(line), _) => [&line.name, &line.uri, &line.version],
            (None, Some(line)) => [&line.version, &line.code, &line.reason],
            (None, None) => return,
        };
        let channel = label(direction);
        let mut line = format!(
            "{:<25}: channel={channel:<10} - {}\t",
            "trace_http_headers",
            self.place()
        )
        .into_bytes();
        line.extend(parts.join(&b' '));
        self.say(&line);
        for block in message.blocks() {
            match block {
                Block::Header(field) => {
                    self.say(&[b"\t", &field.name[..], b": ", &field.value].concat());
                }
                Block::EndOfHeaders => break,
                _ => {}
            }
        }
    }

    /// How much of `len` bytes goes on, `data` of which may be cut (`random-forwarding`, `max-fwd`).
    fn pass_on(&self, len: usize, data: Option<usize>) -> usize {
        let mut passed = len;
        if passed > 0 && self.config.random_forwarding {
            let random = runtime::random() as usize % (passed + 1);
            match data {
                // HTTP: never nothing, and nothing but data is cut.
                Some(0) => {}
                Some(data) => {
                    passed = if random == 0 || random >= data {
                        len
                    } else {
                        random
                    }
                }
                None => passed = random,
            }
        }
        let most = self.config.max_forward as usize;
        if most > 0 {
            passed = passed.min(most);
        }
        passed
    }
}

impl Filter for TraceFilter {
    fn id(&self) -> Vec<u8> {
        b"trace filter".to_vec()
    }

    fn event(&mut self, event: Event<'_>) {
        match event {
            Event::Attached => {
                let text = format!("{:<25}: filter-type={}", "trace_attach", self.kind());
                self.say(text.as_bytes());
            }
            Event::Detached => {
                let text = format!("{:<25}: filter-type={}", "trace_detach", self.kind());
                self.say(text.as_bytes());
            }
            Event::StreamStart => {
                self.say(format!("{:<25}", "trace_stream_start").as_bytes());
            }
            Event::StreamStop => {
                self.say(format!("{:<25}", "trace_stream_stop").as_bytes());
            }
            Event::SetBackend(name) => {
                let mut text = format!("{:<25}: backend=", "trace_stream_set_backend").into_bytes();
                text.extend_from_slice(name);
                self.say(&text);
            }
            Event::Reset(direction) => self.call("trace_http_reset", direction, ""),
            Event::Analyze { bit, post } => {
                let left = if post {
                    &mut self.after
                } else {
                    &mut self.before
                };
                if *left & bit == 0 {
                    return;
                }
                *left &= !bit;
                let direction = match ana::side_of(bit) {
                    0 => Direction::Request,
                    _ => Direction::Response,
                };
                let step = if self.info.analysers.has(bit) {
                    "PRE"
                } else {
                    "POST"
                };
                let rest = format!(" - analyzer={} - step={step}", analyser_name(bit));
                self.call("trace_chn_analyze", direction, &rest);
            }
        }
    }

    fn start(&mut self, direction: Direction, _: &mut dyn Target) -> Result<Step, Failed> {
        self.call("trace_chn_start_analyze", direction, "");
        (self.before, self.after) = (u32::MAX, u32::MAX);
        Ok(Step::Done)
    }

    fn headers(
        &mut self,
        direction: Direction,
        _: Facts,
        target: &mut dyn Target,
    ) -> Result<Step, Failed> {
        self.head(direction, target.message_mut(direction));
        Ok(Step::Done)
    }

    fn wants_body(&self, _: Direction) -> bool {
        true
    }

    fn payload(
        &mut self,
        direction: Direction,
        body: &mut Body,
        window: Window,
        cx: Cx<'_>,
    ) -> Result<usize, Failed> {
        // How much data there is from the window on.
        let data = body.data_len().saturating_sub(window.offset);
        let passed = self.pass_on(window.len, Some(data));
        self.again[side(direction)] = passed != window.len;
        let rest = format!(
            " - offset={} - len={} - forward={passed}",
            cx.headers + window.offset,
            window.len
        );
        self.call("trace_http_payload", direction, &rest);
        if self.config.hexdump && !self.config.quiet {
            let mut out = Vec::new();
            for block in body.blocks(window.offset, window.offset + passed) {
                hexdump(block, &mut out);
            }
            let _ = std::io::stderr().write_all(&out);
        }
        Ok(window.offset + passed)
    }

    fn tcp_payload(
        &mut self,
        direction: Direction,
        window: Window,
        target: &mut dyn Target,
        _: bool,
    ) -> Result<(usize, isize), Failed> {
        let passed = self.pass_on(window.len, None);
        self.again[side(direction)] = passed != window.len;
        let rest = format!(
            " - offset={} - len={} - forward={passed}",
            window.offset, window.len
        );
        self.call("trace_tcp_payload", direction, &rest);
        if self.config.hexdump
            && !self.config.quiet
            && let Some(pipe) = target.tcp_pipe()
        {
            let held = pipe.received(crate::lua::pipe_side(direction));
            let from = window.offset.min(held.len());
            let to = (window.offset + passed).clamp(from, held.len());
            let mut out = Vec::new();
            hexdump(&held[from..to], &mut out);
            let _ = std::io::stderr().write_all(&out);
        }
        Ok((window.offset + passed, 0))
    }

    fn http_end(&mut self, direction: Direction, _: &mut dyn Target) -> Result<Step, Failed> {
        self.call("trace_http_end", direction, "");
        Ok(Step::Done)
    }

    fn end_analyze(&mut self, direction: Direction, _: &mut dyn Target) -> Result<Step, Failed> {
        self.call("trace_chn_end_analyze", direction, "");
        Ok(Step::Done)
    }

    fn wake(&self, direction: Direction) -> Option<Instant> {
        self.again[side(direction)].then(Instant::now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dumps_like_c() {
        let mut out = Vec::new();
        hexdump(b"0123456789abcdefgh\r", &mut out);
        let expected = concat!(
            "\t0x000000: 30 31 32 33 34 35 36 37   38 39 61 62 63 64 65 66   |0123456789abcdef|\n",
            "\t0x000010: 67 68 0d                                            |gh.|\n"
        );
        assert_eq!(out, expected.as_bytes());
    }
}
