//! `ring` sections, and the sinks which `log ring@`, `trace ... sink` and the
//! `debug` converter name.
//! C: sink.c: cfg_parse_ring(), cfg_post_parse_ring(), sink_find_early()

use hap_core::msg;
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;

use hap_core::number::atol;
use hap_core::text::invalid_name_char;
use hap_core::units::{TimeError, TimeUnit, parse_size_u64, parse_time};

use crate::diag::{Diagnostics, ErrorCode};
use crate::parse::{Context, Section, Statement};
use crate::proxy::logging::WireFormat;
use crate::proxy::{self, Caps, Mode, Proxy};
use crate::text::os_error;

pub const SECTION: Section = Section {
    name: "ring",
    parse,
    post: Some(close),
};

/// The default size of a ring (`BUFSIZE`).
const BUFFER_SIZE: u64 = 16384;
/// What the header of the storage takes of a ring's size.
const STORAGE: u64 = 192;
/// The smallest area a ring can be made in: the header, the first byte and one
/// more (`ring_make_from_area()`).
pub(crate) const RING_LEAST: i32 = STORAGE as i32 + 2;
/// The largest size C takes (`RING_TAIL_LOCK`).
const LARGEST: u64 = 1 << 63;
/// The largest allocation that can be expected to work.
const ADDRESSABLE: u64 = 1 << 47;
/// The size of the built-in buffers `buf0` and `dpapi`.
const BUILT_IN_SIZE: u64 = 1_048_576;
/// Readers a ring can have, one for each server.
const MAX_READERS: usize = 254;

/// One `ring` section.
#[derive(Debug)]
pub struct Ring {
    pub name: Vec<u8>,
    pub file: Vec<u8>,
    pub line: u32,
    pub description: Vec<u8>,
    /// The bytes of the storage that hold messages.
    pub size: u64,
    /// `format`
    pub format: WireFormat,
    /// Longest message; `u32::MAX` for no limit of its own.
    pub max_len: u32,
    /// `backing-file`
    pub backing_file: Option<Vec<u8>>,
    /// That file, open: the process may be shut into a directory without it
    /// by the time it writes.
    pub backing: Option<Arc<File>>,
    /// The internal proxy which forwards to the servers: its `servers` and the
    /// `timeouts` `connect` and `server`.
    pub proxy: Box<Proxy>,
}

/// The `ring` sections.
#[derive(Debug, Default)]
pub struct Rings {
    /// In order of declaration.
    pub list: Vec<Ring>,
    /// The one being read.
    current: Option<usize>,
}

/// What a name in the list of sinks stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkKind {
    /// `stdout` and `stderr`.
    Descriptor(u8),
    /// `buf0` and `dpapi`.
    Buffer,
    /// A `ring` section, by its position in [`Rings::list`].
    Ring(usize),
    /// Named, and not defined so far.
    Forward,
}

#[derive(Debug, Clone)]
pub struct Sink {
    pub name: Vec<u8>,
    pub description: Vec<u8>,
    pub kind: SinkKind,
}

/// All sinks in the order they were first named (`sink_list`).
#[derive(Debug)]
pub struct Sinks {
    list: Vec<Sink>,
}

impl Default for Sinks {
    fn default() -> Self {
        let built_in = [
            ("stdout", "standard output (fd#1)", SinkKind::Descriptor(1)),
            ("stderr", "standard output (fd#2)", SinkKind::Descriptor(2)),
            ("buf0", "in-memory ring buffer", SinkKind::Buffer),
            ("dpapi", "DPAPI ring buffer", SinkKind::Buffer),
        ];
        let list = built_in.map(|(name, description, kind)| Sink {
            name: name.into(),
            description: description.into(),
            kind,
        });
        Sinks { list: list.into() }
    }
}

impl Sinks {
    pub fn list(&self) -> &[Sink] {
        &self.list
    }

    pub fn position(&self, name: &[u8]) -> Option<usize> {
        self.list.iter().position(|s| s.name == name)
    }

    /// The sink of that name, if it is defined (`sink_find()`).
    pub fn find(&self, name: &[u8]) -> Option<&Sink> {
        let found = self.list.iter().find(|s| s.name == name);
        found.filter(|s| s.kind != SinkKind::Forward)
    }

    /// The position of the sink `name`, which some later line may define.
    /// `from` says who asked first. C: sink_find_early()
    pub fn find_or_declare(&mut self, name: &[u8], from: &[u8], place: (&[u8], u32)) -> usize {
        self.position(name).unwrap_or_else(|| {
            let mut description = [b"parsing [", place.0].concat();
            description.extend(msg!(":{}] : {}", place.1, from));
            self.list.push(Sink {
                name: name.to_vec(),
                description,
                kind: SinkKind::Forward,
            });
            self.list.len() - 1
        })
    }

    fn define(&mut self, name: &[u8], ring: usize) {
        let sink = Sink {
            name: name.to_vec(),
            description: name.to_vec(),
            kind: SinkKind::Ring(ring),
        };
        match self.position(name) {
            Some(at) => self.list[at] = sink,
            None => self.list.push(sink),
        }
    }

    fn describe(&mut self, name: &[u8], description: &[u8]) {
        if let Some(sink) = self.list.iter_mut().find(|s| s.name == name) {
            sink.description = description.to_vec();
        }
    }

    /// Every sink that was named has to exist by now (`sink_postcheck()`).
    /// False ends the start.
    pub(crate) fn check(&self, diag: &mut Diagnostics) -> bool {
        let Some(sink) = self.list.iter().find(|s| s.kind == SinkKind::Forward) else {
            return true;
        };
        let message = [
            &sink.description[..],
            b": sink '",
            &sink.name,
            b"' doesn't exist.",
        ];
        diag.alert(message.concat());
        false
    }
}

/// The number of bytes a varint needs.
fn varint_bytes(value: u64) -> u64 {
    let mut limit = 240;
    let mut bytes = 1;
    while value >= limit && bytes < 10 {
        limit += 1 << (4 + 7 * bytes);
        bytes += 1;
    }
    bytes
}

/// The longest message a ring of `size` bytes takes (`ring_max_payload()`).
/// A ring too small for any wraps around, as in C.
pub(crate) fn max_payload(size: u64) -> u64 {
    let most = size.wrapping_sub(2);
    most.wrapping_sub(varint_bytes(most))
}

/// What the built-in ring buffers hold, and what a message may have at most
/// (`sink_new_buf()`).
pub(crate) const fn built_in_limits() -> (u64, u32) {
    (BUILT_IN_SIZE - STORAGE, BUFFER_SIZE as u32)
}

/// What a ring made for a `log` line or a server holds.
pub(crate) const fn implicit_size() -> u64 {
    BUFFER_SIZE - STORAGE
}

fn fail(context: &mut Context, message: &[&[u8]]) -> ErrorCode {
    context.alert(&[b" : ", &message.concat()]);
    ErrorCode::ALERT_FATAL
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    let keyword = statement.arg(0);
    if keyword == b"ring" {
        return header(context, statement);
    }
    let value = statement.arg(1);
    let current = context.sections.rings.current;
    match keyword {
        b"size" => size(context, current, value),
        b"backing-file" => backing_file(context, current, value),
        b"server" => server(context, statement, current),
        b"timeout" => timeout(context, statement, current),
        b"format" => {
            let Some(at) = current else {
                return fail(context, &[b"unable to set format '", value, b"'."]);
            };
            let Some(format) = WireFormat::named(value) else {
                return fail(context, &[b"unknown format '", value, b"'."]);
            };
            context.sections.rings.list[at].format = format;
            ErrorCode::empty()
        }
        b"maxlen" => {
            let Some(at) = current else {
                return fail(
                    context,
                    &[b"unable to set event max length '", value, b"'."],
                );
            };
            let max_len = atol(value) as u32;
            context.sections.rings.list[at].max_len = max_len;
            if max_len == 0 {
                return fail(
                    context,
                    &[b"invalid size '", value, b"' for new sink buffer."],
                );
            }
            ErrorCode::empty()
        }
        b"description" => {
            let Some(at) = current else {
                return fail(context, &[b"unable to set description '", value, b"'."]);
            };
            if value.is_empty() {
                return fail(context, &[b"missing ring description text."]);
            }
            let ring = &mut context.sections.rings.list[at];
            ring.description = value.to_vec();
            context.proxies.sample.sinks.describe(&ring.name, value);
            ErrorCode::empty()
        }
        _ => fail(context, &[b"unknown statement '", keyword, b"'."]),
    }
}

fn header(context: &mut Context, statement: &Statement) -> ErrorCode {
    let name = statement.arg(1);
    if name.is_empty() {
        return fail(context, &[b"missing ring name."]);
    }
    if let Some(bad) = invalid_name_char(name) {
        let c = name.get(bad..=bad).unwrap_or_default();
        return fail(
            context,
            &[
                b"invalid ring name '",
                name,
                b"' (character '",
                c,
                b"' is not permitted).",
            ],
        );
    }
    if context.proxies.sample.sinks.find(name).is_some() {
        return fail(context, &[b"sink named '", name, b"' already exists."]);
    }
    let rings = &mut context.sections.rings;
    let at = rings.list.len();
    let max_per_proxy = context.global.startup.max_per_proxy;
    let mut proxy = Proxy::internal(name, Caps::BE | Caps::INT, max_per_proxy);
    proxy.mode = Mode::Log;
    proxy.file = context.file.to_vec();
    proxy.line = context.line;
    proxy.retries = 1;
    proxy.max_conn = 0;
    rings.list.push(Ring {
        name: name.to_vec(),
        file: context.file.to_vec(),
        line: context.line,
        description: name.to_vec(),
        size: implicit_size(),
        format: WireFormat::Raw,
        max_len: 0,
        backing_file: None,
        backing: None,
        proxy: Box::new(proxy),
    });
    rings.current = Some(at);
    context.proxies.sample.sinks.define(name, at);
    ErrorCode::empty()
}

fn size(context: &mut Context, current: Option<usize>, value: &[u8]) -> ErrorCode {
    let Some(at) = current else {
        return fail(
            context,
            &[b"'size' directive not usable with this type of sink."],
        );
    };
    let Ok(size @ 1..) = parse_size_u64(value) else {
        return fail(
            context,
            &[b"invalid size '", value, b"' for new sink buffer."],
        );
    };
    if size > LARGEST {
        let message = msg!(
            "too large size '{}' for new sink buffer, the limit on this platform is \
             {} bytes.",
            size,
            LARGEST
        );
        return fail(context, &[message.as_slice()]);
    }
    let ring = &mut context.sections.rings.list[at];
    if ring.backing_file.is_some() {
        return fail(
            context,
            &[
                b"cannot resize an already mapped file, please specify 'size' before \
              'backing-file'.",
            ],
        );
    }
    // A size the header and the first byte fill changes nothing.
    if size <= STORAGE + 1 {
        return ErrorCode::empty();
    }
    if size > ADDRESSABLE {
        let message = msg!("fail to set sink buffer size '{}' for ring '", ring.size);
        let name = ring.name.clone();
        return fail(context, &[message.as_slice(), &name, b"'."]);
    }
    ring.size = size - STORAGE;
    ErrorCode::empty()
}

/// Keeps what an earlier run left in the file as `<name>.bak`.
/// C: sink_rotate_file_backed_ring()
fn rotate(path: &OsStr) {
    let Ok(mut file) = File::open(path) else {
        return;
    };
    let mut header = [0; STORAGE as usize];
    let read = file.read(&mut header).unwrap_or(0);
    if read == header.len() {
        let word = |at: usize| {
            u64::from_ne_bytes(
                header[at..at + 8]
                    .try_into()
                    .expect("eight bytes of the header"),
            )
        };
        // Not a ring: leave it. An empty ring: nothing to keep.
        if word(8) != STORAGE || (word(128) == 0 && word(64) == 1) {
            return;
        }
    }
    let mut old = path.to_os_string();
    old.push(".bak");
    // Whatever fails here shows when the file is opened.
    let _ = std::fs::remove_file(&old);
    if std::fs::rename(path, &old).is_err() {
        let _ = std::fs::remove_file(&old);
    }
}

/// Makes the file an empty ring of `length` bytes. The error says which step
/// failed.
fn map(path: &OsStr, length: u64) -> Result<File, (&'static str, std::io::Error)> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(|e| ("cannot open", e))?;
    file.set_len(length).map_err(|e| ("resize", e))?;
    let mut header = [0; STORAGE as usize + 1];
    for (at, value) in [(0, length - STORAGE), (8, STORAGE), (64, 1)] {
        header[at..at + 8].copy_from_slice(&value.to_ne_bytes());
    }
    file.write_all(&header).map_err(|e| ("map", e))?;
    Ok(file)
}

fn backing_file(context: &mut Context, current: Option<usize>, value: &[u8]) -> ErrorCode {
    let Some(at) = current else {
        return fail(
            context,
            &[b"'backing-file' only usable with existing rings."],
        );
    };
    let ring = &mut context.sections.rings.list[at];
    let name = ring.name.clone();
    if let Some(earlier) = ring.backing_file.clone() {
        return fail(
            context,
            &[
                b"'backing-file' already specified for ring '",
                &name,
                b"' (was '",
                &earlier,
                b"').",
            ],
        );
    }
    let ring = &mut context.sections.rings.list[at];
    let path = OsStr::from_bytes(value);
    rotate(path);
    let length = ring.size.saturating_add(4095) & !4095;
    match map(path, length) {
        Ok(file) => {
            ring.backing = Some(Arc::new(file));
            ring.size = length - STORAGE;
            ring.backing_file = Some(value.to_vec());
            ErrorCode::empty()
        }
        Err((step, error)) => {
            let error = os_error(&error);
            let parts: [&[u8]; 7] = match step {
                "cannot open" => [
                    b"cannot open backing-file '",
                    value,
                    b"' for ring '",
                    &name,
                    b"': ",
                    error.as_bytes(),
                    b".",
                ],
                "resize" => [
                    b"could not adjust size of backing-file for ring '",
                    &name,
                    b"': ",
                    error.as_bytes(),
                    b".",
                    b"",
                    b"",
                ],
                _ => [
                    b"failed to use '",
                    value,
                    b"' as a backing file for ring '",
                    &name,
                    b"': ",
                    error.as_bytes(),
                    b".",
                ],
            };
            fail(context, &parts)
        }
    }
}

/// `server <name> <address> [option ...]`, as in a backend.
fn server(context: &mut Context, statement: &Statement, current: Option<usize>) -> ErrorCode {
    let Some(at) = current else {
        return fail(
            context,
            &[b"unable to create server '", statement.arg(1), b"'."],
        );
    };
    let mut ring = context.sections.rings.list.remove(at);
    let status = proxy::server_line(context, &mut ring.proxy, statement, "ring");
    context.sections.rings.list.insert(at, ring);
    status
}

/// `timeout connect|server <time>`; other names say nothing.
fn timeout(context: &mut Context, statement: &Statement, current: Option<usize>) -> ErrorCode {
    let (keyword, what, value) = (statement.arg(0), statement.arg(1), statement.arg(2));
    let Some(at) = current else {
        return fail(context, &[b"unable to set timeout '", what, b"'."]);
    };
    if what != b"connect" && what != b"server" {
        return ErrorCode::empty();
    }
    if value.is_empty() {
        return fail(
            context,
            &[b"'", keyword, b" ", what, b"' expects <time> as argument."],
        );
    }
    let parsed = parse_time(value, TimeUnit::Millis);
    let named = [b"<", keyword, b" ", what, b">"].concat();
    let problem = match parsed.value(|w| context.diag.warning(w)) {
        Ok(time) => {
            let timeouts = &mut context.sections.rings.list[at].proxy.timeouts;
            if what == b"connect" {
                timeouts.connect = time;
            } else {
                timeouts.server = time;
            }
            return ErrorCode::empty();
        }
        Err(TimeError::Overflow) => [
            b"timer overflow in argument <",
            value,
            b"> to ",
            &named,
            b", maximum value is 2147483647 ms (~24.8 days).",
        ]
        .concat(),
        Err(TimeError::Underflow) => [
            b"timer underflow in argument <",
            value,
            b"> to ",
            &named,
            b", minimum non-null value is 1 ms.",
        ]
        .concat(),
        Err(TimeError::Invalid(at)) => [
            b"unexpected character '",
            value.get(at..=at).unwrap_or_default(),
            b"' in argument to ",
            &named,
            b".",
        ]
        .concat(),
    };
    context.alert(&[b": ", &problem]);
    ErrorCode::ALERT_FATAL
}

/// What is only known once the section is over (`sink_finalize()`).
fn close(context: &mut Context) -> ErrorCode {
    let Some(at) = context.sections.rings.current.take() else {
        return ErrorCode::empty();
    };
    let mut status = ErrorCode::empty();
    let ring = &mut context.sections.rings.list[at];
    let most = max_payload(ring.size);
    if ring.max_len == 0 {
        ring.max_len = u32::MAX;
    } else if u64::from(ring.max_len) > most {
        let tail = msg!(
            "' event max length '{}' exceeds max payload size, forced to '{}'.",
            ring.max_len,
            most
        );
        let message = [b"ring '", &ring.name[..], tail.as_slice()].concat();
        context.diag.warning(message);
        ring.max_len = most as u32;
        status |= ErrorCode::WARN;
    }
    if let Some(server) = ring.proxy.servers.get(MAX_READERS) {
        let message = [
            b"server '",
            &server.name[..],
            b"' sets too many watchers > 255 on ring '",
            &ring.name,
            b"'.",
        ];
        context.diag.alert(message.concat());
        status |= ErrorCode::ALERT_FATAL;
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_of_a_ring() {
        assert_eq!(max_payload(implicit_size()), 16187);
        assert_eq!(max_payload(500 - STORAGE), 304);
        assert_eq!(varint_bytes(239), 1);
        assert_eq!(varint_bytes(240), 2);
        assert_eq!(varint_bytes(2288), 3);
        assert!(max_payload(2) > u64::from(u32::MAX));
    }

    #[test]
    fn a_sink_named_before_its_ring() {
        let mut sinks = Sinks::default();
        let at = sinks.find_or_declare(b"r", b"traces", (b"a.cfg", 3));
        assert_eq!(sinks.find(b"r").map(|s| s.kind), None);
        sinks.define(b"r", 0);
        assert_eq!(sinks.position(b"r"), Some(at));
        assert_eq!(sinks.find(b"r").map(|s| s.kind), Some(SinkKind::Ring(0)));
        let (mut diag, _, _) = Diagnostics::captured();
        assert!(sinks.check(&mut diag));
    }
}
