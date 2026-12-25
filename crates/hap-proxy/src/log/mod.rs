//! Logs: the `log` lines of a proxy, the syslog formats and when a stream is
//! logged. C: log.c
//!
//! [`Logs`] is the state the threads share, [`stream`] what a stream and a
//! session report, [`record::Record`] what a stream notes on its way.

pub(crate) mod forward;
mod header;
mod needs;
pub(crate) mod receive;
mod record;
mod sink;
mod stream;
mod syslog;
mod target;

use hap_core::slots::Slots;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use hap_config::global::Global;
use hap_config::proxy::Proxy;
use hap_config::proxy::logging::{LogTarget, Logger, WireFormat};
use hap_config::sections::log_forward::LogForward;
use hap_sample::LocalTime;
use parking_lot::Mutex;

pub(crate) use needs::Needs;
pub(crate) use record::{Counted, Record, payload};
pub(crate) use stream::{
    accepted, address, compiled, connection_error, forward_line, handshake_error, proxy_event,
    proxy_line, request_processed, request_read, response_read, rule_log, server_connected,
    session_error, session_rule_log, stream_ended, unique_id,
};

pub(crate) use header::{Clock, Metadata};
pub(crate) use sink::{Header, Sinks};
pub(crate) use stream::UNIQUE_ID_SIZE;
use target::Destination;

/// The levels of syslog the proxy uses.
pub(crate) const ERR: u8 = 3;
pub(crate) const WARNING: u8 = 4;
pub(crate) const NOTICE: u8 = 5;
pub(crate) const INFO: u8 = 6;

/// `MAX_SYSLOG_LEN`
const DEFAULT_LENGTH: usize = 1024;

/// Which of the lines that pass the level are sent (`sample`).
#[derive(Debug, Default)]
struct Turn {
    range: usize,
    index: u32,
}

/// One `log` line at work.
struct Target {
    logger: Logger,
    destination: Destination,
    turn: Mutex<Turn>,
}

impl Target {
    fn new(logger: &Logger, sinks: &Sinks) -> Target {
        Target {
            destination: Destination::new(logger, sinks),
            logger: logger.clone(),
            turn: Mutex::default(),
        }
    }

    /// Whether the line at hand is one of those `sample` asks for.
    fn takes(&self) -> bool {
        let Some(sampling) = &self.logger.sampling else {
            return true;
        };
        let mut turn = self.turn.lock();
        let next = turn.index + 1;
        let (low, high) = sampling.ranges[turn.range];
        let taken = (low..=high).contains(&next);
        if taken && next == high {
            turn.range = (turn.range + 1) % sampling.ranges.len();
        }
        turn.index = next % sampling.size;
        taken
    }
}

/// Makes the rings of the `log` lines to stream servers.
fn implicit_rings<'a>(sinks: &mut Sinks, loggers: impl IntoIterator<Item = &'a Logger>) {
    for logger in loggers {
        if matches!(logger.target, LogTarget::Stream(_)) {
            sinks.implicit(&target::implicit_name(logger), &logger.file, logger.line);
        }
    }
}

/// The servers of the rings made for them, one for each ring.
fn implicit_servers<'a>(
    sinks: &Sinks,
    loggers: impl IntoIterator<Item = &'a Logger>,
) -> Vec<forward::Forwarder> {
    let mut named = Vec::new();
    loggers
        .into_iter()
        .filter_map(|logger| {
            let LogTarget::Stream(parsed) = &logger.target else {
                return None;
            };
            let name = target::implicit_name(logger);
            if named.contains(&name) {
                return None;
            }
            named.push(name.clone());
            forward::implicit(sinks, &name, &parsed.address, parsed.port as u16)
        })
        .collect()
}

/// The logging of one proxy.
pub(crate) struct ProxyLog {
    targets: Vec<Target>,
    /// What its formats wait for.
    pub needs: Needs,
    /// `%lc`
    pub count: AtomicU32,
}

impl ProxyLog {
    pub fn new(proxy: &Proxy, sinks: &Sinks) -> ProxyLog {
        ProxyLog {
            targets: targets(&proxy.logging.loggers, sinks),
            needs: needs::of(proxy),
            count: AtomicU32::new(0),
        }
    }
}

fn targets(loggers: &[Logger], sinks: &Sinks) -> Vec<Target> {
    loggers.iter().map(|l| Target::new(l, sinks)).collect()
}

pub(crate) struct Logs {
    pub proxies: Slots<ProxyLog>,
    /// The `log` lines of `global`, for what belongs to no proxy.
    global: Vec<Target>,
    /// The longest line (`global.max_syslog_len`).
    pub size: usize,
    /// `log-tag`, or the name of the program.
    tag: Vec<u8>,
    /// `log-send-hostname`
    host: Option<Vec<u8>>,
    /// The event sinks `debug` writes to and `show events` reads.
    pub sinks: Sinks,
    /// The servers of the rings.
    pub forwarders: Vec<forward::Forwarder>,
    /// The `log-forward` sections.
    pub forward_sections: Vec<receive::Section>,
    /// The messages they have received.
    pub received: AtomicU64,
    /// Numbers of streams and of sessions that fail without one
    /// (`global.req_count`).
    pub requests: AtomicU32,
    /// Lines the system had no room for.
    pub dropped: AtomicU64,
    complained: AtomicBool,
}

fn program_name() -> Vec<u8> {
    use std::os::unix::ffi::OsStringExt as _;
    let path = std::env::args_os().next().unwrap_or_default().into_vec();
    let start = path.iter().rposition(|&c| c == b'/').map_or(0, |at| at + 1);
    path[start..].to_vec()
}

impl Logs {
    pub fn new(
        global: &Global,
        proxies: &Slots<Proxy>,
        forwards: Vec<LogForward>,
        mut sinks: Sinks,
    ) -> Logs {
        let longest = global
            .loggers
            .iter()
            .chain(proxies.iter().flat_map(|p| &p.logging.loggers))
            .map(|l| l.max_len as usize)
            .fold(DEFAULT_LENGTH, usize::max);
        // The order in which `show events` lists them.
        let of_proxies = || proxies.iter().flat_map(|p| &p.logging.loggers);
        // Those of the `log-forward` sections come last first.
        let of_forwards = || forwards.iter().rev().flat_map(|f| &f.proxy.logging.loggers);
        let all = || {
            global
                .loggers
                .iter()
                .chain(of_proxies())
                .chain(of_forwards())
        };
        implicit_rings(&mut sinks, all());
        let forwarders = implicit_servers(&sinks, all());
        let forward_sections = forwards
            .into_iter()
            .map(|f| receive::Section::new(f, |loggers| targets(loggers, &sinks)))
            .collect();
        Logs {
            forwarders,
            forward_sections,
            received: AtomicU64::new(0),
            proxies: proxies.iter().map(|p| ProxyLog::new(p, &sinks)).collect(),
            global: targets(&global.loggers, &sinks),
            sinks,
            size: longest,
            tag: global.log_tag.clone().unwrap_or_else(program_name),
            host: global.log_send_hostname.clone(),
            requests: AtomicU32::new(0),
            dropped: AtomicU64::new(0),
            complained: AtomicBool::new(false),
        }
    }

    pub fn has_targets(&self, proxy: usize) -> bool {
        !self.proxies[proxy].targets.is_empty()
    }

    /// Sends `message` to the `log` lines of `proxy` that want `level`
    /// (`process_send_log`). `tag` is the proxy's `log-tag`.
    pub fn send(
        &self,
        proxy: usize,
        level: u8,
        tag: Option<&[u8]>,
        message: &[u8],
        structured: &[u8],
        local_time: fn(i64) -> LocalTime,
    ) {
        let targets = &self.proxies[proxy].targets;
        self.send_to(targets, level, tag, message, structured, local_time);
    }

    /// [`Logs::send`] to the `log` lines of the `log-forward` section at
    /// `section`.
    pub fn send_forward(
        &self,
        section: usize,
        level: u8,
        message: &[u8],
        local_time: fn(i64) -> LocalTime,
    ) {
        let section = &self.forward_sections[section];
        let tag = section.proxy.logging.tag.as_deref();
        let cut = &message[..message.len().min(self.size.saturating_sub(1))];
        self.send_to(section.targets(), level, tag, cut, b"- ", local_time);
    }

    /// A line for the sink `name`, without any metadata (`LOG_HEADER_NONE`).
    pub fn event(&self, name: &[u8], message: &[u8], local_time: fn(i64) -> LocalTime) {
        let Some(sink) = self.sinks.find(name) else {
            return;
        };
        let header = Header {
            format: WireFormat::Unset,
            facility: 0,
            level: 0,
            meta: Metadata::default(),
            clock: Clock::now(local_time),
        };
        sink.write(&header, usize::MAX, message);
    }

    /// [`Logs::send`] to the `log` lines of `global`.
    pub fn send_global(&self, level: u8, message: &[u8], local_time: fn(i64) -> LocalTime) {
        self.send_to(&self.global, level, None, message, b"- ", local_time);
    }

    fn send_to(
        &self,
        targets: &[Target],
        level: u8,
        tag: Option<&[u8]>,
        message: &[u8],
        structured: &[u8],
        local_time: fn(i64) -> LocalTime,
    ) {
        let pid = std::process::id().to_string();
        // Trailing spaces of the structured data are dropped.
        let end = structured.iter().rposition(|&c| c != b' ');
        let meta = Metadata {
            host: self.host.as_deref().unwrap_or_default(),
            tag: tag.unwrap_or(&self.tag),
            pid: pid.as_bytes(),
            structured: &structured[..end.map_or(0, |at| at + 1)],
            ..Metadata::default()
        };
        let clock = Clock::now(local_time);
        self.deliver(targets, (Some(level), None), &meta, clock, message);
    }

    /// Sends a message to those of `targets` which want its level. One
    /// without a level passes all of them, and one without a facility has that
    /// of the `log` line.
    fn deliver(
        &self,
        targets: &[Target],
        (level, facility): (Option<u8>, Option<u8>),
        meta: &Metadata<'_>,
        clock: Clock,
        message: &[u8],
    ) {
        let empty = message.is_empty();
        // historically some messages end with newlines or zeros
        let end = message.iter().rposition(|&c| c != b'\n' && c != 0);
        let message = &message[..end.map_or(0, |at| at + 1)];
        let mut number = 0;
        for target in targets {
            let logger = &target.logger;
            if level.is_some_and(|level| level > logger.level) || !target.takes() {
                continue;
            }
            number += 1;
            if empty {
                continue;
            }
            let priority = (
                facility.unwrap_or(logger.facility),
                level.map_or(logger.min_level, |level| level.max(logger.min_level)),
            );
            if let Destination::Ring(at) = target.destination {
                if let Some(sink) = self.sinks.get(at) {
                    let header = Header {
                        format: logger.format,
                        facility: priority.0,
                        level: priority.1,
                        meta: *meta,
                        clock,
                    };
                    // Room is left for the line feed a forwarder may add.
                    let longest = (logger.max_len as usize).saturating_sub(1);
                    sink.write(&header, longest, message);
                }
                continue;
            }
            let mut line = Vec::new();
            header::build(&mut line, logger.format, priority, meta, &clock);
            line.extend_from_slice(message);
            line.truncate((logger.max_len as usize).saturating_sub(1));
            line.push(b'\n');
            if let Err(error) = target::send(&target.destination, &line) {
                self.failed(number, &error);
            }
        }
    }

    fn failed(&self, number: usize, error: &std::io::Error) {
        if error.kind() == std::io::ErrorKind::WouldBlock {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        } else if !self.complained.swap(true, Ordering::Relaxed) {
            let message = format!(
                "sendmsg()/writev() failed in logger #{number}: {} (errno={})",
                hap_net::error_text(error),
                error.raw_os_error().unwrap_or_default()
            );
            crate::usermsgs::say("ALERT", b"", message.as_bytes(), false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hap_config::proxy::logging::Sampling;

    #[test]
    fn sampled_lines() {
        let logger = Logger {
            target: LogTarget::Ring(Vec::new()),
            max_len: 1024,
            format: WireFormat::Unset,
            sampling: Some(Sampling {
                ranges: vec![(1, 1), (3, 3)],
                size: 5,
            }),
            profile: None,
            facility: 16,
            level: 7,
            min_level: 0,
            file: Vec::new(),
            line: 0,
            origin: Default::default(),
            ring_number: None,
        };
        let target = Target::new(&logger, &Sinks::default());
        let taken: Vec<bool> = (0..10).map(|_| target.takes()).collect();
        let expected = [true, false, true, false, false];
        assert_eq!(taken, [expected, expected].concat());
    }
}
