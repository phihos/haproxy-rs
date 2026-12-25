//! Logs: the `log` lines of a proxy, the syslog formats and when a stream is
//! logged. C: log.c
//!
//! [`Logs`] is the state the threads share, [`stream`] what a stream and a
//! session report, [`record::Record`] what a stream notes on its way.

mod header;
mod needs;
mod record;
mod sink;
mod stream;
mod target;

use hap_core::slots::Slots;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use hap_config::global::Global;
use hap_config::proxy::Proxy;
use hap_config::proxy::logging::{Logger, WireFormat};
use hap_sample::LocalTime;
use parking_lot::Mutex;

pub(crate) use needs::Needs;
pub(crate) use record::{Counted, Record, payload};
pub(crate) use stream::{
    accepted, address, compiled, connection_error, handshake_error, proxy_event, request_processed,
    request_read, response_read, rule_log, server_connected, session_error, session_rule_log,
    stream_ended, unique_id,
};

pub(crate) use sink::{SINKS, Sinks};
pub(crate) use stream::UNIQUE_ID_SIZE;
use target::Destination;

/// The levels of syslog the proxy uses.
pub(crate) const ERR: u8 = 3;
pub(crate) const WARNING: u8 = 4;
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
    fn new(logger: &Logger) -> Target {
        Target {
            destination: Destination::new(&logger.target),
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

/// The logging of one proxy.
pub(crate) struct ProxyLog {
    targets: Vec<Target>,
    /// What its formats wait for.
    pub needs: Needs,
    /// `%lc`
    pub count: AtomicU32,
}

impl ProxyLog {
    pub fn new(proxy: &Proxy) -> ProxyLog {
        ProxyLog {
            targets: proxy.logging.loggers.iter().map(Target::new).collect(),
            needs: needs::of(proxy),
            count: AtomicU32::new(0),
        }
    }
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
    pub fn new(global: &Global, proxies: &Slots<Proxy>) -> Logs {
        let longest = global
            .loggers
            .iter()
            .chain(proxies.iter().flat_map(|p| &p.logging.loggers))
            .map(|l| l.max_len as usize)
            .fold(DEFAULT_LENGTH, usize::max);
        Logs {
            sinks: Sinks::default(),
            proxies: proxies.iter().map(ProxyLog::new).collect(),
            global: global.loggers.iter().map(Target::new).collect(),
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

    /// A line for the sink `name`, which rings keep with priority and date.
    pub fn event(&self, name: &[u8], message: &[u8], local_time: fn(i64) -> LocalTime) {
        self.sinks.write(name, message, || {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            let date = header::Date {
                local: local_time(now.as_secs() as i64),
                micros: now.subsec_micros(),
            };
            let meta = header::Metadata {
                host: None,
                tag: b"",
                pid: 0,
                structured: b"",
            };
            let mut out = Vec::new();
            header::build(&mut out, WireFormat::Timed, (0, 0), &meta, &date);
            out
        });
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
        // historically some messages end with newlines or zeros
        let end = message.iter().rposition(|&c| c != b'\n' && c != 0);
        let message = &message[..end.map_or(0, |at| at + 1)];
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let date = header::Date {
            local: local_time(now.as_secs() as i64),
            micros: now.subsec_micros(),
        };
        let meta = header::Metadata {
            host: self.host.as_deref(),
            tag: tag.unwrap_or(&self.tag),
            pid: std::process::id(),
            structured,
        };
        let mut number = 0;
        for target in targets {
            let logger = &target.logger;
            if level > logger.level || !target.takes() {
                continue;
            }
            number += 1;
            if message.is_empty() {
                continue;
            }
            let format = match logger.format {
                WireFormat::Unset if self.host.is_some() => WireFormat::Rfc3164,
                other => other,
            };
            let mut line = Vec::new();
            let priority = (logger.facility, level.max(logger.min_level));
            header::build(&mut line, format, priority, &meta, &date);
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
    use hap_config::proxy::logging::{LogTarget, Sampling};

    #[test]
    fn sampled_lines() {
        let target = Target::new(&Logger {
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
        });
        let taken: Vec<bool> = (0..10).map(|_| target.takes()).collect();
        let expected = [true, false, true, false, false];
        assert_eq!(taken, [expected, expected].concat());
    }
}
