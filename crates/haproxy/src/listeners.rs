//! Binding what the configuration listens on, so far the `stats socket`
//! lines. Accepting connections is the runtime's.
//!
//! C: `bind_listeners()`, `protocol_bind_all()`.

use std::os::fd::OwnedFd;
use std::thread::sleep;
use std::time::Duration;

use hap_config::diag::Diagnostics;
use hap_config::global::{BindLine, Global};
use hap_core::addr::{Address, Protocol};
use hap_net::{BindOptions, Endpoint, ErrorFlags, InheritedFds, Receiver, Status, bind_receiver};

/// How often C tries again while old processes still hold addresses.
const RETRIES: u32 = 200;
const RETRY_PAUSE: Duration = Duration::from_millis(10);

/// The processes `-sf` and `-st` name, as start-up talks to them.
pub trait OldProcesses {
    fn any(&self) -> bool;
    /// `SIGTTOU`: stop listening for a moment. Returns how many were reached.
    fn pause(&mut self) -> usize;
    /// `SIGTTIN`: the new process failed, listen again.
    fn resume(&mut self);
}

/// One address of one port.
struct Listener<'a> {
    line: &'a BindLine,
    protocol: Protocol,
    endpoint: Endpoint,
    /// The descriptor `fd@` or `sockpair@` names.
    inherited: Option<i32>,
    bound: Option<Receiver>,
}

/// The number of sockets `global` listens on.
pub fn count(global: &Global) -> usize {
    listeners(global).len()
}

fn listeners(global: &Global) -> Vec<Listener<'_>> {
    let mut all = Vec::new();
    for line in &global.stats.sockets {
        for listen in &line.listen {
            let parsed = &listen.address;
            let Some(protocol) = parsed.protocol else {
                continue;
            };
            let low = parsed.port_low;
            for port in low..=parsed.port_high.max(low) {
                let inherited = match parsed.address {
                    Address::Sockpair(fd) | Address::Fd(fd) => Some(fd),
                    _ => parsed.fd,
                };
                all.push(Listener {
                    line,
                    protocol,
                    endpoint: Endpoint {
                        address: parsed.address.clone(),
                        port: port as u16,
                        mptcp: matches!(protocol, Protocol::Mptcp4 | Protocol::Mptcp6),
                    },
                    inherited,
                    bound: None,
                });
            }
        }
    }
    // C binds protocol by protocol, in this order.
    all.sort_by_key(|l| rank(l.protocol).0);
    all
}

/// The place of a protocol in C's list, and its name in messages.
fn rank(protocol: Protocol) -> (u8, &'static str) {
    match protocol {
        Protocol::Mptcp6 => (0, "mptcpv6"),
        Protocol::Mptcp4 => (1, "mptcpv4"),
        Protocol::Tcp6 => (2, "tcpv6"),
        Protocol::Tcp4 => (3, "tcpv4"),
        Protocol::AbnszStream => (4, "abnsz_stream"),
        Protocol::AbnsStream => (5, "abns_stream"),
        Protocol::UnixStream => (6, "unix_stream"),
        Protocol::Sockpair => (7, "sockpair"),
        // Stats sockets are streams.
        _ => (8, "stream"),
    }
}

/// The sockets of the process, listening.
#[derive(Debug)]
pub struct Bound(#[expect(dead_code, reason = "held open for the runtime")] Vec<Receiver>);

/// Reports a `status` which is worth it. `phase` is `Binding` or `Starting`.
fn report(
    phase: &str,
    listener: (&BindLine, Protocol),
    status: &Status,
    verbose: bool,
    diag: &mut Diagnostics,
) {
    if !verbose
        && !status
            .flags
            .intersects(ErrorFlags::FATAL | ErrorFlags::ABORT)
    {
        return;
    }
    let (line, protocol) = listener;
    let message = [
        format!("{phase} [").as_bytes(),
        &line.file,
        format!(
            ":{}] for frontend GLOBAL: protocol {}: {}.",
            line.line,
            rank(protocol).1,
            status.message.as_deref().unwrap_or_default()
        )
        .as_bytes(),
    ]
    .concat();
    if status.flags.contains(ErrorFlags::ALERT) {
        diag.alert(message);
    } else if status.flags.contains(ErrorFlags::WARN) {
        diag.warning(message);
    }
}

/// Binds and listens on whatever is not yet, returning C's error bits.
fn bind_once(
    all: &mut [Listener],
    options: &dyn Fn(&BindLine) -> BindOptions,
    inherited: &mut InheritedFds,
    verbose: bool,
    diag: &mut Diagnostics,
) -> ErrorFlags {
    let mut flags = ErrorFlags::empty();
    for listener in all.iter_mut().filter(|l| l.bound.is_none()) {
        let options = options(listener.line);
        let owned: Option<OwnedFd> = listener.inherited.and_then(|fd| inherited.claim(fd).ok());
        let (status, receiver) = bind_receiver(&listener.endpoint, owned, &options);
        flags |= status.flags;
        let place = (listener.line, listener.protocol);
        report("Binding", place, &status, verbose, diag);
        if !(status.flags & !ErrorFlags::WARN).is_empty() {
            if status.flags.contains(ErrorFlags::ABORT) {
                break;
            }
            continue;
        }
        let Some(receiver) = receiver else {
            continue;
        };
        let (status, receiver) = receiver.listen(&options);
        flags |= status.flags;
        report("Starting", place, &status, verbose, diag);
        listener.bound = receiver;
        if status.flags.contains(ErrorFlags::ABORT) {
            break;
        }
    }
    flags
}

/// Binds every listener, asking old processes to make room. `None` after the
/// alerts of a failure.
pub fn bind_all(
    global: &Global,
    max_fd: i64,
    old: &mut dyn OldProcesses,
    program: &str,
    diag: &mut Diagnostics,
) -> Option<Bound> {
    let options = |line: &BindLine| BindOptions {
        // The CLI frontend's `maxconn`.
        backlog: global.stats.max_conn.max(0) as u32,
        no_reuseport: !global.reuseport,
        uid: line.uid,
        gid: line.gid,
        mode: line.mode,
        max_fd: i32::try_from(max_fd).ok(),
        ..BindOptions::default()
    };
    let mut all = listeners(global);
    let mut inherited = InheritedFds::default();
    let mut retry = RETRIES;
    let flags = loop {
        let verbose = retry == 0 || !old.any();
        let flags = bind_once(&mut all, &options, &mut inherited, verbose, diag);
        let again = flags & (ErrorFlags::RETRYABLE | ErrorFlags::FATAL) == ErrorFlags::RETRYABLE;
        if !again || !old.any() || retry == 0 {
            break flags;
        }
        if old.pause() == 0 {
            // Nobody to wait for: once more, with the messages.
            retry = 0;
            continue;
        }
        sleep(RETRY_PAUSE);
        retry -= 1;
    };
    if !(flags & !ErrorFlags::WARN).is_empty() {
        diag.alert(format!(
            "[{program}.main()] Some protocols failed to start their listeners! Exiting."
        ));
        if retry != RETRIES && old.any() {
            old.resume();
        }
        return None;
    }
    Some(Bound(all.into_iter().filter_map(|l| l.bound).collect()))
}
