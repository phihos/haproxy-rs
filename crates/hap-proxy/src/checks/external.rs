//! `option external-check`: a command says whether the server is well. It gets
//! five arguments and, unless `external-check preserve-env` keeps that of the
//! process, an environment of its own.
//! C: extcheck.c: prepare_external_check(), connect_proc_chk(),
//! process_chk_proc()

use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use hap_config::global::ExternalCheck;
use hap_config::proxy::{Mode, Proxy};
use hap_core::addr::Address;
use hap_core::ip::format_ip;
use nix::sys::signal::Signal;
use nix::unistd::Pid;
use tokio::time::{Instant, timeout_at};

use super::schedule::Found;
use super::status::Status;
use super::{Kind, reap, spawner};
use crate::runtime::Shared;

/// Runs the command of a server once and says what came of it.
pub(super) async fn check(
    shared: &Arc<Shared>,
    server: (usize, usize),
    command: Option<&[u8]>,
    path: Option<&[u8]>,
) -> Found {
    let (at, number) = server;
    let proxy = &shared.proxies[at];
    let run = &shared.states[at].servers[number];
    let say = |status: Status, description: &str, code: i32| Found {
        status,
        description: description.as_bytes().to_vec(),
        code,
    };
    // What no process has said leaves the code of the run before.
    let before = || run.check(Kind::Health).lock().code;
    // In one piece, so that the run takes the server as it is when the process
    // is made, and its duration and time limit count from there, as C's do.
    let start = || {
        let mut command = prepare(shared, server, command.unwrap_or_default(), path);
        (shared.child_setup)(&mut command);
        run.check(Kind::Health).lock().start();
        let began = Instant::now();
        command.spawn().map(|child| (began, child.id()))
    };
    let (began, pid) = match spawner::in_turn(start).await {
        // A process number fits.
        Ok((began, pid)) => (began, Pid::from_raw(pid.cast_signed())),
        Err(error) => {
            let why = hap_config::text::os_error(&error);
            // What `fork()` says, and what `exec()` does.
            let forked = !matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory
            );
            let message = if forked {
                format!("Failed to exec process for external health check: {why}. Aborting.")
            } else {
                let allowed = shared.global.insecure_fork;
                let cause = if allowed {
                    ""
                } else {
                    " (likely caused by missing 'insecure-fork-wanted')"
                };
                format!("Failed to fork process for external health check{cause}: {why}. Aborting.")
            };
            crate::usermsgs::say("ALERT", b"", message.as_bytes(), shared.quiet);
            return if forked {
                say(Status::ProcessError, "", 255)
            } else {
                say(Status::SocketError, &why, before())
            };
        }
    };
    // `timeout check` only says that `timeout connect` counts too.
    let inter = run.health.lock().inter;
    let mut limit = Duration::from_millis(inter.into());
    let connect = proxy.timeouts.connect;
    if proxy.timeouts.check != 0 && connect != 0 {
        limit = limit.min(Duration::from_millis(connect.into()));
    }
    // An end which is there when the limit is looked at counts, also a late
    // one. C: process_chk_proc
    match timeout_at(began + limit, reap::watch(pid)).await {
        Ok(Ok(Ok(code))) => {
            let status = if code == 0 {
                Status::ProcessOk
            } else {
                Status::ProcessError
            };
            say(status, "", code)
        }
        Ok(Ok(Err(error))) => {
            let why = hap_config::text::os_error(&error);
            say(Status::SocketError, &why, before())
        }
        // Nothing drops the sender before it has said something.
        Ok(Err(_)) => say(Status::SocketError, "", before()),
        Err(_) => {
            end(shared, pid);
            say(Status::ProcessTimeout, "", before())
        }
    }
}

/// Asks a process which took too long to end; it is collected whenever it
/// does. One which does not listen is left to run.
fn end(shared: &Shared, pid: Pid) {
    let message = format!("kill {pid}");
    crate::usermsgs::say("WARNING", b"", message.as_bytes(), shared.quiet);
    reap::signal(pid, Signal::SIGTERM);
    // C signals once more when it forgets a process which has not been seen to end.
    reap::signal(pid, Signal::SIGTERM);
}

/// The command of one run with its arguments and environment.
fn prepare(
    shared: &Shared,
    (at, number): (usize, usize),
    command: &[u8],
    path: Option<&[u8]>,
) -> Command {
    let proxy = &shared.proxies[at];
    let server = &proxy.servers[number];
    let run = &shared.states[at].servers[number];
    let settings = run.settings();

    let (proxy_address, proxy_port) = listening(proxy);
    let text = |ip: std::net::IpAddr| format_ip(ip).into_bytes();
    let (address, port) = match &settings.address {
        Address::V4(ip) => (text((*ip).into()), None),
        Address::V6(ip) => (text((*ip).into()), None),
        Address::Unix(path) => (path.clone(), Some(b"NOT_USED".to_vec())),
        _ => (Vec::new(), Some(Vec::new())),
    };
    let port = port.unwrap_or_else(|| settings.port.to_string().into_bytes());

    // `NOT_USED` is an argument, and nothing in the environment.
    let variable = |value: &[u8]| {
        let value = if value == b"NOT_USED" { &[][..] } else { value };
        OsString::from(OsStr::from_bytes(value))
    };
    let mode = match proxy.mode {
        Mode::Http => server.settings.mux.map_or("h1", |mux| mux.name),
        Mode::Tcp => "tcp",
        Mode::Spop => "spop",
        Mode::Log => "syslog",
        _ => "cli",
    };
    let number_of = |value: u64| value.to_string().into_bytes();
    let set = [
        ("PATH", variable(path.unwrap_or_default())),
        // Empty without a master.
        (
            "HAPROXY_MASTER_ID",
            variable(shared.master_id.as_deref().unwrap_or_default()),
        ),
        ("HAPROXY_WORKER_ID", variable(&shared.worker_id)),
        ("HAPROXY_PROXY_NAME", variable(&proxy.name)),
        ("HAPROXY_PROXY_ID", variable(&number_of(proxy.uuid.into()))),
        ("HAPROXY_PROXY_ADDR", variable(&proxy_address)),
        ("HAPROXY_PROXY_PORT", variable(&proxy_port)),
        ("HAPROXY_SERVER_NAME", variable(&server.name)),
        ("HAPROXY_SERVER_ID", variable(&number_of(server.id.into()))),
        ("HAPROXY_SERVER_ADDR", variable(&address)),
        ("HAPROXY_SERVER_PORT", variable(&port)),
        (
            "HAPROXY_SERVER_MAXCONN",
            variable(&number_of(server.settings.max_conn.into())),
        ),
        (
            "HAPROXY_SERVER_CURCONN",
            variable(&number_of(run.current.load(Ordering::Relaxed).into())),
        ),
        (
            "HAPROXY_SERVER_SSL",
            variable(if server.settings.ssl.enabled == 1 {
                b"1"
            } else {
                b"0"
            }),
        ),
        ("HAPROXY_SERVER_PROTO", variable(mode.as_bytes())),
    ];

    let mut child = Command::new(OsStr::from_bytes(command));
    child.args([&proxy_address, &proxy_port, &address, &port].map(|a| OsStr::from_bytes(a)));
    let preserved = shared.global.external_check == Some(ExternalCheck::PreserveEnv);
    let kept = preserved
        .then(|| shared.env.entries())
        .into_iter()
        .flatten();
    hap_net::ordered_environment(&mut child, environment(kept, &set));
    child
}

/// The variables of a run as C passes them: those of the process it keeps in
/// their order, each of the check's own at the place of the same name there,
/// the others behind them (`setenv()`).
fn environment<'a>(
    kept: impl Iterator<Item = (&'a [u8], &'a [u8])>,
    set: &'a [(&str, OsString)],
) -> Vec<CString> {
    let mut list: Vec<(&[u8], &[u8])> = kept.collect();
    for (name, value) in set {
        let (name, value) = (name.as_bytes(), value.as_bytes());
        match list.iter_mut().find(|(n, _)| *n == name) {
            Some(entry) => entry.1 = value,
            None => list.push((name, value)),
        }
    }
    list.iter()
        .filter_map(|&(name, value)| CString::new([name, b"=", value].concat()).ok())
        .collect()
}

/// The address and port of the first `bind` line which has one, as the
/// arguments give them.
fn listening(proxy: &Proxy) -> (Vec<u8>, Vec<u8>) {
    let not_used = || b"NOT_USED".to_vec();
    for listen in proxy.binds.iter().flat_map(|bind| &bind.listen) {
        let port = || listen.address.port_low.to_string().into_bytes();
        match &listen.address.address {
            Address::V4(ip) => return (format_ip((*ip).into()).into_bytes(), port()),
            Address::V6(ip) => return (format_ip((*ip).into()).into_bytes(), port()),
            Address::Unix(path) => return (path.clone(), not_used()),
            _ => {}
        }
    }
    (not_used(), not_used())
}
