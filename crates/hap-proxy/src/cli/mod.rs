//! The command line interface on `stats socket` connections.
//!
//! [`input`] cuts what arrives into command lines, [`command`] finds the
//! command and writes `help`, and the other modules are the commands. Each of
//! them has a `COMMANDS` table: adding a command is one entry there, and a new
//! table is one line in [`command::TABLES`].
//! C: cli.c: cli_io_handler

pub(crate) use ssl::acme as acme_store;
mod acme;
mod backends;
mod cache;
pub(crate) mod command;
pub(crate) mod debug;
mod dynamic;
pub(crate) mod engine;
pub(crate) mod errors;
mod events;
mod filters;
mod general;
mod hardening;
mod httpclient;
pub(crate) mod input;
pub mod master;
pub(crate) mod muxes;
mod order;
mod patterns;
mod peers;
pub(crate) mod persistence;
pub(crate) mod proxies;
pub(crate) mod registered;
mod resolvers;
pub(crate) mod servers;
pub(crate) mod sessions;
pub(crate) use servers::weight;
mod quic;
pub(crate) mod ssl;
pub(crate) mod stats;
pub(crate) mod tables;
mod trace;
mod vars;
mod wait;

pub(crate) use proxies::announce;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::runtime::timer::{sleep_until, timeout};
use hap_net::Transport;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::yield_now;
use tokio::time::Instant;

use crate::h1::write_all;
use crate::runtime::{Shared, current_thread};
use crate::server::millis;
use crate::server::shutdown::Kill;
use crate::stream::registry::{Doing, Entry, Identity};
use crate::trace::applet;
use command::{Client, Reply, Severity};
use input::{Input, Parsed};

/// `tune.cli.max-payload-size` when not set.
const DEFAULT_MAX_PAYLOAD: usize = 128 * 1024;

/// What a message looks like on the wire (`cli_output_msg`).
fn message(client: &Client, severity: Severity, text: &[u8]) -> Vec<u8> {
    let mut out = client.severity_prefix(severity);
    let end = text
        .iter()
        .rposition(|&c| c != b'\n')
        .map_or(0, |at| at + 1);
    out.extend_from_slice(&text[..end]);
    out.push(b'\n');
    out
}

/// The connection among the streams, which it leaves however it ends.
struct Counted(Arc<Shared>);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.totals.lock().current_streams -= 1;
    }
}

/// Serves a connection to the `stats socket` line at `bind`, on the listener
/// at `socket`, until it ends or `shutdown session` ends it.
pub async fn run(
    shared: Arc<Shared>,
    bind: usize,
    socket: usize,
    source: Option<SocketAddr>,
    transport: Transport,
) {
    // The listener has counted the connection as a stream.
    let counted = Counted(shared.clone());
    let identity = Identity {
        number: shared.logs.requests.load(Ordering::Relaxed).wrapping_sub(1),
        thread: current_thread().index,
        accepted: crate::session::now(),
        begun: Instant::now(),
        source,
        destination: transport.destination_address().ok().and_then(|p| p.inet()),
        socket,
        frontend: 0,
        client_fd: Some(transport.as_raw_fd()),
        front: Default::default(),
        internal: None,
        cli: true,
    };
    let kill = Arc::<Kill>::default();
    let listing = shared.streams.add(identity, kill.clone(), Doing::default());
    kill.ran();
    let entry = listing.entry.clone();
    tokio::select! {
        () = serve(shared, bind, transport, entry, counted) => {}
        _ = kill.told() => {}
    }
}

async fn serve(
    shared: Arc<Shared>,
    bind: usize,
    transport: Transport,
    entry: Arc<Entry>,
    counted: Counted,
) {
    let bufsize = shared.global.tune.bufsize as usize;
    let max_payload = shared
        .global
        .tune
        .cli_max_payload_size
        .map_or(DEFAULT_MAX_PAYLOAD, |n| n as usize);
    let mut client = Client::new(shared, bind);
    client.stream = Some(entry.clone());
    let mut input = Input::new(bufsize, max_payload);
    let mut transport = transport;
    let probe = transport.probe();
    let (mut reader, mut writer) = tokio::io::split(transport);
    let mut buffer = Vec::new();
    // How much of `buffer` has been read as commands.
    let mut taken = 0;
    // Those of the stream, for the commands of scripts.
    let mut variables = crate::lua::cli_stream::CliVars::default();
    let mut chunk = vec![0; bufsize];
    let mut ended = false;
    let mut arrived = false;
    let mut hand_over = false;
    // How the answer ended, for the traces.
    // Whether a command of this connection has run.
    let mut ran = false;
    let mut answered = None;
    // What C has in its buffer: the answers of a line leave together, so that
    // a command which ends the process takes those before it along, and so do
    // those of lines which have arrived together.
    let mut pending = Vec::new();
    'connection: loop {
        let limit = client.timeout;
        let mut rest = &buffer[taken..];
        let unread = rest.len();
        let parsed = input.parse(&mut rest);
        let left = rest.len();
        taken = buffer.len() - left;
        match parsed {
            Parsed::Line(line) => {
                // What `show sess` says the stream has read.
                if let Some(entry) = &client.stream {
                    let read = unread - left;
                    entry.doing.lock().bytes[0] += read as u64;
                }
                for command in line.commands() {
                    let last = command.last;
                    let reply = client.execute(&command);
                    // What goes on to read takes the rest of the buffer.
                    if matches!(reply, Reply::Wait(_) | Reply::Http(_) | Reply::Script(_)) {
                        buffer.drain(..std::mem::take(&mut taken));
                    }
                    // What waits or writes by itself has them leave first.
                    let writes = matches!(
                        reply,
                        Reply::Follow(_)
                            | Reply::Wait(_)
                            | Reply::Http(_)
                            | Reply::Script(_)
                            | Reply::Quic(..)
                            | Reply::Sockets
                    );
                    if writes
                        && flush(&mut writer, &mut pending, client.timeout)
                            .await
                            .is_err()
                    {
                        break 'connection;
                    }
                    let mut out = match reply {
                        Reply::Follow(mut follow) => {
                            let room = client.shared.global.tune.bufsize as usize;
                            // With `-u`, how long a client which has closed
                            // its side is waited for without news.
                            let mut left: Option<Instant> = None;
                            let waited = loop {
                                let ring = follow.reader.ring().clone();
                                let added = ring.added.notified();
                                tokio::pin!(added);
                                added.as_mut().enable();
                                let mut part = Vec::new();
                                let ended = follow.read(&mut part, room);
                                if ended && !follow.wait {
                                    break Ok(part);
                                }
                                if write_all(&mut writer, &part, client.timeout).await.is_err() {
                                    break Err(());
                                }
                                if !part.is_empty() && left.is_some() {
                                    left = client.timeout.map(|t| Instant::now() + t);
                                }
                                if !ended {
                                    continue;
                                }
                                tokio::select! {
                                    () = added => {}
                                    // Any key stops it, as does the end.
                                    read = reader.read(&mut chunk), if left.is_none() => match read {
                                        Ok(n) if n > 0 && follow.uninterruptible => {}
                                        Ok(n) if n > 0 => break Ok(Vec::new()),
                                        Ok(_) if follow.uninterruptible && client.timeout.is_some() => {
                                            left = client.timeout.map(|t| Instant::now() + t);
                                        }
                                        Ok(_) => break Ok(Vec::new()),
                                        Err(_) => break Err(()),
                                    },
                                    () = sleep_until(left.unwrap_or_else(Instant::now)), if left.is_some() => {
                                        break Ok(Vec::new());
                                    }
                                }
                            };
                            match waited {
                                Ok(out) => out,
                                Err(()) => break 'connection,
                            }
                        }
                        Reply::Wait(wait) => {
                            let from = wait::Input {
                                reader: &mut reader,
                                buffer: &mut buffer,
                                chunk: &mut chunk,
                                ended: &mut ended,
                            };
                            match wait::run(&client.shared, wait, from).await {
                                Some(Reply::Message(severity, text)) => {
                                    message(&client, severity, &text)
                                }
                                _ => break 'connection,
                            }
                        }
                        Reply::Http(exchange) => {
                            let input = wait::Input {
                                reader: &mut reader,
                                buffer: &mut buffer,
                                chunk: &mut chunk,
                                ended: &mut ended,
                            };
                            let limit = client.timeout;
                            let answered = httpclient::answer(exchange, input, &mut writer, limit);
                            if answered.await.is_err() {
                                break 'connection;
                            }
                            Vec::new()
                        }
                        Reply::Script(found) => {
                            let connection = crate::lua::command::Connection {
                                reader: &mut reader,
                                writer: &mut writer,
                                buffer: &mut buffer,
                                chunk: &mut chunk,
                                ended: &mut ended,
                                size: bufsize,
                                limit: client.timeout,
                                entry: &entry,
                                probe: &probe,
                                vars: &mut variables,
                            };
                            let done = crate::lua::command::run(&client.shared, found, connection);
                            if done.await.is_err() {
                                break 'connection;
                            }
                            Vec::new()
                        }
                        Reply::Sockets => {
                            hand_over = true;
                            break 'connection;
                        }
                        Reply::Quic(which, format) => {
                            client.shared.quic.listed.dump(which, format).await
                        }
                        Reply::Silent => Vec::new(),
                        Reply::Message(severity, text) => message(&client, severity, &text),
                        Reply::Output(out) => out,
                        Reply::Dump(mut dump) => loop {
                            let mut part = Vec::new();
                            if let Some(wait) = dump.wait() {
                                wait.await;
                            }
                            let more = {
                                let _warned = crate::watchdog::Command::new(&[]);
                                dump.next(&mut part)
                            };
                            if !more {
                                break part;
                            }
                            if flush(&mut writer, &mut pending, client.timeout)
                                .await
                                .is_err()
                                || write_all(&mut writer, &part, client.timeout).await.is_err()
                            {
                                break 'connection;
                            }
                            yield_now().await;
                        },
                    };
                    // C's applet has said what the command before has
                    // written when this one's waits to be taken.
                    let again = std::mem::replace(&mut ran, true);
                    if again {
                        applet::more(&client.shared, b"<CLI>", false);
                    }
                    if client.quit {
                        answered = Some(match again {
                            true => applet::End::Taken,
                            false => applet::End::Quit,
                        });
                        let _ = flush(&mut writer, &mut pending, client.timeout).await;
                        break 'connection;
                    }
                    out.extend(client.prompt(last));
                    if pending.is_empty() {
                        pending = out;
                    } else {
                        pending.append(&mut out);
                    }
                    // `buffer_almost_full()` of C's.
                    if (last && !buffer[taken..].contains(&b'\n')
                        || pending.len() >= bufsize - bufsize / 4)
                        && flush(&mut writer, &mut pending, client.timeout)
                            .await
                            .is_err()
                    {
                        break 'connection;
                    }
                    // Others get their turn between commands.
                    yield_now().await;
                }
                if !client.interactive {
                    answered = Some(applet::End::Taken);
                    break;
                }
            }
            Parsed::Error(text) => {
                let _ = flush(&mut writer, &mut pending, limit).await;
                let out = message(&client, Severity::Err, text.as_bytes());
                let _ = write_all(&mut writer, &out, limit).await;
                break;
            }
            Parsed::More => {
                if flush(&mut writer, &mut pending, limit).await.is_err() {
                    break;
                }
                // A payload which is not complete asks for more.
                if std::mem::take(&mut arrived)
                    && input.in_payload()
                    && client.prompted()
                    && write_all(&mut writer, b"+ ", limit).await.is_err()
                {
                    break;
                }
                buffer.drain(..std::mem::take(&mut taken));
                let room = bufsize.saturating_sub(buffer.len());
                if ended || room == 0 {
                    if ended {
                        answered = Some(applet::End::Closed);
                    }
                    break;
                }
                let read = reader.read(&mut chunk[..room]);
                let read = match limit {
                    Some(limit) => match timeout(limit, read).await {
                        Ok(read) => read,
                        Err(_) => break,
                    },
                    None => read.await,
                };
                match read {
                    // What has arrived is still processed.
                    Ok(0) => ended = true,
                    Ok(n) => {
                        buffer.extend_from_slice(&chunk[..n]);
                        arrived = true;
                    }
                    Err(_) => break,
                }
            }
        }
    }
    if let Some(how) = answered {
        applet::ended(&client.shared, b"<CLI>", false, how);
    }
    if hand_over {
        drop(counted);
        if client.shared.global.stats.sockets[bind].expose_listeners {
            send_listeners(&client.shared, reader.unsplit(writer).as_fd());
        }
        return;
    }
    let _ = flush(&mut writer, &mut pending, client.timeout).await;
    let _ = writer.shutdown().await;
    if ended {
        return;
    }
    // C keeps the stream while the client neither says more nor closes, up to `stats timeout`.
    let next = reader.read(&mut chunk);
    let next = match client.timeout {
        Some(limit) => timeout(limit, next).await.unwrap_or(Ok(0)),
        None => next.await,
    };
    drop(counted);
    if matches!(next, Ok(0) | Err(_)) {
        return;
    }
    // Closing with unread input would reset the connection.
    let mut left = 16 * bufsize;
    let drain = async {
        while left > 0 {
            match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => left = left.saturating_sub(n),
            }
        }
    };
    let _ = timeout(Duration::from_millis(100), drain).await;
}

/// Writes what has gathered and empties it.
async fn flush<W: AsyncWrite + Unpin>(
    writer: &mut W,
    pending: &mut Vec<u8>,
    limit: Option<Duration>,
) -> std::io::Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    let out = std::mem::take(pending);
    write_all(writer, &out, limit).await
}

/// `fd.state` of a connection a stream or a wait holds: reads wanted, room to write, and what [`fd_notes`] tells
/// of it. `secure` is a TLS client, which has had to wait for its handshake.
///
/// [`fd_notes`]: hap_net::fd_notes
pub(crate) fn fd_state(server: bool, secure: bool, fd: i32) -> u32 {
    const ACTIVE_R: u32 = 1;
    const READY_R: u32 = 2;
    const ACTIVE_W: u32 = 0x10;
    const READY_W: u32 = 0x20;
    const POLL_IN: u32 = 0x100;
    const POLL_OUT: u32 = 0x400;
    const LINGER_RISK: u32 = 0x10000;
    let notes = hap_net::fd_notes(fd);
    let mut state = if notes.read_full {
        READY_R
    } else {
        ACTIVE_R
    };
    state |= if notes.write_blocked {
        ACTIVE_W
    } else {
        READY_W
    };
    if notes.polled_in || secure {
        state |= POLL_IN;
    }
    if server {
        state |= LINGER_RISK;
        if !notes.polled_in {
            state |= POLL_OUT;
        }
    }
    state
}

/// Where the sockets of a protocol come among C's descriptors: those of its
/// list of protocols, which has the ones of one file the last first.
fn protocol_rank(protocol: &str) -> u8 {
    const ORDER: [&str; 14] = [
        "quic6",
        "quic4",
        "mptcpv6",
        "mptcpv4",
        "tcpv6",
        "tcpv4",
        "abnsz_stream",
        "abns_stream",
        "unix_stream",
        "udp6",
        "udp4",
        "abnsz_dgram",
        "abns_dgram",
        "uxdg",
    ];
    let at = ORDER.iter().position(|&known| known == protocol);
    at.map_or(ORDER.len() as u8, |at| at as u8)
}

/// `_getsocks()`: the sockets a successor can take over. The thread waits for
/// it, as C's does.
fn send_listeners(shared: &Shared, channel: BorrowedFd<'_>) {
    static SENT: AtomicBool = AtomicBool::new(false);
    let mut sockets: Vec<_> = shared
        .listeners
        .iter()
        .filter_map(|listener| {
            let socket = listener.socket.lock();
            // What the parent handed down is passed on by the parent.
            let receiver = socket.as_ref().filter(|r| r.is_exported())?;
            // C knows the names of pure stream listeners only.
            let options = (!listener.endpoint.datagram).then(|| receiver.options());
            let place = (protocol_rank(listener.protocol()), receiver.as_raw_fd());
            Some((place, receiver.share(), options))
        })
        .collect();
    // In the order of C's descriptors, which it binds protocol by protocol.
    // Ours are in the order of binding, but those which are shared were made
    // after all the others.
    sockets.sort_by_key(|&(place, ..)| place);
    let warn = |message: &str| {
        crate::usermsgs::say("WARNING", b"", message.as_bytes(), shared.quiet);
    };
    if sockets.is_empty() {
        if SENT.load(Ordering::Relaxed) {
            warn(
                "_getsocks: attempt to get sockets but they were already sent and closed in \
                 this process!",
            );
        }
        return;
    }
    let borrowed: Vec<_> = sockets
        .iter()
        .map(|(_, receiver, options)| {
            let options = options.as_deref();
            let netns = options.and_then(|o| o.netns.as_deref());
            let interface = options.and_then(|o| o.interface.as_deref());
            (
                receiver.as_fd(),
                (netns.map(|n| n.name.as_slice()), interface),
            )
        })
        .collect();
    match hap_net::send_sockets(channel, &borrowed) {
        Ok(()) => SENT.store(true, Ordering::Relaxed),
        Err(message) => warn(message),
    }
}

/// `stats timeout`
fn client_timeout(shared: &Shared) -> Option<Duration> {
    millis(shared.global.stats.client_timeout_ms)
}

/// The highest `global.maxconn` may be set to, and what is now.
pub(crate) fn max_connections(shared: &Shared) -> u32 {
    shared.max_connections.load(Ordering::Relaxed)
}
