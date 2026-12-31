//! The connections of `core.tcp()`: one task each, which moves the bytes between the peer and the two buffers
//! the script sees. C: hlua.c: hlua_socket_handler, in a stream of the `LUA-SOCKET` proxy.

use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use crate::runtime::timer::{sleep, sleep_until};
use hap_core::addr::Address;
use hap_lua::api::{Phase, Socket};
use hap_net::{ConnectError, ConnectErrorKind, ConnectOptions, Transcript, Transport};
use hap_tls::client::{Client, ServerSpec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::spawn_local;
use tokio::time::Instant;

use super::events::Waker;
use super::{Job, eprint_bytes};
use crate::runtime::{Shared, current_thread};
use crate::server::shutdown::Kill;
use crate::stream::registry::{Doing, Entry, Identity, Listing, ServerSide};

/// What stands for the `LUA-SOCKET` proxy where a stream names its frontend.
pub(crate) const STREAM_FRONTEND: usize = usize::MAX;

/// `retries` of the `LUA-SOCKET` proxy.
const ATTEMPTS: u32 = 4;

/// What one read or write moves at most.
const PIECE: usize = 16 * 1024;

#[derive(Default)]
pub(crate) struct Sockets {
    /// `timeout connect` of the `LUA-SOCKET` proxy, in milliseconds, which `settimeout` writes; 0 is none.
    connect_timeout: AtomicU32,
    /// The `ssl` server of that proxy, made when first needed. `None` if it cannot be made.
    tls: OnceLock<Option<Client>>,
}

impl Sockets {
    /// What a socket with `timeout` leaves in the proxy.
    fn takes(&self, timeout: Option<u32>) {
        if let Some(millis) = timeout {
            self.connect_timeout.store(millis, Ordering::Relaxed);
        }
    }

    /// The pause before the next attempt.
    fn turn(&self) -> Duration {
        let second = Duration::from_secs(1);
        match self.connect_timeout.load(Ordering::Relaxed) {
            0 => second,
            millis => second.min(Duration::from_millis(millis.into())),
        }
    }
}

/// `ssl verify none` and what `ssl-default-server-*` said: no name, no protocols.
fn tls_client(shared: &Shared) -> Option<&Client> {
    let made = shared.lua.sockets.tls.get_or_init(|| {
        let global = &shared.global;
        let defaults = global.lua.socket_ssl.clone().unwrap_or_default();
        let (tls12, tls13) = defaults.versions.served();
        let max_record = [global.ssl.hard_max_record, global.ssl.max_record]
            .into_iter()
            .filter(|&n| n > 0)
            .min()
            .unwrap_or(0);
        Client::new(ServerSpec {
            tls12,
            tls13,
            ciphers: defaults.ciphers.as_deref(),
            ciphersuites: defaults.ciphersuites.as_deref(),
            groups: None,
            sigalgs: defaults.sigalgs.as_deref(),
            client_sigalgs: defaults.client_sigalgs.as_deref(),
            alpn: &[],
            verify: false,
            verify_host: None,
            ca_file: None,
            crl_file: None,
            certificate: None,
            security_level: global.tls.store.options.security_level,
            skip_self_issued_ca: global.ssl.skip_self_issued_ca,
            max_record,
            reuse: true,
            check: false,
            tickets: !defaults.no_tickets,
            quic: false,
        })
        .ok()
    });
    made.as_ref()
}

/// The handshake, which counts against `maxsslconn`. `false` if the connection has no TLS.
async fn handshake(shared: &Shared, transport: &mut Transport) -> bool {
    let Some(client) = tls_client(shared) else {
        return false;
    };
    let Some(permit) = shared.tls.connections.take() else {
        return false;
    };
    let mut connect = client.connect(crate::runtime::current_thread().index, None);
    connect.offer();
    let mut transcript = Transcript::default();
    let result = transport
        .connect_tls(
            connect.config.clone(),
            connect.name.clone(),
            &mut transcript,
        )
        .await;
    if result.is_err() {
        connect.failed();
        return false;
    }
    transport.set_tls_guard(Box::new(permit));
    true
}

/// The stream C makes for a connection of a script, in the counts of the process. A soft stop waits for its
/// session.
struct Counted {
    shared: Arc<Shared>,
    /// Its place in `show sess`.
    listing: Listing,
    kill: Arc<Kill>,
    _job: Job,
}

impl Counted {
    fn new(shared: &Arc<Shared>) -> Counted {
        let mut totals = shared.totals.lock();
        totals.connections += 1;
        totals.streams += 1;
        totals.current_streams += 1;
        drop(totals);
        let identity = Identity {
            number: shared.logs.requests.fetch_add(1, Ordering::Relaxed),
            thread: current_thread().index,
            accepted: crate::session::now(),
            begun: Instant::now(),
            source: None,
            destination: None,
            socket: usize::MAX,
            frontend: STREAM_FRONTEND,
            client_fd: None,
            front: Default::default(),
            internal: None,
            cli: false,
        };
        let kill = Arc::<Kill>::default();
        kill.ran();
        let doing = Doing {
            server_side: ServerSide::Connecting,
            ..Doing::default()
        };
        Counted {
            shared: shared.clone(),
            listing: shared.streams.add(identity, kill.clone(), doing),
            kill,
            _job: Job::new(shared),
        }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.shared.totals.lock().current_streams -= 1;
    }
}

pub(super) fn connect(shared: &Arc<Shared>, socket: Arc<Socket>, to: SocketAddr) {
    let waker = Arc::new(Waker::default());
    socket.attend(waker.clone());
    socket.lock().room = shared.global.tune.bufsize as usize;
    let shared = shared.clone();
    let counted = Counted::new(&shared);
    spawn_local(async move {
        let entry = &counted.listing.entry;
        // The session of C's applet, of the scripts' proxy.
        let traced = || crate::trace::session::internal(&counted, usize::MAX);
        crate::trace::session::opened(&shared, traced);
        let stream = async {
            if let Some(transport) = established(&shared, entry, &socket, &waker, to).await {
                {
                    let mut doing = entry.doing.lock();
                    doing.server_side = ServerSide::Established;
                    doing.server_fd = Some(transport.as_raw_fd());
                }
                entry.kill.ran();
                drive(&shared, &socket, &waker, transport, to).await;
            }
        };
        // `shutdown session` and `hard-stop-after` end it like any other stream.
        tokio::select! {
            () = stream => {}
            _ = counted.kill.told() => {}
        }
        let mut state = socket.lock();
        state.phase = Phase::Gone;
        state.input_over = true;
        state.output_over = true;
        state.output = Default::default();
        drop(state);
        crate::trace::session::closed(&shared, traced);
        // The script is woken first: the thread ends with its last job.
        socket.wake_script();
        drop(counted);
    });
}

/// Sleeps until `deadline`, for ever without one.
async fn until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// What `sock_create_server_socket` says when it has no socket to give; the proxy of the scripts has no
/// loggers.
fn report(shared: &Shared, error: ConnectError) {
    if !matches!(
        error.0,
        ConnectErrorKind::Socket(_) | ConnectErrorKind::MaxSock
    ) {
        return;
    }
    let report = error.report("LUA-SOCKET", shared.max_fd.unwrap_or_default());
    if let Some(line) = report.console
        && !shared.quiet
    {
        eprint_bytes(format!("{line}\n").as_bytes());
    }
    if let Some(alert) = report.alert {
        crate::usermsgs::say("ALERT", b"", alert.as_bytes(), false);
    }
}

/// One connection, with TLS if the script asks for it.
async fn attempt(
    shared: &Shared,
    socket: &Socket,
    to: SocketAddr,
) -> Result<Transport, (ConnectErrorKind, bool)> {
    let address = match to {
        SocketAddr::V4(to) => Address::V4(*to.ip()),
        SocketAddr::V6(to) => Address::V6(*to.ip()),
    };
    // The stream's server connection, with the buffers every one of them gets (`tune.sndbuf.server`, ...).
    let tune = &shared.global.tune;
    let size = |value: u32| (value != 0).then_some(value as i32);
    let options = ConnectOptions {
        max_fd: shared.max_fd,
        sndbuf: size(tune.server_sndbuf),
        rcvbuf: size(tune.server_rcvbuf),
        notsent_lowat: size(tune.server_notsent_lowat),
        ..ConnectOptions::default()
    };
    let connecting = hap_net::connect(&address, to.port(), &options).map_err(|e| {
        report(shared, e);
        (e.0, false)
    })?;
    let mut transport = connecting.established().await.map_err(|e| (e.0, true))?;
    let tls = socket.lock().tls;
    if tls && !handshake(shared, &mut transport).await {
        return Err((ConnectErrorKind::Refused(Default::default()), true));
    }
    Ok(transport)
}

/// Connects, trying again as a stream does. `None` when it failed or the script let go.
async fn established(
    shared: &Shared,
    entry: &Entry,
    socket: &Socket,
    waker: &Waker,
    to: SocketAddr,
) -> Option<Transport> {
    let sockets = &shared.lua.sockets;
    sockets.takes(socket.lock().timeout);
    entry.doing.lock().script_tls = socket.lock().tls;
    let connecting = async {
        for turn in 1..=ATTEMPTS {
            // The attempts which have failed, of those which are made again.
            entry.doing.lock().retries = (turn - 1).min(ATTEMPTS - 1);
            match attempt(shared, socket, to).await {
                Ok(transport) => return Some(transport),
                // One which has timed out or found no socket is tried again at once, as is one which failed
                // before it was under way; a refused one after a moment.
                Err((ConnectErrorKind::TimedOut | ConnectErrorKind::MaxSock, _)) => {}
                Err((
                    ConnectErrorKind::Socket(
                        libc::ENFILE | libc::EMFILE | libc::ENOBUFS | libc::ENOMEM,
                    ),
                    _,
                )) => {}
                Err((ConnectErrorKind::Refused(_) | ConnectErrorKind::Failed(_), false))
                    if turn < ATTEMPTS => {}
                Err((ConnectErrorKind::Refused(_) | ConnectErrorKind::Failed(_), true))
                    if turn < ATTEMPTS =>
                {
                    let pause = sockets.turn();
                    {
                        let mut doing = entry.doing.lock();
                        doing.retries = turn;
                        doing.server_side = ServerSide::TurnAround;
                        doing.connect_by = Some(Instant::now() + pause);
                    }
                    sleep(pause).await;
                    let mut doing = entry.doing.lock();
                    doing.server_side = ServerSide::Connecting;
                    doing.connect_by = None;
                }
                // Without a socket to try with there is no next time.
                Err(_) => return None,
            }
        }
        None
    };
    tokio::pin!(connecting);
    loop {
        if socket.lock().closed {
            return None;
        }
        tokio::select! {
            transport = &mut connecting => return transport,
            () = waker.raised() => {}
        }
    }
}

async fn drive(
    shared: &Shared,
    socket: &Socket,
    waker: &Waker,
    transport: Transport,
    to: SocketAddr,
) {
    {
        let local = transport.local_address().ok();
        let mut state = socket.lock();
        state.phase = Phase::Connected;
        state.peer = Some(to.to_string());
        state.local = local.map(|peer| match peer.address {
            Address::V6(ip) => format!("[{ip}]:{}", peer.port),
            Address::V4(ip) => format!("{ip}:{}", peer.port),
            _ => String::new(),
        });
    }
    socket.wake_script();
    let (mut reader, mut writer) = tokio::io::split(transport);
    let mut buffer = vec![0; PIECE];
    let mut piece = Vec::new();
    // When something has last moved, or the timeout was set.
    let mut moved = Instant::now();
    let mut timeout = None;
    // The server has closed its side, or the connection has failed.
    let mut ended = false;
    loop {
        let (closed, room, input_over, output_over, now) = {
            let state = socket.lock();
            let room = state.room.saturating_sub(state.input.len());
            piece.clear();
            piece.extend(state.output.iter().take(PIECE));
            let over = (state.closed, state.input_over, state.output_over);
            (over.0, room, over.1, over.2, state.timeout)
        };
        if now != timeout {
            shared.lua.sockets.takes(now);
            timeout = now;
            moved = Instant::now();
        }
        let writing = !piece.is_empty() && !output_over;
        if closed && !writing {
            let _ = writer.shutdown().await;
            // The stream of C stays until the server says something or closes, or the timeout of the
            // script has passed.
            if !ended {
                // There may be many of these, for a long time.
                drop((buffer, piece));
                let mut one = [0];
                let deadline =
                    now.map(|millis| Instant::now() + Duration::from_millis(millis.into()));
                tokio::select! {
                    _ = reader.read(&mut one) => {}
                    () = until(deadline) => {}
                }
            }
            return;
        }
        let reading = !input_over && !closed && room != 0;
        if input_over && output_over {
            return;
        }
        // Silence counts while something is waited for.
        let waiting = reading || writing;
        let deadline = now
            .filter(|_| waiting)
            .map(|millis| moved + Duration::from_millis(millis.into()));
        let most = room.min(PIECE);
        tokio::select! {
            read = reader.read(&mut buffer[..most]), if reading => {
                moved = Instant::now();
                let mut state = socket.lock();
                match read {
                    Ok(0) => {
                        ended = true;
                        state.input_over = true;
                    }
                    Ok(n) if !state.closed => state.input.extend(&buffer[..n]),
                    Ok(_) => {}
                    Err(_) => {
                        ended = true;
                        state.input_over = true;
                        state.output_over = true;
                    }
                }
                drop(state);
                socket.wake_script();
            }
            written = writer.write(&piece), if writing => {
                moved = Instant::now();
                let mut state = socket.lock();
                match written {
                    Ok(n) if n != 0 => {
                        state.output.drain(..n);
                    }
                    _ => {
                        ended = true;
                        state.output_over = true;
                        state.output.clear();
                    }
                }
                drop(state);
                socket.wake_script();
            }
            // The side which was silent is given up; the other goes on.
            () = until(deadline) => {
                let mut state = socket.lock();
                if writing {
                    state.output_over = true;
                    state.output.clear();
                }
                if reading {
                    // C: the stream has given up this side, so a close is not followed by a wait for the server.
                    ended = true;
                    state.input_over = true;
                }
                drop(state);
                if closed {
                    return;
                }
                socket.wake_script();
            }
            () = waker.raised() => {}
        }
    }
}
