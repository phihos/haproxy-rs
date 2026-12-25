//! The connections of `core.tcp()`: one task each, which moves the bytes between the peer and the two buffers
//! the script sees. C: hlua.c: hlua_socket_handler, in a stream of the `LUA-SOCKET` proxy.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hap_core::addr::Address;
use hap_lua::api::{Phase, Socket};
use hap_net::{ConnectErrorKind, ConnectOptions, Transport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::spawn_local;
use tokio::time::{Instant, sleep, sleep_until};

use super::events::Waker;
use crate::runtime::Shared;

/// `retries` of the `LUA-SOCKET` proxy.
const ATTEMPTS: u32 = 4;

/// What one read or write moves at most.
const PIECE: usize = 16 * 1024;

pub(super) fn connect(shared: &Arc<Shared>, socket: Arc<Socket>, to: SocketAddr) {
    let waker = Arc::new(Waker::default());
    socket.attend(waker.clone());
    socket.lock().room = shared.global.tune.bufsize as usize;
    let max_fd = shared.max_fd;
    spawn_local(async move {
        if let Some(transport) = established(&socket, &waker, to, max_fd).await {
            drive(&socket, &waker, transport, to).await;
        }
        let mut state = socket.lock();
        state.phase = Phase::Gone;
        state.input_over = true;
        state.output_over = true;
        state.output = Default::default();
        drop(state);
        socket.wake_script();
    });
}

fn timeout_of(socket: &Socket) -> Option<Duration> {
    let millis = socket.lock().timeout;
    millis.map(|millis| Duration::from_millis(millis.into()))
}

/// Sleeps until `deadline`, for ever without one.
async fn until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// Connects, trying again as a stream does. `None` when it failed or the script let go.
async fn established(
    socket: &Socket,
    waker: &Waker,
    to: SocketAddr,
    max_fd: Option<i32>,
) -> Option<Transport> {
    let address = match to {
        SocketAddr::V4(to) => Address::V4(*to.ip()),
        SocketAddr::V6(to) => Address::V6(*to.ip()),
    };
    let options = ConnectOptions {
        max_fd,
        ..ConnectOptions::default()
    };
    for attempt in 1..=ATTEMPTS {
        if socket.lock().closed {
            return None;
        }
        let started = Instant::now();
        let connecting = hap_net::connect(&address, to.port(), &options);
        let result = match connecting {
            Ok(connecting) => {
                let established = connecting.established();
                tokio::pin!(established);
                loop {
                    let deadline = timeout_of(socket).map(|timeout| started + timeout);
                    tokio::select! {
                        result = &mut established => break result,
                        () = until(deadline) => break Err(hap_net::ConnectError(ConnectErrorKind::TimedOut)),
                        () = waker.raised() => {
                            if socket.lock().closed {
                                return None;
                            }
                        }
                    }
                }
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(transport) => return Some(transport),
            // One which has timed out is tried again at once, a refused one after a moment.
            Err(error) => match error.0 {
                ConnectErrorKind::TimedOut => {}
                ConnectErrorKind::Refused(_) | ConnectErrorKind::Failed(_)
                    if attempt < ATTEMPTS =>
                {
                    let turn = Duration::from_secs(1);
                    let turn = timeout_of(socket).map_or(turn, |timeout| timeout.min(turn));
                    sleep(turn).await;
                }
                // Without a socket to try with there is no next time.
                _ => return None,
            },
        }
    }
    None
}

async fn drive(socket: &Socket, waker: &Waker, transport: Transport, to: SocketAddr) {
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
            timeout = now;
            moved = Instant::now();
        }
        let writing = !piece.is_empty() && !output_over;
        if closed && !writing {
            let _ = writer.shutdown().await;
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
                    Ok(0) => state.input_over = true,
                    Ok(n) if !state.closed => state.input.extend(&buffer[..n]),
                    Ok(_) => {}
                    Err(_) => {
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
