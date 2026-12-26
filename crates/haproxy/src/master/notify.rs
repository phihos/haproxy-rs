//! `sd_notify()`: telling the service manager how the master is doing.
//! C: systemd.c

use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

use nix::time::{ClockId, clock_gettime};

/// Sends `message` to the socket `socket` names, if it is one: a path, or a
/// name after `@` in the abstract namespace. Failures are not reported.
pub fn notify(socket: Option<&[u8]>, message: &str) {
    let Some(path) = socket else {
        return;
    };
    let address = match path.split_first() {
        Some((b'/', _)) => {
            use std::os::unix::ffi::OsStrExt;
            SocketAddr::from_pathname(std::ffi::OsStr::from_bytes(path))
        }
        Some((b'@', name)) => SocketAddr::from_abstract_name(name),
        _ => return,
    };
    if let (Ok(address), Ok(socket)) = (address, UnixDatagram::unbound()) {
        let _ = socket
            .connect_addr(&address)
            .and_then(|()| socket.send(message.as_bytes()));
    }
}

/// What `MONOTONIC_USEC` says.
pub fn monotonic_usec() -> u64 {
    clock_gettime(ClockId::CLOCK_MONOTONIC).map_or(0, |t| {
        t.tv_sec() as u64 * 1_000_000 + t.tv_nsec() as u64 / 1000
    })
}
