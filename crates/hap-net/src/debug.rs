//! What the debugging commands of the command line need of the system.
//! C: debug.c

use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::OnceLock;

/// What `show libs` answers, which only the binary can tell (`dl_iterate_phdr`).
pub static LOADED_OBJECTS: OnceLock<fn() -> Vec<u8>> = OnceLock::new();

/// `raise()` with any number, also those `nix` has no name for. A number the
/// system refuses does nothing.
pub fn raise(signal: i32) {
    // SAFETY: raise() takes a number and touches no memory of ours.
    unsafe {
        libc::raise(signal);
    }
}

/// Closes what the open descriptor `fd` refers to and leaves `/dev/null`
/// there, so that the number stays with its owner and no other file gets it.
pub fn close_in_place(fd: RawFd) -> io::Result<()> {
    let null = std::fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    // SAFETY: fcntl() and dup2() touch no memory; a descriptor which is not
    // open is refused before `dup2()` would open it.
    let done = unsafe {
        match libc::fcntl(fd, libc::F_GETFD) {
            -1 => -1,
            _ => libc::dup2(null.as_raw_fd(), fd),
        }
    };
    if done == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
