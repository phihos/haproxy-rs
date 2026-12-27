//! What the debugging commands of the command line need of the system.
//! C: debug.c

use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::{Mutex, OnceLock, PoisonError};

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

/// What `fcntl()` and `fstat()` say of an open descriptor.
#[derive(Debug, Clone, Copy)]
pub struct Described {
    pub mode: u32,
    pub rdev: u64,
    pub size: u64,
    pub uid: u32,
    pub gid: u32,
    pub dev: u64,
    pub ino: u64,
    pub tty: bool,
    pub epoll: bool,
    /// `F_GETFD`
    pub fd_flags: i32,
    /// `F_GETFL`
    pub status_flags: i32,
}

/// The files which stand where [`close_in_place`] has closed one.
static CLOSED: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// `None` for a number which is not open, or was closed by
/// [`close_in_place`].
pub fn describe(fd: RawFd) -> Option<Described> {
    // SAFETY: an all-zero `stat` is a value of the type.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: these calls only look at `fd`, a bad one being an error, and
    // fstat() writes the structure it is given.
    let (fd_flags, status_flags, tty) = unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags == -1 || libc::fstat(fd, &raw mut stat) == -1 {
            return None;
        }
        (flags, libc::fcntl(fd, libc::F_GETFL), libc::isatty(fd) == 1)
    };
    #[allow(
        clippy::useless_conversion,
        reason = "the types differ by architecture"
    )]
    let identity = (u64::from(stat.st_dev), u64::from(stat.st_ino));
    if CLOSED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&identity)
    {
        return None;
    }
    #[allow(
        clippy::useless_conversion,
        reason = "the types differ by architecture"
    )]
    Some(Described {
        mode: stat.st_mode,
        rdev: u64::from(stat.st_rdev),
        size: stat.st_size.unsigned_abs(),
        uid: stat.st_uid,
        gid: stat.st_gid,
        dev: identity.0,
        ino: identity.1,
        tty,
        epoll: stat.st_mode & libc::S_IFMT == 0 && is_epoll(fd),
        fd_flags,
        status_flags,
    })
}

/// Only an epoll instance says that it does not watch a descriptor.
fn is_epoll(fd: RawFd) -> bool {
    // SAFETY: the descriptor made here is closed here; epoll_ctl() removes
    // nothing that was added, since this one is new.
    unsafe {
        let other = libc::dup(0);
        if other < 0 {
            return false;
        }
        let done = libc::epoll_ctl(fd, libc::EPOLL_CTL_DEL, other, std::ptr::null_mut());
        let error = io::Error::last_os_error().raw_os_error();
        libc::close(other);
        done == -1 && error == Some(libc::ENOENT)
    }
}

/// Closes what the open descriptor `fd` refers to and leaves the end of a
/// pipe there, so that the number stays with its owner and no other file gets
/// it. It needs no path, which a `chroot` may not have.
pub fn close_in_place(fd: RawFd) -> io::Result<()> {
    let (end, _) = std::io::pipe()?;
    // SAFETY: fcntl() and dup2() touch no memory; a descriptor which is not
    // open is refused before `dup2()` would open it.
    let done = unsafe {
        match libc::fcntl(fd, libc::F_GETFD) {
            -1 => -1,
            _ => libc::dup2(end.as_raw_fd(), fd),
        }
    };
    if done == -1 {
        return Err(io::Error::last_os_error());
    }
    if let Some(placeholder) = describe(end.as_raw_fd()) {
        CLOSED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((placeholder.dev, placeholder.ino));
    }
    Ok(())
}
