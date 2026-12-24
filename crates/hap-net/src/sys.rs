//! The few system calls `socket2` and `nix` do not cover as C makes them.

use std::io;
use std::mem::size_of;
use std::os::fd::RawFd;

/// `strerror()` of an error number.
pub(crate) fn strerror(errno: i32) -> String {
    let mut text = io::Error::from_raw_os_error(errno).to_string();
    if let Some(end) = text.rfind(" (os error ") {
        text.truncate(end);
    }
    text
}

/// The system's text for an I/O error, as C's `strerror()` gives it.
pub fn error_text(error: &io::Error) -> String {
    match error.raw_os_error() {
        Some(errno) => strerror(errno),
        None => error.to_string(),
    }
}

pub(crate) fn errno(error: &io::Error) -> i32 {
    error.raw_os_error().unwrap_or(libc::EINVAL)
}

fn check(result: libc::c_int) -> io::Result<()> {
    match result {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// `setsockopt()` of a plain C value or structure.
pub(crate) fn set_option<T: Copy>(fd: RawFd, level: i32, name: i32, value: &T) -> io::Result<()> {
    // SAFETY: the pointer and length describe `value`, which outlives the
    // call; the kernel only reads it, and a bad `fd` is reported as an error.
    check(unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            std::ptr::from_ref(value).cast(),
            size_of::<T>() as libc::socklen_t,
        )
    })
}

pub(crate) fn set_int(fd: RawFd, level: i32, name: i32, value: i32) -> io::Result<()> {
    set_option(fd, level, name, &value)
}

/// `setsockopt()` with a string or other byte sequence.
pub(crate) fn set_bytes(fd: RawFd, level: i32, name: i32, value: &[u8]) -> io::Result<()> {
    // SAFETY: the pointer and length describe the slice `value`.
    check(unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            value.as_ptr().cast(),
            value.len() as libc::socklen_t,
        )
    })
}

pub(crate) fn get_int(fd: RawFd, level: i32, name: i32) -> io::Result<i32> {
    let mut value: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `value` and `len` are valid for writes and `len` holds the size
    // of `value`.
    check(unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            std::ptr::from_mut(&mut value).cast(),
            &mut len,
        )
    })?;
    Ok(value)
}

pub(crate) fn get_linger(fd: RawFd) -> io::Result<libc::linger> {
    let mut value = libc::linger {
        l_onoff: 0,
        l_linger: 0,
    };
    let mut len = size_of::<libc::linger>() as libc::socklen_t;
    // SAFETY: `value` and `len` are valid for writes and `len` holds the size
    // of `value`.
    check(unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            std::ptr::from_mut(&mut value).cast(),
            &mut len,
        )
    })?;
    Ok(value)
}

pub(crate) fn set_linger(fd: RawFd, onoff: i32, seconds: i32) -> io::Result<()> {
    let value = libc::linger {
        l_onoff: onoff,
        l_linger: seconds,
    };
    set_option(fd, libc::SOL_SOCKET, libc::SO_LINGER, &value)
}

/// `struct tcp_md5sig` of `linux/tcp.h`, which `libc` lacks.
#[repr(C)]
#[derive(Clone, Copy)]
struct TcpMd5Sig {
    address: libc::sockaddr_storage,
    flags: u8,
    prefix_len: u8,
    key_len: u16,
    ifindex: i32,
    key: [u8; 80],
}

/// Sets the TCP MD5 signature key for the peer `address`.
pub(crate) fn set_md5_key(fd: RawFd, address: &socket2::SockAddr, key: &[u8]) -> io::Result<()> {
    const TCP_MD5SIG: i32 = 14;
    // SAFETY: every field of the structure is valid when zeroed.
    let mut md5: TcpMd5Sig = unsafe { std::mem::zeroed() };
    // SAFETY: a SockAddr is never longer than sockaddr_storage, and both are
    // plain memory that do not overlap.
    unsafe {
        std::ptr::copy_nonoverlapping(
            address.as_ptr().cast::<u8>(),
            std::ptr::from_mut(&mut md5.address).cast::<u8>(),
            address.len() as usize,
        );
    }
    // strlcpy2() keeps the terminating zero.
    let copied = key.len().min(md5.key.len() - 1);
    md5.key[..copied].copy_from_slice(&key[..copied]);
    md5.key_len = key.len() as u16;
    set_option(fd, libc::IPPROTO_TCP, TCP_MD5SIG, &md5)
}
