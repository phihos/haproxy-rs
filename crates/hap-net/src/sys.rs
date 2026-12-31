//! The few system calls `socket2` and `nix` do not cover as C makes them.

use std::io;
use std::mem::size_of;
use std::os::fd::AsRawFd;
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

/// Whether the peer of the socket `fd` has ended its side and all it sent has
/// been read. Takes nothing from the socket.
pub fn read_ended(fd: RawFd) -> bool {
    let mut byte = 0u8;
    let flags = libc::MSG_PEEK | libc::MSG_DONTWAIT;
    // SAFETY: the buffer is one byte of this frame.
    let got = unsafe { libc::recv(fd, (&raw mut byte).cast(), 1, flags) };
    got == 0
}

/// Throws away what has arrived, two reads of it at most, without copying it
/// (C: sock_drain). Once it is read, `TCP_QUICKACK` sends its acknowledgement.
pub(crate) fn drain(fd: RawFd) {
    let flags = libc::MSG_TRUNC | libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
    let mut turns = 2;
    while turns > 0 {
        // SAFETY: with `MSG_TRUNC` a TCP socket writes nothing to the buffer.
        let got = unsafe { libc::recv(fd, std::ptr::null_mut(), i32::MAX as usize, flags) };
        match got {
            1.. => turns -= 1,
            0 => break,
            _ if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            _ => break,
        }
    }
}

/// Gives the free memory of the heap back to the system (`trim_all_pools`).
pub fn trim_heap() {
    #[cfg(target_env = "gnu")]
    // SAFETY: only pages that no allocation uses are released.
    unsafe {
        libc::malloc_trim(0);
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

/// `connect()` to no address, which makes a listening socket stop listening.
pub(crate) fn disconnect(fd: RawFd) -> io::Result<()> {
    let address = libc::sockaddr {
        sa_family: libc::AF_UNSPEC as libc::sa_family_t,
        sa_data: [0; 14],
    };
    // SAFETY: the pointer and length describe `address`, which the kernel only
    // reads.
    check(unsafe {
        libc::connect(
            fd,
            std::ptr::from_ref(&address),
            size_of::<libc::sockaddr>() as libc::socklen_t,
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

pub(crate) fn tcp_info(fd: RawFd) -> io::Result<crate::options::TcpInfo> {
    // SAFETY: `tcp_info` is a structure of integers, for which all zero bytes
    // are a value.
    let mut value: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: `value` and `len` are valid for writes and `len` holds the size
    // of `value`.
    check(unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            std::ptr::from_mut(&mut value).cast(),
            &mut len,
        )
    })?;
    Ok(crate::options::TcpInfo {
        rtt: value.tcpi_rtt,
        rttvar: value.tcpi_rttvar,
        unacked: value.tcpi_unacked,
        sacked: value.tcpi_sacked,
        lost: value.tcpi_lost,
        retrans: value.tcpi_retrans,
        fackets: value.tcpi_fackets,
        reordering: value.tcpi_reordering,
    })
}

pub(crate) fn saved_syn(fd: RawFd) -> io::Result<Vec<u8>> {
    // C reads into a buffer of `tune.bufsize`; no SYN is longer than this.
    let mut value = [0u8; 512];
    let mut len = size_of_val(&value) as libc::socklen_t;
    // SAFETY: `value` and `len` are valid for writes and `len` holds the size
    // of `value`.
    check(unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_SAVED_SYN,
            value.as_mut_ptr().cast(),
            &mut len,
        )
    })?;
    Ok(value[..(len as usize).min(value.len())].to_vec())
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

/// Whether the system signs TCP segments when asked to.
pub fn md5sig_works() -> bool {
    let address = socket2::SockAddr::from(std::net::SocketAddr::from(([127, 0, 0, 1], 0)));
    socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
        .is_ok_and(|socket| set_md5_key(socket.as_raw_fd(), &address, b"foobar").is_ok())
}

/// Held while a line is written, so that lines of several threads are not mixed.
static LINE_WRITERS: std::sync::Mutex<u64> = std::sync::Mutex::new(0);

/// Whether `write_line` has yet to look at standard output or error, one of
/// which is no terminal: that look leaves `errno` at `ENOTTY` in C
/// (`isatty()` of `fd_write_frag_line`), where a caller may still read it.
/// The answer is for [`first_line_left_enotty`].
pub fn lines_written() -> u64 {
    *LINE_WRITERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether a line written since `before` was the first of a standard stream
/// which is no terminal.
pub fn first_line_left_enotty(before: u64) -> bool {
    let new = lines_written() & !before;
    [1, 2].into_iter().any(|fd| {
        // SAFETY: isatty() only looks at the descriptor.
        new & (1 << fd) != 0 && unsafe { libc::isatty(fd) } == 0
    })
}

/// Writes `line` to an inherited or standard descriptor in one `write()`, which
/// never blocks: unless it is a terminal the descriptor is made non-blocking
/// the first time. What does not fit is lost.
/// C: fd.c: fd_write_frag_line
pub fn write_line(fd: RawFd, line: &[u8]) -> io::Result<()> {
    let mut prepared = LINE_WRITERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let bit = u32::try_from(fd)
        .ok()
        .and_then(|fd| 1u64.checked_shl(fd))
        .unwrap_or(0);
    if *prepared & bit == 0 {
        *prepared |= bit;
        // SAFETY: isatty() and fcntl() only look at `fd`; a bad one is an error.
        unsafe {
            if libc::isatty(fd) == 0 {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                if flags != -1 {
                    libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
            }
        }
    }
    // SAFETY: the pointer and length describe `line`, which the kernel reads.
    let written = unsafe { libc::write(fd, line.as_ptr().cast(), line.len()) };
    if written < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
