//! What the operating system knows about this process. The only place in the
//! binary that may need `unsafe`.

use std::ffi::{CStr, OsStr};
use std::io;
use std::net::{IpAddr, ToSocketAddrs};
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use hap_config::global::System;
use hap_config::text::os_error;
use hap_core::addr::{Address, IpFamily, SocketInfo};
use nix::errno::Errno;
use nix::sched::{CpuSet, sched_getaffinity};
use nix::sys::socket::{SockType, SockaddrStorage, getsockname, getsockopt, sockopt};
use nix::sys::utsname::uname;
use nix::unistd::{Group, Pid, User};

/// The system as configuration parsing sees it.
pub struct Host;

impl System for Host {
    fn user_id(&self, name: &[u8]) -> Result<u32, i32> {
        let name = std::str::from_utf8(name).map_err(|_| 0)?;
        let user = User::from_name(name).map_err(|e| e as i32)?;
        user.map(|u| u.uid.as_raw()).ok_or(0)
    }

    fn group_id(&self, name: &[u8]) -> Result<u32, i32> {
        let name = std::str::from_utf8(name).map_err(|_| 0)?;
        let group = Group::from_name(name).map_err(|e| e as i32)?;
        group.map(|g| g.gid.as_raw()).ok_or(0)
    }

    fn host_name(&self) -> Vec<u8> {
        host_name()
    }

    fn resolve(&self, name: &[u8], family: Option<IpFamily>, gai: bool) -> Option<IpAddr> {
        let name = std::str::from_utf8(name).ok()?;
        let mut found: Vec<IpAddr> = (name, 0).to_socket_addrs().ok()?.map(|a| a.ip()).collect();
        match family {
            Some(IpFamily::V4) => found.retain(IpAddr::is_ipv4),
            Some(IpFamily::V6) => found.retain(IpAddr::is_ipv6),
            // `gethostbyname()` answers with IPv4.
            None if !gai => found.sort_by_key(IpAddr::is_ipv6),
            None => {}
        }
        found.first().copied()
    }

    fn socket(&self, fd: i32) -> Result<SocketInfo, String> {
        inspect(fd).map_err(|error| os_error(&io::Error::from_raw_os_error(error as i32)))
    }

    fn current_dir(&self) -> io::Result<PathBuf> {
        std::env::current_dir()
    }

    fn set_current_dir(&self, path: &Path) -> io::Result<()> {
        std::env::set_current_dir(path)
    }

    fn set_niceness(&self, niceness: i32) -> io::Result<()> {
        // SAFETY: setpriority() takes no pointers.
        match unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, niceness) } {
            -1 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    }

    fn niceness(&self) -> io::Result<i32> {
        // SAFETY: getpriority() takes no pointers.
        match unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) } {
            // C takes a nice value of -1 for a failure too.
            -1 => Err(io::Error::last_os_error()),
            niceness => Ok(niceness),
        }
    }
}

/// The address and type of an inherited socket.
fn inspect(fd: i32) -> Result<SocketInfo, Errno> {
    let local: SockaddrStorage = getsockname(fd)?;
    // SAFETY: getsockname() succeeded, so `fd` is an open descriptor, and
    // nothing closes it while it is borrowed here.
    let socket = unsafe { BorrowedFd::borrow_raw(fd) };
    let kind = getsockopt(&socket, sockopt::SockType).ok();
    let (address, port) = if let Some(v4) = local.as_sockaddr_in() {
        (Address::V4(v4.ip()), v4.port())
    } else if let Some(v6) = local.as_sockaddr_in6() {
        (Address::V6(v6.ip()), v6.port())
    } else if let Some(unix) = local.as_unix_addr() {
        let path = unix.path().map(Path::as_os_str).map(OsStr::as_bytes);
        let address = match unix.as_abstract() {
            Some(name) => Address::Abns(name.to_vec()),
            None => Address::Unix(path.unwrap_or_default().to_vec()),
        };
        (address, 0)
    } else {
        // No protocol serves other families.
        return Err(Errno::EAFNOSUPPORT);
    };
    Ok(SocketInfo {
        address,
        port,
        stream: kind.map(|k| k == SockType::Stream),
    })
}

/// The path the executable was started with, as the kernel recorded it.
pub fn exec_path() -> Option<Vec<u8>> {
    // SAFETY: getauxval() only reads the auxiliary vector.
    let address = unsafe { libc::getauxval(libc::AT_EXECFN) };
    if address == 0 {
        return None;
    }
    // SAFETY: a non-zero AT_EXECFN points to the NUL-terminated file name the
    // kernel placed on the initial stack, which stays for the whole process.
    let path = unsafe { CStr::from_ptr(address as *const libc::c_char) };
    Some(path.to_bytes().to_vec())
}

pub fn host_name() -> Vec<u8> {
    uname().map_or_else(|_| Vec::new(), |u| u.nodename().to_os_string().into_vec())
}

/// `sysname release version machine`, as the version output shows it.
pub fn system() -> Option<String> {
    let u = uname().ok()?;
    let parts = [u.sysname(), u.release(), u.version(), u.machine()];
    Some(parts.map(|p| p.to_string_lossy()).join(" "))
}

/// Number of CPUs this process may run on.
pub fn usable_cpus() -> usize {
    let allowed = sched_getaffinity(Pid::from_raw(0)).map(|set| {
        (0..CpuSet::count())
            .filter(|&i| set.is_set(i).unwrap_or(false))
            .count()
    });
    allowed.unwrap_or(1).max(1)
}
