//! `debug dev fd`: the open descriptors which are none of the proxy's sockets.
//! C: debug.c: debug_iohandler_fd

use std::fmt::Write as _;

use hap_config::bind::AccessLevel;

use crate::cli::command::{Answer, Args, Client, Reply};
use crate::runtime::current_thread;

/// Where `maxsock` is not known.
const HIGHEST: i32 = 65536;

/// The line C writes of `fd`; `None` for one which is not open or is a socket,
/// which are the proxy's own.
fn line(fd: i32) -> Option<String> {
    let is = hap_net::describe(fd)?;
    let format = is.mode & libc::S_IFMT;
    if format == libc::S_IFSOCK && fd > 2 {
        return None;
    }
    let kind = match format {
        _ if is.tty => "tty.",
        libc::S_IFREG => "file",
        libc::S_IFDIR => "dir.",
        libc::S_IFCHR => "chr.",
        libc::S_IFBLK => "blk.",
        libc::S_IFIFO => "pipe",
        libc::S_IFLNK => "link",
        libc::S_IFSOCK => "sock",
        _ if is.epoll => "epol",
        _ => "????",
    };
    let cloexec = is.fd_flags & libc::FD_CLOEXEC != 0;
    let mut out = format!(
        "{fd:5} type={kind} mod={:04o} dev={} siz={} uid={} gid={} fs={} ino={} getfd={}+{}",
        is.mode & 0o7777,
        hex(is.rdev),
        hex(is.size),
        is.uid,
        is.gid,
        hex(is.dev),
        hex(is.ino),
        if cloexec { "cloex" } else { "" },
        hex(u64::from((is.fd_flags & !libc::FD_CLOEXEC).unsigned_abs())),
    );
    status_flags(&mut out, is.status_flags, cloexec);
    out.push('\n');
    Some(out)
}

/// `%#llx`
fn hex(value: u64) -> String {
    match value {
        0 => "0".to_owned(),
        value => format!("{value:#x}"),
    }
}

fn status_flags(out: &mut String, flags: i32, cloexec: bool) {
    if flags == 0 {
        return;
    }
    // C reads the access mode from the descriptor's flags, not the file's.
    let _ = write!(
        out,
        " getfl={}",
        if cloexec { "O_WRONLY" } else { "O_RDONLY" }
    );
    let names = [
        (libc::O_CREAT, "O_CREAT"),
        (libc::O_EXCL, "O_EXCL"),
        (libc::O_NOCTTY, "O_NOCTTY"),
        (libc::O_TRUNC, "O_TRUNC"),
        (libc::O_APPEND, "O_APPEND"),
        (libc::O_ASYNC, "O_ASYNC"),
        (libc::O_DIRECT, "O_DIRECT"),
        (libc::O_NOATIME, "O_NOATIME"),
    ];
    for bit in (2..31).map(|at| 1i32 << at) {
        for (flag, name) in names {
            if flags & bit != 0 && flag == bit {
                let _ = write!(out, ",{name}");
            }
        }
    }
}

pub(in crate::cli) fn fd(client: &mut Client, _: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    let group = current_thread().group + 1;
    let mut out = format!("# current tgid: {group}\n");
    let highest = client.shared.max_fd.unwrap_or(HIGHEST);
    for fd in 0..highest {
        out.extend(line(fd));
    }
    Ok(Reply::Output(out.into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_as_c_names_them() {
        let mut out = String::new();
        status_flags(&mut out, libc::O_APPEND | libc::O_NONBLOCK, false);
        assert_eq!(out, " getfl=O_RDONLY,O_APPEND");
        out.clear();
        status_flags(&mut out, 0, true);
        assert_eq!(out, "");
    }
}
