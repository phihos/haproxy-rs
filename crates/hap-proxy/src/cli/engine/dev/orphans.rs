//! `debug dev fd`: the open descriptors which are none of the proxy's sockets,
//! as far as `/proc` tells.
//! C: debug.c: debug_iohandler_fd

use std::fmt::Write as _;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

use hap_config::bind::AccessLevel;

use crate::cli::command::{Answer, Args, Client, Reply};
use crate::runtime::current_thread;

const CLOEXEC: u32 = 0o2_000_000;

/// What `fcntl()` and `fstat()` say of `fd`, as C writes it; `None` for one
/// which is not open or is a socket of the proxy's own.
fn line(fd: i32) -> Option<String> {
    let path = format!("/proc/self/fd/{fd}");
    let meta = fs::metadata(&path).ok()?;
    let kind = meta.file_type();
    if kind.is_socket() && fd > 2 {
        return None;
    }
    let target = fs::read_link(&path).unwrap_or_default();
    let target = target.as_os_str().as_bytes();
    let kind = if target.starts_with(b"/dev/pts/") || target.starts_with(b"/dev/tty") {
        "tty."
    } else if kind.is_file() {
        // Such a file has no type in its mode; the others are epoll and the
        // like.
        match target {
            b"anon_inode:[eventpoll]" => "epol",
            t if t.starts_with(b"anon_inode:") => "????",
            _ => "file",
        }
    } else if kind.is_dir() {
        "dir."
    } else if kind.is_char_device() {
        "chr."
    } else if kind.is_block_device() {
        "blk."
    } else if kind.is_fifo() {
        "pipe"
    } else if kind.is_socket() {
        "sock"
    } else if target == b"anon_inode:[eventpoll]" {
        "epol"
    } else {
        "????"
    };
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).ok()?;
    let flags = info.lines().find_map(|l| l.strip_prefix("flags:"))?;
    let flags = u32::from_str_radix(flags.trim(), 8).ok()?;
    let cloexec = flags & CLOEXEC != 0;
    let mut out = format!(
        "{fd:5} type={kind} mod={:04o} dev={} siz={} uid={} gid={} fs={} ino={} getfd={}+0",
        meta.mode() & 0o7777,
        hex(meta.rdev()),
        hex(meta.size()),
        meta.uid(),
        meta.gid(),
        hex(meta.dev()),
        hex(meta.ino()),
        if cloexec { "cloex" } else { "" },
    );
    status_flags(&mut out, flags & !CLOEXEC, cloexec);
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

fn status_flags(out: &mut String, flags: u32, cloexec: bool) {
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
    for bit in (2..32).map(|at| 1u32 << at) {
        for (flag, name) in names {
            if flags & bit != 0 && u32::try_from(flag) == Ok(bit) {
                let _ = write!(out, ",{name}");
            }
        }
    }
}

pub(in crate::cli) fn fd(client: &mut Client, _: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    let group = current_thread().group + 1;
    let mut out = format!("# current tgid: {group}\n");
    let mut open: Vec<i32> = fs::read_dir("/proc/self/fd")
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    open.sort_unstable();
    for fd in open {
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
        status_flags(&mut out, (libc::O_APPEND | libc::O_NONBLOCK) as u32, false);
        assert_eq!(out, " getfl=O_RDONLY,O_APPEND");
        out.clear();
        status_flags(&mut out, 0, true);
        assert_eq!(out, "");
    }
}
