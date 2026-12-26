//! What a process gives up once its sockets are bound, and what it leaves
//! behind for others to find it: pid file, signals to old processes, chroot,
//! user and group, the terminal.

use std::ffi::OsStr;
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use hap_config::diag::Diagnostics;
use nix::errno::Errno;
use nix::sched::{CloneFlags, unshare};
use nix::sys::prctl;
use nix::sys::resource::{RLIM_INFINITY, Resource, setrlimit};
use nix::sys::signal::{Signal, kill};
use nix::unistd::{self, Gid, Pid, Uid};

use crate::listeners::OldProcesses;

/// The processes `-sf` and `-st` name.
pub struct OldPids {
    pids: Vec<i32>,
    /// `-st`
    terminate: bool,
}

impl OldPids {
    pub fn new(pids: &[i32], terminate: bool) -> Self {
        Self {
            pids: pids.to_vec(),
            terminate,
        }
    }

    /// `tell_old_pids()`: how many got the signal.
    fn tell(&self, signal: Signal) -> usize {
        let reached = |&&pid: &&i32| kill(Pid::from_raw(pid), signal).is_ok();
        self.pids.iter().filter(reached).count()
    }

    /// Ends them, once the new process has taken over.
    pub fn finish(&self) {
        let signal = if self.terminate {
            Signal::SIGTERM
        } else {
            Signal::SIGUSR1
        };
        self.tell(signal);
    }
}

impl OldProcesses for OldPids {
    fn any(&self) -> bool {
        !self.pids.is_empty()
    }

    fn pause(&mut self) -> usize {
        self.tell(Signal::SIGTTOU)
    }

    fn resume(&mut self) {
        self.tell(Signal::SIGTTIN);
    }
}

/// `handle_pidfile()`: replaces `path` with a file naming this process.
pub fn write_pid_file(path: &[u8]) -> io::Result<()> {
    let path = Path::new(OsStr::from_bytes(path));
    let _ = fs::remove_file(path);
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(path)?;
    // C does not look at what becomes of the write.
    let _ = file.write_all(format!("{}\n", std::process::id()).as_bytes());
    Ok(())
}

/// Where `chroot` goes.
pub enum Root<'a> {
    /// The directory of a `chroot` line; `auto` is an empty one made now.
    Configured(&'a [u8]),
    /// An empty directory, without complaint if that fails.
    Opportunistic,
}

/// Maps the user and group onto themselves in a new user namespace, so that
/// `setuid()` to them still works there.
fn map_user_namespace(uid: Option<u32>, gid: Option<u32>, euid: Uid, egid: Gid) {
    let write = |file: &str, text: String| {
        OpenOptions::new()
            .write(true)
            .open(file)
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .is_ok()
    };
    if uid.is_some_and(|u| u > 0) && !write("/proc/self/uid_map", format!("{euid} {euid} 1\n")) {
        return;
    }
    if gid.is_some_and(|g| g > 0) {
        // Older kernels have no such file.
        write("/proc/self/setgroups", "deny".into());
        write("/proc/self/gid_map", format!("{egid} {egid} 1\n"));
    }
}

/// `do_chroot()`. The error is the message, unless failure is expected.
pub fn chroot(
    root: Root,
    program: &[u8],
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<(), Option<Vec<u8>>> {
    let (configured, automatic) = match root {
        Root::Configured(path) => (Some(path), path == b"auto" || path == b"opportunistic"),
        Root::Opportunistic => (None, true),
    };
    let quiet = configured.is_none_or(|path| path == b"opportunistic");
    let alert = |parts: &[&[u8]]| {
        (!quiet).then(|| [&b"["[..], program, b".main()] ", &parts.concat()].concat())
    };
    let mut entered = Ok(());
    let (directory, target): (PathBuf, PathBuf) = if automatic {
        let template = "/tmp/haproxy.XXXXXX";
        let Ok(made) = unistd::mkdtemp(template) else {
            return Err(alert(&[
                b"Cannot create(",
                template.as_bytes(),
                b") for chroot auto.",
            ]));
        };
        entered = unistd::chdir(&made);
        // The working directory keeps it alive.
        let _ = fs::remove_dir(&made);
        (made, ".".into())
    } else {
        let path = PathBuf::from(OsStr::from_bytes(configured.unwrap_or_default()));
        (path.clone(), path)
    };
    let mut changed = match entered {
        Ok(()) if target != Path::new("/") => unistd::chroot(&target),
        _ => Ok(()),
    };
    // Without the privilege, a user namespace may still grant it.
    if changed == Err(Errno::EPERM) {
        let (euid, egid) = (Uid::effective(), Gid::effective());
        if unshare(CloneFlags::CLONE_NEWUSER).is_ok() {
            map_user_namespace(uid, gid, euid, egid);
            changed = unistd::chroot(&target);
        }
    }
    if entered.is_ok() && changed.is_ok() {
        entered = unistd::chdir("/");
    }
    if entered.is_err() || changed.is_err() {
        return Err(alert(&[
            b"Cannot chroot(",
            directory.as_os_str().as_bytes(),
            b").",
        ]));
    }
    Ok(())
}

/// `set_identity()`. `None` after the alert of a failure.
pub fn set_identity(
    uid: Option<u32>,
    gid: Option<u32>,
    program: &[u8],
    diag: &mut Diagnostics,
) -> Option<()> {
    let line = |text: String| [&b"["[..], program, b".main()] ", text.as_bytes()].concat();
    if let Some(gid) = gid.filter(|&g| g > 0) {
        if unistd::getgroups().is_ok_and(|g| !g.is_empty()) && unistd::setgroups(&[]).is_err() {
            diag.warning(line(
                "Failed to drop supplementary groups. Using 'gid'/'group' without 'uid'/'user' is \
                 generally useless."
                    .into(),
            ));
        }
        if unistd::setgid(Gid::from_raw(gid)).is_err() {
            diag.alert(line(format!("Cannot set gid {}.", gid as i32)));
            return None;
        }
    }
    if let Some(uid) = uid.filter(|&u| u > 0)
        && unistd::setuid(Uid::from_raw(uid)).is_err()
    {
        diag.alert(line(format!("Cannot set uid {}.", uid as i32)));
        return None;
    }
    Some(())
}

/// Whether the process has `CAP_NET_ADMIN` or `CAP_NET_RAW`.
pub fn may_administer_network() -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let effective = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok());
    // CAP_NET_ADMIN is bit 12 and CAP_NET_RAW bit 13.
    effective.is_some_and(|set| set & (3 << 12) != 0)
}

/// Asks for core dumps (`set-dumpable`). `None` when a limit that `strict`
/// insists on cannot be raised.
pub fn make_dumpable(strict: bool, program: &[u8], diag: &mut Diagnostics) -> Option<()> {
    let line = |text: &str| [&b"["[..], program, b".main()] ", text.as_bytes()].concat();
    for (resource, what) in [
        (Resource::RLIMIT_FSIZE, "maximum file size."),
        (Resource::RLIMIT_CORE, "core dump size."),
    ] {
        if setrlimit(resource, RLIM_INFINITY, RLIM_INFINITY).is_err() {
            let message = line(&format!("Failed to set the raise the {what}"));
            if strict {
                diag.alert(message);
                return None;
            }
            diag.warning(message);
        }
    }
    if prctl::set_dumpable(true).is_err() {
        diag.warning(line(
            "Failed to set the dumpable flag, no core will be dumped.",
        ));
    }
    Some(())
}

/// `/dev/null` for [`detach_stdio`], to be opened while it can be reached: a
/// process in a chroot no longer finds it.
pub fn null_device() -> Option<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .ok()
}

/// `stdio_quiet()`: detaches the three standard descriptors.
pub fn detach_stdio(null: Option<&File>) {
    if let Some(null) = null {
        let _ = unistd::dup2_stdin(null);
        let _ = unistd::dup2_stdout(null);
        let _ = unistd::dup2_stderr(null);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_file_is_replaced() {
        let path = std::env::temp_dir().join(format!("pid-{}", std::process::id()));
        fs::write(&path, "something longer than a pid\n").expect("file");
        write_pid_file(path.as_os_str().as_bytes()).expect("pid file");
        let text = fs::read_to_string(&path).expect("file");
        assert_eq!(text, format!("{}\n", std::process::id()));
        let _ = fs::remove_file(&path);
        assert!(write_pid_file(b"/nonexistent/pid").is_err());
    }

    #[test]
    fn old_processes_are_counted_when_reached() {
        let mut child = std::process::Command::new("sleep")
            .arg("10")
            .spawn()
            .expect("sleep");
        let mut old = OldPids::new(&[child.id() as i32, i32::MAX], true);
        assert!(old.any());
        old.finish();
        let status = child.wait().expect("child");
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(15)
        );
        assert_eq!(old.pause(), 0);
    }
}
