//! Sockets of other network namespaces.
//! C: namespace.c: netns_init(), my_socketat()

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;

use hap_core::netns::{Files, Netns};
use nix::sched::{CloneFlags, setns};

/// Opens the files of the namespaces of the table and that of our own, while
/// `/var/run/netns` and `/proc` can still be reached. The error is which could
/// not be opened: `None` is our own.
pub fn open(table: &[Arc<Netns>]) -> Result<(), Option<Vec<u8>>> {
    if table.is_empty() {
        return Ok(());
    }
    let own = format!("/proc/{}/ns/net", std::process::id());
    let original = Arc::new(OwnedFd::from(File::open(own).map_err(|_| None)?));
    for netns in table {
        let path = [b"/var/run/netns/", &netns.name[..]].concat();
        let file = File::open(OsStr::from_bytes(&path)).map_err(|_| Some(netns.name.clone()))?;
        netns.set_files(Files {
            own: file.into(),
            original: original.clone(),
        });
    }
    Ok(())
}

/// Brings the thread back to the namespace it came from when dropped.
struct Entered<'a>(&'a Files);

impl Drop for Entered<'_> {
    fn drop(&mut self) {
        for _ in 0..100 {
            if setns(&self.0.original, CloneFlags::CLONE_NEWNET).is_ok() {
                return;
            }
            std::thread::yield_now();
        }
        // Every socket this thread made from now on would be of the wrong
        // namespace.
        std::process::abort();
    }
}

/// Runs `make`, which makes a socket, in `netns`. The thread is back in its own
/// namespace when this returns, however `make` ends. `make` cannot await, so
/// nothing else runs on the thread meanwhile.
pub(crate) fn within<T>(
    netns: Option<&Netns>,
    make: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let Some(files) = netns.and_then(Netns::files) else {
        return make();
    };
    setns(&files.own, CloneFlags::CLONE_NEWNET)?;
    let _entered = Entered(files);
    make()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn here() -> std::path::PathBuf {
        std::fs::read_link("/proc/thread-self/ns/net").expect("our namespace")
    }

    /// Without privileges entering fails and nothing is made; with them the
    /// namespace is entered and left again, also after a panic.
    #[test]
    fn comes_back() {
        let ours = here();
        let own = || OwnedFd::from(File::open("/proc/thread-self/ns/net").expect("ns"));
        let netns = Netns::new(b"x");
        netns.set_files(Files {
            own: own(),
            original: Arc::new(own()),
        });
        let failing = || within::<()>(Some(&netns), || Err(io::ErrorKind::Other.into()));
        assert!(failing().is_err());
        assert_eq!(here(), ours);
        let _ = std::panic::catch_unwind(|| within::<()>(Some(&netns), || panic!("make")));
        assert_eq!(here(), ours);
    }
}
