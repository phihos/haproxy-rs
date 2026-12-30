//! The processes of external checks: who waits for which, and their collection
//! when `SIGCHLD` says that one has ended. Waiting takes no descriptor.
//! C: extcheck.c: sigchld_handler(), pid_list_add(), pid_list_expire()

use std::collections::BTreeMap;
use std::io;

use nix::sys::signal::{Signal, kill};
use nix::sys::wait::{Id, WaitPidFlag, WaitStatus, waitid, waitpid};
use nix::unistd::Pid;
use parking_lot::Mutex;
use tokio::sync::oneshot::{Receiver, Sender, channel};

/// The exit code of a process, -1 of one which a signal has ended.
type Ended = io::Result<i32>;

/// The processes not yet collected. An entry leaves when its process is
/// collected, so there are no more than there are processes of ours.
static WAITED: Mutex<BTreeMap<i32, Sender<Ended>>> = Mutex::new(BTreeMap::new());

/// What has become of a process of ours, which collects it if it has ended.
fn collect(pid: Pid) -> Option<Ended> {
    match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
        Ok(WaitStatus::Exited(_, code)) => Some(Ok(code)),
        Ok(WaitStatus::Signaled(..)) => Some(Ok(-1)),
        Ok(_) => None,
        Err(errno) => Some(Err(errno.into())),
    }
}

/// Says how the process ends, once it does.
pub(super) fn watch(pid: Pid) -> Receiver<Ended> {
    let (say, ended) = channel();
    // Held over the look, so that `reap()` cannot come between.
    let mut waited = WAITED.lock();
    match collect(pid) {
        Some(end) => drop(say.send(end)),
        None => drop(waited.insert(pid.as_raw(), say)),
    }
    ended
}

/// Sends the signal if the process has not been collected, while which its
/// number cannot be another's.
pub(super) fn signal(pid: Pid, signal: Signal) {
    if WAITED.lock().contains_key(&pid.as_raw()) {
        let _ = kill(pid, signal);
    }
}

/// Collects the processes which have ended. Call it on `SIGCHLD`.
pub(crate) fn reap() {
    let mut waited = WAITED.lock();
    let peek = WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT;
    // One at a time, as the kernel names them: what has ended need not be
    // looked for among what has not.
    while !waited.is_empty()
        && let Ok(Some(pid)) = waitid(Id::All, peek).map(|status| status.pid())
    {
        let Some(say) = waited.remove(&pid.as_raw()) else {
            // Someone else's, which stays in front until it has been waited
            // for: look at each of ours instead.
            let ours: Vec<i32> = waited.keys().copied().collect();
            for pid in ours {
                if let Some(end) = collect(Pid::from_raw(pid))
                    && let Some(say) = waited.remove(&pid)
                {
                    let _ = say.send(end);
                }
            }
            return;
        };
        match collect(pid) {
            Some(end) => drop(say.send(end)),
            None => {
                waited.insert(pid.as_raw(), say);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::time::Duration;

    use super::*;

    fn run(script: &str) -> Pid {
        let child = Command::new("/bin/sh").args(["-c", script]).spawn();
        let id = child.expect("a shell").id();
        Pid::from_raw(i32::try_from(id).expect("a process number"))
    }

    /// There is no `SIGCHLD` here, so `reap()` is called until it is done.
    fn end(mut ended: Receiver<Ended>) -> i32 {
        for _ in 0..2000 {
            reap();
            if let Ok(end) = ended.try_recv() {
                return end.expect("a status");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("the process was not collected");
    }

    #[test]
    fn a_process_is_collected_with_its_code_also_behind_one_of_another() {
        // Another's, which ends first and is not watched.
        let mut other = Command::new("/bin/true").spawn().expect("true");
        let exits = watch(run("exit 3"));
        let killed = watch(run("kill -KILL $$"));
        assert_eq!(end(exits), 3);
        assert_eq!(end(killed), -1);
        assert!(other.wait().expect("its own to wait for").success());
    }
}
