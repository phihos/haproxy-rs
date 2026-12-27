//! What the forked worker does differently from a standalone process: the
//! socket it has to its master, and telling the master that it serves.
//! C: haproxy.c: the `MODE_MWORKER` parts of `main()`

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use hap_config::diag::{Diagnostics, StartupLog};
use hap_config::env::Environment;
use hap_config::parse::Parser;

use super::logs::SharedLog;

/// How long the master may take to acknowledge.
const ACKNOWLEDGEMENT: Duration = Duration::from_secs(2);

pub struct Worker {
    /// Its end of the socket pair to the master, which the listener of the
    /// `master-socket` takes.
    ipc: RawFd,
    /// The same for sending: the threads share the listener by duplicates and
    /// close the descriptor itself.
    sender: OwnedFd,
    /// The master's ends of the pairs to the earlier workers, which lead to
    /// them for as long as this one has not taken over.
    old_ipc: Vec<RawFd>,
    log: SharedLog,
    pub daemon: bool,
    pub master_id: Vec<u8>,
    /// What it adds to `maxsock`.
    pub extra_fds: usize,
}

impl Worker {
    pub(super) fn new(
        ipc: RawFd,
        sender: OwnedFd,
        old_ipc: Vec<RawFd>,
        log: SharedLog,
        daemon: bool,
        master_id: Vec<u8>,
        extra_fds: usize,
    ) -> Worker {
        Worker {
            extra_fds,
            master_id,
            ipc,
            sender,
            old_ipc,
            log,
            daemon,
        }
    }

    /// Adds the `master-socket` line, ahead of the `stats socket` lines of the
    /// configuration. False after its alerts.
    pub fn add_master_socket(
        &self,
        parser: &mut Parser,
        env: &mut Environment,
        diag: &mut Diagnostics,
    ) -> bool {
        let address = format!("sockpair@{}", self.ipc);
        let Some(mut line) = parser.master_cli_line(address.as_bytes(), env, diag) else {
            return false;
        };
        line.expose_listeners = true;
        line.unstoppable = true;
        // One listener, however many thread groups there are.
        line.threads.pin_first_of_group_one();
        let stats = &mut parser.global.stats;
        stats.frontend = true;
        stats.sockets.insert(0, line);
        true
    }

    /// Once the listeners of the old workers have been taken over.
    pub fn forget_old(&mut self) {
        for fd in self.old_ipc.drain(..) {
            super::close(fd);
        }
    }

    /// Tells the master that this worker serves (`_send_status READY`).
    fn send_ready(&self) -> Result<(), String> {
        let failed = |error: io::Error| {
            let error = hap_config::text::os_error(&error);
            format!("Cannot create socketpair to update the new worker state: {error}")
        };
        let (theirs, mut ours) = UnixStream::pair().map_err(failed)?;
        hap_net::send_fd(self.sender.as_raw_fd(), &theirs.as_raw_fd()).map_err(|_| {
            format!(
                "Cannot transfer connection fd {} over the sockpair@{}",
                theirs.as_raw_fd(),
                self.ipc
            )
        })?;
        let message = format!("_send_status READY {}\n", std::process::id());
        ours.write_all(message.as_bytes())
            .map_err(|_| "Failed to send READY status to master".to_owned())?;
        // The master has taken the other end once it answers; closing it
        // before could lose it on some systems.
        let _ = ours.shutdown(Shutdown::Write);
        let _ = ours.set_read_timeout(Some(ACKNOWLEDGEMENT));
        let _ = ours.read(&mut [0]);
        Ok(())
    }

    /// Reports to the master and returns the startup log as it then is, which
    /// is this worker's own. Ends the process if the master cannot be told.
    pub fn ready(self, invoked: &str) -> StartupLog {
        if let Err(message) = self.send_ready() {
            eprintln!(
                "[ALERT]    ({}) : [{invoked}.main()] {message}",
                std::process::id()
            );
            std::process::exit(1);
        }
        self.log.read()
    }
}
