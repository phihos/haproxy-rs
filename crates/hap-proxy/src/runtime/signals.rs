//! The signals the main thread takes, and its wait for them. `SIGINT` and
//! `SIGTERM` are left alone: they end the process by signal.

use std::io::PipeReader;
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::signal::{SigSet, Signal};
use nix::sys::signalfd::{SfdFlags, SignalFd};

/// What the main thread waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// `SIGUSR1`
    SoftStop,
    /// `SIGTTOU`
    Pause,
    /// `SIGTTIN`
    Resume,
    /// `SIGHUP`
    Dump,
    /// `SIGCHLD`: a process of an external check has ended.
    Child,
    /// Every thread has ended.
    Ended,
    /// The time it was given has come.
    Due,
}

fn handled() -> SigSet {
    let mut set = SigSet::empty();
    for signal in [
        Signal::SIGUSR1,
        Signal::SIGUSR2,
        Signal::SIGTTOU,
        Signal::SIGTTIN,
        Signal::SIGHUP,
        Signal::SIGQUIT,
        Signal::SIGCHLD,
    ] {
        set.add(signal);
    }
    set
}

/// Keeps the handled signals for [`Signals::wait`]. Call it before any thread
/// starts, so that all inherit it.
pub fn block_signals() {
    // It fails only for a wrong argument.
    let _ = handled().thread_block();
}

pub struct Signals(SignalFd);

impl Signals {
    pub fn new() -> std::io::Result<Signals> {
        let flags = SfdFlags::SFD_NONBLOCK | SfdFlags::SFD_CLOEXEC;
        Ok(Signals(SignalFd::with_flags(&handled(), flags)?))
    }

    /// Waits for a signal, for the threads to end, which closes the other end
    /// of `ended`, or until `due`. `SIGQUIT`, on which C only frees its
    /// pools, and `SIGUSR2` are taken and say nothing.
    pub fn wait(&self, ended: &PipeReader, due: Option<Instant>) -> Event {
        loop {
            let left = due.map(|due| due.saturating_duration_since(Instant::now()));
            if left == Some(Duration::ZERO) {
                return Event::Due;
            }
            // Rounded up, or it would wake just before the time.
            let timeout = left.map_or(PollTimeout::NONE, |left| {
                let millis = left.as_micros().div_ceil(1000);
                PollTimeout::try_from(millis).unwrap_or(PollTimeout::MAX)
            });
            let mut fds = [
                PollFd::new(self.0.as_fd(), PollFlags::POLLIN),
                PollFd::new(ended.as_fd(), PollFlags::POLLIN),
            ];
            // Interrupted or not, both are looked at.
            let _ = poll(&mut fds, timeout);
            let gone = fds[1].any().unwrap_or(false);
            while let Ok(Some(info)) = self.0.read_signal() {
                let signal = i32::try_from(info.ssi_signo).map(Signal::try_from);
                match signal {
                    Ok(Ok(Signal::SIGUSR1)) => return Event::SoftStop,
                    Ok(Ok(Signal::SIGTTOU)) => return Event::Pause,
                    Ok(Ok(Signal::SIGTTIN)) => return Event::Resume,
                    Ok(Ok(Signal::SIGHUP)) => return Event::Dump,
                    Ok(Ok(Signal::SIGCHLD)) => return Event::Child,
                    _ => {}
                }
            }
            if gone {
                return Event::Ended;
            }
        }
    }
}
