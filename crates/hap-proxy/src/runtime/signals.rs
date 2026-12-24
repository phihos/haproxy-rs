//! The signals the main thread takes. `SIGINT` and `SIGTERM` are left alone:
//! they end the process by signal.

use nix::sys::signal::{SigSet, Signal};

/// What a signal asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signals {
    SoftStop,
    Pause,
    Resume,
    /// `SIGHUP` and `SIGQUIT`, whose dumps are not there yet.
    Ignored,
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

impl Signals {
    pub fn wait() -> Signals {
        match handled().wait() {
            Ok(Signal::SIGUSR1) => Signals::SoftStop,
            Ok(Signal::SIGTTOU) => Signals::Pause,
            Ok(Signal::SIGTTIN) => Signals::Resume,
            _ => Signals::Ignored,
        }
    }
}
