//! What the mux does, told to the caller as it happens: its traces are made of this.

use std::rc::Rc;

use super::Mux;

/// Is given the mux as it is at that moment, what happens, and the stream it is about, which may not exist.
pub type Watch = Rc<dyn Fn(&Mux, Step, Option<u64>)>;

/// One step of the mux. The names follow what C says at the step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    Created,
    Releasing,
    InitRemote,
    InitIntermediary,
    OpenLocal,
    Opening,
    ClosingLocal,
    ClosingRemote,
    /// The stream is over, told when it is closed by what comes from the peer.
    PurgeReceived,
    /// ... by what was sent.
    PurgeSent,
    /// ... by a RESET_STREAM or STOP_SENDING of the peer.
    PurgeReset,
    /// ... by a frame of ours which ends it.
    PurgeEnds,
    Purging,
    SentDone,
    ConnectionFull,
    StreamFull,
    ResettingFrames,
    ResetStream,
    AbortRead,
    Receiving,
    MaxData,
    MaxStreamData,
    MaxStreams,
    ReceiveReset,
    ReceiveStopSending,
    IgnoreStopSending,
    Sending,
    InvalidMaxStreams,
    ReceiveOnly,
    SendOnly,
    /// A RESET_STREAM for one which only we send on.
    ResetSendOnly,
    LocalNotCreated,
    StreamLimit,
    FinalSize,
    FlowControl,
    Overlap,
    ResetRejected,
    ResetFinalSize,
    ResetFlowControl,
    StopRejected,
}

/// Tells a watcher while one is there. `$stream`, whose borrow of the mux has
/// to end for that, is then looked up again: only then, so that a mux nobody
/// watches makes no lookup more.
macro_rules! tell_holding {
    ($mux:expr, $stream:ident, $id:expr, $gone:expr, $told:expr) => {
        if $mux.watch.is_some() {
            $told;
            let Some(again) = $mux.streams.get_mut(&$id) else {
                $gone
            };
            $stream = again;
        }
    };
}
pub(super) use tell_holding;

impl Mux {
    /// Has `watch` told what happens from now.
    pub fn watch(&mut self, watch: Option<Watch>) {
        self.watch = watch;
    }

    pub fn watched(&self) -> bool {
        self.watch.is_some()
    }

    /// Tells of what goes with the connection, which is not done stream by
    /// stream (`qcc_release()`).
    pub fn tell_release(&self) {
        if self.watch.is_some() {
            for &id in self.streams.keys() {
                self.tell(Step::Releasing, Some(id));
            }
            self.tell(Step::ResettingFrames, None);
        }
    }

    #[inline]
    pub(super) fn tell(&self, step: Step, id: Option<u64>) {
        if self.watch.is_some() {
            self.tell_watcher(step, id);
        }
    }

    #[cold]
    #[inline(never)]
    fn tell_watcher(&self, step: Step, id: Option<u64>) {
        if let Some(watch) = &self.watch {
            watch(self, step, id);
        }
    }
}
