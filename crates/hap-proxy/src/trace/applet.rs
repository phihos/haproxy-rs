//! The lines of the source `applet` which say how an applet's answer ends.
//! Ours has no appctx: what C says of its buffers and flags is not written,
//! and every verbosity but `quiet` shows what `clean` shows.
//! C: applet.c: appctx_rcv_buf(), task_process_applet(), applet_trace()

use super::{Context, Place, level, say, source};
use crate::runtime::Shared;

pub(crate) const SOURCE: usize = source::APPLET;

/// `APPLET_EV_RECV | APPLET_EV_BLK`
const EVENTS: u64 = 1 << 6 | 1 << 8;

/// How the answer ends, which decides where C says it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// With its data, taken by the stream.
    Taken,
    /// Outside of a transfer: a session left by `quit`.
    Quit,
    /// The client closed before the applet had anything to say.
    Closed,
}

/// The applet `name` has more to say than has been taken.
pub(crate) fn more(shared: &Shared, name: &[u8], htx: bool) {
    let message = "waiting for more data from applet";
    state(shared, "src/applet.c:566", message, name, htx);
}

fn state(shared: &Shared, at: &'static str, message: &str, name: &[u8], htx: bool) {
    if !shared.logs.trace.on(SOURCE) {
        return;
    }
    let place = Place {
        source: SOURCE,
        level: level::STATE,
        events: EVENTS,
        at,
        function: None,
    };
    say(shared, &place, &Context::default(), message, |_, line| {
        line.extend_from_slice(b" : [");
        line.extend_from_slice(name);
        let mode: &[u8] = if htx { b",HTX" } else { b",TCP" };
        line.extend_from_slice(mode);
        line.extend_from_slice(b"] SC=(EST,EST)");
    });
}

/// The applet `name` of a stream in HTTP mode, or not, is over.
pub(crate) fn ended(shared: &Shared, name: &[u8], htx: bool, how: End) {
    if !shared.logs.trace.on(SOURCE) {
        return;
    }
    let (eoi, eos) = match how {
        End::Taken => (Some("src/applet.c:573"), "src/applet.c:577"),
        End::Quit => (Some("src/applet.c:972"), "src/applet.c:976"),
        End::Closed => (None, "src/applet.c:976"),
    };
    let lines = eoi
        .map(|at| (at, "report EOI to SE"))
        .into_iter()
        .chain([(eos, "report EOS to SE")]);
    for (at, message) in lines {
        state(shared, at, message, name, htx);
    }
}
