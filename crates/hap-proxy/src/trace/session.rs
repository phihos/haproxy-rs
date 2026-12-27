//! The lines of the source `session`: a session begins and ends.
//! C: session.c: session_new(), session_free()

use super::{Context, Place, level, write};
use crate::runtime::Shared;

pub(crate) const SOURCE: usize = super::source::SESSION;

/// `sess_new`
const NEW: u64 = 1;
/// `sess_end`
const END: u64 = 2;

/// Which session, and what it came through. The numbers are those of
/// [`Context`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Traced {
    pub session: usize,
    pub frontend: usize,
    pub listener: usize,
}

/// The three lines of the function `function`: entering, what it does with the
/// session, leaving. Only the middle one knows which session that is.
fn lines(
    shared: &Shared,
    traced: Traced,
    events: u64,
    function: &'static str,
    at: [&'static str; 3],
    what: &str,
) {
    let [entering, doing, leaving] = at;
    let outer = |at| Place {
        source: SOURCE,
        level: level::DEVELOPER,
        events,
        at,
        function: Some(function),
    };
    let none = Context::default();
    write(shared, &outer(entering), &none, |_, line| {
        line.extend_from_slice(b"entering");
    });
    let place = Place {
        source: SOURCE,
        level: level::STATE,
        events,
        at: doing,
        function: None,
    };
    let context = Context {
        session: traced.session,
        frontend: traced.frontend,
        listener: traced.listener,
        ..none
    };
    write(shared, &place, &context, |_, line| {
        line.extend_from_slice(what.as_bytes());
    });
    write(shared, &outer(leaving), &none, |_, line| {
        line.extend_from_slice(b"leaving");
    });
}

/// The session of an applet which connects for the process, of no listener.
/// `at` is something of it which stays where it is while it lasts.
pub(crate) fn internal<T>(at: &T, frontend: usize) -> Traced {
    Traced {
        session: std::ptr::from_ref(at).addr(),
        frontend,
        listener: 0,
    }
}

#[inline]
pub(crate) fn opened(shared: &Shared, traced: impl FnOnce() -> Traced) {
    if shared.logs.trace.on(SOURCE) {
        let at = ["src/session.c:78", "src/session.c:114", "src/session.c:116"];
        lines(shared, traced(), NEW, "session_new", at, "new session");
    }
}

#[inline]
pub(crate) fn closed(shared: &Shared, traced: impl FnOnce() -> Traced) {
    if shared.logs.trace.on(SOURCE) {
        let at = [
            "src/session.c:130",
            "src/session.c:131",
            "src/session.c:171",
        ];
        lines(
            shared,
            traced(),
            END,
            "session_free",
            at,
            "releasing session",
        );
    }
}
