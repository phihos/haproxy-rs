//! The lines of the source `acme`: those of the level `user`, which are all C
//! says above `data`. The dumps of requests and answers are not written.
//! C: acme.c: acme_trace()

use std::io::Write as _;

use super::{Context, Place, level, source, write};
use crate::runtime::Shared;

pub(crate) const SOURCE: usize = source::ACME;

/// `ACME_EV_*`
mod event {
    pub const SCHED: u64 = 1 << 0;
    pub const NEW: u64 = 1 << 1;
    pub const TASK: u64 = 1 << 2;
    pub const REQ: u64 = 1 << 3;
}

/// What a task is at.
#[derive(Clone, Copy)]
pub(crate) struct Task {
    /// Stands for `ctx`.
    pub id: usize,
    /// Its answer has come.
    pub answered: bool,
    /// The name of its state in C.
    pub state: &'static str,
}

enum Said<'a> {
    Scheduled,
    Started(Task, &'a [u8]),
    Handled(Task),
    Asked(Task, &'a [u8]),
}

/// The scheduler finds a certificate to renew.
pub(crate) fn scheduled(shared: &Shared) {
    say(shared, Said::Scheduled);
}

pub(crate) fn started(shared: &Shared, task: Task, certificate: &[u8]) {
    say(shared, Said::Started(task, certificate));
}

/// The task runs.
pub(crate) fn handled(shared: &Shared, task: Task) {
    say(shared, Said::Handled(task));
}

/// A POST-as-GET of `url`.
pub(crate) fn asked(shared: &Shared, task: Task, url: &[u8]) {
    say(shared, Said::Asked(task, url));
}

fn say(shared: &Shared, said: Said<'_>) {
    if !shared.logs.trace.on(SOURCE) {
        return;
    }
    let (events, at, message, task) = match said {
        Said::Scheduled => (
            event::SCHED,
            "src/acme.c:3320",
            "ACME Scheduling start",
            None,
        ),
        Said::Started(task, _) => (event::NEW, "src/acme.c:3529", "ACME Task start", Some(task)),
        Said::Handled(task) => (
            event::TASK,
            "src/acme.c:2711",
            "ACME Task Handle",
            Some(task),
        ),
        Said::Asked(task, _) => (event::REQ, "src/acme.c:1976", "POST-as-GET    ", Some(task)),
    };
    let place = Place {
        source: SOURCE,
        level: level::USER,
        events,
        at,
        function: None,
    };
    let context = Context {
        own: task.map_or(0, |t| t.id),
        ..Context::default()
    };
    write(shared, &place, &context, |shown, line| {
        line.extend_from_slice(message.as_bytes());
        // Nothing but the message in `clean`.
        if shown.verbosity <= 1 {
            return;
        }
        line.extend_from_slice(b" :");
        let Some(task) = task else {
            return;
        };
        let _ = write!(line, " acme_ctx={:#x}", task.id);
        if let Said::Started(_, certificate) = said {
            line.extend_from_slice(b", crt=");
            line.extend_from_slice(certificate);
            return;
        }
        let http = if task.answered { "RES" } else { "REQ" };
        let _ = write!(line, ", http_st: ACME_HTTP_{http}, st: {}", task.state);
        if let Said::Asked(_, url) = said {
            line.extend_from_slice(b" url: ");
            line.extend_from_slice(url);
        }
    });
}
