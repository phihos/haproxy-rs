//! The traces of the running process: which source is on, what a line has to
//! pass to be written, and the line itself.
//! C: trace.c: __trace_enabled(), __trace()
//!
//! A source which is off costs the one load of [`Tracer::on`]. Who writes a
//! line asks that first and builds the [`Context`] and the text only then.

pub(crate) mod acme;
pub(crate) mod applet;
pub(crate) mod check;
pub(crate) mod fcgi;
pub(crate) mod h1;
pub(crate) mod h2;
pub(crate) mod haterm;
pub(crate) mod peers;
pub(crate) mod pt;
pub(crate) mod quic;
pub(crate) mod session;
pub(crate) mod spop;
pub(crate) mod ssl;

use std::io::Write as _;
use std::sync::atomic::{AtomicU32, Ordering};

use hap_config::proxy::logging::WireFormat;
use hap_config::sections::traces::{Run, Settings, SinkNames, Traces};
use parking_lot::Mutex;

use crate::log::{Clock, Header, Metadata, Sinks};
use crate::runtime::Shared;

/// How detailed a line is (`enum trace_level`).
pub(crate) mod level {
    pub const ERROR: usize = 0;
    pub const USER: usize = 1;
    pub const PROTO: usize = 2;
    pub const STATE: usize = 3;
    pub const DATA: usize = 4;
    pub const DEVELOPER: usize = 5;
}

/// The number of each source among [`Traces::sources`].
pub(crate) mod source {
    pub const H2: usize = 0;
    pub const FCGI: usize = 1;
    pub const SPOP: usize = 2;
    pub const ACME: usize = 3;
    pub const APPLET: usize = 12;
    pub const SSL: usize = 4;
    pub const H3: usize = 5;
    pub const H1: usize = 8;
    pub const QUIC: usize = 6;
    pub const QCM: usize = 7;
    pub const PEERS: usize = 10;
    pub const CHECK: usize = 11;
    pub const PT: usize = 14;
    pub const SESSION: usize = 15;
    pub const HATERM: usize = 16;
}

/// The settings of a source which its description of an object depends on
/// (`src->level`, `src->verbosity`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shown {
    /// 0 is `quiet`, 1 the source's first decoding (`clean`), and so on.
    pub verbosity: usize,
    pub level: usize,
}

/// What a line is about, as far as the writer knows: the objects a source can
/// be locked on, each told apart by a number which is not 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Context {
    pub listener: usize,
    pub frontend: usize,
    pub backend: usize,
    pub server: usize,
    pub session: usize,
    pub stream: usize,
    pub connection: usize,
    pub check: usize,
    pub qconn: usize,
    pub applet: usize,
    /// The argument of the source's own criterion (`h1s`, `fstrm`, ...).
    pub own: usize,
}

impl Context {
    /// What the criterion `word` of a `source` locks on.
    fn locked(&self, word: &str) -> usize {
        match word {
            "listener" => self.listener,
            "frontend" => self.frontend,
            "backend" => self.backend,
            "server" => self.server,
            "session" => self.session,
            "stream" => self.stream,
            "connection" => self.connection,
            "check" => self.check,
            "qconn" => self.qconn,
            "appctx" => self.applet,
            "thread" => crate::runtime::current_thread().index + 1,
            _ => self.own,
        }
    }
}

/// Where a line comes from (`TRACE_*`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Place {
    pub source: usize,
    pub level: usize,
    /// The bits of its events, numbered as the source lists them.
    pub events: u64,
    /// The C file and line which write it.
    pub at: &'static str,
    /// Named by the lines of the developer level.
    pub function: Option<&'static str>,
}

/// What is left to do for a line which passes.
#[derive(Debug, PartialEq, Eq)]
struct Passed {
    /// The sink's number.
    sink: Option<usize>,
    shown: Shown,
}

/// One bit for each source which has been awake at any time in this process:
/// what a multiplexer's many calls look at first, a load from a fixed place.
static EVER_AWAKE: AtomicU32 = AtomicU32::new(0);

/// Whether `source` may be on anywhere; [`Tracer::on`] says whether it is.
#[inline(always)]
pub(crate) fn armed(source: usize) -> bool {
    EVER_AWAKE.load(Ordering::Relaxed) & 1 << source != 0
}

fn mask(traces: &Traces) -> u32 {
    let mask = awake(traces);
    EVER_AWAKE.fetch_or(mask, Ordering::Relaxed);
    mask
}

/// The trace settings while the process runs.
#[derive(Debug)]
pub(crate) struct Tracer {
    /// One bit for each source which is not stopped or follows another.
    on: AtomicU32,
    traces: Mutex<Traces>,
}

fn awake(traces: &Traces) -> u32 {
    let awake = |s: &Settings| s.run != Run::Stopped || s.follow.is_some();
    let bits = traces.settings.iter().enumerate();
    bits.filter(|(_, s)| awake(s))
        .fold(0, |bits, (at, _)| bits | 1 << at)
}

impl Tracer {
    pub fn new(traces: Traces) -> Tracer {
        Tracer {
            on: AtomicU32::new(mask(&traces)),
            traces: Mutex::new(traces),
        }
    }

    /// Whether the source may write anything.
    #[inline(always)]
    pub fn on(&self, source: usize) -> bool {
        self.on.load(Ordering::Relaxed) & 1 << source != 0
    }

    /// The verbosity of `source`, for a line which below one is not written at
    /// all.
    pub fn verbosity(&self, source: usize) -> usize {
        self.traces.lock().settings[source].verbosity
    }

    /// Whether any of the sources whose bits are in `mask` may.
    #[inline]
    pub fn any(&self, mask: u32) -> bool {
        self.on.load(Ordering::Relaxed) & mask != 0
    }

    /// Reads or changes the settings.
    pub fn change<R>(&self, change: impl FnOnce(&mut Traces) -> R) -> R {
        let mut traces = self.traces.lock();
        let result = change(&mut traces);
        self.on.store(mask(&traces), Ordering::Relaxed);
        result
    }

    /// Whether the line of `place` is to be written. It locks the source on
    /// its object and starts, pauses and stops it on the way.
    fn judge(&self, place: &Place, context: &Context) -> Option<Passed> {
        let mut traces = self.traces.lock();
        let settings = &traces.settings[place.source];
        let origin = settings.follow;
        if settings.run == Run::Stopped && origin.is_none() {
            return None;
        }
        let [report, start, pause, stop] = settings.events;
        if (report | start | pause | stop) & place.events == 0 {
            return None;
        }
        let waiting = settings.run == Run::Waiting;
        if waiting {
            if start & place.events == 0 {
                return None;
            }
            traces.settings[place.source].run = Run::Running;
            self.on.store(mask(&traces), Ordering::Relaxed);
        }
        let settings = &traces.settings[place.source];
        let mut lock = None;
        if let Some(word) = settings.lock {
            let object = context.locked(word);
            if settings.locked != 0 && settings.locked != object {
                return None;
            }
            if settings.locked == 0 && settings.run == Run::Running {
                lock = Some(object);
            }
        }
        if let Some(origin) = origin {
            let origin = &traces.settings[origin];
            // C compares with what was found for this source where the other
            // one locks on nothing, which it never does while it holds one.
            let object = origin.lock.map(|word| context.locked(word));
            if origin.locked == 0 || object != Some(origin.locked) {
                return None;
            }
        }
        let settings = &mut traces.settings[place.source];
        if let Some(object) = lock {
            settings.locked = object;
        }
        let passed =
            (report & place.events != 0 && place.level <= settings.level).then_some(Passed {
                sink: settings.sink,
                shown: Shown {
                    verbosity: settings.verbosity,
                    level: settings.level,
                },
            });
        let next = match () {
            _ if stop & place.events != 0 => Some(Run::Stopped),
            _ if pause & place.events != 0 => Some(Run::Waiting),
            _ => None,
        };
        if let Some(next) = next {
            settings.locked = 0;
            settings.run = next;
            self.on.store(mask(&traces), Ordering::Relaxed);
        }
        passed
    }
}

/// What stands before the text: `[tt|source|level|where] function(): `. The
/// location keeps its last 13 bytes.
fn front(out: &mut Vec<u8>, thread: usize, name: &str, place: &Place) {
    let at = &place.at.as_bytes()[place.at.len().saturating_sub(13)..];
    let _ = write!(out, "[{:02}|{name}|{}|", thread % 100, place.level);
    out.extend_from_slice(at);
    out.extend_from_slice(b"] ");
    if let Some(function) = place.function {
        let _ = write!(out, "{function}(): ");
    }
}

/// Writes one `TRACE()` line: the text of the call and, unless the verbosity
/// is `quiet`, what the source says of its object. Ask [`Tracer::on`] first.
pub(crate) fn say(
    shared: &Shared,
    place: &Place,
    context: &Context,
    message: &str,
    about: impl FnOnce(Shown, &mut Vec<u8>),
) {
    write(shared, place, context, |shown, line| {
        line.extend_from_slice(message.as_bytes());
        if shown.verbosity != 0 {
            about(shown, line);
        }
    });
}

/// Writes the line of `place` if its source wants it; `text` gets the
/// source's settings. Ask [`Tracer::on`] first.
pub(crate) fn write(
    shared: &Shared,
    place: &Place,
    context: &Context,
    text: impl FnOnce(Shown, &mut Vec<u8>),
) {
    let Some(passed) = shared.logs.trace.judge(place, context) else {
        return;
    };
    let Some(sink) = passed.sink.and_then(|at| shared.logs.sinks.get(at)) else {
        return;
    };
    let mut line = Vec::with_capacity(128);
    let thread = crate::runtime::current_thread().index;
    let name = Traces::sources()[place.source].name;
    front(&mut line, thread, name, place);
    text(passed.shown, &mut line);
    // `LOG_HEADER_NONE`
    let header = Header {
        format: WireFormat::Unset,
        facility: 0,
        level: 0,
        meta: Metadata::default(),
        clock: Clock::now(shared.local_time),
    };
    sink.write(&header, usize::MAX, &line);
}

/// The sinks as `trace ... sink` of the command line sees them.
pub(crate) struct Running<'a>(pub &'a Sinks);

impl SinkNames for Running<'_> {
    fn choose(&mut self, name: &[u8]) -> Result<usize, Vec<u8>> {
        let missing = || [b"No such trace sink '", name, b"' \n"].concat();
        self.0.position(name).ok_or_else(missing)
    }

    fn listed(&self) -> Vec<(&[u8], &[u8])> {
        let list = self.0.list().iter();
        list.map(|s| (&s.name[..], &s.description[..])).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEW: u64 = 1;
    const END: u64 = 2;

    fn tracer(statements: &[&str]) -> Tracer {
        struct None_;
        impl SinkNames for None_ {
            fn choose(&mut self, _: &[u8]) -> Result<usize, Vec<u8>> {
                Ok(0)
            }
            fn listed(&self) -> Vec<(&[u8], &[u8])> {
                Vec::new()
            }
        }
        let tracer = Tracer::new(Traces::default());
        for line in statements {
            let words: Vec<&[u8]> = line.split(' ').map(str::as_bytes).collect();
            let arg = |at: usize| words.get(at).copied().unwrap_or_default();
            tracer.change(|t| t.statement(arg, &mut None_));
        }
        tracer
    }

    fn passes(tracer: &Tracer, level: usize, events: u64, session: usize) -> bool {
        let place = Place {
            source: session::SOURCE,
            level,
            events,
            at: "src/session.c:78",
            function: None,
        };
        let context = Context {
            session,
            ..Context::default()
        };
        tracer.judge(&place, &context).is_some()
    }

    #[test]
    fn the_sources_are_where_they_say() {
        for (at, name) in [
            (source::H2, "h2"),
            (source::H1, "h1"),
            (source::PT, "pt"),
            (source::FCGI, "fcgi"),
            (source::SPOP, "spop"),
            (source::ACME, "acme"),
            (source::SSL, "ssl"),
            (source::H3, "h3"),
            (source::QUIC, "quic"),
            (source::QCM, "qcm"),
            (source::PEERS, "peers"),
            (source::CHECK, "check"),
            (source::APPLET, "applet"),
            (source::SESSION, "session"),
            (source::HATERM, "haterm"),
        ] {
            assert_eq!(Traces::sources()[at].name, name);
        }
        assert!(Traces::sources().len() <= 32);
    }

    #[test]
    fn a_stopped_source_is_off() {
        let tracer = tracer(&[]);
        assert!(!tracer.on(session::SOURCE));
        assert!(!passes(&tracer, 0, NEW, 1));
    }

    #[test]
    fn levels_and_events_filter() {
        let tracer = tracer(&["trace session level state start now"]);
        assert!(tracer.on(session::SOURCE));
        assert!(passes(&tracer, level::STATE, NEW, 1));
        assert!(!passes(&tracer, level::DEVELOPER, NEW, 1));
        let tracer = self::tracer(&["trace session event none event sess_end start now"]);
        assert!(!passes(&tracer, 1, NEW, 1));
        assert!(passes(&tracer, 1, END, 1));
    }

    #[test]
    fn it_starts_pauses_and_stops_on_events() {
        let tracer = tracer(&["trace session start sess_new pause sess_end"]);
        assert!(!passes(&tracer, 1, END, 1));
        assert!(passes(&tracer, 1, NEW, 1));
        assert!(passes(&tracer, 1, END, 1));
        assert!(!passes(&tracer, 1, END, 1));
        let tracer = self::tracer(&["trace session stop sess_end start now"]);
        assert!(passes(&tracer, 1, END, 1));
        assert!(!tracer.on(session::SOURCE));
    }

    #[test]
    fn it_locks_on_an_object_and_others_follow() {
        let tracer = tracer(&[
            "trace session lock session start now",
            "trace h1 follow session",
        ]);
        let h1 = Place {
            source: Traces::find(b"h1").expect("h1"),
            level: 1,
            events: 1,
            at: "",
            function: None,
        };
        let of = |session| Context {
            session,
            ..Context::default()
        };
        assert!(tracer.on(h1.source));
        assert!(tracer.judge(&h1, &of(7)).is_none());
        assert!(passes(&tracer, 1, NEW, 7));
        assert!(!passes(&tracer, 1, NEW, 8));
        assert!(!passes(&tracer, 1, NEW, 0));
        assert!(tracer.judge(&h1, &of(7)).is_some());
        assert!(tracer.judge(&h1, &of(8)).is_none());
        tracer.change(|t| t.settings[session::SOURCE].locked = 0);
        assert!(passes(&tracer, 1, NEW, 8));
    }

    #[test]
    fn the_front_keeps_the_end_of_the_location() {
        let place = Place {
            source: session::SOURCE,
            level: 5,
            events: NEW,
            at: "src/session.c:78",
            function: Some("session_new"),
        };
        let mut out = Vec::new();
        front(&mut out, 3, "session", &place);
        assert_eq!(out, b"[03|session|5|/session.c:78] session_new(): ");
    }
}
