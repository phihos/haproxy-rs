//! The source `pt`, the passthrough of a TCP stream's two connections.
//! C: mux_pt.c
//!
//! C writes nothing below the level `developer` here but what ours has no
//! step for. Of its developer lines these are of steps a tunnel of ours has
//! too: the start of each connection and its end.

use super::{Context, Place, level, source, write};
use crate::runtime::Shared;

pub(crate) const SOURCE: usize = source::PT;

/// `pt_conn_new`, `pt_conn_wake`, `pt_conn_end` and the `strm_*` events.
mod ev {
    pub const CONN_NEW: u64 = 1;
    pub const CONN_END: u64 = 1 << 2;
    pub const STRM_NEW: u64 = 1 << 4;
    pub const STRM_END: u64 = 1 << 6;
}

/// Who a connection of a stream is.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Conn {
    /// The client's descriptor, plus one.
    pub session: usize,
    pub frontend: usize,
    pub backend: usize,
    pub listener: usize,
    pub back: bool,
}

struct Line {
    events: u64,
    at: &'static str,
    function: &'static str,
    message: &'static str,
    /// Whether C gives the call the connection, which names its side.
    sided: bool,
}

const fn line(
    events: u64,
    at: &'static str,
    function: &'static str,
    message: &'static str,
    sided: bool,
) -> Line {
    Line {
        events,
        at,
        function,
        message,
        sided,
    }
}

const INIT: &str = "mux_pt_init";
const DETACH: &str = "mux_pt_detach";
const DESTROY: &str = "mux_pt_destroy";

fn emit(shared: &Shared, conn: Conn, what: &Line) {
    let context = if what.sided {
        Context {
            connection: conn.session * 2 + usize::from(conn.back),
            frontend: if conn.back { 0 } else { conn.frontend + 1 },
            backend: if conn.back { conn.backend + 1 } else { 0 },
            listener: if conn.back { 0 } else { conn.listener },
            ..Context::default()
        }
    } else {
        Context::default()
    };
    let place = Place {
        source: SOURCE,
        level: level::DEVELOPER,
        events: what.events,
        at: what.at,
        function: Some(what.function),
    };
    write(shared, &place, &context, |shown, out| {
        out.extend_from_slice(what.message.as_bytes());
        if shown.verbosity != 0 && what.sided {
            out.extend_from_slice(if conn.back { b" : [B]" } else { b" : [F]" });
        }
    });
}

/// `mux_pt_init`: a connection has been given to the passthrough.
#[cold]
pub(crate) fn opened(shared: &Shared, conn: Conn) {
    emit(
        shared,
        conn,
        &line(ev::CONN_NEW, "src/mux_pt.c:302", INIT, "entering", false),
    );
    // A client's stream is made with it, a server's was there before.
    if !conn.back {
        emit(
            shared,
            conn,
            &line(ev::STRM_NEW, "src/mux_pt.c:333", INIT, "in", false),
        );
    }
    emit(
        shared,
        conn,
        &line(ev::CONN_NEW, "src/mux_pt.c:345", INIT, "leaving", true),
    );
}

/// `mux_pt_detach` and `mux_pt_destroy`: the stream is over.
#[cold]
pub(crate) fn closed(shared: &Shared, conn: Conn) {
    for what in [
        line(ev::STRM_END, "src/mux_pt.c:444", DETACH, "entering", true),
        line(
            ev::STRM_END,
            "src/mux_pt.c:454",
            DETACH,
            "killing dead connection",
            true,
        ),
        line(ev::CONN_END, "src/mux_pt.c:221", DESTROY, "in", false),
        line(
            ev::CONN_END,
            "src/mux_pt.c:239",
            DESTROY,
            "freeing conn",
            false,
        ),
        line(ev::STRM_END, "src/mux_pt.c:458", DETACH, "leaving", false),
    ] {
        emit(shared, conn, &what);
    }
}
