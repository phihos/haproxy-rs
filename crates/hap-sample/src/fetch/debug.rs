//! `fs.debug_str` and `bs.debug_str`: what C's multiplexers print of
//! themselves (`MUX_SCTL_DBG_STR`), in its layout. What exists here is filled
//! in: states, identifiers, counts, events and errors. The buffers, tasks and
//! subscriptions of C are `(nil)`, their sizes and its flags 0.

use std::fmt::Write as _;

use hap_http::message::{LineFlags, RequestLine};

use crate::args::{Arg, Args};
use crate::context::{Context, Direction, MuxKind};
use crate::sample::{Sample, flag};

/// The layers the argument asks for (`MUX_SCTL_DBG_STR_L_*`).
const STREAM: u32 = 1;
const CONNECTION: u32 = 2;
const TRANSPORT: u32 = 4;
const SOCKET: u32 = 8;

/// The flags of a connection which can carry a stream, as C's `%#08x` writes them: it has its descriptor and
/// its transport (`CO_FL_CTRL_READY`, `CO_FL_XPRT_READY`), and that one may be marked for the logs
/// (`CO_FL_XPRT_TRACKED`).
fn connection_flags(tracked: bool) -> &'static str {
    if tracked { "0x80000300" } else { "0x000300" }
}

/// `smp_fetch_debug_str`
pub(super) fn debug_str(
    args: &[Arg],
    smp: &mut Sample,
    ctx: &mut dyn Context,
    server: bool,
) -> bool {
    let Some(mux) = ctx.mux(server) else {
        return false;
    };
    let Some(mux) = mux else {
        smp.flags |= flag::MAY_CHANGE;
        return false;
    };
    // The pass-through multiplexer says nothing.
    let Some(kind) = ctx.mux_kind(server) else {
        return false;
    };
    // C: the whole number is asked for being 0, and what is kept of it is an unsigned int.
    let layers = match args.sint_at(0).unwrap_or(0) {
        0 => u32::MAX,
        layers => layers as u32,
    };
    let side = Side::of(ctx, server, mux.streams);
    let mut out = String::new();
    if layers & STREAM != 0 {
        side.stream(kind, &mut out);
    }
    if layers & CONNECTION != 0 {
        side.connection(kind, &mut out);
    }
    if layers & SOCKET != 0 {
        let flags = connection_flags(!server && ctx.transport_tracked());
        let _ = write!(
            out,
            " conn.flg={flags} conn.err_code={} conn.evts={}",
            side.error, side.events[0]
        );
    }
    if layers & TRANSPORT != 0 && kind == MuxKind::Quic {
        out.push_str(" qc.wnd=0/0");
    }
    smp.set_str(out);
    smp.flags = flag::VOL_TEST | flag::MAY_CHANGE;
    true
}

/// What is known of one side of the stream.
struct Side {
    server: bool,
    id: i64,
    streams: u32,
    method: &'static str,
    status: u16,
    request_state: &'static str,
    response_state: &'static str,
    /// The state of a stream of HTTP/2 or QUIC.
    state: &'static str,
    glitches: u32,
    error: u8,
    /// The events of the connection, the multiplexer and the endpoint.
    events: [String; 3],
}

impl Side {
    fn of(ctx: &mut dyn Context, server: bool, streams: u32) -> Side {
        let id = ctx.mux_stream(server).flatten().unwrap_or(0);
        let method = known_method(ctx.mux_method());
        // A head which has gone on is no longer here to say what follows it;
        // then the request counts as read.
        let request = ctx.message(Direction::Request).is_none_or(|m| {
            let bodyless = |line: &RequestLine| line.flags.has(LineFlags::BODYLESS);
            m.eom() || m.request_line().is_none_or(bodyless)
        });
        let response = ctx.message(Direction::Response).map(|m| m.eom());
        // The client's multiplexer has no status before it sends the response.
        let status = if server { ctx.server_status() } else { None };
        let response_state = match response {
            Some(true) if status.is_some() => "MSG_DONE",
            Some(false) if status.is_some() => "MSG_DATA",
            _ => "MSG_RPBEFORE",
        };
        let answered = response_state == "MSG_DONE";
        // Who has sent all has closed its half: the client to us, we to the
        // server.
        let state = match (server, request, answered) {
            (_, true, true) => "CLO",
            (false, true, false) | (true, false, true) => "HCR",
            (true, true, false) | (false, false, true) => "HCL",
            (_, false, false) => "OPEN",
        };
        let error = if server {
            ctx.server_error()
        } else {
            ctx.connection_error()
        };
        let places = ctx.term_events().unwrap_or_default();
        let events = if server { [6, 5, 4] } else { [0, 1, 2] }.map(|at: usize| {
            let mut text = String::new();
            if let Some(log) = places[at] {
                log.write_to(&mut text);
            }
            text
        });
        Side {
            server,
            id,
            streams,
            method,
            status: status.unwrap_or(0),
            request_state: if request { "MSG_DONE" } else { "MSG_DATA" },
            response_state,
            state,
            glitches: ctx.glitches(server).flatten().unwrap_or(0),
            error: error.map_or(0, |e| e.number),
            events,
        }
    }

    /// The part about the stream of the multiplexer.
    fn stream(&self, kind: MuxKind, out: &mut String) {
        let Side { id, state, .. } = self;
        let [_, _, ends] = &self.events;
        let _ = match kind {
            MuxKind::H1 => write!(
                out,
                " h1s=(nil) h1s.flg=0x0 .req.state={} .res.state={} .meth={} status={} \
                 .sd.flg=0x00000000 .sd.evts={ends} .sd.kip=0 sd.kop=0 \
                 .sc.flg=0x00000000 .sc.app=(nil) .sc.evts= .subs=(nil)",
                self.request_state, self.response_state, self.method, self.status
            ),
            MuxKind::H2 => write!(
                out,
                " h2s.id={id} .st={state} .flg=0x0000 .rxwin=0 .rxbuf.c=0 .t=0@(nil)+0/0 \
                 .h=0@(nil)+0/0 .sc=(nil)(.flg=0x00000000 .app=(nil)) \
                 .sd=(nil)(.flg=0x00000000 .evts={ends}) .subs=(nil)"
            ),
            MuxKind::Fcgi | MuxKind::Spop => write!(
                out,
                " .id={id} .flg=0x0000 .rxbuf=0@(nil)+0/0 .sc=(nil) .sd.flg=0x00000000 \
                 .sd.evts={ends} .sc.flg=0x00000000 .sc.app=(nil) .sc.evts= .subs=(nil)"
            ),
            MuxKind::Quic | MuxKind::Qmux => {
                let buffers = if kind == MuxKind::Quic {
                    "  buf=0(0)/0"
                } else {
                    ""
                };
                write!(
                    out,
                    " qcs=(nil) .id={id} .st={state} .flg=0x0000 \
                     .sd=(nil)(.flg=0x00000000 .evts={ends}) .rx=0/0 rxb=0(0) .tx=0 0/0\
                     {buffers} .ti=0/0/0"
                )
            }
        };
    }

    /// The part about the connection of the multiplexer.
    fn connection(&self, kind: MuxKind, out: &mut String) {
        let Side {
            streams, glitches, ..
        } = self;
        let [_, mux, _] = &self.events;
        let buffers = "h=[0@(nil)+0/0],t=[0@(nil)+0/0] .task=(nil)";
        let _ = match kind {
            MuxKind::H1 => write!(
                out,
                " h1c.flg=0x0 .sub=0 .ibuf=0@(nil)+0/0 .obuf=0@(nil)+0/0 .evts={mux} \
                 .glitches={glitches} .task=(nil)"
            ),
            MuxKind::H2 => write!(
                out,
                " h2c.st0=FRH .err=0 .maxid=0 .lastid=-1 .flg=0x0000 .nbst={streams} \
                 .nbsc={streams} .nbrcv=0 .glitches={glitches} .evts={mux} .fctl_cnt=0 \
                 .send_cnt=0 .tree_cnt={streams} .orph_cnt=0 .sub=0 .dsi=0 \
                 .dbuf=0@(nil)+0/0 .mbuf=[0..0|0],{buffers}"
            ),
            // FastCGI and SPOP number their states, 2 while they run.
            MuxKind::Fcgi | MuxKind::Spop => {
                let name = if kind == MuxKind::Fcgi {
                    "fconn"
                } else {
                    "spop_conn"
                };
                write!(
                    out,
                    " {name}.st0=2 .maxid=0 .flg=0x0000 .nbst={streams} .nbcs={streams} \
                     .evts={mux}.send_cnt=0 .tree_cnt={streams} .orph_cnt=0  .sub=0 .dsi=0 \
                     .dbuf=0@(nil)+0/0.mbuf=[0..0|0],{buffers}"
                )
            }
            MuxKind::Quic | MuxKind::Qmux => {
                // Only QUIC has a connection of its own below the streams.
                let (qc, window) = if kind == MuxKind::Quic {
                    (" qc=(nil)", " bwnd=0/0")
                } else {
                    ("", "")
                };
                let end = if self.server { 'B' } else { 'F' };
                write!(
                    out,
                    " qcc=(nil)({end}){qc} .st=INIT .sc={streams} .hreq={streams} .flg=0x0000 \
                     .evts={mux} .tx=0 0/0{window}"
                )
            }
        };
    }
}

/// The name of a method C has a number for.
fn known_method(method: Option<&[u8]>) -> &'static str {
    const METHODS: [&str; 8] = [
        "OPTIONS", "GET", "HEAD", "POST", "PUT", "DELETE", "TRACE", "CONNECT",
    ];
    METHODS
        .into_iter()
        .find(|known| Some(known.as_bytes()) == method)
        .unwrap_or("UNKNOWN")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::Mux;

    struct OneMux(Option<MuxKind>);

    impl Context for OneMux {
        fn mux(&self, server: bool) -> Option<Option<Mux>> {
            (!server).then_some(Some(Mux {
                http: self.0.map(|_| 1),
                streams: 1,
                limit: 1,
            }))
        }

        fn mux_kind(&self, _server: bool) -> Option<MuxKind> {
            self.0
        }
    }

    fn asked(kind: Option<MuxKind>, layers: i64) -> Option<String> {
        let mut smp = Sample::new(0);
        let found = debug_str(&[Arg::Sint(layers)], &mut smp, &mut OneMux(kind), false);
        found.then(|| match smp.data {
            crate::sample::Data::Str(text) => String::from_utf8_lossy(&text).into_owned(),
            other => panic!("{other:?}"),
        })
    }

    #[test]
    fn layers() {
        let h1 = Some(MuxKind::H1);
        assert_eq!(asked(h1, 4).as_deref(), Some(""));
        assert_eq!(asked(h1, 16).as_deref(), Some(""));
        assert_eq!(
            asked(h1, 8).as_deref(),
            Some(" conn.flg=0x000300 conn.err_code=0 conn.evts=")
        );
        let all = asked(h1, 0).expect("all");
        assert!(all.starts_with(" h1s=(nil) ") && all.contains(" h1c.flg=0x0 "));
        assert_eq!(
            asked(Some(MuxKind::Quic), 4).as_deref(),
            Some(" qc.wnd=0/0")
        );
        assert_eq!(asked(None, 0), None);
    }
}
