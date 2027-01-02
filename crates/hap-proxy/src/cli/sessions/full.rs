//! The dump of one stream in full, as `show sess <id>` and `all` have it.
//! C: stream.c: __strm_dump_to_buffer

use super::*;

/// How often the parts of C's stream have run by the time it has come to `stage`
/// (`passes_*`, the first being the connections it has asked for), and what an end of a tunnel
/// which has been read adds: the client's, or else the server's.
fn passes(stage: Stage, doing: &Doing, ended: [bool; 2]) -> String {
    let [con, stc, req, res, prp]: [u8; 5] = match stage {
        // Behind a `101` once more than behind an accepted `CONNECT`.
        Stage::Tunnel if doing.status == Some(101) => [2, 3, 7, 7, 6],
        Stage::Tunnel if doing.http => [2, 3, 6, 6, 6],
        Stage::Cli => [1, 2, 2, 2, 2],
        Stage::Inspect | Stage::Tarpit | Stage::Body => [0, 1, 1, 1, 1],
        Stage::Queued => [1, 1, 1, 1, 1],
        Stage::Connecting => [2, 1, 1, 1, 1],
        Stage::Answering => [2, 3, 6, 6, 6],
        _ => [2, 2, 3, 3, 3],
    };
    let [client, server] = ended;
    let end = u8::from(client || server);
    let req = req + end * if client { 3 } else { 2 };
    let (stc, res, prp) = (stc + end, res + 3 * end, prp + 3 * end);
    format!("p_con={con} p_stc={stc} p_req={req} p_res={res} p_prp={prp}")
}

/// The events a layer of a tunnel's `end` has noted: the shutdown for writing (1) or the read
/// of the end (2), with its letter, which is a capital on the server's side.
fn evented(letter: &str, end: &End, back: bool) -> String {
    let what = match end {
        end if end.ended => '2',
        end if end.shut => '1',
        _ => return String::new(),
    };
    let letter = match back {
        true => letter.to_ascii_uppercase(),
        false => letter.to_owned(),
    };
    format!("{letter}{what}")
}

impl Described<'_> {
    /// Something of the stream which C shows the address of.
    fn pointer(&self, which: usize) -> String {
        format!("{:#x}", self.entry.id() + 0x40 * which)
    }

    /// One side of the stream, with its multiplexer and connection.
    fn side(&self, out: &mut Vec<u8>, view: &View, back: bool) {
        let end = if back { &view.server } else { &view.client };
        let name = if back { "scb" } else { "scf" };
        let at = if back { 5 } else { 1 };
        let (endpoint, pointer) = match end.kind {
            Kind::Nothing => ("NONE", "(nil)".to_owned()),
            Kind::Connection(_) => ("CONN", self.pointer(at + 1)),
            Kind::Applet => ("APPCTX", self.pointer(at + 1)),
        };
        let left = |at: Option<i64>| at.map_or_else(|| "<NEVER>".to_owned(), time);
        // An applet which has never read has no time for it to count from.
        let unread = matches!(
            (view.stage, back),
            (Stage::Internal(Role::Syslog | Role::PeerIn), true)
                | (Stage::Internal(Role::Sink), false)
                | (Stage::Service, true)
        ) || !back && self.frontend() == b"<HTTPCLIENT>";
        let read_by = match unread {
            true => "?".to_owned(),
            false => left(end.rto),
        };
        let buffers = match self.handler {
            true => String::new(),
            false => format!(
                "    iobuf.flags=0x{:08x} .pipe=0 .buf=0@(nil)+0/0\n",
                end.iobuf
            ),
        };
        let _ = write_to(
            out,
            format_args!(
                "  {name}={} flags=0x{:08x} ioto={} state={} endp={endpoint},{pointer},0x{:08x} \
                 sub={} in={} out={} rex={} wex={} rto={} wto={}\n{}",
                self.pointer(at),
                end.flags,
                time(end.ioto.into()),
                state_word(end.state),
                end.endpoint,
                end.sub,
                end.input,
                end.output,
                left(end.rex),
                left(end.wex),
                read_by,
                left(end.wto),
                buffers,
            ),
        );
        match end.kind {
            Kind::Nothing => {}
            Kind::Applet => self.applet(out, view),
            Kind::Connection(mux) => {
                let shown = self.carried[usize::from(back)];
                // What ALPN agreed on is the connection's to say.
                let mux = shown.map_or(mux, |shown| shown.mux);
                if mux == Mux::H1 {
                    self.h1(out, view, end, back);
                } else if let Some(shown) = shown {
                    self.muxed(out, end, back, shown);
                }
                self.connection(out, view, mux, back);
            }
        }
    }

    /// The lines of a stream of a multiplexed connection and of the
    /// connection itself.
    fn muxed(&self, out: &mut Vec<u8>, end: &End, back: bool, shown: &Shown) {
        let at = if back { 9 } else { 13 };
        let stream = shown.stream.as_deref();
        let (name, connection) = match shown.mux {
            Mux::Quic => ("qcs", "qcc"),
            Mux::Fcgi => ("fstrm", "fconn"),
            _ => ("h2s", "h2c"),
        };
        if let Some(stream) = stream {
            let _ = write_to(
                out,
                format_args!("      {name}={} {stream}", self.pointer(at)),
            );
            let subs = self.subscribed(end, back);
            let _ = match shown.mux {
                Mux::Quic => write_to(out, format_args!("\n")),
                Mux::Fcgi => {
                    let both = self.plain_endpoints(end, back);
                    let apart = both.replacen(" .sd.flg", "\n       .sd.flg", 1);
                    write_to(out, format_args!(" {apart}\n       {subs}\n"))
                }
                _ => write_to(
                    out,
                    format_args!("\n       {}\n       {subs}\n", self.endpoints(end, back)),
                ),
            };
        }
        for (part, line) in shown.connection.iter().enumerate() {
            let _ = match (part, shown.mux) {
                (0, _) => write_to(
                    out,
                    format_args!("       {connection}={} {line}\n", self.pointer(at + 3)),
                ),
                (_, Mux::Fcgi) => write_to(out, format_args!("      {line}\n")),
                _ => write_to(out, format_args!("       {line}\n")),
            };
        }
    }

    /// `.sc=` and `.sd=` of a stream of HTTP/2.
    pub(super) fn endpoints(&self, end: &End, back: bool) -> String {
        format!(
            ".sc={}(.flg=0x{:08x} .app={:#x}) .sd={}(.flg=0x{:08x} .evts={})",
            self.pointer(if back { 5 } else { 1 }),
            end.flags,
            self.entry.id(),
            self.pointer(if back { 6 } else { 2 }),
            end.endpoint,
            evented("e", end, back),
        )
    }

    /// `.sc=` and the flags of a stream of FastCGI.
    pub(super) fn plain_endpoints(&self, end: &End, back: bool) -> String {
        format!(
            ".sc={} .sd.flg=0x{:08x} .sd.evts= .sc.flg=0x{:08x} .sc.app={:#x} .sc.evts=",
            self.pointer(if back { 5 } else { 1 }),
            end.endpoint,
            end.flags,
            self.entry.id(),
        )
    }

    /// `.subs=` of a multiplexer's stream.
    pub(super) fn subscribed(&self, end: &End, back: bool) -> String {
        let at = if back { 9 } else { 13 };
        match end.sub {
            0 => ".subs=(nil)".to_owned(),
            events => format!(
                ".subs={}(ev={events} tl={} tl.calls=0 tl.ctx={} tl.fct=sc_conn_io_cb)",
                self.pointer(at + 1),
                self.pointer(at + 2),
                self.pointer(if back { 5 } else { 1 }),
            ),
        }
    }

    fn h1(&self, out: &mut Vec<u8>, view: &View, end: &End, back: bool) {
        let h1s = self.h1s(view, end, back, "\n       ");
        let h1c = self.h1c(view, end, back);
        let _ = write_to(out, format_args!("      {h1s}\n       {h1c}\n"));
    }

    /// The stream of the multiplexer of HTTP/1. `apart` separates the parts which `show sess`
    /// puts on lines of their own. C: h1_dump_h1s_info
    pub(super) fn h1s(&self, view: &View, end: &End, back: bool, apart: &str) -> String {
        let connecting = view.stage == Stage::Connecting;
        let unfinished = view.request_state == "MSG_DATA" || view.stage == Stage::Body;
        let mut flags: u32 = match (back, view.stage) {
            (false, Stage::Answering) => 0x0011_4010,
            (false, _) if unfinished => 0x10,
            (false, _) => 0x0010_0010,
            (true, Stage::Connecting) => 0x0010_0010,
            (true, _) if unfinished => 0x14010,
            (true, _) => 0x14110,
        };
        if view.stage == Stage::Tunnel && self.doing.http {
            // H1S_F_WANT_TUN or, behind an `Upgrade`, H1S_F_WANT_KAL, and what has been made
            // of the head: H1S_F_EOM_SENT, H1S_F_HAVE_O_CONN, H1S_F_HAVE_WS_KEY and
            // H1S_F_HAVE_CLEN.
            flags = match (back, self.doing.status) {
                (false, Some(101)) => 0xc010,
                (false, _) => 0x4020,
                (true, Some(101)) => 0x0001_c120,
                (true, _) => 0x0001_4120,
            };
        }
        flags |= if match back {
            true => self.doing.reused,
            false => self.entry.identity.front.later,
        } {
            // H1S_F_NOT_FIRST
            0x80
        } else {
            0
        };
        let upgraded = view.stage == Stage::Tunnel;
        // A chunked message stands between its chunks, the client's and the one which goes to
        // the server without a `content-length`. `HTTP_MSGF_CNT_LEN`, `HTTP_MSGF_TE_CHNK`.
        let framing = self.entry.identity.front.flags;
        let chunked = framing & 0x2 != 0 || back && unfinished && framing & 0x1 == 0;
        // So does a chunked response, on both sides.
        let answer_chunked = view.stage == Stage::Answering && self.doing.response_flags & 0x2 != 0;
        // The mux has all of a request whose processing waits.
        let tarpit = view.stage == Stage::Tarpit;
        let (request, response) = match (back && connecting, tarpit) {
            (true, _) => ("MSG_RQBEFORE", "MSG_RPBEFORE"),
            (_, true) => ("MSG_DONE", "MSG_RPBEFORE"),
            _ if unfinished && chunked => ("MSG_CHUNK_SIZE", view.response_state),
            _ if view.stage == Stage::Body => ("MSG_DATA", view.response_state),
            _ => (view.request_state, view.response_state),
        };
        let response = if answer_chunked {
            "MSG_CHUNK_SIZE"
        } else {
            response
        };
        // H1S_F_HAVE_CHNK for H1S_F_HAVE_CLEN
        if !upgraded && (back && chunked && !connecting || !back && answer_chunked) {
            flags ^= 0x0003_0000;
        }
        let method = match back && connecting {
            true => &"UNKNOWN",
            false => METHODS
                .get(usize::from(self.doing.method))
                .unwrap_or(&"UNKNOWN"),
        };
        let at = if back { 9 } else { 13 };
        let mut text = format!(
            "h1s={} h1s.flg=0x{flags:x} .req.state={request} .res.state={response}{apart}\
             .meth={method} status={} .sd.flg=0x{:08x} .sd.evts={} .sd.kip=0 sd.kop=0 \
             .sc.flg=0x{:08x} .sc.app={:#x} .sc.evts={}",
            self.pointer(at),
            if tarpit { 0 } else { view.status.max(0) },
            end.endpoint,
            evented("e", end, back),
            end.flags,
            self.entry.id(),
            // The stream has noted that it holds the request back (`tevt` of `tarpit`).
            match evented("s", end, back) {
                none if none.is_empty() && tarpit && !back => "s8".to_owned(),
                events => events,
            },
        );
        if end.sub == 0 {
            text.push_str(" .subs=(nil)");
        } else {
            let _ = std::fmt::Write::write_fmt(
                &mut text,
                format_args!(
                    "{apart}.subs={}(ev={} tl={} tl.calls=0 tl.ctx={} tl.fct=sc_conn_io_cb)",
                    self.pointer(at + 1),
                    end.sub,
                    self.pointer(at + 2),
                    self.pointer(if back { 5 } else { 1 }),
                ),
            );
        }
        text
    }

    /// The multiplexer's connection. C: h1_dump_h1c_info
    pub(super) fn h1c(&self, view: &View, end: &End, back: bool) -> String {
        let at = if back { 9 } else { 13 };
        // H1C_F_OUT_FULL, and H1C_F_IN_FULL of the side which waits for it.
        let held = view.client.sub & 2 != 0;
        // H1C_F_WANT_FASTFWD, which a filter has as H1C_F_CANT_FASTFWD and an end which has
        // been read gives up for H1C_F_EOS. Beside the former, what has no multiplexer of
        // HTTP/1 on the other side cannot be forwarded to fast.
        let tunnel = |passed: bool, other: &End| {
            let mut flags: u32 = match passed {
                true if self.traced() => 0x0004_0000,
                true if matches!(other.kind, Kind::Connection(Mux::H2 | Mux::Quic)) => 0x0004_4000,
                true => 0x4000,
                false => 0,
            };
            if end.ended {
                flags = flags & !0x4000 | 0x100;
            }
            flags | if end.sub & 2 != 0 { 0x2 } else { 0 }
        };
        let connection: u32 = match (back, view.stage) {
            (false, Stage::Tunnel) => tunnel(view.passed[0], &view.server),
            (true, Stage::Tunnel) => 0x8000_0000 | tunnel(view.passed[1], &view.client),
            (true, _) => 0x8000_0000 | if held { 0x4000 } else { 0 },
            (false, Stage::Answering) => 0x20000 | if held { 0x2 } else { 0 },
            (false, _) => 0,
        };
        let output = match end.full {
            true => {
                let size = self.shared.global.tune.bufsize;
                format!("{size}@{}+0/{size}", self.pointer(24))
            }
            false => "0@(nil)+0/0".to_owned(),
        };
        let events = evented("m", end, back);
        format!(
            "h1c={} h1c.flg=0x{connection:x} .sub={} .ibuf=0@(nil)+0/0 \
             .obuf={output} .evts={events} .glitches={} .task={} .exp={}",
            self.pointer(at + 3),
            end.sub,
            end.glitches,
            self.pointer(at + 2),
            end.task.map_or_else(|| "<NEVER>".to_owned(), time),
        )
    }

    /// The `co0` and `co1` lines.
    fn connection(&self, out: &mut Vec<u8>, view: &View, mux: Mux, back: bool) {
        let (client, server) = self.descriptors();
        // A QUIC connection has no socket of its own, whatever it sends from.
        let fd = match mux {
            Mux::Quic => -1,
            _ if back => server,
            _ => client,
        };
        let (control, secure, target) = match back {
            false => (self.proto(), self.entry.identity.front.tls, {
                let listener = self.shared.listeners.get(self.entry.identity.socket);
                let at = listener.map_or(0, |l| std::ptr::from_ref(l) as usize);
                format!("LISTENER:{at:#x}")
            }),
            true => {
                let ends = self.server_fd().and_then(hap_net::socket_ends);
                let control = match ends.map(|ends| ends.local.0) {
                    Some(Address::V6(_)) if mux == Mux::Quic => "quic6",
                    _ if mux == Mux::Quic => "quic4",
                    Some(Address::V6(_)) => "tcpv6",
                    Some(Address::Unix(_) | Address::Abns(_) | Address::Abnsz(_)) => "unix_stream",
                    _ => "tcpv4",
                };
                if self.internal().is_some() {
                    (control, false, format!("SERVER:{}", self.pointer(22)))
                } else {
                    let target = self.backend().zip(self.doing.server);
                    let target = target.map_or(0, |(proxy, server)| {
                        std::ptr::from_ref(&self.shared.proxies[proxy].servers[server]) as usize
                    });
                    (
                        control,
                        self.doing.server_tls,
                        format!("SERVER:{target:#x}"),
                    )
                }
            }
        };
        let transport = match mux {
            Mux::Quic => "QUIC",
            _ if secure => "SSL",
            _ => "RAW",
        };
        let thread = self.entry.identity.thread;
        let flags = match view.stage {
            Stage::Internal(Role::Sink) => 0x1000_0300,
            // CO_FL_PRIVATE: C keeps no server connection of `mode tcp` for another.
            _ if back && !self.doing.http && view.stage != Stage::Cli => 0x1000_0300,
            _ => 0x300,
        };
        let mut state = (
            format!("{:x}", crate::cli::fd_state(back, !back && secure, fd)),
            u8::from(view.stage == Stage::Cli),
            1u64 << (thread % 64),
        );
        // The socket is the listener's, or not the connection's to poll.
        let flags = match mux {
            Mux::Quic => {
                state = ("00".to_owned(), 0, 0);
                0x0020_0300
            }
            _ => flags,
        };
        // `CO_FL_XPRT_TRACKED`, of the client's connection.
        let identity = &self.entry.identity;
        let tracked = !back
            && !identity.cli
            && !self.of_script()
            && self.internal().is_none()
            && self.shared.transport_tracked(identity.frontend);
        let flags = flags | u32::from(tracked) << 31;
        // `CO_FL_SOCK_RD_SH` and `CO_FL_SOCK_WR_SH`
        let end = if back { &view.server } else { &view.client };
        let flags = flags
            | if end.ended { 0x0004_0000 } else { 0 }
            | if end.shut { 0x0008_0000 } else { 0 };
        if mux != Mux::Quic && (view.splicing || end.ended) {
            let mut bits = u32::from_str_radix(&state.0, 16).unwrap_or_default();
            if view.splicing {
                // FD_POLL_IN for FD_POLL_OUT
                bits = bits & !0x400 | 0x100;
                // FD_EV_ACTIVE_W, of a pipe which the socket has no room for.
                if !back && end.sub & 2 != 0 {
                    bits = bits & !0x20 | 0x10;
                }
            }
            if end.ended {
                // Nothing is left for the server to lose (`FD_LINGER_RISK`).
                if back {
                    bits &= !0x0001_0000;
                }
                // FD_EV_READY_R for FD_EV_ACTIVE_R, and FD_POLL_HUP
                bits = bits & !0x1 | 0x1002;
            }
            state.0 = format!("{bits:x}");
        }
        let _ = write_to(
            out,
            format_args!(
                "      co{}={} ctrl={control} xprt={transport} mux={} target={target}\n      \
                 flags=0x{flags:08x} fd=1/{fd} fd.state={} updt={} fd.tmask=0x{:x}\n",
                u8::from(back),
                self.pointer(if back { 8 } else { 4 }),
                mux_name(mux),
                state.0,
                state.1,
                state.2,
            ),
        );
    }

    /// The `app1` line.
    fn applet(&self, out: &mut Vec<u8>, view: &View) {
        let service = self.doing.service.as_deref();
        let service = service.map_or_else(Default::default, |name| String::from_utf8_lossy(name));
        let service = service.into_owned();
        let (name, state) = match view.stage {
            Stage::Cli => ("<CLI>", "st0=12 st1=4"),
            _ if self.frontend() == b"<HTTPCLIENT>" => ("<HTTPCLIENT>", "st0=2 st1=0"),
            _ if self.doing.service.is_some() => (service.as_str(), "st0=0 st1=0"),
            Stage::Internal(Role::Syslog) => ("<SYSLOG>", "st0=0 st1=0"),
            Stage::Internal(Role::PeerIn) => ("<PEER>", "st0=7 st1=0"),
            Stage::Internal(Role::PeerOut) => ("<PEER>", "st0=6 st1=0"),
            Stage::Internal(Role::Sink) => ("<SINKFWD>", "st0=0 st1=0"),
            _ => ("<SERVICE>", "st0=0 st1=0"),
        };
        // The applet is on the side which has no connection.
        let app = u8::from(
            !matches!(view.stage, Stage::Internal(Role::PeerOut | Role::Sink))
                && self.frontend() != b"<HTTPCLIENT>",
        );
        let _ = write_to(
            out,
            format_args!(
                "      app{app}={} {state} applet={name} tid={} nice={} calls=1 rate=0\n",
                self.pointer(6),
                self.entry.identity.thread,
                self.nice(),
            ),
        );
    }

    /// The `req` and `res` lines.
    fn channel(&self, out: &mut Vec<u8>, view: &View, response: bool) {
        let (name, channel) = match response {
            false => ("req", &view.request),
            true => ("res", &view.response),
        };
        let size = self.shared.global.tune.bufsize;
        let held = channel.held;
        let unsent = matches!(view.stage, Stage::Inspect | Stage::Body);
        let sent = match unsent {
            true => 0,
            false => held.max(channel.unsent),
        };
        // Where the buffer's head stands: at its start, once it has been filled for one side.
        let head = if channel.unsent == 0 { sent } else { 0 };
        // A buffer which holds nothing has been given back.
        let used = view.stage == Stage::Cli && !response && self.written == 0 || held != 0;
        let (data, size) = match used {
            true => (self.pointer(17), size),
            false => ("(nil)".to_owned(), 0),
        };
        let _ = write_to(
            out,
            format_args!(
                "  {name}={} (f=0x{:06x} an=0x{:x} tofwd={})\n      \
                 an_exp={} buf={} data={data} o={sent} p={head} i={} size={size}\n",
                self.pointer(15),
                channel.flags,
                channel.analysers,
                channel.forward,
                channel.expiry.map_or_else(|| "<NEVER>".to_owned(), time),
                self.pointer(16),
                self.input(view, channel),
            ),
        );
        if self.doing.http && view.stage != Stage::Cli {
            let (size, blocks) = match held {
                0 => (0, 0),
                _ => (size.saturating_sub(40), 3),
            };
            let _ = write_to(
                out,
                format_args!(
                    "      htx={} flags=0x0 size={size} data={held} used={blocks} wrap=NO\n",
                    self.pointer(17),
                ),
            );
        }
    }

    pub(super) fn quoted_uri(&self, out: &mut Vec<u8>) {
        if let Some(uri) = &self.doing.uri {
            out.extend_from_slice(b" uri=\"");
            self.hidden(out, uri);
            out.push(b'"');
        }
    }

    /// The backend and the server of a script's socket, with the two ends of its connection once it has one.
    fn script_ends(&self, out: &mut Vec<u8>) {
        let ends = self.server_fd().and_then(hap_net::socket_ends);
        out.extend_from_slice(b"\n  backend=LUA-SOCKET (id=4294967295 mode=tcp)");
        let address = |out: &mut Vec<u8>, at: Option<&(Address, u16)>| match at {
            Some((Address::V4(ip), port)) => {
                let _ = write_to(out, format_args!(" addr={ip}:{port}"));
            }
            Some((Address::V6(ip), port)) => {
                let _ = write_to(out, format_args!(" addr={ip}:{port}"));
            }
            _ => {}
        };
        address(out, ends.as_ref().map(|ends| &ends.local));
        out.extend_from_slice(b"\n  server=(null) (id=0)");
        address(out, ends.as_ref().and_then(|ends| ends.peer.as_ref()));
        out.push(b'\n');
    }

    /// `frontend=`, `backend=` and `server=` of a stream of C's own.
    fn internal_ends(&self, out: &mut Vec<u8>, internal: &Internal) {
        let identity = &self.entry.identity;
        self.hidden(out, &internal.frontend);
        let _ = write_to(
            out,
            format_args!(
                " (id={} mode={}), listener=",
                internal.frontend_id, internal.mode
            ),
        );
        let listener = internal.listener.as_ref();
        out.extend_from_slice(listener.map_or(b"?", |(name, _)| name));
        let _ = write_to(out, format_args!(" (id={})", listener.map_or(0, |l| l.1)));
        if let Some(destination) = self.address(identity.destination) {
            let _ = write_to(out, format_args!(" addr={destination}"));
        }
        out.extend_from_slice(b"\n  backend=");
        if internal.role == Role::Syslog {
            out.extend_from_slice(b"<NONE> (id=-1 mode=-)\n  server=<NONE> (id=-1)\n");
            return;
        }
        self.hidden(out, &internal.frontend);
        let _ = write_to(
            out,
            format_args!(" (id={} mode={})", internal.frontend_id, internal.mode),
        );
        let ends = self.server_fd().and_then(hap_net::socket_ends);
        self.end(out, ends.as_ref().map(|ends| &ends.local));
        out.extend_from_slice(b"\n  server=");
        match &internal.server {
            Some((name, id)) => {
                self.hidden(out, name);
                let _ = write_to(out, format_args!(" (id={id})"));
            }
            None => out.extend_from_slice(b"<none> (id=0)"),
        }
        self.end(out, ends.as_ref().and_then(|ends| ends.peer.as_ref()));
        out.push(b'\n');
    }

    pub(super) fn full(&self, out: &mut Vec<u8>) {
        let identity = &self.entry.identity;
        let view = self.view();
        let id = self.entry.id();
        let (seconds, micros) = identity.accepted;
        let local = (self.shared.local_time)(seconds);
        let date = log_date_millis(&local.tm, 0).unwrap_or_default();
        let date = date.strip_suffix(".000").unwrap_or(&date);
        let date = match self.handler {
            true => format!("{seconds}"),
            false => date.to_owned(),
        };
        let _ = write_to(
            out,
            format_args!(
                "{id:#x}: [{date}.{micros:06}] id={} proto={}",
                identity.number,
                self.proto()
            ),
        );
        if let Some(source) = self.address(identity.source) {
            let _ = write_to(out, format_args!(" source={source}"));
        }
        let epoch = self.entry.epoch();
        let queued = view.stage == Stage::Queued;
        let to_server = self.internal().is_some_and(|i| i.server.is_some());
        let assigned = to_server || self.doing.server.is_some() && !queued;
        let pointer = |shown, which| match shown {
            true => self.pointer(which),
            false => "(nil)".to_owned(),
        };
        let _ = write_to(
            out,
            format_args!(
                "\n  flags=0x{:x}, conn_retries={}, conn_exp={} conn_et=0x000 srv_conn={}, \
                 pend_pos={} waiting=0 epoch={}\n  {}\n  \
                 frontend=",
                view.flags,
                self.doing.retries,
                view.connect_expiry
                    .map_or_else(|| "<NEVER>".to_owned(), time),
                pointer(assigned, 20),
                pointer(queued, 21),
                match epoch {
                    0 => "0".to_owned(),
                    epoch => format!("{epoch:#x}"),
                },
                passes(
                    view.stage,
                    self.doing,
                    [view.client.ended, view.server.ended]
                ),
            ),
        );
        if let Some(internal) = self.internal() {
            self.internal_ends(out, internal);
            return self.rest(out, &view);
        }
        self.hidden(out, self.frontend());
        let listener = self.listener();
        let (uuid, mode) = match identity.cli {
            true => (0, Mode::Tcp),
            false if self.of_script() => (u32::MAX, Mode::Tcp),
            false => {
                let frontend = &self.shared.proxies[identity.frontend];
                (frontend.uuid, frontend.mode)
            }
        };
        let _ = write_to(
            out,
            format_args!(" (id={uuid} mode={}), listener=", word(mode)),
        );
        out.extend_from_slice(self.listener_name().unwrap_or(b"?"));
        let _ = write_to(out, format_args!(" (id={listener})"));
        if let Some(destination) = self.address(identity.destination).filter(|_| !self.handler) {
            let _ = write_to(out, format_args!(" addr={destination}"));
        }
        match self.backend() {
            Some(at) => {
                let backend = &self.shared.proxies[at];
                out.extend_from_slice(b"\n  backend=");
                self.hidden(out, &backend.name);
                let mode = word(backend.mode);
                let _ = write_to(out, format_args!(" (id={} mode={mode})", backend.uuid));
                // The two ends of the connection to the server.
                let ends = self.server_fd().and_then(hap_net::socket_ends);
                self.end(out, ends.as_ref().map(|ends| &ends.local));
                out.extend_from_slice(b"\n  server=");
                let id = match self.server() {
                    Some((name, id)) => {
                        self.hidden(out, name);
                        id
                    }
                    None => {
                        out.extend_from_slice(b"<none>");
                        0
                    }
                };
                let _ = write_to(out, format_args!(" (id={id})"));
                // Where it connects to is known before the socket is.
                let connecting = (self.doing.server_side == ServerSide::Connecting)
                    .then_some(self.doing.server)
                    .flatten()
                    .and_then(|server| self.shared.states[at].servers.get(server))
                    .map(|server| server.settings())
                    .map(|settings| (settings.address, settings.port));
                let peer = ends.as_ref().and_then(|ends| ends.peer.as_ref());
                self.end(out, peer.or(connecting.as_ref()));
                out.push(b'\n');
            }
            None if self.of_script() => self.script_ends(out),
            None => out
                .extend_from_slice(b"\n  backend=<NONE> (id=-1 mode=-)\n  server=<NONE> (id=-1)\n"),
        }
        self.rest(out, &view);
    }

    /// What follows the server.
    fn rest(&self, out: &mut Vec<u8>, view: &View) {
        let identity = &self.entry.identity;
        let thread = identity.thread;
        let _ = write_to(
            out,
            format_args!(
                "  task={} (state=0x00 nice={} calls={} rate=0 exp={} tid={thread}(1/{thread}) \
                 age={})\n",
                self.pointer(18),
                self.nice(),
                self.entry.kill.calls(),
                view.task_expiry.map_or_else(|| "<NEVER>".to_owned(), time),
                self.age(),
            ),
        );
        if self.doing.http && !identity.cli && identity.internal.is_none() {
            let _ = write_to(
                out,
                format_args!(
                    "  txn={} flags=0x{:x} meth={} status={} req.st={} rsp.st={} \
                     req.f=0x{:02x} rsp.f=0x{:02x}",
                    self.pointer(19),
                    view.transaction_flags,
                    self.doing.method,
                    view.status,
                    view.request_state,
                    view.response_state,
                    // HTTP_MSGF_XFER_LEN, which its own requests have.
                    u16::from(identity.front.flags)
                        | if view.stage == Stage::Service {
                            // HTTP_MSGF_SOFT_RW
                            0x100
                        } else {
                            0
                        }
                        // HTTP_MSGF_WAIT_CONN
                        | if view.stage == Stage::Body { 0x100 } else { 0 }
                        | if self.frontend() == b"<HTTPCLIENT>" {
                            0x4
                        } else {
                            0
                        },
                    self.doing.response_flags,
                ),
            );
            if self.uri {
                self.quoted_uri(out);
            }
            out.push(b'\n');
        }
        self.side(out, view, false);
        self.side(out, view, true);
        if let Some(calls) = view.fcgi_filter {
            let _ = write_to(
                out,
                format_args!(
                    "  filters={{{}=\"FCGI filter\" [{calls}]}}\n",
                    self.pointer(23)
                ),
            );
        }
        self.channel(out, view, false);
        self.channel(out, view, true);
    }
}
