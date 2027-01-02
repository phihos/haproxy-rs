//! What only the sockets know of a stream, asked at the time of the dump: what a connection has
//! carried where no stream counts it, and that a client takes no more of its response.
//! A stream pays nothing for it.

use hap_net::carried;

use std::sync::atomic::Ordering;

use hap_config::filters::FilterConfig;
use hap_config::proxy::options::Flags;

use super::*;
use crate::Owner;
use crate::session::listed;
use view::Kind;

/// `SC_FL_NEED_ROOM`
const NEED_ROOM: u32 = 0x200;
/// `CF_READ_EVENT`, `CF_STREAMER` and `CF_STREAMER_FAST`
const STREAMING: u32 = 0x0003_0001;

impl Described<'_> {
    pub(super) fn ask_sockets(&self, view: &mut View) {
        let identity = &self.entry.identity;
        if let Some(noted) = identity.client_fd.filter(|_| identity.front.mux == Mux::H1) {
            view.client.glitches = listed::noted(noted).map_or(0, |noted| noted.glitches);
        }
        match view.stage {
            Stage::Cli => self.asking(view),
            Stage::Inspect if !self.doing.http => self.inspected(view),
            Stage::Tunnel if self.doing.http => self.upgraded(view),
            Stage::Tunnel => self.tunnel(view),
            Stage::Internal(role) => self.one_connection(view, role),
            Stage::Service => self.answered(view),
            Stage::Answering => self.held_back(view),
            _ => {}
        }
    }

    /// The client's connection, where its bytes are those of the stream: what TLS carries is not.
    fn client_socket(&self) -> Option<hap_net::Carried> {
        let identity = &self.entry.identity;
        let fd = identity.client_fd.filter(|_| !identity.front.tls)?;
        Some(carried(fd, false))
    }

    /// The stream which asks has had a part of its answer, once there was more than one.
    fn asking(&self, view: &mut View) {
        if self.written == 0 {
            return;
        }
        (view.client.output, view.server.input) = (self.written, self.written);
        (view.request.flags, view.response.flags) = (0x1084_8000, 0x8004_8101);
    }

    /// What `tcp-request content` has to look at so far.
    fn inspected(&self, view: &mut View) {
        if let Some(client) = self.client_socket()
            && !self.headers()
        {
            (view.client.input, view.request.held) = (client.read, client.read);
        }
    }

    /// Whether a protocol header comes ahead of the client's bytes: the socket counts it, the
    /// stream does not.
    fn headers(&self) -> bool {
        let identity = &self.entry.identity;
        let listener = self.shared.listeners.get(identity.socket);
        listener.is_some_and(|l| match l.owner {
            Owner::Frontend { proxy, bind } => {
                let line = &self.shared.proxies[proxy].binds[bind];
                line.accept_proxy || line.netscaler_cip.is_some()
            }
            _ => false,
        })
    }

    /// What a tunnel of an HTTP stream has counted, and what its sockets say of the time.
    fn upgraded(&self, view: &mut View) {
        let [request, response] = self.passed();
        (view.client.input, view.client.output) = (request, response);
        (view.server.input, view.server.output) = (response, request);
        // CF_READ_EVENT and CF_WRITE_EVENT, of a direction which has carried something behind
        // its head. The multiplexer of HTTP/1 has asked to forward fast from then on.
        // The request's head is noted before anything passes, the response's is a tunnel's
        // first count.
        let heads = self.doing.bytes;
        if request > heads[0] {
            view.request.flags |= 0x101;
            view.client.flags &= !0x400;
            if self.entry.identity.front.mux == Mux::H1 {
                view.client.endpoint |= 0x0020_0000;
            }
            view.passed[0] = true;
        }
        if response > heads[1] {
            // The response has no CF_WRITE_EVENT: what is forwarded fast sets none.
            view.response.flags |= 0x1;
            view.passed[1] = true;
        }
        self.since_last(view);
        self.blocked(view);
        // Between the `101` and the tunnel's start its counts are still those of no tunnel.
        let passed = [
            request.saturating_sub(heads[0]),
            response.saturating_sub(heads[1]),
        ];
        self.streaming(view, passed);
        self.as_it_ends(view, [request, response]);
    }

    /// The filters, the splicing and the half closed ends of a tunnel.
    fn as_it_ends(&self, view: &mut View, passed: [u64; 2]) {
        self.filtered(view);
        self.spliced(view, passed);
        self.half_closed(view);
    }

    /// The socket of the client's connection and of the server's, where it carries this
    /// stream alone.
    fn own_sockets(&self) -> [Option<std::os::fd::RawFd>; 2] {
        let alone = |mux| matches!(mux, Mux::Pass | Mux::H1);
        [
            self.entry
                .identity
                .client_fd
                .filter(|_| alone(self.entry.identity.front.mux)),
            self.doing
                .server_fd
                .filter(|_| alone(self.doing.server_mux)),
        ]
    }

    /// Whether the frontend or the backend has a `filter trace`, which asks for the data of
    /// both directions.
    pub(super) fn traced(&self) -> bool {
        let traced = |proxy: usize| {
            let filters = &self.shared.proxies[proxy].filters;
            let mut used = filters.request.iter().filter_map(|&at| filters.all.get(at));
            used.any(|f| matches!(f.config, FilterConfig::Trace(_)))
        };
        traced(self.entry.identity.frontend) || self.doing.backend.is_some_and(traced)
    }

    /// A tunnel whose data filters are asked about: CF_FLT_ANALYZE for CF_AUTO_CLOSE and the
    /// events, AN_FLT_XFER_DATA and AN_FLT_END, and nothing forwarded without them.
    fn filtered(&self, view: &mut View) {
        if !self.traced() {
            return;
        }
        for (channel, analysers) in [
            (&mut view.request, 0x0006_0000),
            (&mut view.response, 0x3000_0000),
        ] {
            channel.flags = channel.flags & !0x8101 | 0x2000_0000;
            channel.analysers = analysers;
            channel.forward = 0;
        }
        // SE_FL_RCV_MORE, of `mode tcp`.
        if !self.doing.http {
            view.client.endpoint |= 0x0004_0000;
            view.server.endpoint |= 0x0004_0000;
        }
    }

    /// `option splice-request` and `splice-response`: C's channels are no streamers, those of
    /// `mode tcp` have not been written from a buffer, and the descriptors are polled to read.
    fn spliced(&self, view: &mut View, passed: [u64; 2]) {
        let identity = &self.entry.identity;
        let proxies = [Some(identity.frontend), self.doing.backend];
        let asked = |option| {
            let mut proxies = proxies.into_iter().flatten();
            proxies.any(|at| self.shared.proxies[at].options.on.contains(option))
        };
        let [client, server] = self.own_sockets();
        let able = client.is_some() && server.is_some() && !identity.front.tls;
        let global = &self.shared.global;
        let allowed = global.splice && global.tune.fast_forward && global.tune.zero_copy_forwarding;
        if !able || !allowed {
            return;
        }
        // What a blocked direction has left of the flags goes by how its last reads went.
        let blocked = (view.client.sub | view.server.sub) & 2 != 0;
        for (channel, option, passed) in [
            (&mut view.request, Flags::SPLICE_REQUEST, passed[0]),
            (&mut view.response, Flags::SPLICE_RESPONSE, passed[1]),
        ] {
            if passed == 0 || !asked(option) {
                continue;
            }
            view.splicing = true;
            if blocked {
                continue;
            }
            // CF_STREAMER and CF_STREAMER_FAST
            channel.flags &= !0x0003_0000;
            if !self.doing.http {
                // CF_WROTE_DATA and CF_WRITE_EVENT
                channel.flags &= !0x0004_0100;
            }
        }
    }

    /// An end whose peer has shut its side: its stream connector has read the end, and the
    /// other one has shut its own. C: `SC_FL_EOS`, `SC_FL_SHUT_DONE`
    fn half_closed(&self, view: &mut View) {
        let [client, server] = self.own_sockets();
        let client = client.map(|fd| carried(fd, false));
        let server = server.map(|fd| carried(fd, true));
        view.client.ended = client.is_some_and(|c| c.ended);
        view.server.ended = server.is_some_and(|s| s.ended);
        // What has no socket of its own is shut when the other end has been read.
        view.client.shut = client.map_or(view.server.ended, |c| c.shut);
        view.server.shut = server.map_or(view.client.ended, |s| s.shut);
        let filtered = self.traced();
        let http = self.doing.http;
        let tune = &self.shared.global.tune;
        let fast = tune.fast_forward && tune.zero_copy_forwarding;
        // Whether something of the request and of the response has been forwarded fast.
        let forwarded = view.passed;
        let proxies = [Some(self.entry.identity.frontend), self.doing.backend];
        let fins = [0, 1].map(|at| {
            let proxy = proxies[at].map(|at| &self.shared.proxies[at].timeouts);
            let fin = proxy.map_or(0, |t| if at == 0 { t.client_fin } else { t.server_fin });
            if http { 0 } else { fin }
        });
        for (back, end) in [&mut view.client, &mut view.server].into_iter().enumerate() {
            if end.ended {
                // SC_FL_EOS and SC_FL_EOI for SC_FL_RCV_ONCE, SE_FL_EOI and SE_FL_EOS
                end.flags = end.flags & !0x400 | 0x0004_0002;
                end.endpoint = end.endpoint & !0x0004_0000 | 0x0000_c000;
                // SE_FL_MAY_FASTFWD_PROD, which an end of HTTP keeps only if it has not used it.
                if http && !filtered {
                    let kept = if forwarded[back] { 0 } else { 0x0020_0000 };
                    end.endpoint = end.endpoint & !0x0020_0000 | kept;
                }
                end.sub &= !1;
                end.rex = None;
            }
            if end.shut {
                // SC_FL_SHUT_DONE, SE_FL_SHWN
                end.flags |= 0x0002_0000;
                end.endpoint |= 0x0400;
                // IOBUF_FL_EOI, of what the other end has forwarded fast.
                if forwarded[1 - back] && !filtered && fast {
                    end.iobuf = 0x10;
                }
            }
            // `mode tcp` gives `timeout client-fin` and `server-fin` to an end it has shut.
            let fin = fins[back];
            if end.shut && !end.ended && fin != 0 && end.ioto != 0 {
                let moved = i64::from(fin) - i64::from(end.ioto);
                (end.rex, end.rto) = (end.rex.map(|at| at + moved), end.rto.map(|at| at + moved));
                (end.wex, end.wto) = (end.wex.map(|at| at + moved), end.wto.map(|at| at + moved));
                end.ioto = fin;
            }
        }
        for (channel, ended, analysers) in [
            (&mut view.request, view.client.ended, 0x0004_0000),
            (&mut view.response, view.server.ended, 0x2000_0000),
        ] {
            if view.client.ended || view.server.ended {
                channel.flags &= !0x101;
            }
            // Its data filters are done with a direction which has ended.
            if ended && filtered {
                channel.flags = channel.flags & !0x2000_0000 | 0x8000;
                channel.analysers = analysers;
            }
        }
    }

    /// A direction of a tunnel whose peer takes no more: the side which writes waits for room
    /// and the other one is not read.
    fn blocked(&self, view: &mut View) {
        let identity = &self.entry.identity;
        // A connection which carries other streams too does not say.
        let client = identity
            .client_fd
            .filter(|_| matches!(identity.front.mux, Mux::Pass | Mux::H1));
        let server = self
            .doing
            .server_fd
            .filter(|_| matches!(self.doing.server_mux, Mux::Pass | Mux::H1));
        let full = [
            client.map(|fd| carried(fd, false)),
            server.map(|fd| carried(fd, true)),
        ]
        .map(|socket| socket.filter(|socket| socket.full));
        let [to_client, to_server] = full;
        if let Some(socket) = to_client {
            self.hold(&mut view.client, &mut view.server, socket);
            self.fill(view, true);
        }
        if let Some(socket) = to_server {
            self.hold(&mut view.server, &mut view.client, socket);
            if !self.doing.http {
                self.fill(view, false);
            }
        }
    }

    /// The full buffer of a direction which waits: the channel's in `mode tcp`, and the
    /// multiplexer's own towards a client of HTTP/1. Splicing has a pipe for it.
    fn fill(&self, view: &mut View, response: bool) {
        let (channel, option) = match response {
            true => (&mut view.response, Flags::SPLICE_RESPONSE),
            false => (&mut view.request, Flags::SPLICE_REQUEST),
        };
        let proxies = [Some(self.entry.identity.frontend), self.doing.backend];
        let mut proxies = proxies.into_iter().flatten();
        if self.shared.global.splice
            && proxies.any(|at| self.shared.proxies[at].options.on.contains(option))
        {
            return;
        }
        let size = u64::from(self.shared.global.tune.bufsize);
        if !self.doing.http {
            (channel.held, channel.unsent) = (size, size);
        } else if self.entry.identity.front.mux == Mux::H1 {
            view.client.full = true;
            let proxy = &self.shared.proxies[self.entry.identity.frontend];
            view.client.task = view
                .client
                .wex
                .map(|left| left + i64::from(proxy.timeouts.client) - i64::from(view.client.ioto));
        }
    }

    /// `written` waits for room in its socket, and `read` is left alone until there is some.
    fn hold(&self, written: &mut view::End, read: &mut view::End, socket: hap_net::Carried) {
        // SUB_RETRY_SEND
        written.sub |= 2;
        if written.ioto != 0 {
            let left = i64::from(written.ioto) - i64::from(socket.sent_ago);
            (written.wex, written.wto, written.rto) = (Some(left), Some(left), Some(left));
        }
        // IOBUF_FL_FF_BLOCKED
        written.iobuf = if self.doing.http { 0x4 } else { 0 };
        read.flags |= NEED_ROOM;
        read.sub &= !1;
        read.rex = None;
        // SE_FL_WANT_ROOM and SE_FL_RCV_MORE for SE_FL_MAY_FASTFWD_PROD and the like
        read.endpoint = read.endpoint & !0x4000_0000 | 0x000c_0000;
    }

    /// The request's and the response's bytes, as the stream's task counts them.
    fn passed(&self) -> [u64; 2] {
        let passed = &self.entry.kill.passed;
        [0, 1].map(|at| passed[at].load(Ordering::Relaxed))
    }

    /// The times of a tunnel count from what last passed, in either direction. A connection
    /// which carries other streams too does not say.
    fn since_last(&self, view: &mut View) {
        let identity = &self.entry.identity;
        let client = identity
            .client_fd
            .filter(|_| matches!(identity.front.mux, Mux::Pass | Mux::H1));
        let server = self
            .doing
            .server_fd
            .filter(|_| matches!(self.doing.server_mux, Mux::Pass | Mux::H1));
        let ago = |fd, server| {
            let socket = carried(fd, server);
            socket.received_ago.min(socket.sent_ago)
        };
        let client = client.map(|fd| ago(fd, false));
        let server = server.map(|fd| ago(fd, true));
        let Some(ago) = client.into_iter().chain(server).min() else {
            return;
        };
        for end in [&mut view.client, &mut view.server] {
            if end.ioto != 0 && end.rex.is_some() {
                let left = i64::from(end.ioto) - i64::from(ago);
                (end.rex, end.rto) = (Some(left), Some(left));
            }
        }
        let earliest = [view.client.rex, view.server.rex];
        view.task_expiry = earliest.into_iter().flatten().chain(view.task_expiry).min();
    }

    /// A tunnel of `mode tcp`.
    fn tunnel(&self, view: &mut View) {
        let [request, response] = self.passed();
        (view.client.input, view.client.output) = (request, response);
        (view.server.input, view.server.output) = (response, request);
        self.since_last(view);
        self.blocked(view);
        // What was there when the connection was made went out in that pass, which cleared its
        // event. The kernel's clock is one of a few milliseconds.
        if let Some(fd) = self.entry.identity.client_fd {
            let age = self.entry.identity.begun.elapsed().as_millis();
            let last = age.saturating_sub(u128::from(carried(fd, false).received_ago));
            if request != 0 && last <= u128::from(self.doing.connected_at) + 8 {
                view.request.flags = 0x0084_8000;
            }
        }
        // A direction which has carried nothing shows no event and nothing written.
        if request == 0 {
            view.request.flags = 0x0080_8000;
            // SE_FL_RCV_MORE of a client which has not been read yet.
            view.client.endpoint |= 0x0004_0000;
        }
        if response == 0 {
            view.response.flags = 0x8000_8000;
        }
        self.streaming(view, [request, response]);
        self.as_it_ends(view, [request, response]);
    }

    /// CF_STREAMER and CF_STREAMER_FAST, of a direction whose reads have filled three buffers.
    fn streaming(&self, view: &mut View, passed: [u64; 2]) {
        let enough = 3 * u64::from(self.shared.global.tune.bufsize);
        for (channel, passed) in [&mut view.request, &mut view.response]
            .into_iter()
            .zip(passed)
        {
            if passed >= enough {
                channel.flags |= STREAMING & !1;
            }
        }
    }

    /// The streams of peers and sinks: one connection, and an applet which has the other end of
    /// what it carries.
    fn one_connection(&self, view: &mut View, role: Role) {
        // A `log-forward` connection counts what it reads itself.
        let Some(fd) = self.doing.server_fd.filter(|_| role != Role::Syslog) else {
            return;
        };
        let socket = carried(fd, matches!(role, Role::PeerOut | Role::Sink));
        let (connection, applet) = match role {
            Role::PeerIn => (&mut view.client, &mut view.server),
            _ => (&mut view.server, &mut view.client),
        };
        (connection.input, connection.output) = (socket.read, socket.written);
        (applet.input, applet.output) = (socket.written, socket.read);
    }

    /// An applet's answer to the first request of a connection is all which has been written to it.
    fn answered(&self, view: &mut View) {
        let identity = &self.entry.identity;
        if view.client.output == 0
            && !identity.front.later
            && identity.front.mux == Mux::H1
            && let Some(client) = self.client_socket()
        {
            (view.client.output, view.server.input) = (client.written, client.written);
        }
    }

    /// A response which the client's socket has no room for.
    fn held_back(&self, view: &mut View) {
        let front = self.entry.identity.front;
        if front.mux != Mux::H1 || view.client.kind != Kind::Connection(Mux::H1) {
            return;
        }
        let Some(client) = self.client_socket().filter(|client| client.full) else {
            return;
        };
        // SUB_RETRY_SEND
        view.client.sub |= 2;
        let limit = view.client.ioto;
        if limit != 0 {
            let left = i64::from(limit) - i64::from(client.sent_ago);
            (view.client.wex, view.client.wto, view.client.rto) =
                (Some(left), Some(left), Some(left));
        }
        if !front.later {
            (view.client.output, view.server.input) = (client.written, client.written);
        }
        let tune = &self.shared.global.tune;
        // IOBUF_FL_FF_BLOCKED, of what is passed from one connection to the other.
        if tune.fast_forward && tune.zero_copy_forwarding && view.server.kind == view.client.kind {
            view.client.iobuf = 0x4;
        }
        // Three reads which filled a buffer.
        if client.written >= 3 * u64::from(tune.bufsize) {
            view.response.flags |= STREAMING;
        }
        view.server.flags |= NEED_ROOM;
        view.server.sub = 0;
        view.server.rex = None;
        // SE_FL_WANT_ROOM and SE_FL_RCV_MORE
        view.server.endpoint = 0x106c_0041;
    }
}
