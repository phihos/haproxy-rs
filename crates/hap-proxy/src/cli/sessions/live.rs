//! What only the sockets know of a stream, asked at the time of the dump: what a connection has
//! carried where no stream counts it, and that a client takes no more of its response.
//! A stream pays nothing for it.

use hap_net::carried;

use super::*;
use view::Kind;

/// `SC_FL_NEED_ROOM`
const NEED_ROOM: u32 = 0x200;
/// `CF_READ_EVENT`, `CF_STREAMER` and `CF_STREAMER_FAST`
const STREAMING: u32 = 0x0003_0001;

impl Described<'_> {
    pub(super) fn from_sockets(&self, view: &mut View) {
        match view.stage {
            Stage::Cli => self.asking(view),
            Stage::Inspect if !self.doing.http => self.inspected(view),
            Stage::Tunnel if !self.doing.http => self.tunnel(view),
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
        if let Some(client) = self.client_socket() {
            (view.client.input, view.request.held) = (client.read, client.read);
        }
    }

    fn tunnel(&self, view: &mut View) {
        let server = self.doing.server_fd.filter(|_| !self.doing.server_tls);
        if let Some(client) = self.client_socket() {
            (view.client.input, view.client.output) = (client.read, client.written);
            (view.server.input, view.server.output) = (client.written, client.read);
        }
        if let Some(server) = server {
            let server = carried(server, true);
            (view.server.input, view.server.output) = (server.read, server.written);
            // A direction which has carried nothing shows no event and nothing written.
            if view.client.input == 0 && !self.entry.identity.front.tls {
                view.request.flags = 0x0080_8000;
            }
            if server.read == 0 {
                view.response.flags = 0x8000_8000;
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
