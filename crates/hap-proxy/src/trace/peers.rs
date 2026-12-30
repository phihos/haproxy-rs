//! The lines of the source `peers`.
//! C: peers.c: peers_trace()

use std::io::Write as _;

use hap_core::freq::tick;
use hap_core::time::human_time;

use super::{Context, Place, Shown, level, say, source};
use crate::peers::{AppState, LearnState, Peer, Section, TableState, flag, wire};
use crate::runtime::Shared;

pub(crate) const SOURCE: usize = source::PEERS;

/// `PEERS_EV_*`
pub(crate) mod event {
    pub const NEW: u64 = 1 << 0;
    pub const END: u64 = 1 << 1;
    pub const ERR: u64 = 1 << 2;
    pub const SHUT: u64 = 1 << 3;
    pub const WAKE: u64 = 1 << 4;
    pub const RESYNC: u64 = 1 << 5;
    pub const IO: u64 = 1 << 6;
    pub const RX: u64 = 1 << 7;
    pub const RX_ERR: u64 = 1 << 9;
    pub const TX: u64 = 1 << 10;
    pub const PROTO_ERR: u64 = 1 << 13;
    pub const HELLO: u64 = 1 << 14;
    pub const SUCCESS: u64 = 1 << 15;
    pub const UPDATE: u64 = 1 << 16;
    pub const ACK: u64 = 1 << 17;
    pub const SWITCH: u64 = 1 << 18;
    pub const DEF: u64 = 1 << 19;
    pub const CTRL: u64 = 1 << 20;
}

/// `PEER_SESS_ST_*` with its number.
#[derive(Debug, Clone, Copy)]
pub(crate) enum St {
    GetVersion = 1,
    GetPeer = 3,
    SendSuccess = 4,
    Connect = 5,
    GetStatus = 6,
    WaitMsg = 7,
    Exit = 8,
    ErrProto = 9,
    ErrSize = 10,
    End = 11,
}

impl St {
    fn name(self) -> &'static str {
        match self {
            St::GetVersion => "GETVERSION",
            St::GetPeer => "GETPEER",
            St::SendSuccess => "SENDSUCCESS",
            St::Connect => "CONNECT",
            St::GetStatus => "GETSTATUS",
            St::WaitMsg => "WAITMSG",
            St::Exit => "EXIT",
            St::ErrProto => "ERRPROTO",
            St::ErrSize => "ERRSIZE",
            St::End => "END",
        }
    }
}

/// The connection a line is about (`appctx`): its number, whether the peer
/// made it, and its state.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Applet {
    pub id: u64,
    pub accepted: bool,
    pub state: St,
    /// `appctx->st1`: the version or status of the handshake.
    pub st1: u32,
    /// Those of C's applet flags which are printed.
    pub fl: u32,
}

impl Applet {
    pub fn new(id: u64, accepted: bool, state: St) -> Applet {
        Applet {
            id,
            accepted,
            state,
            st1: 0,
            fl: 0,
        }
    }

    /// That of `peer` if it has one, in the state its handshake says.
    pub fn of(peer: &Peer) -> Option<Applet> {
        peer.session.as_ref().map(|s| {
            let state = match () {
                _ if s.ended => St::End,
                _ if s.connected => St::WaitMsg,
                _ if s.accepted => St::SendSuccess,
                // Its hello is written.
                _ => St::GetStatus,
            };
            let fl = if s.ended { 0x20 } else { 0 };
            Applet {
                fl,
                ..Applet::new(s.id, s.accepted, state)
            }
        })
    }
}

/// What lines are about: a peer as it is now, or a connection which has yet
/// to say which peer it is. Saying something costs nothing while the source is
/// off.
#[derive(Clone, Copy)]
pub(crate) struct Of<'a> {
    pub shared: &'a Shared,
    pub section: &'a Section,
    /// The peer and `peers->flags`.
    pub peer: Option<(usize, &'a Peer, u32)>,
    pub applet: Option<Applet>,
    pub table: Option<&'a TableState>,
}

impl<'a> Of<'a> {
    /// The lines about the peer at `at`, on the connection it has.
    #[inline]
    pub fn peer(
        shared: &'a Shared,
        section: &'a Section,
        at: usize,
        peer: &'a Peer,
        flags: u32,
    ) -> Of<'a> {
        Of {
            shared,
            section,
            peer: Some((at, peer, flags)),
            applet: Applet::of(peer),
            table: None,
        }
    }

    /// The lines of a connection of no peer yet.
    pub fn connection(shared: &'a Shared, section: &'a Section, applet: Applet) -> Of<'a> {
        Of {
            shared,
            section,
            peer: None,
            applet: Some(applet),
            table: None,
        }
    }

    /// The same, said of `applet`.
    pub fn with(self, applet: Applet) -> Of<'a> {
        Of {
            applet: Some(applet),
            ..self
        }
    }

    pub fn on(self, id: u64, accepted: bool, state: St) -> Of<'a> {
        Of {
            applet: Some(Applet::new(id, accepted, state)),
            ..self
        }
    }

    pub fn of_table(self, table: &'a TableState) -> Of<'a> {
        Of {
            table: Some(table),
            ..self
        }
    }

    #[inline(always)]
    fn write(
        &self,
        level: usize,
        events: u64,
        place: (Option<&'static str>, &'static str),
        message: &str,
    ) {
        // Several times a message.
        if self.shared.logs.trace.on(SOURCE) {
            self.written(level, events, place, message);
        }
    }

    #[inline(never)]
    fn written(
        &self,
        level: usize,
        events: u64,
        (function, at): (Option<&'static str>, &'static str),
        message: &str,
    ) {
        let place = Place {
            source: SOURCE,
            level,
            events,
            at,
            function,
        };
        let context = Context {
            applet: self.applet.map_or(0, |a| a.id as usize),
            own: self
                .peer
                .map_or(0, |(_, peer, _)| std::ptr::from_ref(peer).addr()),
            ..Context::default()
        };
        say(self.shared, &place, &context, message, |shown, line| {
            describe(self, shown, line);
        });
    }

    /// A run of the applet starts (`peer_io_handler()`).
    pub fn run_starts(&self) {
        self.devel(event::IO, "peer_io_handler", "src/peers.c:3140", "entering");
    }

    /// And is over.
    pub fn run_ends(&self) {
        self.devel(event::IO, "peer_io_handler", "src/peers.c:3481", "leaving");
    }

    /// `peer_getline()` is asked for a line of the handshake.
    pub fn line_asked(&self) {
        let events = event::IO | event::RX;
        self.devel(events, "peer_getline", "src/peers.c:1281", "entering");
    }

    /// And has one, or nothing yet.
    pub fn line_taken(&self) {
        let events = event::IO | event::RX;
        self.devel(events, "peer_getline", "src/peers.c:1306", "leaving");
    }

    /// `peer_send_msg()` puts a message into the applet's buffer.
    pub fn sent(&self) {
        let events = event::IO | event::TX;
        // Which table it is about is not passed to it.
        let of = Of {
            table: None,
            ..*self
        };
        of.devel(events, "peer_send_msg", "src/peers.c:1323", "entering");
        of.devel(events, "peer_send_msg", "src/peers.c:1341", "leaving");
    }

    /// `TRACE_PRINTF()`, of which nothing but the text is shown: C's
    /// `trace_no_cb`.
    pub fn printf(&self, level: usize, events: u64, at: &'static str, message: &str) {
        let function = self::function_of(at);
        let bare = Of {
            peer: None,
            table: None,
            ..*self
        };
        bare.write(level, events, (function, at), message);
    }

    /// Whether the source writes anything.
    pub fn traced(&self) -> bool {
        self.shared.logs.trace.on(SOURCE)
    }

    pub fn error(&self, events: u64, at: &'static str, message: &str) {
        self.write(level::ERROR, events, (None, at), message);
    }

    #[inline]
    pub fn proto(&self, events: u64, at: &'static str, message: &str) {
        self.write(level::PROTO, events, (None, at), message);
    }

    pub fn state(&self, events: u64, at: &'static str, message: &str) {
        self.write(level::STATE, events, (None, at), message);
    }

    pub fn data(&self, events: u64, at: &'static str, message: &str) {
        self.write(level::DATA, events, (None, at), message);
    }

    /// `TRACE_ENTER()`, `TRACE_LEAVE()` and the developer lines.
    #[inline]
    pub fn devel(&self, events: u64, function: &'static str, at: &'static str, message: &str) {
        self.write(level::DEVELOPER, events, (Some(function), at), message);
    }
}

/// The function which writes the line at `at`, for those of `TRACE_PRINTF()`.
fn function_of(at: &str) -> Option<&'static str> {
    Some(match at {
        "src/peers.c:1713" | "src/peers.c:1777" => "peer_send_teachmsgs",
        "src/peers.c:2278" => "peer_treat_updatemsg",
        "src/peers.c:2337" => "peer_treat_ackmsg",
        "src/peers.c:2375" => "peer_treat_switchmsg",
        "src/peers.c:2575" => "peer_treat_definemsg",
        // That of an acknowledgement sent, at the level `proto`.
        _ => return None,
    })
}

fn describe(about: &Of<'_>, shown: Shown, line: &mut Vec<u8>) {
    let shared = about.shared;
    let Some((at, peer, flags)) = about.peer else {
        return;
    };
    let section = about.section;
    let config = &section.peers[at];
    let (side, state) = match about.applet {
        Some(a) => (if a.accepted { 'B' } else { 'F' }, a.state.name()),
        None => ('-', "-"),
    };
    let _ = write!(line, " : [{side},{state}] <");
    line.extend_from_slice(&section.name);
    line.push(b'/');
    line.extend_from_slice(&config.name);
    line.extend_from_slice(b"> ");
    if config.local {
        let which = if shared.stopping() { "old" } else { "new" };
        let _ = write!(line, "RELOADING({which}) ");
    }
    // `clean`
    if shown.verbosity == 1 {
        return;
    }
    let app = match peer.app_state {
        AppState::Stopped => "STOPPED",
        AppState::Starting => "STARTING",
        AppState::Running => "RUNNING",
        AppState::Stopping => "STOPPING",
    };
    let learn = match peer.learn_state {
        LearnState::NotAssigned => "NOTASSIGNED",
        LearnState::Assigned => "ASSIGNED",
        LearnState::Processing => "PROCESSING",
        LearnState::Finished => "FINISHED",
    };
    let teach = match () {
        _ if peer.flags & flag::TEACH == flag::TEACH_PROCESS => "PROCESS",
        _ if peer.flags & flag::TEACH_FINISHED != 0 => "FINISHED",
        _ => "NONE",
    };
    let status = match peer.status {
        wire::CONNECTING => "CONN",
        wire::CONNECTED => "HSHK",
        wire::SUCCESS => "ESTA",
        wire::TRY_AGAIN => "RETR",
        wire::BAD_PROTOCOL => "PROT",
        wire::BAD_VERSION => "VERS",
        wire::BAD_HOST => "NAME",
        wire::BAD_PEER => "UNKN",
        _ => "NONE",
    };
    let now = crate::stick::now(shared.clock);
    let left = |at: u32| match at {
        0 => "<NEVER>".to_string(),
        at if tick::is_expired(at, now) => "<PAST>".to_string(),
        at => human_time(tick::remain(now, at), 1000),
    };
    let _ = write!(
        line,
        "peer=(.fl=0x{:08x}, .app={app}, .learn={learn}, .teach={teach}, status={status}, \
         .reco={}, .heart={}, .last_hdshk={}) ",
        peer.flags,
        left(peer.reconnect),
        left(peer.heartbeat),
        left(peer.last_handshake),
    );
    if let Some(table) = about.table {
        line.extend_from_slice(b"st=(.id=");
        line.extend_from_slice(&section.tables[table.at].name);
        let _ = write!(
            line,
            ", .fl=0x{:08x}, .pushed={}, .acked={}) ",
            table.flags, table.last_pushed, table.last_acked
        );
    }
    // `minimal`
    if shown.verbosity == 2 {
        return;
    }
    if let Some(a) = about.applet {
        let _ = write!(
            line,
            "appctx=({:#x}, .fl=0x{:08x}, .st0={}, .st1={}) ",
            a.id, a.fl, a.state as u8, a.st1
        );
    }
    let _ = write!(line, "peers=(.fl=0x{flags:08x}, local=");
    line.extend_from_slice(&section.peers[section.local].name);
    line.extend_from_slice(b") ");
}
