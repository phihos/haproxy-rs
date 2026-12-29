//! The `quic-initial` rules of a frontend, which decide about the first datagram of a client before there
//! is a connection.
//! C: quic_rules.c: quic_init_exec_rules()

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;

use hap_config::proxy::http_rules::Action;
use hap_http::message::Message;
use hap_quic::connection::accept::Verdict;
use hap_sample::{Addresses, Context, opt};
use tokio::time::Instant;

use crate::log;
use crate::runtime::Shared;
use crate::session::{ClientMux, Session};
use crate::stream::Stream;

/// What is known of a datagram.
pub(super) struct Arrival {
    pub(super) proxy: usize,
    pub(super) bind: usize,
    /// The place of the listener's socket.
    pub(super) socket: usize,
    pub(super) thread: crate::runtime::ThreadInfo,
    pub(super) source: SocketAddr,
    pub(super) destination: Option<SocketAddr>,
}

pub(super) fn run(shared: &Arc<Shared>, arrival: &Arrival) -> Verdict {
    let proxy = &shared.proxies[arrival.proxy];
    let rules = &proxy.tcp.quic_initial;
    if rules.is_empty() {
        return Verdict::Accept;
    }
    let mut session = session(shared, arrival);
    // A stream which only stands in for the rules, as that of `tcp-request connection`.
    let unused = AtomicU32::new(0);
    let mut stream = Stream::numbered(shared.clone(), &mut session, Message::new(0), true, &unused);
    stream.session_rules = true;
    for rule in rules {
        if let Some(condition) = &rule.condition
            && condition.holds(opt::DIR_REQ | opt::FINAL, &mut stream as &mut dyn Context)
                != Some(true)
        {
            continue;
        }
        match &rule.action {
            Action::Allow => break,
            Action::Reject => return Verdict::Reject,
            Action::DropDatagram => return Verdict::Drop,
            Action::SendRetry => return Verdict::SendRetry,
            Action::DoLog {
                origin,
                profile,
                loggers,
                place,
            } => log::session_rule_log(
                shared,
                stream.session,
                &log::DoLog {
                    origin,
                    profile: profile.as_deref(),
                    loggers: loggers.as_deref(),
                    place: (&place.0, place.1),
                },
            ),
            _ => {}
        }
    }
    Verdict::Accept
}

/// The session of no connection: C's has the frontend, the listener and the two addresses, and no date of
/// an accept.
fn session(shared: &Arc<Shared>, arrival: &Arrival) -> Session {
    let line = &shared.proxies[arrival.proxy].binds[arrival.bind];
    Session {
        frontend: arrival.proxy,
        hardening: line.hardening.clone(),
        thread: arrival.thread,
        source: Some(arrival.source),
        destination: arrival.destination,
        connected: Some(Box::new(Addresses {
            source: None,
            destination: None,
        })),
        accepted: (0, 0),
        accepted_at: Instant::now(),
        handshake: 0,
        idle: None,
        client_socket: None,
        client_fd: None,
        listener: line.id.map_or(arrival.bind as i64 + 1, i64::from),
        socket: arrival.socket,
        vars: Default::default(),
        counters: std::rc::Rc::new(shared.tables.slots()),
        glitches: Default::default(),
        private: Default::default(),
        prefer_last: Default::default(),
        tlvs: Vec::new(),
        tls: None,
        early: None,
        mux: ClientMux::H1(0),
        probe: None,
        rcvd_proxy: false,
        attach: None,
    }
}
