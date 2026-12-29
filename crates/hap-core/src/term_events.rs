//! Which layer ended a connection, and in which order (`term_events`). C keeps
//! the first four events of each place, never the same one twice in a row
//! (`tevt_report_event`).

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU32, Ordering};

/// Where an event was noticed (`enum term_event_loc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Fd = 1,
    Handshake = 2,
    Transport = 3,
    Mux = 4,
    Endpoint = 5,
    Stream = 6,
}

/// The numbers of the event types. Most places share them; those which differ
/// are named for their place.
pub mod event {
    pub const SHUTW: u8 = 1;
    /// `eos` of endpoints and streams, `shutr` below.
    pub const SHUTR: u8 = 2;
    pub const RCV_ERR: u8 = 3;
    pub const SND_ERR: u8 = 4;
    pub const TRUNCATED_SHUTR: u8 = 5;
    pub const TRUNCATED_RCV_ERR: u8 = 6;
    /// `fd`: `connect()` failed.
    pub const CONNECT_ERR: u8 = 7;
    /// Mux and stream: a timeout.
    pub const TIMEOUT: u8 = 7;
    /// Stream (and `fd`): a rule or the proxy itself ended it.
    pub const INTERCEPTED: u8 = 8;
    /// Endpoint: a reset was received. Mux: `GOAWAY`.
    pub const RESET_RECEIVED: u8 = 8;
    pub const PROTO_ERR: u8 = 9;
    pub const INTERNAL_ERR: u8 = 10;
    pub const CANCELLED: u8 = 12;
}

/// One event, with the side of the proxy it happened on.
pub fn code(place: Place, server: bool, event: u8) -> u8 {
    ((place as u8 | if server { 8 } else { 0 }) << 4) | event
}

/// The events of one place.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TermLog(u32);

impl TermLog {
    fn with(log: u32, code: u8) -> u32 {
        if log >> 24 != 0 || log as u8 == code {
            log
        } else {
            (log << 8) | u32::from(code)
        }
    }

    pub fn report(&mut self, place: Place, server: bool, event: u8) {
        self.0 = Self::with(self.0, code(place, server, event));
    }

    /// This log with the events of `later` reported behind its own.
    pub fn then(self, later: TermLog) -> TermLog {
        let events = later.0.to_be_bytes().into_iter().filter(|&e| e != 0);
        TermLog(events.fold(self.0, Self::with))
    }

    /// The log of the socket of a server, whose events its layer noted without
    /// a side.
    pub fn of_server(self) -> TermLog {
        let mut bytes = self.0.to_be_bytes();
        bytes
            .iter_mut()
            .filter(|e| **e != 0)
            .for_each(|e| *e |= 0x80);
        TermLog(u32::from_be_bytes(bytes))
    }

    /// The last two events the other way round.
    pub fn swapped(self) -> TermLog {
        // Four are the two ends of a connection and of its TLS layer.
        if self.0 >> 24 != 0 {
            return TermLog(self.0.rotate_left(16));
        }
        let low = self.0 & 0xffff;
        if low >> 8 == 0 {
            return self;
        }
        TermLog((self.0 & !0xffff) | (low & 0xff) << 8 | low >> 8)
    }

    /// Whether the first two events are `events`, of one side.
    pub fn starts_with(self, server: bool, events: [u8; 2]) -> bool {
        let side = if server { 0x80 } else { 0 };
        let mut logged = self.0.to_be_bytes().into_iter().filter(|&e| e != 0);
        events
            .into_iter()
            .all(|event| logged.next().is_some_and(|e| e & 0x8f == side | event))
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether the log has `event`, of either side.
    pub fn has(self, event: u8) -> bool {
        self.0
            .to_be_bytes()
            .iter()
            .any(|&e| e != 0 && e & 0xf == event)
    }

    /// Whether one side's log has any of `events`.
    pub fn has_of(self, server: bool, events: &[u8]) -> bool {
        let side = if server { 0x80 } else { 0 };
        self.0
            .to_be_bytes()
            .iter()
            .any(|&e| e != 0 && e & 0x80 == side && events.contains(&(e & 0xf)))
    }

    /// `tevt_evts2str`
    pub fn write_to(self, out: &mut String) {
        for event in self.0.to_be_bytes().into_iter().filter(|&e| e != 0) {
            let letter = b"-fhxmes-"[usize::from((event >> 4) & 7)] as char;
            out.push(if event & 0x80 != 0 {
                letter.to_ascii_uppercase()
            } else {
                letter
            });
            let _ = write!(out, "{:X}", event & 0xf);
        }
    }
}

/// A log which more than one holder reports to. They are all on the thread
/// which has the connection, or take it over one after the other.
#[derive(Debug, Default)]
pub struct SharedTermLog(AtomicU32);

impl SharedTermLog {
    pub fn report(&self, place: Place, server: bool, event: u8) {
        let log = self.0.load(Ordering::Relaxed);
        self.0.store(
            TermLog::with(log, code(place, server, event)),
            Ordering::Relaxed,
        );
    }

    pub fn get(&self) -> TermLog {
        TermLog(self.0.load(Ordering::Relaxed))
    }
}

/// What `term_events` prints: connection, mux and endpoint of the client, the
/// stream, endpoint, mux and connection of the server. None of them is there
/// for what does not exist.
pub fn format(places: &[Option<TermLog>; 7]) -> String {
    let mut out = String::from("{");
    for (at, log) in places.iter().enumerate() {
        if at != 0 {
            out.push(',');
        }
        match log {
            Some(log) => log.write_to(&mut out),
            None => out.push('-'),
        }
    }
    out.push('}');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_events_and_no_repetition() {
        let mut log = TermLog::default();
        for (server, event) in [
            (false, 2),
            (false, 2),
            (false, 1),
            (true, 1),
            (true, 5),
            (true, 1),
        ] {
            log.report(Place::Fd, server, event);
        }
        let mut text = String::new();
        log.write_to(&mut text);
        assert_eq!(text, "f2f1F1F5");
        assert!(log.has(event::TRUNCATED_SHUTR) && !log.has(event::RCV_ERR));
        assert!(log.starts_with(false, [event::SHUTR, event::SHUTW]));
        assert!(!log.starts_with(true, [event::SHUTR, event::SHUTW]));
        // Behind the four of a full log nothing more is kept.
        // Two ends of two layers change places as wholes.
        let mut four = TermLog::default();
        for (place, seen) in [
            (Place::Fd, event::SHUTR),
            (Place::Transport, event::SHUTR),
            (Place::Transport, event::SHUTW),
            (Place::Fd, event::SHUTW),
        ] {
            four.report(place, false, seen);
        }
        assert_ne!(four.swapped(), four);
        assert_eq!(four.swapped().swapped(), four);
        assert_eq!(log.then(log), log);
        assert_eq!(TermLog::default().then(log), log);
        assert_eq!(
            format(&[
                Some(log),
                None,
                None,
                None,
                None,
                None,
                Some(TermLog::default())
            ]),
            "{f2f1F1F5,-,-,-,-,-,}"
        );
    }
}
