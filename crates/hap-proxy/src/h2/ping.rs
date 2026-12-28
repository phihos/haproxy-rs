//! `idle-ping`: a connection without streams which has been silent for that
//! long is asked for a sign of life, and is given up when the timer next ends
//! without one. There is no timer of its own: the ping shares the one of the
//! connection, so a connection without the setting costs nothing.
//! C: mux_h2.c: h2c_update_timeout, h2_timeout_task, h2c_handle_ping

use std::time::Duration;

use tokio::time::Instant;

use super::conn::Conn;
use hap_http::h2::frame_type;

/// The opaque data of every PING which is sent.
const PAYLOAD: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 7];

#[derive(Debug, Clone, Copy, Default)]
pub struct Ping {
    /// `idle-ping` of the `bind` or server line.
    pub interval: Option<Duration>,
    /// The timer runs for a ping, which is sent when it ends
    /// (`H2_CF_IDL_PING`).
    due: bool,
    /// One has been sent, or was to be, and its ACK is awaited
    /// (`H2_CF_IDL_PING_SENT`).
    sent: bool,
    /// A stream has left: the timer of a connection to a server is to be set
    /// anew.
    pub stale: bool,
}

/// What the end of the timer of a connection without streams means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    /// A ping is to be sent and the timer set to the interval again.
    Ping,
    /// The last one was not answered.
    Unanswered,
    /// The timer was not the ping's.
    Other,
}

impl Ping {
    pub fn new(interval: u32) -> Ping {
        Ping {
            interval: (interval != 0).then(|| Duration::from_millis(interval.into())),
            ..Ping::default()
        }
    }

    /// The timer is being set for something else than a ping.
    pub fn disarm(&mut self) {
        self.due = false;
    }

    /// Sets the timer of a silent connection without streams: the ping's time
    /// or `other`, whichever ends first. `client` is `timeout client`, which
    /// a ping of the same length does not replace; `stopped` that the proxy
    /// is, which pings no more.
    pub fn arm(
        &mut self,
        other: Option<Instant>,
        client: Option<Duration>,
        stopped: bool,
    ) -> Option<Instant> {
        self.due = false;
        let interval = self.interval.filter(|_| !stopped);
        let now = Instant::now();
        let ping = interval.map(|interval| now + interval);
        match ping {
            Some(ping) if other.is_none_or(|other| ping <= other) && interval != client => {
                self.due = !self.sent;
                Some(ping)
            }
            _ => {
                let chosen = ping.into_iter().chain(other).min();
                // Something else ends the connection, the usual way.
                if chosen.is_some() {
                    self.sent = false;
                }
                chosen
            }
        }
    }

    /// Whether one is to be sent which could not be when its time came.
    pub fn is_waiting(&self) -> bool {
        self.due && self.sent
    }

    /// The timer has ended.
    pub fn expired(&mut self) -> Expiry {
        if self.due && !self.sent {
            self.sent = true;
            Expiry::Ping
        } else if self.sent {
            Expiry::Unanswered
        } else {
            Expiry::Other
        }
    }

    /// A PING ACK, whatever it carries. One which arrives before the ping has
    /// gone out answers nothing.
    pub fn answered(&mut self) {
        if !self.due {
            self.sent = false;
        }
    }
}

impl Conn {
    /// Puts the PING which is due among the output. Where nothing can be said
    /// yet it stays due, and the next end of the timer finds it unanswered.
    pub fn send_ping(&mut self) {
        self.ping.due = false;
        self.frame(frame_type::PING, 0, 0, &PAYLOAD);
        self.trace(&crate::trace::h2::SENT_PING, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn in_ms(ms: u64) -> Option<Instant> {
        Some(Instant::now() + Duration::from_millis(ms))
    }

    #[test]
    fn an_unanswered_ping_ends_the_connection() {
        let mut ping = Ping::new(100);
        assert!(ping.arm(None, None, false).is_some());
        assert_eq!(ping.expired(), Expiry::Ping);
        ping.disarm();
        // Other traffic sets the timer again, and the ACK is still awaited.
        ping.arm(None, None, false);
        assert_eq!(ping.expired(), Expiry::Unanswered);
    }

    #[test]
    fn an_ack_counts_once_the_ping_is_out() {
        let mut ping = Ping::new(100);
        ping.arm(None, None, false);
        assert_eq!(ping.expired(), Expiry::Ping);
        // Still due: it has not gone out.
        ping.answered();
        assert!(ping.is_waiting());
        ping.disarm();
        ping.answered();
        ping.arm(None, None, false);
        assert_eq!(ping.expired(), Expiry::Ping);
    }

    #[test]
    fn something_that_ends_sooner_forgets_the_ping() {
        let mut ping = Ping::new(100);
        ping.arm(None, None, false);
        assert_eq!(ping.expired(), Expiry::Ping);
        ping.arm(in_ms(10), None, false);
        assert_eq!(ping.expired(), Expiry::Other);
    }

    #[test]
    fn as_long_as_timeout_client_it_sends_none() {
        let client = Duration::from_millis(100);
        let mut ping = Ping::new(100);
        ping.arm(Some(Instant::now() + client), Some(client), false);
        assert_eq!(ping.expired(), Expiry::Other);
        assert!(Ping::new(0).arm(None, None, false).is_none());
        assert!(Ping::new(100).arm(None, None, true).is_none());
    }
}
