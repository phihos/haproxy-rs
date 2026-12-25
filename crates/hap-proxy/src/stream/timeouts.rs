//! The timeouts of one stream, which `set-timeout` changes and the
//! `cur_*_timeout` fetches show.
//! C: stream.c: stream_new, stream_set_backend, back_establish,
//! stream_set_timeout

use std::time::Duration;

use hap_config::proxy::Timeouts as Configured;
use hap_config::proxy::http_rules::TimeoutKind;

use crate::server::millis;

/// C's ticks of 32 bits, for a timer which is set and looked at in the same
/// millisecond (`timeout connect`, `queue` and `tarpit`): 0 is not set, and a
/// value whose top bit is set puts the expiry in the past (`tick_add`,
/// `tick_is_expired`), which is at once.
fn ticks(value: u32) -> Option<Duration> {
    if value.cast_signed() < 0 {
        Some(Duration::ZERO)
    } else {
        millis(value)
    }
}

/// The same for the two sides, whose timers count from the last traffic. The
/// one value whose top bit is set and which lies ahead as soon as time has
/// passed since then is 2^31: it is waited for.
fn idle_ticks(value: u32) -> Option<Duration> {
    if value == 1 << 31 {
        millis(value)
    } else {
        ticks(value)
    }
}

/// Milliseconds as `set-timeout` stored them; 0 is not set.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Timeouts {
    client: u32,
    server: u32,
    connect: u32,
    queue: u32,
    tunnel: u32,
    tarpit: u32,
    /// A server has been connected: from then on a server side of 0 is what
    /// a rule has asked for, no limit.
    connected: bool,
}

impl Timeouts {
    /// A new stream has the client timeout of its frontend and nothing else.
    pub fn new(frontend: &Configured) -> Timeouts {
        Timeouts {
            client: frontend.client,
            ..Timeouts::default()
        }
    }

    /// The backend is chosen. Another than the frontend drops what the
    /// frontend's rules have set for the server side.
    pub fn assign(&mut self, backend: &Configured, another: bool) {
        if another {
            self.server = 0;
            self.connect = 0;
            self.queue = 0;
            self.tunnel = 0;
        }
        if self.connect == 0 {
            self.connect = backend.connect;
        }
        if self.queue == 0 {
            self.queue = backend.queue;
        }
    }

    /// A server is connected: what no rule has set is the backend's.
    pub fn connected(&mut self, backend: &Configured) {
        self.connected = true;
        if self.server == 0 {
            self.server = backend.server;
        }
        if self.tunnel == 0 {
            self.tunnel = backend.tunnel;
        }
    }

    /// A tunnel stands: `timeout tunnel`, if there is one, is both sides'
    /// from now on.
    pub fn tunnelled(&mut self) {
        if self.tunnel != 0 {
            self.client = self.tunnel;
            self.server = self.tunnel;
        }
    }

    /// `set-timeout`: C keeps the low 32 bits of the number
    /// (`stream_set_timeout`).
    pub fn set(&mut self, kind: TimeoutKind, millis: u32) {
        let slot = match kind {
            TimeoutKind::Client => &mut self.client,
            TimeoutKind::Server => &mut self.server,
            TimeoutKind::Connect => &mut self.connect,
            TimeoutKind::Queue => &mut self.queue,
            TimeoutKind::Tunnel => &mut self.tunnel,
            TimeoutKind::Tarpit => &mut self.tarpit,
        };
        *slot = millis;
    }

    /// The value of `cur_<kind>_timeout`. Those of the two sides are unsigned
    /// in C (`ioto`), the others are not.
    pub fn current(&self, kind: TimeoutKind, backend: &Configured) -> i64 {
        let signed = |value: u32| i64::from(value.cast_signed());
        match kind {
            TimeoutKind::Client => self.client.into(),
            TimeoutKind::Server => self.server.into(),
            TimeoutKind::Connect => signed(self.connect),
            TimeoutKind::Queue => signed(self.queue),
            TimeoutKind::Tunnel => signed(self.tunnel),
            TimeoutKind::Tarpit if self.tarpit != 0 => signed(self.tarpit),
            TimeoutKind::Tarpit => signed(backend.tarpit),
        }
    }

    pub fn client(&self) -> Option<Duration> {
        idle_ticks(self.client)
    }

    /// `timeout server`; before a server is connected, what it will be.
    pub fn server(&self, backend: &Configured) -> Option<Duration> {
        idle_ticks(self.server_side(self.server, backend.server))
    }

    /// `timeout tunnel`, likewise.
    pub fn tunnel(&self, backend: &Configured) -> Option<Duration> {
        idle_ticks(self.server_side(self.tunnel, backend.tunnel))
    }

    fn server_side(&self, set: u32, configured: u32) -> u32 {
        if set == 0 && !self.connected {
            configured
        } else {
            set
        }
    }

    /// `timeout connect`, once the backend is chosen.
    pub fn connect(&self) -> Option<Duration> {
        ticks(self.connect)
    }

    /// `timeout queue`, likewise.
    pub fn queue(&self) -> Option<Duration> {
        ticks(self.queue)
    }

    pub fn tarpit(&self, backend: &Configured) -> Option<Duration> {
        ticks(match self.tarpit {
            0 => backend.tarpit,
            set => set,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configured() -> Configured {
        Configured {
            client: 1,
            server: 2,
            connect: 3,
            queue: 4,
            tunnel: 5,
            tarpit: 6,
            ..Configured::default()
        }
    }

    #[test]
    fn another_backend_drops_what_was_set_for_the_server_side() {
        let proxy = configured();
        for another in [false, true] {
            let mut timeouts = Timeouts::new(&proxy);
            for kind in [
                TimeoutKind::Client,
                TimeoutKind::Server,
                TimeoutKind::Connect,
                TimeoutKind::Queue,
                TimeoutKind::Tunnel,
                TimeoutKind::Tarpit,
            ] {
                timeouts.set(kind, 30);
            }
            timeouts.assign(&proxy, another);
            let current = |kind| timeouts.current(kind, &proxy);
            assert_eq!(current(TimeoutKind::Client), 30);
            assert_eq!(current(TimeoutKind::Tarpit), 30);
            assert_eq!(current(TimeoutKind::Server), if another { 0 } else { 30 });
            assert_eq!(current(TimeoutKind::Tunnel), if another { 0 } else { 30 });
            assert_eq!(current(TimeoutKind::Connect), if another { 3 } else { 30 });
            assert_eq!(current(TimeoutKind::Queue), if another { 4 } else { 30 });
        }
    }

    #[test]
    fn the_server_side_is_set_on_connection() {
        let proxy = configured();
        let mut timeouts = Timeouts::new(&proxy);
        timeouts.assign(&proxy, false);
        assert_eq!(timeouts.current(TimeoutKind::Server, &proxy), 0);
        assert_eq!(timeouts.current(TimeoutKind::Tarpit, &proxy), 6);
        timeouts.connected(&proxy);
        assert_eq!(timeouts.current(TimeoutKind::Server, &proxy), 2);
        assert_eq!(timeouts.current(TimeoutKind::Tunnel, &proxy), 5);
        timeouts.tunnelled();
        assert_eq!(timeouts.current(TimeoutKind::Client, &proxy), 5);
        assert_eq!(timeouts.current(TimeoutKind::Server, &proxy), 5);
    }

    #[test]
    fn a_value_past_31_bits_has_expired() {
        let proxy = configured();
        let mut timeouts = Timeouts::new(&proxy);
        for kind in [TimeoutKind::Client, TimeoutKind::Tunnel] {
            timeouts.set(kind, u32::MAX);
        }
        assert_eq!(timeouts.client(), Some(Duration::ZERO));
        assert_eq!(timeouts.tunnel(&proxy), Some(Duration::ZERO));
        assert_eq!(timeouts.current(TimeoutKind::Client, &proxy), 0xffff_ffff);
        assert_eq!(timeouts.current(TimeoutKind::Tunnel, &proxy), -1);
        timeouts.set(TimeoutKind::Client, 1 << 31);
        assert_eq!(timeouts.client(), Some(Duration::from_millis(1 << 31)));
        timeouts.connected(&proxy);
        timeouts.set(TimeoutKind::Server, 0);
        assert_eq!(timeouts.server(&proxy), None);
    }
}
