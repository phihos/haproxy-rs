//! The timeouts of one stream, which `set-timeout` changes and the
//! `cur_*_timeout` fetches show.
//! C: stream.c: stream_new, stream_set_backend, back_establish,
//! stream_set_timeout

use std::time::Duration;

use hap_config::proxy::Timeouts as Configured;
use hap_config::proxy::http_rules::TimeoutKind;

use crate::server::millis;

/// Milliseconds; 0 is not set.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Timeouts {
    client: u32,
    server: u32,
    connect: u32,
    queue: u32,
    tunnel: u32,
    tarpit: u32,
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

    /// The value of `cur_<kind>_timeout`.
    pub fn current(&self, kind: TimeoutKind, backend: &Configured) -> u32 {
        match kind {
            TimeoutKind::Client => self.client,
            TimeoutKind::Server => self.server,
            TimeoutKind::Connect => self.connect,
            TimeoutKind::Queue => self.queue,
            TimeoutKind::Tunnel => self.tunnel,
            TimeoutKind::Tarpit if self.tarpit != 0 => self.tarpit,
            TimeoutKind::Tarpit => backend.tarpit,
        }
    }

    pub fn client(&self) -> Option<Duration> {
        millis(self.client)
    }

    /// `timeout server` once the stream is past connecting.
    pub fn server(&self, backend: &Configured) -> Option<Duration> {
        millis(match self.server {
            0 => backend.server,
            set => set,
        })
    }

    pub fn connect(&self, backend: &Configured) -> Option<Duration> {
        millis(match self.connect {
            0 => backend.connect,
            set => set,
        })
    }

    pub fn queue(&self) -> Option<Duration> {
        millis(self.queue)
    }

    pub fn tunnel(&self, backend: &Configured) -> Option<Duration> {
        millis(match self.tunnel {
            0 => backend.tunnel,
            set => set,
        })
    }

    pub fn tarpit(&self, backend: &Configured) -> Option<Duration> {
        millis(match self.tarpit {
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
}
