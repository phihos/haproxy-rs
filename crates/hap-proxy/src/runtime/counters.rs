//! What `show stat` and `show info` count: rates over the last second, moving
//! averages, and the counters of frontends, listeners, backends and servers.
//! C: freq_ctr.c, counters.c, counters-t.h

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, MutexGuard};

use super::shm_stats::Attached;

/// `TIME_STATS_SAMPLES`
pub const TIME_SAMPLES: u64 = 512;

/// Seconds since the epoch, for the ages of `show stat`.
pub fn epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Events per second, over a window that slides between the current and the
/// previous second (`struct freq_ctr`). Times are milliseconds of the caller's
/// clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct FreqCounter {
    /// When the current second started.
    start: u64,
    current: u64,
    previous: u64,
    /// What a `stats-file` has put beside `previous`, which is shown and
    /// limits nothing: C limits by a counter of its own.
    loaded: u32,
    /// Events ever counted, for what `shm-stats-file` has yet to be told.
    events: u64,
    /// The rate the shared file gives, which is shown instead: the processes
    /// attached to it count there, and each limits by its own.
    shown: Option<u32>,
}

impl FreqCounter {
    const PERIOD: u64 = 1000;

    /// `preload_freq_ctr`
    pub fn preload(&mut self, now: u64, value: u32) {
        *self = FreqCounter {
            start: now,
            loaded: value,
            ..FreqCounter::default()
        };
    }

    /// Counts `n` events at `now` and returns those of the current second.
    pub fn add(&mut self, now: u64, n: u64) -> u64 {
        let elapsed = now.saturating_sub(self.start);
        if elapsed >= Self::PERIOD {
            self.previous = if elapsed < 2 * Self::PERIOD {
                self.current
            } else {
                0
            };
            // A counter that was idle starts its second now.
            self.start = if elapsed < 2 * Self::PERIOD {
                self.start + Self::PERIOD
            } else {
                now
            };
            self.current = 0;
            self.loaded = 0;
        }
        self.current += n;
        self.events = self.events.wrapping_add(n);
        self.current
    }

    /// What a shared counter has to be told of the changes since `before`:
    /// a preloaded rate, or how many events.
    pub(crate) fn news(&self, before: &FreqCounter) -> (Option<u32>, u64) {
        if self.loaded != before.loaded && self.loaded != 0 {
            (Some(self.loaded), 0)
        } else {
            (None, self.events.wrapping_sub(before.events))
        }
    }

    /// Shows `rate` from now on, until the next call.
    pub(crate) fn show(&mut self, rate: u32) {
        self.shown = Some(rate);
    }

    /// The events of the last second, in thousandths (`freq_ctr_total`).
    fn total(&self, now: u64, shown: bool) -> u64 {
        let end = self.start + Self::PERIOD;
        let loaded = if shown { u64::from(self.loaded) } else { 0 };
        let (remain, past, current) = if end >= now {
            (end - now, self.previous + loaded, self.current)
        } else if end + Self::PERIOD >= now {
            (end + Self::PERIOD - now, self.current, 0)
        } else {
            (0, 0, 0)
        };
        // Very low rates would flap between 0 and 1.
        if shown && current == 0 && past <= 1 {
            return past * Self::PERIOD;
        }
        past * remain + current * Self::PERIOD
    }

    pub fn read(&self, now: u64) -> u64 {
        match self.shown {
            Some(rate) => u64::from(rate),
            None => self.total(now, true) / Self::PERIOD,
        }
    }

    /// How many more events `limit` per second allows now
    /// (`freq_ctr_remain`).
    pub fn remain(&self, now: u64, limit: u64) -> u64 {
        limit.saturating_sub(self.total(now, false) / Self::PERIOD)
    }
}

/// A clock for the rates.
#[derive(Debug, Clone, Copy)]
pub struct Clock(Instant);

impl Clock {
    pub fn new() -> Clock {
        Clock(Instant::now())
    }

    /// Milliseconds, late enough for a counter nothing has counted to start
    /// its second with its first event.
    pub fn now(&self) -> u64 {
        crate::clock::since(self.0).as_millis() as u64 + 2 * FreqCounter::PERIOD
    }
}

impl Default for Clock {
    fn default() -> Self {
        Self::new()
    }
}

/// A rate and the highest it has been.
#[derive(Debug, Default, Clone, Copy)]
pub struct Rate {
    pub now: FreqCounter,
    pub max: u64,
}

impl Rate {
    pub fn count(&mut self, now: u64) {
        let n = self.now.add(now, 1);
        self.max = self.max.max(n);
    }
}

/// `swrate_add_dynamic`: a sum over about the last `n` samples, or of all of
/// them while `n` is 0.
pub fn add_sample(sum: &mut u64, n: u64, value: u64) {
    let out = if n != 0 { sum.div_ceil(n) } else { 0 };
    *sum = sum.saturating_sub(out) + value;
}

/// The times of requests: queue, connect, response and total.
#[derive(Debug, Default, Clone, Copy)]
pub struct Times {
    sum: [u64; 4],
    pub max: [u64; 4],
}

impl Times {
    pub fn add(&mut self, samples: u64, values: [u64; 4]) {
        let n = if samples > TIME_SAMPLES {
            TIME_SAMPLES
        } else {
            0
        };
        for (at, value) in values.into_iter().enumerate() {
            add_sample(&mut self.sum[at], n, value);
            self.max[at] = self.max[at].max(value);
        }
    }

    /// The averages, when `samples` requests have been seen.
    pub fn average(&self, samples: u64) -> [u64; 4] {
        let window = if samples < TIME_SAMPLES && samples > 0 {
            samples
        } else {
            TIME_SAMPLES
        };
        self.sum.map(|sum| sum.div_ceil(window))
    }
}

/// The bytes of both directions.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Bytes {
    /// Received from the client and sent to the server.
    pub req_in: u64,
    pub req_out: u64,
    /// Received from the server and sent to the client.
    pub res_in: u64,
    pub res_out: u64,
}

impl Bytes {
    /// What has passed since `before` was counted.
    pub fn since(self, before: Bytes) -> Bytes {
        Bytes {
            req_in: self.req_in.saturating_sub(before.req_in),
            req_out: self.req_out.saturating_sub(before.req_out),
            res_in: self.res_in.saturating_sub(before.res_in),
            res_out: self.res_out.saturating_sub(before.res_out),
        }
    }
}

impl std::ops::AddAssign for Bytes {
    fn add_assign(&mut self, other: Bytes) {
        self.req_in += other.req_in;
        self.req_out += other.req_out;
        self.res_in += other.res_in;
        self.res_out += other.res_out;
    }
}

/// A rate keeps the listener waiting.
pub const LIMITED_BY_RATE: u8 = 1;
/// The last connection it accepted left no room for another, at the frontend
/// or in the process.
pub const LIMITED_BY_ROOM: u8 = 2;

/// Of a frontend or a listener (`struct fe_counters`).
#[derive(Debug, Default, Clone, Copy)]
pub struct Frontend {
    /// Requests the cache was asked about, those it answered, and those it
    /// sent hints for.
    pub cache_lookups: u64,
    pub cache_hits: u64,
    pub cache_hint_hits: u64,
    /// Response bytes compressed, what came of them, and those left alone.
    pub compressed_in: u64,
    pub compressed_out: u64,
    pub bypassed: u64,
    pub compressed_responses: u64,
    pub connections: u64,
    pub sessions: u64,
    /// Sessions speaking HTTP/1.
    pub h1_sessions: u64,
    /// And HTTP/2.
    pub h2_sessions: u64,
    pub h3_sessions: u64,
    /// Of a listener, why it takes no connection (`LI_LIMITED`):
    /// [`LIMITED_BY_RATE`] and [`LIMITED_BY_ROOM`].
    pub limited: u8,
    /// What HTTP/2 connections count, in the order of their columns.
    pub h2: [u64; H2_COUNTERS],
    /// What its HTTP/1 connections have received and sent through pipes.
    pub spliced: [u64; 2],
    /// Requests other than HTTP, then by HTTP version.
    pub requests: [u64; 4],
    pub conn_rate: Rate,
    pub session_rate: Rate,
    pub request_rate: Rate,
    pub max_connections: u64,
    pub bytes: Bytes,
    pub denied_requests: u64,
    pub denied_responses: u64,
    /// Refused by `tcp-request connection` and by `tcp-request session`.
    pub denied_connections: u64,
    pub denied_sessions: u64,
    pub failed_requests: u64,
    /// Answers the server has left unfinished.
    pub server_aborts: u64,
    pub intercepted: u64,
    pub failed_rewrites: u64,
    pub internal_errors: u64,
    /// By class, other ones first.
    pub responses: [u64; 6],
    /// TLS handshakes which made a session, took one up, or failed.
    pub ssl_sessions: u64,
    pub ssl_reused_sessions: u64,
    pub ssl_failed_handshakes: u64,
    /// Clients which asked for a stapled response: those which got one and
    /// those for which there was none.
    pub ssl_ocsp_staple: u64,
    pub ssl_failed_ocsp_staple: u64,
    /// `clear counters all` has zeroed these since they were locked, which
    /// zeroes what `shm-stats-file` holds for every process.
    pub(crate) cleared: bool,
}

impl Frontend {
    /// `clear counters`: the highest values only.
    pub fn reset_max(&mut self) {
        self.max_connections = 0;
        self.conn_rate.max = 0;
        self.session_rate.max = 0;
        self.request_rate.max = 0;
    }

    /// The counters of the protocols' modules, which every `clear counters`
    /// zeroes: HTTP/2, TLS and, of HTTP/1, what was spliced.
    pub fn reset_protocols(&mut self) {
        self.h2 = [0; H2_COUNTERS];
        self.spliced = [0; 2];
        self.ssl_sessions = 0;
        self.ssl_reused_sessions = 0;
        self.ssl_failed_handshakes = 0;
        self.ssl_ocsp_staple = 0;
        self.ssl_failed_ocsp_staple = 0;
    }

    pub fn reset(&mut self) {
        let limited = self.limited;
        *self = Frontend {
            limited,
            cleared: true,
            ..Frontend::default()
        };
    }
}

/// The columns of HTTP/2 (`struct h2_counters`).
pub mod h2 {
    pub const HEADERS_RECEIVED: usize = 0;
    pub const DATA_RECEIVED: usize = 1;
    pub const SETTINGS_RECEIVED: usize = 2;
    pub const RST_RECEIVED: usize = 3;
    pub const GOAWAY_RECEIVED: usize = 4;
    pub const CONNECTION_ERRORS: usize = 5;
    pub const STREAM_ERRORS: usize = 6;
    pub const RST_SENT: usize = 7;
    pub const GOAWAY_SENT: usize = 8;
    pub const OPEN_CONNECTIONS: usize = 9;
    pub const OPEN_STREAMS: usize = 10;
    pub const CONNECTIONS: usize = 11;
    pub const STREAMS: usize = 12;
}

pub const H2_COUNTERS: usize = 13;

/// What the HTTP/1 connections of a proxy count on one of its two sides
/// (`struct h1_counters`). `clear counters` zeroes the gauges too, and they
/// then go below zero.
#[derive(Debug, Default)]
pub struct H1 {
    pub open_connections: AtomicU64,
    pub open_streams: AtomicU64,
    pub connections: AtomicU64,
    pub streams: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
}

impl H1 {
    /// The values in the order of their columns, `spliced` apart.
    pub fn values(&self) -> [u64; 6] {
        [
            &self.open_connections,
            &self.open_streams,
            &self.connections,
            &self.streams,
            &self.bytes_in,
            &self.bytes_out,
        ]
        .map(|n| n.load(Ordering::Relaxed))
    }

    pub fn reset(&self) {
        for n in [
            &self.open_connections,
            &self.open_streams,
            &self.connections,
            &self.streams,
            &self.bytes_in,
            &self.bytes_out,
        ] {
            n.store(0, Ordering::Relaxed);
        }
    }

    pub fn received(&self, bytes: u64) {
        self.bytes_in.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn sent(&self, bytes: u64) {
        self.bytes_out.fetch_add(bytes, Ordering::Relaxed);
    }
}

/// One HTTP/1 connection, from when it gets its mux until it is closed. Given
/// to its transport, it counts the bytes too.
#[derive(Debug)]
pub struct H1Connection {
    counters: Arc<H1>,
    /// One which carries a single request, as that of a health check does.
    _stream: Option<H1Stream>,
}

impl H1Connection {
    pub fn new(counters: &Arc<H1>) -> Box<H1Connection> {
        counters.open_connections.fetch_add(1, Ordering::Relaxed);
        counters.connections.fetch_add(1, Ordering::Relaxed);
        Box::new(H1Connection {
            counters: counters.clone(),
            _stream: None,
        })
    }

    /// One with a request of its own for as long as it lives.
    pub fn with_stream(counters: &Arc<H1>) -> Box<H1Connection> {
        let mut connection = H1Connection::new(counters);
        connection._stream = Some(H1Stream::new(counters));
        connection
    }
}

impl hap_net::Meter for H1Connection {
    fn received(&self, bytes: usize) {
        self.counters.received(bytes as u64);
    }

    fn sent(&self, bytes: usize) {
        self.counters.sent(bytes as u64);
    }
}

impl Drop for H1Connection {
    fn drop(&mut self) {
        self.counters
            .open_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// One request of an HTTP/1 connection.
#[derive(Debug)]
pub struct H1Stream(Arc<H1>);

impl H1Stream {
    pub fn new(counters: &Arc<H1>) -> H1Stream {
        counters.open_streams.fetch_add(1, Ordering::Relaxed);
        counters.streams.fetch_add(1, Ordering::Relaxed);
        H1Stream(counters.clone())
    }
}

impl Drop for H1Stream {
    fn drop(&mut self) {
        self.0.open_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Of a backend or a server (`struct be_counters`).
#[derive(Debug, Default, Clone, Copy)]
pub struct Backend {
    /// Requests the cache was asked about, those it answered, and those it
    /// sent hints for.
    pub cache_lookups: u64,
    pub cache_hits: u64,
    pub cache_hint_hits: u64,
    /// Response bytes compressed, what came of them, and those left alone.
    pub compressed_in: u64,
    pub compressed_out: u64,
    pub bypassed: u64,
    pub compressed_responses: u64,
    /// What HTTP/2 connections to the servers count.
    pub h2: [u64; H2_COUNTERS],
    /// As [`Frontend`]'s, of the connections to the servers.
    pub spliced: [u64; 2],
    /// TLS handshakes with the servers, as [`Frontend`] counts them.
    pub ssl_sessions: u64,
    pub ssl_reused_sessions: u64,
    pub ssl_failed_handshakes: u64,
    pub sessions: u64,
    /// Chosen by load balancing.
    pub balanced: u64,
    /// HTTP responses.
    pub requests: u64,
    pub session_rate: Rate,
    pub max_connections: u64,
    pub max_sessions: u64,
    /// The most that have waited in the queue (`nbpend_max`).
    pub max_queued: u32,
    pub bytes: Bytes,
    pub failed_connections: u64,
    pub failed_responses: u64,
    pub retries: u64,
    pub redispatches: u64,
    pub client_aborts: u64,
    pub server_aborts: u64,
    /// Connections opened and taken again.
    pub connects: u64,
    pub reuses: u64,
    pub denied_requests: u64,
    pub denied_responses: u64,
    pub failed_rewrites: u64,
    pub internal_errors: u64,
    pub responses: [u64; 6],
    /// Seconds since the epoch, 0 for never.
    pub last_session: u64,
    pub last_change: u64,
    /// What a `stats-file` has `lastchg` count from instead, until the state
    /// changes: C keeps it apart from what the down time is counted from.
    pub loaded_change: Option<u64>,
    pub times: Times,
    pub down_transitions: u64,
    /// Health checks which failed (`chkfail`) and errors `observe` acted on
    /// (`hanafail`).
    pub failed_checks: u64,
    pub failed_hana: u64,
    /// As [`Frontend`]'s.
    pub(crate) cleared: bool,
}

impl Backend {
    pub fn reset_max(&mut self) {
        self.max_connections = 0;
        self.session_rate.max = 0;
        self.max_sessions = 0;
        self.max_queued = 0;
        self.times.max = [0; 4];
    }

    /// As [`Frontend::reset_protocols`].
    pub fn reset_protocols(&mut self) {
        self.h2 = [0; H2_COUNTERS];
        self.spliced = [0; 2];
        self.ssl_sessions = 0;
        self.ssl_reused_sessions = 0;
        self.ssl_failed_handshakes = 0;
    }

    pub fn reset(&mut self) {
        *self = Backend {
            cleared: true,
            ..Backend::default()
        };
    }
}

/// Counters which `shm-stats-file` can hold.
pub(crate) trait Shareable: Copy {
    /// Takes what all processes have counted.
    fn load(&mut self, from: &Attached);
    /// Tells the file what has changed since `before`, which `load` left.
    fn store(&self, before: &Self, to: &Attached);
}

/// The counters of one frontend, listener, backend or server behind their
/// lock. Those with a `guid` may live in a `shm-stats-file` besides: locking
/// then brings what the file holds, and unlocking adds what has changed.
#[derive(Debug, Default)]
pub struct Counted<T> {
    local: Mutex<T>,
    shared: OnceLock<Box<Attached>>,
}

impl<T> Counted<T> {
    pub fn new(counters: T) -> Counted<T> {
        Counted {
            local: Mutex::new(counters),
            shared: OnceLock::new(),
        }
    }

    /// Before anything counts.
    pub(crate) fn attach(&self, objects: Option<Attached>) {
        if let Some(objects) = objects {
            let _ = self.shared.set(Box::new(objects));
        }
    }

    /// Whether the counters are in the shared file (not
    /// `COUNTERS_SHARED_F_LOCAL`).
    pub(crate) fn is_shared(&self) -> bool {
        self.shared.get().is_some()
    }
}

#[allow(private_bounds)]
impl<T: Shareable> Counted<T> {
    pub fn lock(&self) -> Guard<'_, T> {
        let mut local = self.local.lock();
        let shared = self.shared.get().map(|to| {
            local.load(to);
            (&**to, Box::new(*local))
        });
        Guard { local, shared }
    }
}

/// [`Counted`], locked.
#[derive(Debug)]
pub struct Guard<'a, T: Shareable> {
    local: MutexGuard<'a, T>,
    shared: Option<(&'a Attached, Box<T>)>,
}

impl<T: Shareable> Deref for Guard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.local
    }
}

impl<T: Shareable> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.local
    }
}

impl<T: Shareable> Drop for Guard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        if let Some((to, before)) = &self.shared {
            self.local.store(before, to);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hap_net::Meter;

    #[test]
    fn a_rate_slides_over_the_last_second() {
        let mut counter = FreqCounter::default();
        for _ in 0..10 {
            counter.add(5000, 1);
        }
        assert_eq!(counter.read(5000), 10);
        // Half of the second before is left.
        assert_eq!(counter.read(6500), 5);
        assert_eq!(counter.read(7500), 0);
        assert_eq!(counter.add(9000, 1), 1);
        assert_eq!(counter.remain(9000, 3), 2);
    }

    #[test]
    fn averages_are_plain_at_first() {
        let mut times = Times::default();
        times.add(1, [2, 0, 0, 0]);
        times.add(2, [3, 0, 0, 0]);
        assert_eq!(times.average(2)[0], 3);
        assert_eq!(times.max[0], 3);
    }

    #[test]
    fn only_what_is_new_is_told() {
        let told = Bytes {
            req_in: 10,
            req_out: 8,
            res_in: 5,
            res_out: 5,
        };
        let total = Bytes {
            req_in: 15,
            req_out: 8,
            res_in: 0,
            res_out: 9,
        };
        let new = total.since(told);
        assert_eq!(
            new,
            Bytes {
                req_in: 5,
                res_out: 4,
                ..Bytes::default()
            }
        );
    }

    #[test]
    fn an_h1_connection_leaves_the_open_ones_when_it_goes() {
        let counters = Arc::new(H1::default());
        let connection = H1Connection::with_stream(&counters);
        connection.received(3);
        connection.sent(4);
        assert_eq!(counters.values()[..4], [1, 1, 1, 1]);
        assert_eq!(counters.values()[4..], [3, 4]);
        drop(connection);
        assert_eq!(counters.values(), [0, 0, 1, 1, 3, 4]);
    }

    #[test]
    fn clearing_h1_counters_lets_the_gauges_wrap() {
        let counters = Arc::new(H1::default());
        let connection = H1Connection::new(&counters);
        counters.reset();
        drop(connection);
        assert_eq!(counters.values()[0], u64::MAX);
    }
}
