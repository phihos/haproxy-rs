//! The `bwlim-in` and `bwlim-out` filters: a limit per stream, or one shared
//! through a stick table by the streams with the same key. C: flt_bwlim.c

use std::sync::{Arc, OnceLock};

use hap_config::filters::bwlim::{BwlimFilter as Config, Direction as Limited, Sharing};
use hap_core::freq::FreqCtr;
use hap_sample::Direction;
use hap_sample::expr::Expr;
use hap_stick::{DataType, EntryRef, Table};
use smallvec::SmallVec;
use tokio::time::{Duration, Instant};

use super::body::Body;
use super::{Cx, Facts, Failed, Filter, Step, Window};
use crate::http_rules::Target;
use crate::runtime::Shared;
use crate::runtime::counters::Clock;

/// The milliseconds the limits count in. The counters see the low 32 bits of it, which are C's `now_ms`: it
/// starts 20 s before they wrap, and periods near that range behave accordingly.
fn clock() -> &'static (Instant, u64) {
    static EPOCH: OnceLock<(Instant, u64)> = OnceLock::new();
    EPOCH.get_or_init(|| {
        let start = crate::runtime::timer::on_grid(std::time::Instant::now());
        (start.into(), (1 << 40) - 20_000)
    })
}

/// The clock starts with the process.
pub(crate) fn start_clock() {
    clock();
}

fn now_ms() -> u64 {
    let (start, base) = clock();
    base + start.elapsed().as_millis() as u64
}

/// What one application of a limit is measured against.
#[derive(Debug, Clone, Copy)]
struct Quota {
    /// Bytes each period.
    limit: u32,
    /// Milliseconds.
    period: u32,
    /// The streams which use the counter.
    users: u32,
    /// The bytes one event of the counter stands for (`brates-factor`).
    factor: u32,
}

/// When a stream may pass bytes again: what `bwlim_apply_limit` keeps besides
/// the counter.
#[derive(Debug, Default)]
struct Limit {
    /// Nothing passes before this, on the clock the counter counts in.
    until: Option<u64>,
    /// The same on the clock the runtime sleeps by.
    wake: Option<Instant>,
}

impl Limit {
    fn clear(&mut self) {
        (self.until, self.wake) = (None, None);
    }

    fn wait(&mut self, now: u64, ms: u32) {
        let ms = u64::from(ms.max(1));
        self.until = Some(now + ms);
        // C polls for the whole wait from the moment it polls, so a turn of a
        // limit is never shorter than that. A timer of this runtime rings at
        // the start of the millisecond, which is sooner and makes the turns
        // shorter and more: one more millisecond.
        self.wake = Some(Instant::now() + Duration::from_millis(ms + 1));
    }

    /// Whether the wait is over at `now`.
    fn ready(&mut self, now: u64) -> bool {
        if self.until.is_some_and(|until| now < until) {
            return false;
        }
        self.clear();
        true
    }

    /// How many of the `len` bytes may pass at `now`, counting them in
    /// `counter`. The arithmetic is C's, the widths included.
    fn apply(
        &mut self,
        now: u64,
        len: usize,
        counter: &mut FreqCtr,
        quota: Quota,
        min_size: u32,
    ) -> usize {
        let Quota {
            limit,
            period,
            users,
            factor,
        } = quota;
        let users = users.max(1);
        // What the counter sees of the time.
        let tick = now as u32;
        let len32 = u32::try_from(len).unwrap_or(u32::MAX);
        let per_user = |bytes: u32| {
            u64::from(bytes)
                .wrapping_mul(u64::from(period))
                .wrapping_mul(u64::from(users))
        };
        let overshoot = counter.overshoot(tick, period, limit);
        if overshoot > 0 {
            // Not to start with all of a period's bytes and then stop for long.
            let wait = per_user(min_size.wrapping_add(overshoot)) / u64::from(limit.max(1));
            self.wait(now, wait as u32);
            return 0;
        }
        let remain = u64::from(counter.remain(tick, period, limit, 0)) * u64::from(factor);
        let tokens = remain.div_ceil(u64::from(users)) as u32;
        let mut passed = len32;
        let mut wait: u32 = 0;
        if tokens < len32 {
            passed = tokens;
            if tokens < min_size {
                // A small burst, if the whole quota has room for one.
                passed = len32.min(min_size);
                let whole = limit.wrapping_mul(factor);
                if u64::from(passed) <= remain {
                    let over = per_user(passed.wrapping_sub(tokens))
                        .wrapping_add(u64::from(whole))
                        .wrapping_sub(1);
                    wait = (over / u64::from(whole.max(1))) as u32;
                } else {
                    passed = if whole < passed { remain as u32 } else { 0 };
                }
            }
        }
        let events = passed.wrapping_add(factor).wrapping_sub(1) / factor.max(1);
        counter.update(tick, period, events);
        if passed < len32 {
            let pending = (len32 - passed).min(min_size.wrapping_mul(users));
            wait = wait.wrapping_add(counter.next_event_delay(tick, period, limit, pending));
            self.wait(now, wait);
        }
        passed as usize
    }
}

/// Where the bytes of a stream are counted.
enum Kind {
    /// In a counter of its own.
    Own {
        counter: FreqCtr,
        default_period: u32,
        /// What a rule has set, 0 for the filter's own.
        limit: u32,
        period: u32,
    },
    /// In the entry its key names, with all streams which hold that one.
    Shared {
        /// `None` if the proxy of the table is disabled.
        table: Option<Arc<Table>>,
        key: Arc<Expr>,
        entry: Option<EntryRef>,
        clock: Clock,
    },
}

struct BwlimStream {
    direction: Limited,
    /// Beside the filter where short: a stream has one of each for every limit.
    name: SmallVec<[u8; 22]>,
    proxy: SmallVec<[u8; 22]>,
    /// The filter's limit, and its smallest piece.
    limit: u32,
    min_size: u32,
    kind: Kind,
    state: Limit,
    /// A rule has turned it on for this stream.
    active: bool,
}

/// What the `set-bandwidth-limit` action reaches.
pub(crate) trait Settable {
    /// Whether this is the filter `name` of `proxy`.
    fn is(&self, proxy: &[u8], name: &[u8]) -> bool;

    /// The table and the key of a shared limit, and the clock of the table.
    fn shared(&self) -> Option<(Arc<Table>, Arc<Expr>, Clock)>;

    /// Turns a limit per stream on with these values, 0 for the filter's own.
    fn set(&mut self, limit: u32, period: u32);

    /// Turns a shared limit on for the streams of `entry`.
    fn share(&mut self, entry: EntryRef);
}

impl Settable for BwlimStream {
    fn is(&self, proxy: &[u8], name: &[u8]) -> bool {
        self.proxy[..] == *proxy && self.name[..] == *name
    }

    fn shared(&self) -> Option<(Arc<Table>, Arc<Expr>, Clock)> {
        match &self.kind {
            Kind::Shared {
                table: Some(table),
                key,
                clock,
                ..
            } => Some((table.clone(), key.clone(), *clock)),
            _ => None,
        }
    }

    fn set(&mut self, new_limit: u32, new_period: u32) {
        if let Kind::Own { limit, period, .. } = &mut self.kind {
            (*limit, *period) = (new_limit, new_period);
            self.state.clear();
            self.active = true;
        }
    }

    fn share(&mut self, new: EntryRef) {
        if let Kind::Shared { entry, clock, .. } = &mut self.kind {
            // The one of an earlier rule is let go.
            if let Some(old) = entry.replace(new) {
                old.touch(crate::stick::now(*clock));
            }
            self.state.clear();
            self.active = true;
        }
    }
}

impl BwlimStream {
    fn direction(&self) -> Direction {
        match self.direction {
            Limited::In => Direction::Request,
            Limited::Out => Direction::Response,
        }
    }

    fn apply(&mut self, len: usize) -> usize {
        let min_size = self.min_size;
        match &mut self.kind {
            Kind::Own {
                counter,
                default_period,
                limit,
                period,
            } => {
                let now = now_ms();
                if !self.state.ready(now) {
                    return 0;
                }
                if len == 0 {
                    return 0;
                }
                let or = |set: u32, own: u32| if set != 0 { set } else { own };
                let quota = Quota {
                    limit: or(*limit, self.limit),
                    period: or(*period, *default_period),
                    users: 1,
                    factor: 1,
                };
                self.state.apply(now, len, counter, quota, min_size)
            }
            Kind::Shared { entry, clock, .. } => {
                let now = clock.now();
                if !self.state.ready(now) {
                    return 0;
                }
                let Some(entry) = entry.as_ref().filter(|_| len != 0) else {
                    return len;
                };
                let data = match self.direction {
                    Limited::In => DataType::BytesInRate,
                    Limited::Out => DataType::BytesOutRate,
                };
                let table = entry.table();
                let quota = Quota {
                    limit: self.limit,
                    period: table.period(data),
                    users: entry.holders(),
                    factor: table.settings().bytes_rate_factor,
                };
                // Locked over the whole of it, so that no two streams take
                // the same bytes of the quota.
                let mut values = entry.values_mut();
                let Some(mut counter) = values.freq(data, 0) else {
                    return len;
                };
                let passed = self.state.apply(now, len, &mut counter, quota, min_size);
                values.set_freq(data, 0, counter);
                passed
            }
        }
    }
}

impl Drop for BwlimStream {
    fn drop(&mut self) {
        // The stream has ended (`bwlim_detach`).
        if let Kind::Shared {
            entry: Some(entry),
            clock,
            ..
        } = &self.kind
        {
            entry.touch(crate::stick::now(*clock));
        }
    }
}

impl Filter for BwlimStream {
    fn id(&self) -> Vec<u8> {
        match self.direction() {
            Direction::Request => b"input bandwidth limitation filter".to_vec(),
            Direction::Response => b"output bandwidth limitation filter".to_vec(),
        }
    }

    fn headers(&mut self, _: Direction, _: Facts, _: &mut dyn Target) -> Result<Step, Failed> {
        Ok(Step::Done)
    }

    /// Nothing is counted then, and a wait which is over is found over by the next call too.
    fn idles_on_nothing(&self) -> bool {
        true
    }

    fn wants_body(&self, direction: Direction) -> bool {
        self.active && direction == self.direction()
    }

    fn payload(
        &mut self,
        _: Direction,
        body: &mut Body,
        window: Window,
        _: Cx<'_>,
    ) -> Result<usize, Failed> {
        let mut passed = self.apply(window.len);
        // Muxes cannot send trailers in part: once the data is through, so are they.
        let end = window.offset + passed;
        if passed < window.len && end >= body.data_len() && end < body.len() {
            passed = window.len;
        }
        Ok(window.offset + passed)
    }

    fn tcp_payload(
        &mut self,
        _: Direction,
        window: Window,
        _: &mut dyn Target,
        _: bool,
    ) -> Result<(usize, isize), Failed> {
        Ok((window.offset + self.apply(window.len), 0))
    }

    fn end_analyze(&mut self, direction: Direction, _: &mut dyn Target) -> Result<Step, Failed> {
        if direction == self.direction() {
            self.state.clear();
        }
        Ok(Step::Done)
    }

    fn wake(&self, direction: Direction) -> Option<Instant> {
        self.state
            .wake
            .filter(|_| self.active && direction == self.direction())
    }

    fn as_bwlim(&mut self) -> Option<&mut dyn Settable> {
        Some(self)
    }
}

/// The filter of `proxy` for a stream.
pub(super) fn attach(config: &Config, proxy: &[u8], shared: &Shared) -> Option<Box<dyn Filter>> {
    let kind = match &config.sharing {
        Sharing::PerStream { default_period } => Kind::Own {
            counter: FreqCtr::default(),
            default_period: *default_period,
            limit: 0,
            period: 0,
        },
        Sharing::Shared { key, table } => Kind::Shared {
            table: shared
                .tables
                .named(table.as_deref().unwrap_or(proxy))
                .cloned(),
            key: key.clone(),
            entry: None,
            clock: shared.clock,
        },
    };
    Some(Box::new(BwlimStream {
        direction: config.direction,
        name: SmallVec::from_slice(&config.name),
        proxy: SmallVec::from_slice(proxy),
        limit: config.limit,
        min_size: config.min_size,
        kind,
        state: Limit::default(),
        active: false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Long after the process started.
    const START: u64 = 1 << 40;

    fn quota(limit: u32, period: u32) -> Quota {
        Quota {
            limit,
            period,
            users: 1,
            factor: 1,
        }
    }

    /// One stream with a counter of its own.
    #[derive(Default)]
    struct Stream {
        counter: FreqCtr,
        limit: Limit,
    }

    impl Stream {
        fn apply(&mut self, now: u64, len: usize, quota: Quota, min_size: u32) -> usize {
            if !self.limit.ready(now) {
                return 0;
            }
            self.limit
                .apply(now, len, &mut self.counter, quota, min_size)
        }
    }

    #[test]
    fn a_period_gives_its_limit_and_then_waits() {
        let mut stream = Stream::default();
        let rate = quota(1000, 1000);
        assert_eq!(stream.apply(START, 5000, rate, 0), 1000);
        // All is used: nothing until the delay is over.
        let until = stream.limit.until.unwrap();
        assert!(until > START && until <= START + 1001);
        assert_eq!(stream.apply(START + 1, 4000, rate, 0), 0);
        assert!(stream.apply(START + 2000, 4000, rate, 0) > 0);
    }

    #[test]
    fn a_period_near_the_range_of_the_ticks_is_as_in_c() {
        // Just after the start nothing is ahead of time, and the whole limit passes at once.
        let mut stream = Stream::default();
        let now = (1 << 40) - 19_000;
        assert_eq!(
            stream.apply(now, 100_000, quota(50_000, u32::MAX), 0),
            50_000
        );
    }

    #[test]
    fn small_pieces_pass_as_they_come() {
        let mut stream = Stream::default();
        let rate = quota(1000, 1000);
        assert_eq!(stream.apply(START, 100, rate, 0), 100);
        assert_eq!(stream.limit.until, None);
        assert_eq!(stream.apply(START + 500, 100, rate, 0), 100);
    }

    #[test]
    fn min_size_gives_no_more_than_the_quota_has() {
        let mut stream = Stream::default();
        let rate = quota(1000, 1000);
        // A smallest piece above the limit passes what there is.
        assert_eq!(stream.apply(START, 5000, rate, 2000), 1000);
        // One below it, when less is left, passes nothing.
        let mut stream = Stream::default();
        assert_eq!(stream.apply(START, 800, rate, 0), 800);
        assert_eq!(stream.apply(START + 900, 500, rate, 300), 0);
    }

    #[test]
    fn users_of_one_counter_get_their_share() {
        let mut stream = Stream::default();
        let rate = Quota {
            limit: 1000,
            period: 1000,
            users: 4,
            factor: 1,
        };
        assert_eq!(stream.apply(START, 5000, rate, 0), 250);
        // A small burst out of the others' share, and a longer wait.
        let mut stream = Stream::default();
        assert_eq!(stream.apply(START, 5000, rate, 600), 600);
        assert!(stream.limit.until.unwrap() > START + 1400);
    }
}
