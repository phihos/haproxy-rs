//! The `bwlim-in` and `bwlim-out` filters of limits per stream. C: flt_bwlim.c

use std::sync::OnceLock;

use hap_config::filters::bwlim::{BwlimFilter as Config, Direction as Limited, Sharing};
use hap_sample::Direction;
use tokio::time::{Duration, Instant};

use super::body::Body;
use super::{Cx, Facts, Failed, Filter, Step, Window};
use crate::http_rules::Target;

/// The milliseconds the limits count in. The counters see the low 32 bits of it, which are C's `now_ms`: it
/// starts 20 s before they wrap, and periods near that range behave accordingly.
fn clock() -> &'static (Instant, u64) {
    static EPOCH: OnceLock<(Instant, u64)> = OnceLock::new();
    EPOCH.get_or_init(|| (Instant::now(), (1 << 40) - 20_000))
}

/// The clock starts with the process.
pub(crate) fn start_clock() {
    clock();
}

fn now_ms() -> u64 {
    let (start, base) = clock();
    base + start.elapsed().as_millis() as u64
}

fn instant(ms: u64) -> Instant {
    let (start, base) = clock();
    *start + Duration::from_millis(ms.saturating_sub(*base))
}

/// C's `freq_ctr` over a period of any length, in its 32 bit ticks.
#[derive(Debug, Default)]
struct Counter {
    /// When the current period began.
    tick: u32,
    current: u32,
    previous: u32,
}

impl Counter {
    /// `update_freq_ctr_period`
    fn add(&mut self, now: u32, period: u32, count: u32) {
        if now.wrapping_sub(self.tick) < period {
            self.current = self.current.wrapping_add(count);
            return;
        }
        self.previous = std::mem::replace(&mut self.current, count);
        let mut tick = self.tick.wrapping_add(period);
        if now.wrapping_sub(tick) >= period {
            // At least two periods were missed.
            self.previous = 0;
            tick = now;
        }
        self.tick = tick & !1;
    }

    /// The events of the last period times its length, with `pending` still to come (`freq_ctr_total`).
    fn total(&self, now: u32, period: u32, pending: u32) -> u64 {
        let mut remain = self.tick.wrapping_add(period).wrapping_sub(now) as i32;
        let (mut past, mut current) = (self.previous, self.current);
        if remain < 0 {
            remain = remain.wrapping_add(period as i32);
            past = if remain >= 0 { current } else { 0 };
            current = 0;
        }
        u64::from(past)
            .wrapping_mul(i64::from(remain) as u64)
            .wrapping_add((u64::from(current) + u64::from(pending)) * u64::from(period))
    }

    /// How far the current period is ahead of an even use of `limit` (`freq_ctr_overshoot_period`).
    fn overshoot(&self, now: u32, period: u32, limit: u32) -> u32 {
        if self.current == 0 && self.tick == 0 {
            return 0;
        }
        let elapsed = now.wrapping_sub(self.tick) as i32;
        if elapsed < 0 || elapsed as u32 > period {
            return 0;
        }
        let even = (u64::from(elapsed as u32) * u64::from(limit) / u64::from(period)) as u32;
        self.current.saturating_sub(even)
    }

    /// What `limit` still allows (`freq_ctr_remain_period`).
    fn remain(&self, now: u32, period: u32, limit: u32) -> u32 {
        let used = (self.total(now, period, 0) / u64::from(period)) as u32;
        limit.saturating_sub(used)
    }

    /// The milliseconds until `pending` more fit (`next_event_delay_period`).
    fn delay(&self, now: u32, period: u32, limit: u32, pending: u32) -> u64 {
        let total = self.total(now, period, pending);
        let allowed = u64::from(limit) * u64::from(period);
        if total < allowed {
            return 0;
        }
        u64::from(((total - allowed) / u64::from(limit.max(1))) as u32).max(1)
    }
}

/// The limit of one stream: what `bwlim_apply_limit` keeps.
#[derive(Debug, Default)]
struct Limit {
    counter: Counter,
    /// Nothing passes before this.
    until: Option<u64>,
}

impl Limit {
    /// How many of the `len` bytes may pass at `now`.
    fn apply(&mut self, now: u64, len: usize, rate: (u32, u32), min_size: u32) -> usize {
        if self.until.is_some_and(|until| now < until) {
            return 0;
        }
        self.until = None;
        if len == 0 {
            return 0;
        }
        let (limit, period) = rate;
        // What the counter sees of the time.
        let tick = now as u32;
        let len32 = u32::try_from(len).unwrap_or(u32::MAX);
        let overshoot = self.counter.overshoot(tick, period, limit);
        if overshoot > 0 {
            // Not to start with all of a period's bytes and then stop for long.
            let wait =
                u64::from(min_size.wrapping_add(overshoot)) * u64::from(period) / u64::from(limit);
            self.until = Some(now + u64::from(wait as u32).max(1));
            return 0;
        }
        let tokens = self.counter.remain(tick, period, limit);
        let mut passed = len32;
        if tokens < len32 {
            passed = tokens;
            if tokens < min_size {
                // A small burst, if the limit allows one of this size at all.
                passed = len32.min(min_size);
                if passed > tokens && limit < passed {
                    passed = tokens;
                }
            }
        }
        self.counter.add(tick, period, passed);
        if passed < len32 {
            let pending = (len32 - passed).min(min_size);
            let wait = self.counter.delay(tick, period, limit, pending);
            self.until = Some(now + wait.max(1));
        }
        passed as usize
    }
}

struct BwlimStream {
    config: Box<Config>,
    proxy: Vec<u8>,
    default_period: u32,
    /// What a rule has set, 0 for the filter's own.
    limit: u32,
    period: u32,
    state: Limit,
    /// A rule has turned it on for this stream.
    active: bool,
}

/// What the `set-bandwidth-limit` action reaches.
pub(crate) trait Settable {
    /// Turns the limit on if this is the filter `name` of `proxy`, with its own values or the rule's.
    fn set(&mut self, proxy: &[u8], name: &[u8], limit: u32, period: u32) -> bool;
}

impl Settable for BwlimStream {
    fn set(&mut self, proxy: &[u8], name: &[u8], limit: u32, period: u32) -> bool {
        if self.proxy != proxy || self.config.name != name {
            return false;
        }
        (self.limit, self.period) = (limit, period);
        self.state.until = None;
        self.active = true;
        true
    }
}

impl BwlimStream {
    fn direction(&self) -> Direction {
        match self.config.direction {
            Limited::In => Direction::Request,
            Limited::Out => Direction::Response,
        }
    }

    fn apply(&mut self, len: usize) -> usize {
        let or = |set: u32, own: u32| if set != 0 { set } else { own };
        let rate = (
            or(self.limit, self.config.limit),
            or(self.period, self.default_period),
        );
        self.state.apply(now_ms(), len, rate, self.config.min_size)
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
            self.state.until = None;
        }
        Ok(Step::Done)
    }

    fn wake(&self, direction: Direction) -> Option<Instant> {
        self.state
            .until
            .filter(|_| self.active && direction == self.direction())
            .map(instant)
    }

    fn as_bwlim(&mut self) -> Option<&mut dyn Settable> {
        Some(self)
    }
}

/// The filter of `proxy` for a stream. A shared limit refuses the start.
pub(super) fn attach(config: &Config, proxy: &[u8]) -> Option<Box<dyn Filter>> {
    let Sharing::PerStream { default_period } = config.sharing else {
        return None;
    };
    Some(Box::new(BwlimStream {
        config: Box::new(config.clone()),
        proxy: proxy.to_vec(),
        default_period,
        limit: 0,
        period: 0,
        state: Limit::default(),
        active: false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Long after the process started.
    const START: u64 = 1 << 40;

    #[test]
    fn a_period_gives_its_limit_and_then_waits() {
        let mut limit = Limit::default();
        assert_eq!(limit.apply(START, 5000, (1000, 1000), 0), 1000);
        // All is used: nothing until the delay is over.
        let until = limit.until.unwrap();
        assert!(until > START && until <= START + 1001);
        assert_eq!(limit.apply(START + 1, 4000, (1000, 1000), 0), 0);
        assert!(limit.apply(START + 2000, 4000, (1000, 1000), 0) > 0);
    }

    #[test]
    fn a_period_near_the_range_of_the_ticks_is_as_in_c() {
        // Just after the start nothing is ahead of time, and the whole limit passes at once.
        let mut limit = Limit::default();
        let now = (1 << 40) - 19_000;
        assert_eq!(limit.apply(now, 100_000, (50_000, u32::MAX), 0), 50_000);
    }

    #[test]
    fn small_pieces_pass_as_they_come() {
        let mut limit = Limit::default();
        assert_eq!(limit.apply(START, 100, (1000, 1000), 0), 100);
        assert_eq!(limit.until, None);
        assert_eq!(limit.apply(START + 500, 100, (1000, 1000), 0), 100);
    }

    #[test]
    fn min_size_allows_a_burst() {
        let mut limit = Limit::default();
        limit.apply(START, 1000, (1000, 1000), 0);
        let until = limit.until.unwrap_or(START);
        limit.until = None;
        // Ahead of an even rate: nothing, whatever the smallest piece is.
        assert_eq!(limit.apply(until, 500, (1000, 1000), 300), 0);
        assert_eq!(limit.apply(START, 500, (1000, 1000), 2000), 0);
    }
}
