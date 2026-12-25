//! Frequency counters and the millisecond ticks they count in.
//! C: freq_ctr.h, freq_ctr.c, ticks.h
//!
//! A tick is a `u32` of milliseconds which wraps around, compared by the sign
//! of the difference; 0 stands for "never". Whoever counts passes the time in,
//! so that rates can be tested exactly.

/// The arithmetic of ticks.
pub mod tick {
    /// `TIMER_LOOK_BACK`: how far behind `now` a tick still counts as past.
    pub const LOOK_BACK: u32 = 1 << 31;

    /// `now` plus `timeout`, never "never" (`tick_add`).
    pub fn add(now: u32, timeout: u32) -> u32 {
        now.wrapping_add(timeout).max(1)
    }

    /// Whether `a` comes before `b` (`tick_is_lt`).
    pub fn is_before(a: u32, b: u32) -> bool {
        (a.wrapping_sub(b) as i32) < 0
    }

    /// Whether `timer` is set and due at `now` (`tick_is_expired`).
    pub fn is_expired(timer: u32, now: u32) -> bool {
        timer != 0 && timer.wrapping_sub(now) as i32 <= 0
    }

    /// The ticks from `now` to `exp`, 0 if due (`tick_remain`). C returns an
    /// `int`: a timer that is not set gives `-now`.
    pub fn remain(now: u32, exp: u32) -> i32 {
        if is_expired(exp, now) {
            0
        } else {
            exp.wrapping_sub(now) as i32
        }
    }
}

/// Events over a window that slides between the current and the previous period
/// (`struct freq_ctr`). The caller locks it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FreqCtr {
    /// When the current period started.
    pub tick: u32,
    /// Events of the current period.
    pub curr: u32,
    /// Events of the one before.
    pub prev: u32,
}

impl FreqCtr {
    /// Counts `inc` events and returns those of the current period
    /// (`update_freq_ctr_period`).
    pub fn update(&mut self, now: u32, period: u32, inc: u32) -> u32 {
        if now.wrapping_sub(self.tick) < period {
            self.curr = self.curr.wrapping_add(inc);
            return self.curr;
        }
        self.prev = std::mem::replace(&mut self.curr, inc);
        let mut start = self.tick.wrapping_add(period);
        if now.wrapping_sub(start) >= period {
            // at least two periods were missed
            self.prev = 0;
            start = now;
        }
        self.tick = start & !1;
        inc
    }

    /// The events of the last period times `period` (`freq_ctr_total`).
    /// `pending` ones are counted too; without them (`None`) very low rates are
    /// kept from flapping.
    pub fn total(&self, now: u32, period: u32, pending: Option<u32>) -> u64 {
        let mut remain = self.tick.wrapping_add(period).wrapping_sub(now) as i32;
        let (mut past, mut curr) = (u64::from(self.prev), u64::from(self.curr));
        if remain < 0 {
            remain = remain.wrapping_add(period as i32);
            past = if remain >= 0 { curr } else { 0 };
            curr = 0;
        }
        if pending.is_none() && curr == 0 && past <= 1 {
            return past * u64::from(period);
        }
        // `int pend` is added to the `ullong`, so it is sign-extended.
        let pending = pending.map_or(0, |p| i64::from(p as i32) as u64);
        past.wrapping_mul(i64::from(remain) as u64)
            .wrapping_add(curr.wrapping_add(pending).wrapping_mul(u64::from(period)))
    }

    /// The events per period (`read_freq_ctr_period`). A period of 0, which
    /// only a broken configuration has, counts nothing.
    pub fn read(&self, now: u32, period: u32) -> u32 {
        div(self.total(now, period, None), period)
    }

    /// How many more events `limit` per period allows
    /// (`freq_ctr_remain_period`).
    pub fn remain(&self, now: u32, period: u32, limit: u32, pending: u32) -> u32 {
        let average = div(self.total(now, period, Some(pending)), period);
        limit - average.min(limit)
    }

    /// How long until the next event fits under `limit` per period, 0 if it
    /// does now (`next_event_delay_period`).
    pub fn next_event_delay(&self, now: u32, period: u32, limit: u32, pending: u32) -> u32 {
        let total = self.total(now, period, Some(pending));
        let allowed = u64::from(limit) * u64::from(period);
        if total < allowed {
            return 0;
        }
        div(total - allowed, limit.max(1)).max(1)
    }

    /// How far the current period is ahead of an even `limit` per period
    /// (`freq_ctr_overshoot_period`).
    pub fn overshoot(&self, now: u32, period: u32, limit: u32) -> u32 {
        if self.curr == 0 && self.tick == 0 {
            return 0;
        }
        let elapsed = now.wrapping_sub(self.tick) as i32;
        // C compares the `int` with the `uint` period.
        if elapsed < 0 || elapsed as u32 > period {
            return 0;
        }
        let even = div(elapsed as u64 * u64::from(limit), period);
        self.curr.saturating_sub(even)
    }
}

/// `div64_32()`: the quotient cut to 32 bits.
fn div(total: u64, by: u32) -> u32 {
    total.checked_div(u64::from(by)).unwrap_or(0) as u32
}

#[cfg(test)]
mod tests;
