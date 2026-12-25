//! How idle a thread is, which `maxcompcpuusage` limits compression by.
//! C: clock.c: clock_measure_idle

use std::cell::Cell;
use std::time::{Duration, Instant};

/// How much time a measure is taken over.
const PERIOD: Duration = Duration::from_millis(500);

thread_local! {
    static IDLE: Cell<u8> = const { Cell::new(100) };
    static SAMPLE: Cell<Sample> = const {
        Cell::new(Sample { slept: Duration::ZERO, total: Duration::ZERO, since: None, asleep: None })
    };
}

#[derive(Clone, Copy)]
struct Sample {
    slept: Duration,
    total: Duration,
    /// When the thread last woke up.
    since: Option<Instant>,
    asleep: Option<Instant>,
}

thread_local! {
    static GROUP: Cell<usize> = const { Cell::new(0) };
}

/// Tells which thread group the calling thread is of.
pub(crate) fn set_group(group: usize) {
    GROUP.set(group);
}

pub(crate) fn group() -> usize {
    GROUP.get()
}

/// `100 - idle_pct` over threads of which `idle` tells that figure, rounded
/// (`cpu_usage_grp`, `cpu_usage_proc`).
pub(crate) fn busy_percent(idle: impl Iterator<Item = u8>) -> u32 {
    let (mut total, mut count) = (0, 0);
    for idle in idle {
        total += u32::from(100 - idle.min(100));
        count += 1;
    }
    (total + count / 2).checked_div(count).unwrap_or(0)
}

/// The percentage of its time this thread slept, as of the last measure.
pub(crate) fn idle_percent() -> u8 {
    IDLE.get()
}

/// The thread is about to wait for events.
pub(crate) fn sleeping() {
    let mut sample = SAMPLE.get();
    sample.asleep = Some(Instant::now());
    SAMPLE.set(sample);
}

/// The thread has woken up.
pub(crate) fn woken() {
    let mut sample = SAMPLE.get();
    let now = Instant::now();
    if let Some(asleep) = sample.asleep.take() {
        sample.slept += now.duration_since(asleep);
        sample.total += now.duration_since(sample.since.unwrap_or(asleep));
    }
    sample.since = Some(now);
    if sample.total >= PERIOD {
        IDLE.set(percent(sample.slept, sample.total));
        (sample.slept, sample.total) = (Duration::ZERO, Duration::ZERO);
    }
    SAMPLE.set(sample);
}

fn percent(slept: Duration, total: Duration) -> u8 {
    let total = total.as_micros().max(1);
    u8::try_from((100 * slept.as_micros() + total / 2) / total).unwrap_or(100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_share_is_rounded() {
        let ms = Duration::from_millis;
        assert_eq!(percent(ms(500), ms(500)), 100);
        assert_eq!(percent(ms(0), ms(500)), 0);
        assert_eq!(percent(ms(333), ms(1000)), 33);
        assert_eq!(percent(ms(335), ms(1000)), 34);
        assert_eq!(busy_percent([100, 50, 0].into_iter()), 50);
        assert_eq!(busy_percent([99, 100].into_iter()), 1);
        assert_eq!(busy_percent(std::iter::empty()), 0);
    }
}
