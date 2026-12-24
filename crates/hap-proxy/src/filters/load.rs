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
    }
}
