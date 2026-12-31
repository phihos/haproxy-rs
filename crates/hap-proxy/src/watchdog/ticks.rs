//! What is due at the ticks of one thread.

/// What a tick finds.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Tick {
    Nothing,
    /// Blocked since the thread had run for `since`; `stuck` once that has
    /// been a second, with which the next tick ends the process.
    Warn {
        since: u64,
        now: u64,
        stuck: bool,
    },
    Panic {
        since: u64,
    },
}

/// A second of processor time: what may take that long counts as stuck.
const STUCK_AFTER: u64 = 1_000_000_000;

/// The ticks of one thread; all times are what it has run, in nanoseconds.
#[derive(Debug)]
pub(super) struct Ticks {
    every: u64,
    /// At the last tick.
    last: u64,
    /// At the last tick which found the thread going on, and at the tick
    /// before that one, from which a warning counts.
    alive: u64,
    from: u64,
    stuck: bool,
    /// At the last tick which found work of ours that C does in less than the second.
    graced: u64,
    /// At the last look.
    looked: u64,
}

impl Ticks {
    pub fn new(every: u64, ran: u64) -> Ticks {
        Ticks {
            every,
            last: ran,
            alive: ran,
            from: ran,
            stuck: false,
            graced: ran,
            looked: ran,
        }
    }

    /// The time left to the next tick, of a thread which has run since the
    /// last look.
    pub fn running(&mut self, ran: u64) -> Option<u64> {
        let moved = ran != self.looked;
        self.looked = ran;
        moved.then(|| (self.last + self.every).saturating_sub(ran))
    }

    /// Blocked for a second.
    pub fn stuck(&self) -> bool {
        self.stuck
    }

    pub fn due(&self, ran: u64) -> bool {
        ran >= self.last + self.every
    }

    /// What runs is long and ends by itself, and C is through it sooner than we are: the second starts
    /// anew from the next tick. Warnings come as before.
    pub fn grace(&mut self, ran: u64) {
        self.graced = ran;
        self.stuck = false;
    }

    /// A tick: `alive` says that the thread has gone on since the one before,
    /// `excused` that what runs does not want to count as stuck.
    pub fn at(&mut self, ran: u64, alive: bool, excused: bool) -> Tick {
        let last = std::mem::replace(&mut self.last, ran);
        self.stuck &= !excused && !alive;
        if alive {
            (self.alive, self.from) = (ran, last);
            return Tick::Nothing;
        }
        if ran - self.alive < self.every {
            return Tick::Nothing;
        }
        if self.stuck {
            return Tick::Panic { since: self.from };
        }
        self.stuck = ran - self.alive.max(self.graced) >= STUCK_AFTER;
        Tick::Warn {
            since: self.from,
            now: ran,
            stuck: self.stuck,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    /// The warnings of a thread which goes on until its first tick and then
    /// no more: what each says, and when the process ends.
    fn until_panic(every: u64, excused: bool) -> (Vec<u64>, u64) {
        let mut ticks = Ticks::new(every * MS, 0);
        assert_eq!(ticks.at(every * MS, true, false), Tick::Nothing);
        let mut said = Vec::new();
        for tick in 2..40 {
            match ticks.at(tick * every * MS, false, excused) {
                Tick::Nothing => {}
                Tick::Warn { since, now, .. } => said.push((now - since) / MS),
                Tick::Panic { .. } => return (said, tick * every),
            }
        }
        (said, 0)
    }

    #[test]
    fn the_warnings_and_the_end_come_when_c_has_them() {
        let (said, end) = until_panic(100, false);
        assert_eq!(said, (2..=11).map(|n| n * 100).collect::<Vec<_>>());
        assert_eq!(end, 1200);
        assert_eq!(until_panic(300, false), (vec![600, 900, 1200, 1500], 1800));
        assert_eq!(until_panic(1000, false), (vec![2000], 3000));
    }

    #[test]
    fn what_excuses_itself_is_warned_of_and_stays() {
        let (said, end) = until_panic(100, true);
        assert_eq!((said.len(), end), (38, 0));
    }

    #[test]
    fn graced_work_has_a_second_after_it() {
        let mut ticks = Ticks::new(100 * MS, 0);
        for tick in 1..40 {
            ticks.grace(tick * 100 * MS);
            assert!(!matches!(
                ticks.at(tick * 100 * MS, false, false),
                Tick::Panic { .. }
            ));
        }
        let end = (40..60)
            .find(|&tick| matches!(ticks.at(tick * 100 * MS, false, false), Tick::Panic { .. }));
        assert_eq!(end, Some(50));
    }

    #[test]
    fn a_tick_is_due_after_that_much_running() {
        let mut ticks = Ticks::new(100 * MS, 5 * MS);
        assert_eq!(ticks.running(5 * MS), None);
        assert_eq!(ticks.running(45 * MS), Some(60 * MS));
        assert!(!ticks.due(104 * MS));
        assert!(ticks.due(105 * MS));
    }
}
