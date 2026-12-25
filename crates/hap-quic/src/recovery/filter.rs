//! The largest value of a window of time, kept in three samples
//! (`window_filter.h`, after Kathleen Nichols).

#[derive(Clone, Copy, Debug)]
struct Sample {
    value: u64,
    time: u32,
}

#[derive(Debug)]
pub(super) struct MaxFilter {
    length: u64,
    samples: [Sample; 3],
}

impl MaxFilter {
    pub(super) fn new(length: u64) -> Self {
        let zero = Sample {
            value: 0,
            time: u32::MAX,
        };
        Self {
            length,
            samples: [zero; 3],
        }
    }

    /// Adds `value` seen at `time` and returns the largest one.
    pub(super) fn update(&mut self, value: u64, time: u32) -> u64 {
        let new = Sample { value, time };
        let age = |sample: &Sample| u64::from(time.wrapping_sub(sample.time));
        let s = &mut self.samples;
        if value > s[0].value || age(&s[2]) > self.length {
            *s = [new; 3];
            return value;
        }
        if value > s[1].value {
            s[1] = new;
            s[2] = new;
        } else if value > s[2].value {
            s[2] = new;
        }
        let delta = age(&s[0]);
        if delta > self.length {
            *s = [s[1], s[2], new];
            if age(&s[0]) > self.length {
                s[0] = s[1];
                s[1] = s[2];
            }
        } else if s[1].time == s[0].time && delta > self.length / 4 {
            s[1] = new;
            s[2] = new;
        } else if s[2].time == s[1].time && delta > self.length / 2 {
            s[2] = new;
        }
        s[0].value
    }
}
