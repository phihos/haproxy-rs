//! Date converters.
//! C: sample.c: sample_conv_ltime, sample_conv_utime, conv_time_common

use std::cell::Cell;

use hap_core::time::Tm;

use crate::args::{Arg, ArgType, Args, Spec};
use crate::context::{Context, LocalTime};
use crate::registry::{Conv, new_conv as conv};
use crate::sample::{Sample, SmpType as T};
use crate::strftime::{expand_nanos, strftime};

const FORMAT: Spec = Spec {
    min: 1,
    types: &[ArgType::Str, ArgType::Sint],
};

pub(super) const TABLE: &[Conv] = &[
    conv("ltime", FORMAT, None, T::Sint, T::Str, ltime),
    conv("ms_ltime", FORMAT, None, T::Sint, T::Str, ms_ltime),
    conv("us_ltime", FORMAT, None, T::Sint, T::Str, us_ltime),
    conv("utime", FORMAT, None, T::Sint, T::Str, utime),
    conv("ms_utime", FORMAT, None, T::Sint, T::Str, ms_utime),
    conv("us_utime", FORMAT, None, T::Sint, T::Str, us_utime),
];

/// `TIME_CACHE_SLOTS`
const SLOTS: usize = 4;

/// The instants `get_localtime()` or `get_gmtime()` of this thread holds.
#[derive(Clone, Copy)]
struct Converted {
    at: [i64; SLOTS],
    taken: usize,
}

thread_local! {
    static CONVERTED: [Cell<Converted>; 2] =
        const { [const { Cell::new(Converted { at: [0; SLOTS], taken: 0 }) }; 2] };
}

/// Notes that the date of `seconds` is made, in local time or in UTC, and says
/// whether C answers with a time which is all zero. Its caches of what was
/// converted start out as zeros, which are taken for the time of the instant
/// 0 until others have filled them. C: get_localtime, get_gmtime
pub fn converted(local: bool, seconds: i64) -> bool {
    CONVERTED.with(|caches| {
        let cache = &caches[usize::from(local)];
        let mut held = cache.get();
        if held.taken == SLOTS {
            return false;
        }
        let found = held.at[..held.taken].contains(&seconds);
        if !found && seconds != 0 {
            held.at[held.taken] = seconds;
            held.taken += 1;
            cache.set(held);
        }
        !found && seconds == 0
    })
}

/// What a `struct tm` of zeros stands for.
fn zeroed(ctx: &mut dyn Context) -> LocalTime {
    /// 31 December 1899, the day `mktime()` makes of day 0 of January 1900.
    const BEFORE_1900: i64 = -2_209_075_200;
    let standard = ctx.local_time(0);
    LocalTime {
        tm: Tm {
            year: 1900,
            ..Tm::default()
        },
        seconds: BEFORE_1900 - i64::from(standard.offset),
        offset: 0,
        zone: standard.zone,
    }
}

/// The UTC time of `seconds`.
fn utc(seconds: i64) -> LocalTime {
    LocalTime {
        tm: hap_core::time::gmtime(seconds),
        seconds,
        offset: 0,
        zone: "GMT".into(),
    }
}

pub(super) fn zone_time(ctx: &mut dyn Context, seconds: i64, local: bool) -> LocalTime {
    if converted(local, seconds) {
        zeroed(ctx)
    } else if local {
        ctx.local_time(seconds)
    } else {
        utc(seconds)
    }
}

/// `ltime` and `utime`: the input is in seconds.
fn seconds(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, local: bool) -> bool {
    // A negative date would give a negative year.
    let date = (smp.data.sint() & 0x007f_ffff_ffff_ffff).wrapping_add(args.sint_at(1).unwrap_or(0));
    let time = zone_time(ctx, date, local);
    let out = strftime(args.str_at(0).unwrap_or_default(), &time, ctx.bufsize());
    smp.set_str(out);
    true
}

/// The `ms_` and `us_` forms, which also know `%N`.
fn fraction(
    args: &[Arg],
    smp: &mut Sample,
    ctx: &mut dyn Context,
    per_second: i64,
    local: bool,
) -> bool {
    let date = smp.data.sint().wrapping_add(args.sint_at(1).unwrap_or(0));
    let nanos = (date % per_second).wrapping_mul(1_000_000_000 / per_second) as u64;
    let time = zone_time(ctx, date / per_second, local);
    let size = ctx.bufsize();
    let format = args.str_at(0).unwrap_or_default();
    let format = format.split(|&c| c == 0).next().unwrap_or_default();
    let Some(format) = expand_nanos(format, nanos, size) else {
        return false;
    };
    let out = strftime(&format, &time, size);
    smp.set_str(out);
    true
}

fn ltime(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    seconds(args, smp, ctx, true)
}

fn utime(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    seconds(args, smp, ctx, false)
}

fn ms_ltime(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    fraction(args, smp, ctx, 1000, true)
}

fn us_ltime(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    fraction(args, smp, ctx, 1_000_000, true)
}

fn ms_utime(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    fraction(args, smp, ctx, 1000, false)
}

fn us_utime(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    fraction(args, smp, ctx, 1_000_000, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_zero_is_all_zeros_until_four_other_instants_are_held() {
        // Each test has a thread of its own, so its caches are empty.
        assert!(converted(false, 0));
        for seconds in [1, 2, 3, 3, 1] {
            assert!(!converted(false, seconds));
        }
        assert!(converted(false, 0));
        assert!(!converted(false, 4));
        assert!(!converted(false, 0));
        // Local time has a cache of its own.
        assert!(converted(true, 0));
    }
}
