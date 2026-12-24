//! Date converters.
//! C: sample.c: sample_conv_ltime, sample_conv_utime, conv_time_common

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

/// The UTC time of `seconds`.
pub(crate) fn utc(seconds: i64) -> LocalTime {
    // C: get_gmtime: the empty cache answers 0 with a zeroed time.
    let tm = if seconds == 0 {
        hap_core::time::Tm {
            year: 1900,
            ..Default::default()
        }
    } else {
        hap_core::time::gmtime(seconds)
    };
    // C: `%s` is `mktime()` of the zeroed time.
    let seconds = if seconds == 0 {
        -2_209_075_200
    } else {
        seconds
    };
    LocalTime {
        tm,
        seconds,
        offset: 0,
        zone: "GMT".to_string(),
    }
}

fn zone_time(ctx: &mut dyn Context, seconds: i64, local: bool) -> LocalTime {
    if local {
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
