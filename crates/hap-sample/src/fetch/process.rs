//! Figures about the process, and the timers and byte counts of a stream.
//! C: sample.c: smp_fetch_actconn, smp_fetch_cpu_*, smp_fetch_lat_*,
//! smp_fetch_uuid, smp_fetch_bytes, smp_fetch_*_timers,
//! smp_fetch_conn_queues

use crate::args::{Arg, ArgType, Args, NONE, Spec};
use crate::context::{Context, Measure};
use crate::expr::ParseEnv;
use crate::logformat::{Counts, Timing};
use crate::place::use_;
use crate::registry::{Fetch, FetchFn, new_fetch as fetch};
use crate::sample::{Sample, SmpType as T, flag};
use hap_core::msg;

const fn plain(name: &'static str, use_bits: u32, run: FetchFn) -> Fetch {
    fetch(name, NONE, None, T::Sint, use_bits, run)
}

const fn flag_fetch(name: &'static str, output: T, run: FetchFn) -> Fetch {
    fetch(name, NONE, None, output, use_::CONST, run)
}

macro_rules! measure {
    ($what:ident) => {{
        fn f(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
            number(smp, ctx.measure(Measure::$what))
        }
        f
    }};
}

/// A figure from the dates of the stream.
macro_rules! timer {
    (|$t:ident| $value:expr) => {{
        fn f(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
            if ctx.without_stream() {
                return false;
            }
            let value = ctx.as_log().map(|log| {
                let $t: Timing = log.timing();
                $value
            });
            exact(smp, value)
        }
        f
    }};
}

macro_rules! count {
    ($field:ident) => {{
        fn f(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
            if ctx.without_stream() {
                return false;
            }
            let value = ctx.as_log().map(|log| {
                let counts: Counts = log.counts();
                counts.$field
            });
            exact(smp, value)
        }
        f
    }};
}

macro_rules! bytes {
    ($what:ident) => {{
        fn f(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
            exact(smp, ctx.measure(Measure::$what))
        }
        f
    }};
}

pub(super) const TABLE: &[Fetch] = &[
    plain("act_conn", use_::CONST, measure!(Connections)),
    flag_fetch("h2_enabled", T::Bool, |_, smp, ctx| {
        enabled(smp, ctx.measure(Measure::H2Enabled))
    }),
    flag_fetch("quic_enabled", T::Bool, |_, smp, ctx| {
        enabled(smp, ctx.measure(Measure::QuicEnabled))
    }),
    flag_fetch("master_id", T::Str, |_, smp, ctx| {
        process_uuid(smp, ctx, true)
    }),
    flag_fetch("worker_id", T::Str, |_, smp, ctx| {
        process_uuid(smp, ctx, false)
    }),
    fetch(
        "uuid",
        Spec {
            min: 0,
            types: &[ArgType::Sint],
        },
        Some(check_uuid),
        T::Str,
        use_::CONST,
        uuid,
    ),
    plain("cpu_calls", use_::INTRN, measure!(CpuCalls)),
    plain("cpu_ns_avg", use_::INTRN, |_, smp, ctx| {
        average(smp, ctx, Measure::CpuTime)
    }),
    plain("cpu_ns_tot", use_::INTRN, measure!(CpuTime)),
    plain("cpu_usage_grp", use_::INTRN, measure!(CpuUsageGroup)),
    plain("cpu_usage_proc", use_::INTRN, measure!(CpuUsageProcess)),
    plain("cpu_usage_thr", use_::INTRN, measure!(CpuUsageThread)),
    plain("lat_ns_avg", use_::INTRN, |_, smp, ctx| {
        average(smp, ctx, Measure::Latency)
    }),
    plain("lat_ns_tot", use_::INTRN, measure!(Latency)),
    plain("bytes_in", use_::RQFIN, bytes!(RequestBytesIn)),
    // C gives the bytes read from the server here
    plain("bytes_out", use_::RSFIN, bytes!(ResponseBytesIn)),
    plain("req.bytes_in", use_::RQFIN, bytes!(RequestBytesIn)),
    plain("req.bytes_out", use_::RQFIN, bytes!(RequestBytesOut)),
    plain("res.bytes_in", use_::RSFIN, bytes!(ResponseBytesIn)),
    plain("res.bytes_out", use_::RSFIN, bytes!(ResponseBytesOut)),
    plain(
        "txn.timer.total",
        use_::TXFIN,
        timer!(|t| t.close - if t.idle >= 0 { t.idle + t.handshake } else { 0 }),
    ),
    plain(
        "txn.timer.user",
        use_::TXFIN,
        timer!(|t| t.close - t.idle.max(0)),
    ),
    plain(
        "bc.timer.connect",
        use_::L4SRV,
        timer!(|t| since(t.connect, t.queue)),
    ),
    plain("cur_max_retries", use_::BKEND, |_, smp, ctx| {
        number(smp, ctx.retries().map(|(most, _)| most))
    }),
    plain("txn.conn_retries", use_::L4SRV, |_, smp, ctx| {
        number(smp, ctx.retries().map(|(_, made)| made))
    }),
    fetch(
        "txn.redispatched",
        NONE,
        None,
        T::Bool,
        use_::L4SRV,
        |_, smp, ctx| {
            let Some(redispatched) = ctx.redispatched() else {
                return false;
            };
            smp.set_bool(redispatched);
            true
        },
    ),
    plain("prio_class", use_::INTRN, |_, smp, ctx| {
        number(smp, ctx.priority().map(|(class, _)| class))
    }),
    plain("prio_offset", use_::INTRN, |_, smp, ctx| {
        number(smp, ctx.priority().map(|(_, offset)| offset))
    }),
    plain("bc_be_queue", use_::L4SRV, count!(backend_queue)),
    plain("bc_srv_queue", use_::L4SRV, count!(server_queue)),
    // The one the session answers too.
    plain("fc.timer.handshake", use_::L4CLI, |_, smp, ctx| {
        let value = ctx.as_log().map(|log| log.timing().handshake);
        exact(smp, value)
    }),
    plain("fc.timer.total", use_::SSFIN, timer!(|t| t.close)),
    plain("req.timer.idle", use_::HRQHV, timer!(|t| t.idle)),
    plain("req.timer.tq", use_::HRQHV, timer!(|t| t.request)),
    plain(
        "req.timer.hdr",
        use_::HRQHV,
        timer!(|t| if t.request >= 0 {
            t.request - t.idle - t.handshake
        } else {
            -1
        }),
    ),
    plain(
        "req.timer.queue",
        use_::L4SRV,
        timer!(|t| since(t.queue, t.request)),
    ),
    plain(
        "res.timer.data",
        use_::RSFIN,
        timer!(|t| if t.data >= 0 { t.close - t.data } else { -1 }),
    ),
    plain(
        "res.timer.hdr",
        use_::HRSHV,
        timer!(|t| since(t.data, t.connect)),
    ),
];

/// The time from `start` to `end`, -1 if `end` was not reached.
fn since(end: i64, start: i64) -> i64 {
    if end >= 0 { end - start } else { -1 }
}

fn number(smp: &mut Sample, value: Option<i64>) -> bool {
    let Some(value) = value else {
        return false;
    };
    smp.set_sint(value);
    true
}

/// A value that will not change.
fn exact(smp: &mut Sample, value: Option<i64>) -> bool {
    smp.flags = 0;
    number(smp, value)
}

fn average(smp: &mut Sample, ctx: &dyn Context, total: Measure) -> bool {
    let (Some(total), Some(calls)) = (ctx.measure(total), ctx.measure(Measure::CpuCalls)) else {
        return false;
    };
    number(smp, Some(total.checked_div(calls).unwrap_or(0)))
}

fn enabled(smp: &mut Sample, value: Option<i64>) -> bool {
    smp.set_bool(value.unwrap_or(1) != 0);
    smp.flags = 0;
    true
}

fn process_uuid(smp: &mut Sample, ctx: &dyn Context, master: bool) -> bool {
    let Some(id) = ctx.process_uuid(master) else {
        return false;
    };
    smp.set_str(id);
    smp.flags = flag::CONST;
    true
}

fn check_uuid(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    match args.sint_at(0) {
        None => {
            *args = vec![Arg::Sint(4)];
            Ok(())
        }
        Some(4 | 7) => Ok(()),
        Some(other) => Err(msg!("Unsupported UUID version: '{}'", other)),
    }
}

/// A version 4 or 7 UUID (RFC 9562).
fn uuid(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let mut random = || u64::from(ctx.random()) << 32 | u64::from(ctx.random());
    let (low, high) = (random(), random());
    let version = args.sint_at(0).unwrap_or(4);
    let (first, second, third) = match version {
        4 => (
            low as u32,
            (low >> 32) as u16,
            ((low >> 48) & 0xfff) as u16 | 0x4000,
        ),
        7 => {
            let (seconds, micros) = ctx.now();
            let millis = seconds as u64 * 1000 + u64::from(micros / 1000);
            (
                (millis >> 16) as u32,
                millis as u16,
                ((low >> 16) & 0xfff) as u16 | 0x7000,
            )
        }
        _ => return false,
    };
    let fourth = (high & 0x3fff) as u16 | 0x8000;
    let last = high.rotate_left(50) & 0xffff_ffff_ffff;
    smp.set_str(format!(
        "{first:08x}-{second:04x}-{third:04x}-{fourth:04x}-{last:012x}"
    ));
    smp.flags = flag::VOL_TEST | flag::MAY_CHANGE;
    true
}
