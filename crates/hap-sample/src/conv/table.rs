//! Converters that look a value up in a stick table.
//! C: stick_table.c: sample_conv_in_table(), sample_conv_table_*()

use std::sync::Arc;

use hap_core::freq::tick;
use hap_stick::{DataType as D, EntryRef, Table};

use crate::args::{Arg, ArgType as A, Args, Spec};
use crate::context::Context;
use crate::fetch::table::{Op, Which, check_index, number, table_at};
use crate::registry::{Conv, new_conv as conv, spec};
use crate::sample::{Sample, SmpType as T, flag};
use crate::table::key_of;

/// The table the argument `at` names, and the entry the value is the key of,
/// if it is there or `create` makes it.
fn entry_of(
    at: usize,
    create: bool,
    args: &[Arg],
    smp: &mut Sample,
    ctx: &mut dyn Context,
) -> Option<(Arc<Table>, Option<EntryRef>)> {
    let table = table_at(args, at, ctx)?;
    let now = ctx.ticks();
    let entry = key_of(&table, &mut smp.data).and_then(|key| {
        if create {
            table.entry(&key, now)
        } else {
            table.lookup(&key)
        }
    });
    Some((table, entry))
}

/// The converters which answer as the fetches do.
fn look_up(op: Op, args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    // With an index, it comes before the table.
    let (at, index) = match args.first() {
        Some(&Arg::Sint(index)) => (1, index as u32),
        _ => (0, 0),
    };
    let Some((_, entry)) = entry_of(at, op.creates(), args, smp, ctx) else {
        return false;
    };
    if op == Op::Trackers {
        // our own hold is not counted
        let others = entry.map_or(0, |e| i64::from(e.holders()) - 1);
        return number(smp, Some(others));
    }
    number(smp, op.value(entry.as_ref(), index, ctx.ticks()))
}

fn in_table(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some((_, entry)) = entry_of(0, false, args, smp, ctx) else {
        return false;
    };
    smp.set_bool(entry.is_some());
    smp.flags = flag::VOL_TEST;
    true
}

/// `table_expire` and `table_idle`: the second argument stands for a key which
/// is not there.
fn timing(
    value: fn(&EntryRef, &Table, u32) -> i32,
    args: &[Arg],
    smp: &mut Sample,
    ctx: &mut dyn Context,
) -> bool {
    let Some((table, entry)) = entry_of(0, false, args, smp, ctx) else {
        return false;
    };
    let now = ctx.ticks();
    let value = match entry {
        Some(entry) => Some(i64::from(value(&entry, &table, now))),
        None => args.sint_at(1),
    };
    number(smp, value)
}

fn table_expire(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    timing(|entry, _, now| entry.remaining(now), args, smp, ctx)
}

fn table_idle(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let idle = |entry: &EntryRef, table: &Table, now| {
        // C hands the time left to `tick_remain()` as the current date.
        tick::remain(entry.remaining(now) as u32, table.settings().expire)
    };
    timing(idle, args, smp, ctx)
}

fn table_server_id(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some((_, entry)) = entry_of(0, false, args, smp, ctx) else {
        return false;
    };
    let id = match entry {
        Some(entry) => entry.values().sint(D::ServerId, 0).map(i64::from),
        None => Some(0),
    };
    number(smp, id)
}

const SINT_TAB_2: Spec = spec(2, &[A::Sint, A::Tab]);
const TAB_1: Spec = spec(1, &[A::Tab]);
const TAB_SINT_1: Spec = spec(1, &[A::Tab, A::Sint]);

#[rustfmt::skip]
pub(super) const TABLE: &[Conv] = &[
    // src/stick_table.c
    conv("in_table", TAB_1, None, T::Any, T::Bool, in_table),
    conv("table_bytes_in_rate", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::ByteRate(D::BytesInRate), a, s, c)),
    conv("table_bytes_out_rate", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::ByteRate(D::BytesOutRate), a, s, c)),
    conv("table_clr_gpc", SINT_TAB_2, Some(check_index), T::Any, T::Sint, |a, s, c| look_up(Op::Clear(Which::Indexed), a, s, c)),
    conv("table_clr_gpc0", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Clear(Which::Zero), a, s, c)),
    conv("table_clr_gpc1", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Clear(Which::One), a, s, c)),
    conv("table_conn_cnt", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Count(D::ConnCnt), a, s, c)),
    conv("table_conn_cur", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Count(D::ConnCur), a, s, c)),
    conv("table_conn_rate", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Rate(D::ConnRate), a, s, c)),
    conv("table_expire", TAB_SINT_1, None, T::Any, T::Sint, table_expire),
    conv("table_glitch_cnt", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Count(D::GlitchCnt), a, s, c)),
    conv("table_glitch_rate", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Rate(D::GlitchRate), a, s, c)),
    conv("table_gpc", SINT_TAB_2, Some(check_index), T::Any, T::Sint, |a, s, c| look_up(Op::Gpc(Which::Indexed), a, s, c)),
    conv("table_gpc0", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Gpc(Which::Zero), a, s, c)),
    conv("table_gpc0_rate", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::GpcRate(Which::Zero), a, s, c)),
    conv("table_gpc1", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Gpc(Which::One), a, s, c)),
    conv("table_gpc1_rate", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::GpcRate(Which::One), a, s, c)),
    conv("table_gpc_rate", SINT_TAB_2, Some(check_index), T::Any, T::Sint, |a, s, c| look_up(Op::GpcRate(Which::Indexed), a, s, c)),
    conv("table_gpt", SINT_TAB_2, Some(check_index), T::Any, T::Sint, |a, s, c| look_up(Op::Gpt(Which::Indexed), a, s, c)),
    conv("table_gpt0", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Gpt(Which::Zero), a, s, c)),
    conv("table_http_err_cnt", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Count(D::HttpErrCnt), a, s, c)),
    conv("table_http_err_rate", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Rate(D::HttpErrRate), a, s, c)),
    conv("table_http_fail_cnt", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Count(D::HttpFailCnt), a, s, c)),
    conv("table_http_fail_rate", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Rate(D::HttpFailRate), a, s, c)),
    conv("table_http_req_cnt", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Count(D::HttpReqCnt), a, s, c)),
    conv("table_http_req_rate", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Rate(D::HttpReqRate), a, s, c)),
    conv("table_idle", TAB_SINT_1, None, T::Any, T::Sint, table_idle),
    conv("table_inc_gpc", SINT_TAB_2, Some(check_index), T::Any, T::Sint, |a, s, c| look_up(Op::Inc(Which::Indexed), a, s, c)),
    conv("table_inc_gpc0", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Inc(Which::Zero), a, s, c)),
    conv("table_inc_gpc1", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Inc(Which::One), a, s, c)),
    conv("table_kbytes_in", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::KBytes(D::BytesInCnt), a, s, c)),
    conv("table_kbytes_out", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::KBytes(D::BytesOutCnt), a, s, c)),
    conv("table_server_id", TAB_1, None, T::Any, T::Sint, table_server_id),
    conv("table_sess_cnt", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Count(D::SessCnt), a, s, c)),
    conv("table_sess_rate", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Rate(D::SessRate), a, s, c)),
    conv("table_trackers", TAB_1, None, T::Any, T::Sint, |a, s, c| look_up(Op::Trackers, a, s, c)),
];
