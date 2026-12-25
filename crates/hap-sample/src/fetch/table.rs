//! Fetches about stick tables and the counters a stream tracks, and what they
//! share with the converters of `conv/table.rs`.
//! C: stick_table.c: smp_fetch_sc_stkctr(), smp_fetch_src_stkctr() and the
//! smp_fetch_*() of each value

use hap_core::msg;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hap_stick::{Counter, DataType as D, EntryRef, KeyType, Table};

use crate::args::{Arg, ArgType as A, Args, NONE, Spec};
use crate::context::Context;
use crate::expr::ParseEnv;
use crate::place::use_ as U;
use crate::registry::{Fetch, new_fetch as fetch, spec};
use crate::sample::{Data, Sample, SmpType as T, flag};
use crate::table::key_of;

/// `STKTABLE_MAX_DT_ARRAY_SIZE`.
const ARRAY_SIZE: i64 = 100;

/// The index of a counter array, where the keyword takes one first
/// (`smp_check_gpc_gpt_idx`).
pub(crate) fn check_index(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    match args.first() {
        Some(&Arg::Sint(index)) if !(0..ARRAY_SIZE).contains(&index) => Err(msg!(
            "invalid array index {}, must be between 0 and {}",
            index,
            ARRAY_SIZE - 1
        )),
        _ => Ok(()),
    }
}

/// Which general purpose counter or tag a keyword is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Which {
    Zero,
    One,
    /// The element the first argument says.
    Indexed,
}

/// What a keyword does with an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    Tracked,
    Trackers,
    Key,
    Count(D),
    Rate(D),
    /// A rate of bytes, counted in units of `brates-factor`.
    ByteRate(D),
    KBytes(D),
    Gpt(Which),
    Gpc(Which),
    GpcRate(Which),
    Inc(Which),
    Clear(Which),
    /// `src_updt_conn_cnt`
    Connections,
}

impl Op {
    /// Whether the entry is made if it is not there.
    pub(crate) fn creates(self) -> bool {
        matches!(self, Op::Inc(_) | Op::Clear(_) | Op::Connections)
    }

    fn indexed(self) -> bool {
        matches!(
            self,
            Op::Gpt(Which::Indexed)
                | Op::Gpc(Which::Indexed)
                | Op::GpcRate(Which::Indexed)
                | Op::Inc(Which::Indexed)
                | Op::Clear(Which::Indexed)
        )
    }

    /// The value for the entry `entry`, which is `None` if the key is not in
    /// the table; `None` if the table has no value to give.
    pub(crate) fn value(self, entry: Option<&EntryRef>, index: u32, now: u32) -> Option<i64> {
        let Some(entry) = entry else {
            // C: smp_fetch_updt_conn_cnt() alone says there is nothing.
            return (self != Op::Connections).then_some(0);
        };
        let counter = |which| match which {
            Which::Zero => Counter::Zero,
            Which::One => Counter::One,
            Which::Indexed => Counter::Element(index),
        };
        Some(match self {
            Op::Count(data) => i64::from(entry.values().uint(data, 0)?),
            Op::Rate(data) => i64::from(entry.values().rate(data, 0, now)?),
            Op::ByteRate(data) => {
                let rate = entry.values().rate(data, 0, now)?;
                let factor = entry.table().settings().bytes_rate_factor;
                i64::from(rate) * i64::from(factor)
            }
            Op::KBytes(data) => (entry.values().ull(data)? >> 10) as i64,
            Op::Gpt(which) => i64::from(entry.gpt(counter(which))?),
            Op::Gpc(which) => i64::from(entry.gpc(counter(which))?),
            Op::GpcRate(which) => i64::from(entry.gpc_rate(counter(which), now)?),
            // 0 where the table stores neither the counter nor its rate
            Op::Inc(which) => i64::from(entry.increment(counter(which), now).unwrap_or(0)),
            Op::Clear(which) => i64::from(entry.clear(counter(which), now)?),
            Op::Connections => i64::from(entry.increment_connections(now)?),
            Op::Tracked | Op::Trackers | Op::Key => return None,
        })
    }
}

/// An integer which may change from one look to the next.
pub(crate) fn number(smp: &mut Sample, value: Option<i64>) -> bool {
    let Some(value) = value else {
        return false;
    };
    smp.set_sint(value);
    smp.flags = flag::VOL_TEST;
    true
}

/// The table the argument `at` names.
pub(crate) fn table_at(args: &[Arg], at: usize, ctx: &dyn Context) -> Option<Arc<Table>> {
    ctx.table(args.str_at(at)?)
}

/// The key of the entry as a value of the table's type (`stkey_to_smp`).
fn key_value(smp: &mut Sample, entry: &EntryRef) -> bool {
    let key = entry.key();
    let (data, flags) = match entry.table().settings().key_type {
        KeyType::Integer => {
            let Ok(bytes) = <[u8; 4]>::try_from(key) else {
                return false;
            };
            (Data::Sint(i64::from(u32::from_ne_bytes(bytes))), 0)
        }
        KeyType::Ip => {
            let Ok(bytes) = <[u8; 4]>::try_from(key) else {
                return false;
            };
            (Data::Ipv4(Ipv4Addr::from(bytes)), 0)
        }
        KeyType::Ipv6 => {
            let Ok(bytes) = <[u8; 16]>::try_from(key) else {
                return false;
            };
            (Data::Ipv6(Ipv6Addr::from(bytes)), 0)
        }
        KeyType::Str => (Data::Str(key.to_vec()), flag::CONST),
        KeyType::Binary => (Data::Bin(key.to_vec()), flag::CONST),
    };
    (smp.data, smp.flags) = (data, flags);
    true
}

/// The `sc*_` keywords: what counter `number` tracks, or with `None` the one
/// the next argument says. A table argument looks the same key up there.
fn tracked(
    number_fixed: Option<u32>,
    op: Op,
    args: &[Arg],
    smp: &mut Sample,
    ctx: &mut dyn Context,
) -> bool {
    let mut at = usize::from(op.indexed());
    let index = match args.first() {
        Some(&Arg::Sint(index)) if op.indexed() => index as u32,
        _ => 0,
    };
    let counter = match number_fixed {
        Some(counter) => counter,
        None => {
            let counter = args.sint_at(at).unwrap_or(0) as u32;
            at += 1;
            counter
        }
    };
    let now = ctx.ticks();
    // The entry to answer about, `held` with a table argument.
    let found = ctx.tracked(counter).and_then(|entry| {
        let Some(name) = args.str_at(at) else {
            return Some((Some(entry), None));
        };
        let other = ctx.table(name)?;
        let (mine, theirs) = (entry.table().settings(), other.settings());
        if theirs.key_type != mine.key_type || theirs.key_size != mine.key_size {
            return None;
        }
        Some((None, Some(other.lookup_same(entry))))
    });
    if op == Op::Tracked {
        smp.set_bool(found.is_some());
        smp.flags = flag::VOL_TEST;
        return true;
    }
    let Some((own, held)) = found else {
        return false;
    };
    let entry = own.or(held.as_ref().and_then(Option::as_ref));
    match op {
        Op::Key => entry.is_some_and(|entry| key_value(smp, entry)),
        // A look into another table does not count itself.
        Op::Trackers => {
            let holders = entry.map_or(0, |e| i64::from(e.holders()));
            let ours = i64::from(held.is_some() && entry.is_some());
            number(smp, Some(holders - ours))
        }
        _ => number(smp, op.value(entry, index, now)),
    }
}

/// The `src_*` keywords: the client's source address as the key.
fn source(op: Op, args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let at = usize::from(op.indexed());
    let index = match args.first() {
        Some(&Arg::Sint(index)) if op.indexed() => index as u32,
        _ => 0,
    };
    let mut address = Sample::new(smp.opt);
    if !super::stream::address(&mut address, ctx.client().source) {
        return false;
    }
    let Some(table) = table_at(args, at, ctx) else {
        return false;
    };
    let now = ctx.ticks();
    let entry = key_of(&table, &mut address.data).and_then(|key| {
        if op.creates() {
            table.entry(&key, now)
        } else {
            table.lookup(&key)
        }
    });
    number(smp, op.value(entry.as_ref(), index, now))
}

fn table_cnt(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let used = table_at(args, 0, ctx).map(|table| i64::from(table.used()));
    number(smp, used)
}

fn table_avl(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let free = table_at(args, 0, ctx).map(|table| {
        // C subtracts two `unsigned int`.
        i64::from(table.settings().size.wrapping_sub(table.used()))
    });
    number(smp, free)
}

const SINT_1: Spec = spec(1, &[A::Sint]);
const SINT_SINT_TAB_2: Spec = spec(2, &[A::Sint, A::Sint, A::Tab]);
const SINT_TAB_1: Spec = spec(1, &[A::Sint, A::Tab]);
const SINT_TAB_2: Spec = spec(2, &[A::Sint, A::Tab]);
const TAB_0: Spec = spec(0, &[A::Tab]);
const TAB_1: Spec = spec(1, &[A::Tab]);

#[rustfmt::skip]
pub(super) const TABLE: &[Fetch] = &[
    // src/stick_table.c
    fetch("sc0_bytes_in_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::ByteRate(D::BytesInRate), a, s, c)),
    fetch("sc0_bytes_out_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::ByteRate(D::BytesOutRate), a, s, c)),
    fetch("sc0_clr_gpc0", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Clear(Which::Zero), a, s, c)),
    fetch("sc0_clr_gpc1", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Clear(Which::One), a, s, c)),
    fetch("sc0_conn_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Count(D::ConnCnt), a, s, c)),
    fetch("sc0_conn_cur", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Count(D::ConnCur), a, s, c)),
    fetch("sc0_conn_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Rate(D::ConnRate), a, s, c)),
    fetch("sc0_get_gpc0", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Gpc(Which::Zero), a, s, c)),
    fetch("sc0_get_gpc1", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Gpc(Which::One), a, s, c)),
    fetch("sc0_get_gpt0", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Gpt(Which::Zero), a, s, c)),
    fetch("sc0_glitch_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Count(D::GlitchCnt), a, s, c)),
    fetch("sc0_glitch_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Rate(D::GlitchRate), a, s, c)),
    fetch("sc0_gpc0_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::GpcRate(Which::Zero), a, s, c)),
    fetch("sc0_gpc1_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::GpcRate(Which::One), a, s, c)),
    fetch("sc0_http_err_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Count(D::HttpErrCnt), a, s, c)),
    fetch("sc0_http_err_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Rate(D::HttpErrRate), a, s, c)),
    fetch("sc0_http_fail_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Count(D::HttpFailCnt), a, s, c)),
    fetch("sc0_http_fail_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Rate(D::HttpFailRate), a, s, c)),
    fetch("sc0_http_req_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Count(D::HttpReqCnt), a, s, c)),
    fetch("sc0_http_req_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Rate(D::HttpReqRate), a, s, c)),
    fetch("sc0_inc_gpc0", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Inc(Which::Zero), a, s, c)),
    fetch("sc0_inc_gpc1", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Inc(Which::One), a, s, c)),
    fetch("sc0_kbytes_in", TAB_0, None, T::Sint, U::L4CLI, |a, s, c| tracked(Some(0), Op::KBytes(D::BytesInCnt), a, s, c)),
    fetch("sc0_kbytes_out", TAB_0, None, T::Sint, U::L4CLI, |a, s, c| tracked(Some(0), Op::KBytes(D::BytesOutCnt), a, s, c)),
    fetch("sc0_key", NONE, None, T::Any, U::INTRN, |a, s, c| tracked(Some(0), Op::Key, a, s, c)),
    fetch("sc0_sess_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Count(D::SessCnt), a, s, c)),
    fetch("sc0_sess_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Rate(D::SessRate), a, s, c)),
    fetch("sc0_tracked", TAB_0, None, T::Bool, U::INTRN, |a, s, c| tracked(Some(0), Op::Tracked, a, s, c)),
    fetch("sc0_trackers", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(0), Op::Trackers, a, s, c)),
    fetch("sc1_bytes_in_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::ByteRate(D::BytesInRate), a, s, c)),
    fetch("sc1_bytes_out_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::ByteRate(D::BytesOutRate), a, s, c)),
    fetch("sc1_clr_gpc", SINT_TAB_1, Some(check_index), T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Clear(Which::Indexed), a, s, c)),
    fetch("sc1_clr_gpc0", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Clear(Which::Zero), a, s, c)),
    fetch("sc1_clr_gpc1", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Clear(Which::One), a, s, c)),
    fetch("sc1_conn_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Count(D::ConnCnt), a, s, c)),
    fetch("sc1_conn_cur", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Count(D::ConnCur), a, s, c)),
    fetch("sc1_conn_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Rate(D::ConnRate), a, s, c)),
    fetch("sc1_get_gpc0", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Gpc(Which::Zero), a, s, c)),
    fetch("sc1_get_gpc1", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Gpc(Which::One), a, s, c)),
    fetch("sc1_get_gpt0", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Gpt(Which::Zero), a, s, c)),
    fetch("sc1_glitch_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Count(D::GlitchCnt), a, s, c)),
    fetch("sc1_glitch_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Rate(D::GlitchRate), a, s, c)),
    fetch("sc1_gpc0_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::GpcRate(Which::Zero), a, s, c)),
    fetch("sc1_gpc1_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::GpcRate(Which::One), a, s, c)),
    fetch("sc1_http_err_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Count(D::HttpErrCnt), a, s, c)),
    fetch("sc1_http_err_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Rate(D::HttpErrRate), a, s, c)),
    fetch("sc1_http_fail_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Count(D::HttpFailCnt), a, s, c)),
    fetch("sc1_http_fail_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Rate(D::HttpFailRate), a, s, c)),
    fetch("sc1_http_req_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Count(D::HttpReqCnt), a, s, c)),
    fetch("sc1_http_req_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Rate(D::HttpReqRate), a, s, c)),
    fetch("sc1_inc_gpc0", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Inc(Which::Zero), a, s, c)),
    fetch("sc1_inc_gpc1", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Inc(Which::One), a, s, c)),
    fetch("sc1_kbytes_in", TAB_0, None, T::Sint, U::L4CLI, |a, s, c| tracked(Some(1), Op::KBytes(D::BytesInCnt), a, s, c)),
    fetch("sc1_kbytes_out", TAB_0, None, T::Sint, U::L4CLI, |a, s, c| tracked(Some(1), Op::KBytes(D::BytesOutCnt), a, s, c)),
    fetch("sc1_key", NONE, None, T::Any, U::INTRN, |a, s, c| tracked(Some(1), Op::Key, a, s, c)),
    fetch("sc1_sess_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Count(D::SessCnt), a, s, c)),
    fetch("sc1_sess_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Rate(D::SessRate), a, s, c)),
    fetch("sc1_tracked", TAB_0, None, T::Bool, U::INTRN, |a, s, c| tracked(Some(1), Op::Tracked, a, s, c)),
    fetch("sc1_trackers", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(1), Op::Trackers, a, s, c)),
    fetch("sc2_bytes_in_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::ByteRate(D::BytesInRate), a, s, c)),
    fetch("sc2_bytes_out_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::ByteRate(D::BytesOutRate), a, s, c)),
    fetch("sc2_clr_gpc0", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Clear(Which::Zero), a, s, c)),
    fetch("sc2_clr_gpc1", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Clear(Which::One), a, s, c)),
    fetch("sc2_conn_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Count(D::ConnCnt), a, s, c)),
    fetch("sc2_conn_cur", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Count(D::ConnCur), a, s, c)),
    fetch("sc2_conn_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Rate(D::ConnRate), a, s, c)),
    fetch("sc2_get_gpc0", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Gpc(Which::Zero), a, s, c)),
    fetch("sc2_get_gpc1", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Gpc(Which::One), a, s, c)),
    fetch("sc2_get_gpt0", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Gpt(Which::Zero), a, s, c)),
    fetch("sc2_glitch_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Count(D::GlitchCnt), a, s, c)),
    fetch("sc2_glitch_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Rate(D::GlitchRate), a, s, c)),
    fetch("sc2_gpc0_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::GpcRate(Which::Zero), a, s, c)),
    fetch("sc2_gpc1_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::GpcRate(Which::One), a, s, c)),
    fetch("sc2_http_err_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Count(D::HttpErrCnt), a, s, c)),
    fetch("sc2_http_err_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Rate(D::HttpErrRate), a, s, c)),
    fetch("sc2_http_fail_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Count(D::HttpFailCnt), a, s, c)),
    fetch("sc2_http_fail_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Rate(D::HttpFailRate), a, s, c)),
    fetch("sc2_http_req_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Count(D::HttpReqCnt), a, s, c)),
    fetch("sc2_http_req_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Rate(D::HttpReqRate), a, s, c)),
    fetch("sc2_inc_gpc0", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Inc(Which::Zero), a, s, c)),
    fetch("sc2_inc_gpc1", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Inc(Which::One), a, s, c)),
    fetch("sc2_kbytes_in", TAB_0, None, T::Sint, U::L4CLI, |a, s, c| tracked(Some(2), Op::KBytes(D::BytesInCnt), a, s, c)),
    fetch("sc2_kbytes_out", TAB_0, None, T::Sint, U::L4CLI, |a, s, c| tracked(Some(2), Op::KBytes(D::BytesOutCnt), a, s, c)),
    fetch("sc2_key", NONE, None, T::Any, U::INTRN, |a, s, c| tracked(Some(2), Op::Key, a, s, c)),
    fetch("sc2_sess_cnt", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Count(D::SessCnt), a, s, c)),
    fetch("sc2_sess_rate", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Rate(D::SessRate), a, s, c)),
    fetch("sc2_tracked", TAB_0, None, T::Bool, U::INTRN, |a, s, c| tracked(Some(2), Op::Tracked, a, s, c)),
    fetch("sc2_trackers", TAB_0, None, T::Sint, U::INTRN, |a, s, c| tracked(Some(2), Op::Trackers, a, s, c)),
    fetch("sc_bytes_in_rate", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::ByteRate(D::BytesInRate), a, s, c)),
    fetch("sc_bytes_out_rate", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::ByteRate(D::BytesOutRate), a, s, c)),
    fetch("sc_clr_gpc", SINT_SINT_TAB_2, Some(check_index), T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Clear(Which::Indexed), a, s, c)),
    fetch("sc_clr_gpc0", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Clear(Which::Zero), a, s, c)),
    fetch("sc_clr_gpc1", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Clear(Which::One), a, s, c)),
    fetch("sc_conn_cnt", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Count(D::ConnCnt), a, s, c)),
    fetch("sc_conn_cur", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Count(D::ConnCur), a, s, c)),
    fetch("sc_conn_rate", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Rate(D::ConnRate), a, s, c)),
    fetch("sc_get_gpc", SINT_SINT_TAB_2, Some(check_index), T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Gpc(Which::Indexed), a, s, c)),
    fetch("sc_get_gpc0", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Gpc(Which::Zero), a, s, c)),
    fetch("sc_get_gpc1", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Gpc(Which::One), a, s, c)),
    fetch("sc_get_gpt", SINT_SINT_TAB_2, Some(check_index), T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Gpt(Which::Indexed), a, s, c)),
    fetch("sc_get_gpt0", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Gpt(Which::Zero), a, s, c)),
    fetch("sc_glitch_cnt", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Count(D::GlitchCnt), a, s, c)),
    fetch("sc_glitch_rate", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Rate(D::GlitchRate), a, s, c)),
    fetch("sc_gpc0_rate", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::GpcRate(Which::Zero), a, s, c)),
    fetch("sc_gpc1_rate", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::GpcRate(Which::One), a, s, c)),
    fetch("sc_gpc_rate", SINT_SINT_TAB_2, Some(check_index), T::Sint, U::INTRN, |a, s, c| tracked(None, Op::GpcRate(Which::Indexed), a, s, c)),
    fetch("sc_http_err_cnt", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Count(D::HttpErrCnt), a, s, c)),
    fetch("sc_http_err_rate", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Rate(D::HttpErrRate), a, s, c)),
    fetch("sc_http_fail_cnt", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Count(D::HttpFailCnt), a, s, c)),
    fetch("sc_http_fail_rate", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Rate(D::HttpFailRate), a, s, c)),
    fetch("sc_http_req_cnt", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Count(D::HttpReqCnt), a, s, c)),
    fetch("sc_http_req_rate", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Rate(D::HttpReqRate), a, s, c)),
    fetch("sc_inc_gpc", SINT_SINT_TAB_2, Some(check_index), T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Inc(Which::Indexed), a, s, c)),
    fetch("sc_inc_gpc0", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Inc(Which::Zero), a, s, c)),
    fetch("sc_inc_gpc1", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Inc(Which::One), a, s, c)),
    fetch("sc_kbytes_in", SINT_TAB_1, None, T::Sint, U::L4CLI, |a, s, c| tracked(None, Op::KBytes(D::BytesInCnt), a, s, c)),
    fetch("sc_kbytes_out", SINT_TAB_1, None, T::Sint, U::L4CLI, |a, s, c| tracked(None, Op::KBytes(D::BytesOutCnt), a, s, c)),
    fetch("sc_key", SINT_1, None, T::Any, U::INTRN, |a, s, c| tracked(None, Op::Key, a, s, c)),
    fetch("sc_sess_cnt", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Count(D::SessCnt), a, s, c)),
    fetch("sc_sess_rate", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Rate(D::SessRate), a, s, c)),
    fetch("sc_tracked", SINT_TAB_1, None, T::Bool, U::INTRN, |a, s, c| tracked(None, Op::Tracked, a, s, c)),
    fetch("sc_trackers", SINT_TAB_1, None, T::Sint, U::INTRN, |a, s, c| tracked(None, Op::Trackers, a, s, c)),
    fetch("src_bytes_in_rate", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::ByteRate(D::BytesInRate), a, s, c)),
    fetch("src_bytes_out_rate", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::ByteRate(D::BytesOutRate), a, s, c)),
    fetch("src_clr_gpc", SINT_TAB_2, Some(check_index), T::Sint, U::L4CLI, |a, s, c| source(Op::Clear(Which::Indexed), a, s, c)),
    fetch("src_clr_gpc0", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Clear(Which::Zero), a, s, c)),
    fetch("src_clr_gpc1", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Clear(Which::One), a, s, c)),
    fetch("src_conn_cnt", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Count(D::ConnCnt), a, s, c)),
    fetch("src_conn_cur", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Count(D::ConnCur), a, s, c)),
    fetch("src_conn_rate", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Rate(D::ConnRate), a, s, c)),
    fetch("src_get_gpc", SINT_TAB_2, Some(check_index), T::Sint, U::L4CLI, |a, s, c| source(Op::Gpc(Which::Indexed), a, s, c)),
    fetch("src_get_gpc0", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Gpc(Which::Zero), a, s, c)),
    fetch("src_get_gpc1", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Gpc(Which::One), a, s, c)),
    fetch("src_get_gpt", SINT_TAB_2, Some(check_index), T::Sint, U::L4CLI, |a, s, c| source(Op::Gpt(Which::Indexed), a, s, c)),
    fetch("src_get_gpt0", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Gpt(Which::Zero), a, s, c)),
    fetch("src_glitch_cnt", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Count(D::GlitchCnt), a, s, c)),
    fetch("src_glitch_rate", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Rate(D::GlitchRate), a, s, c)),
    fetch("src_gpc0_rate", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::GpcRate(Which::Zero), a, s, c)),
    fetch("src_gpc1_rate", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::GpcRate(Which::One), a, s, c)),
    fetch("src_gpc_rate", SINT_TAB_2, Some(check_index), T::Sint, U::L4CLI, |a, s, c| source(Op::GpcRate(Which::Indexed), a, s, c)),
    fetch("src_http_err_cnt", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Count(D::HttpErrCnt), a, s, c)),
    fetch("src_http_err_rate", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Rate(D::HttpErrRate), a, s, c)),
    fetch("src_http_fail_cnt", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Count(D::HttpFailCnt), a, s, c)),
    fetch("src_http_fail_rate", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Rate(D::HttpFailRate), a, s, c)),
    fetch("src_http_req_cnt", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Count(D::HttpReqCnt), a, s, c)),
    fetch("src_http_req_rate", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Rate(D::HttpReqRate), a, s, c)),
    fetch("src_inc_gpc", SINT_TAB_2, Some(check_index), T::Sint, U::L4CLI, |a, s, c| source(Op::Inc(Which::Indexed), a, s, c)),
    fetch("src_inc_gpc0", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Inc(Which::Zero), a, s, c)),
    fetch("src_inc_gpc1", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Inc(Which::One), a, s, c)),
    fetch("src_kbytes_in", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::KBytes(D::BytesInCnt), a, s, c)),
    fetch("src_kbytes_out", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::KBytes(D::BytesOutCnt), a, s, c)),
    fetch("src_sess_cnt", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Count(D::SessCnt), a, s, c)),
    fetch("src_sess_rate", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Rate(D::SessRate), a, s, c)),
    fetch("src_updt_conn_cnt", TAB_1, None, T::Sint, U::L4CLI, |a, s, c| source(Op::Connections, a, s, c)),
    fetch("table_avl", TAB_1, None, T::Sint, U::INTRN, |a, s, c| table_avl(a, s, c)),
    fetch("table_cnt", TAB_1, None, T::Sint, U::INTRN, |a, s, c| table_cnt(a, s, c)),
];
