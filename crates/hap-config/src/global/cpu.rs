//! `cpu-map`, which binds threads to processors.

use std::collections::BTreeSet;

use hap_core::number::read_uint;

use super::settings::CpuMap;
use super::{KeywordError, KeywordResult, alert};
use crate::parse::{Context, Statement};
use crate::text::cat;

const BITS: u32 = u64::BITS;
/// `CPU_SETSIZE`
const CPUS: u32 = 1024;

/// `parse_process_number()`: `all`, `odd`, `even`, `n` or `n-[m]` of 1 to 64,
/// as a bit mask.
fn numbers(text: &[u8]) -> Result<u64, Vec<u8>> {
    Ok(match text {
        b"all" => !0,
        b"odd" => !0 / 3,
        b"even" => (!0 / 3) << 1,
        _ => {
            let mut dash = None;
            for (i, &c) in text.iter().enumerate() {
                if c == b'-' && dash.is_none() {
                    dash = Some(i);
                } else if !c.is_ascii_digit() {
                    return Err(cat(&[b"'", text, b"' is not a valid number/range."]));
                }
            }
            let mut low = read_uint(text).0;
            let mut high = match dash {
                None => low,
                Some(dash) if dash + 1 == text.len() => BITS,
                Some(dash) => read_uint(&text[dash + 1..]).0,
            };
            if high < low {
                (low, high) = (high, low);
            }
            if !(1..=BITS).contains(&low) || high > BITS {
                return Err(cat(&[
                    b"'",
                    text,
                    b"' is not a valid number/range. It supports numbers from 1 to 64.\n",
                ]));
            }
            (low..=high).fold(0, |mask, n| mask | 1 << (n - 1))
        }
    })
}

/// `parse_cpu_set()`: CPU numbers and ranges, separated by commas or spaces.
fn cpu_set(statement: &Statement) -> Result<BTreeSet<u16>, Vec<u8>> {
    let mut cpus = BTreeSet::new();
    let mut next = 2;
    let mut text = statement.arg(next);
    while !text.is_empty() {
        // C looks at the first character of the whole word.
        if !statement.arg(next).first().is_some_and(u8::is_ascii_digit) {
            return Err(cat(&[b"'", text, b"' is not a CPU range."]));
        }
        let comma = text.iter().position(|&c| c == b',');
        let dash = text.iter().position(|&c| c == b'-');
        let mut low = read_uint(text).0;
        let mut high = low;
        if let Some(dash) = dash.filter(|&d| comma.is_none_or(|c| d < c)) {
            high = match &text[dash + 1..] {
                [] => CPUS - 1,
                rest => read_uint(rest).0,
            };
        }
        if high < low {
            (low, high) = (high, low);
        }
        if high >= CPUS {
            return Err(b"supports CPU numbers from 0 to 1023.".to_vec());
        }
        cpus.extend((low..=high).map(|n| n as u16));
        text = match comma {
            Some(comma) => &text[comma + 1..],
            None => {
                next += 1;
                statement.arg(next)
            }
        };
    }
    Ok(cpus)
}

/// `cpu-map [auto:]<groups>[/<threads>] <cpu set>...`
pub(super) fn cpu_map(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (keyword, target) = (statement.arg(0), statement.arg(1));
    if target.is_empty() || statement.arg(2).is_empty() {
        return Err(alert(&[
            keyword,
            b" expects a thread group number  ('all', 'odd', 'even', a number from 1 to 64 or a \
              range),  followed by a list of CPU ranges with numbers from 0 to 63.",
        ]));
    }
    let failed = |error: Vec<u8>| KeywordError::Alert(cat(&[keyword, b" : ", &error]));
    let (mut groups, threads) = match target.iter().position(|&c| c == b'/') {
        Some(slash) => (&target[..slash], Some(&target[slash + 1..])),
        None => (target, None),
    };
    let auto = groups.starts_with(b"auto:");
    if auto {
        groups = &groups[5..];
    }
    let groups = numbers(groups).map_err(failed)?;
    let threads = threads.map(numbers).transpose().map_err(failed)?;
    let threads = threads.unwrap_or(!0);
    let cpus = cpu_set(statement).map_err(failed)?;
    if auto
        && groups.count_ones() as usize != cpus.len()
        && threads.count_ones() as usize != cpus.len()
    {
        return Err(alert(&[
            keyword,
            b" : TGROUP/THREAD range and CPU sets must have the same size to be automatically \
              bound",
        ]));
    }
    context.global.cpu_maps.push(CpuMap {
        groups,
        threads,
        cpus,
        auto,
    });
    Ok(())
}
