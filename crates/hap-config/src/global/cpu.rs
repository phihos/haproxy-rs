//! `cpu-map`, `cpu-policy`, `cpu-set` and `cpu-affinity`: which processors the
//! threads run on.
//! C: cpuset.c, cpu_topo.c

use hap_core::msg;
use std::collections::BTreeSet;

use hap_core::number::read_uint;

use super::settings::CpuMap;
use super::{KeywordError, KeywordResult, alert, too_many};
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

/// `parse_cpu_set()`: CPU or node numbers and ranges, separated by commas, in
/// one or more words ending at the first empty one.
fn cpu_set<'s>(words: impl IntoIterator<Item = &'s [u8]>) -> Result<BTreeSet<u16>, Vec<u8>> {
    let mut cpus = BTreeSet::new();
    for word in words {
        let mut text = word;
        // An empty word ends the list, an empty item after a comma does not.
        loop {
            // C looks at the first character of the whole word.
            if !word.first().is_some_and(u8::is_ascii_digit) {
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
            match comma {
                Some(comma) if comma + 1 < text.len() => text = &text[comma + 1..],
                Some(_) => return Ok(cpus),
                None => break,
            }
        }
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
    let cpus = cpu_set(statement.args_from(2)).map_err(failed)?;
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

/// What `cpu-policy` chooses between: the name and its description.
pub const POLICIES: [(&str, &str); 13] = [
    ("none", "use all available CPUs"),
    (
        "performance",
        "make one thread group per perf. core cluster",
    ),
    ("group-by-ccx", "make one thread group per CCX"),
    ("group-by-2-ccx", "make one thread group per 2 CCX"),
    ("group-by-3-ccx", "make one thread group per 3 CCX"),
    ("group-by-4-ccx", "make one thread group per 4 CCX"),
    ("group-by-cluster", "make one thread group per core cluster"),
    (
        "group-by-2-clusters",
        "make one thread group per 2 core clusters",
    ),
    (
        "group-by-3-clusters",
        "make one thread group per 3 core clusters",
    ),
    (
        "group-by-4-clusters",
        "make one thread group per 4 core clusters",
    ),
    ("efficiency", "make one thread group per eff. core cluster"),
    (
        "resource",
        "make one thread group from the smallest cluster",
    ),
    (
        "first-usable-node",
        "use only first usable node if nbthreads not set",
    ),
];

bitflags::bitflags! {
    /// `cpu-affinity`
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct Affinity: u8 {
        const PER_CORE = 1;
        const PER_GROUP = 2;
        const PER_THREAD = 4;
        const PER_CCX = 8;
        const PER_GROUP_LOOSE = 16;
    }
}

/// What `cpu-set` keeps and drops of one kind of resource.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Selection {
    /// `None` keeps everything.
    pub only: Option<BTreeSet<u16>>,
    pub drop: BTreeSet<u16>,
}

/// The kinds `cpu-set` selects from, and their names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resource {
    Cpu,
    Node,
    Cluster,
    Core,
    Thread,
}

/// `cpu-policy`, `cpu-set` and `cpu-affinity`.
#[derive(Debug, Clone)]
pub struct CpuConfig {
    /// An index into [`POLICIES`].
    pub policy: usize,
    pub policy_set: bool,
    /// `threads-per-core 1`
    pub one_thread_per_core: bool,
    pub affinity: Affinity,
    /// `cpu-set reset`: forget how the process was bound at start.
    pub reset: bool,
    /// Indexed by [`Resource`].
    pub selections: [Selection; 5],
}

impl Default for CpuConfig {
    fn default() -> Self {
        Self {
            // "performance"
            policy: 1,
            policy_set: false,
            one_thread_per_core: false,
            affinity: Affinity::empty(),
            reset: false,
            selections: Default::default(),
        }
    }
}

/// `cpu-policy <name> [threads-per-core <1|auto>]`
pub(super) fn cpu_policy(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    too_many(statement, 3)?;
    let (name, option, value) = (statement.arg(1), statement.arg(2), statement.arg(3));
    match option {
        b"" => {}
        b"threads-per-core" => match value {
            b"1" => context.global.cpu.one_thread_per_core = true,
            b"auto" => {}
            _ => {
                return Err(alert(&[
                    b"'",
                    keyword,
                    b"' passed an unknown value '",
                    value,
                    b"' to keyword '",
                    option,
                    b"', known values are 1 or auto",
                ]));
            }
        },
        _ => {
            return Err(alert(&[
                b"'",
                keyword,
                b"' passed an unknown keyword '",
                option,
                b"', the only known values are threads-per-core",
            ]));
        }
    }
    let found = POLICIES.iter().position(|(p, _)| p.as_bytes() == name);
    if let Some(policy) = found {
        context.global.cpu.policy = policy;
        context.global.cpu.policy_set = true;
        return Ok(());
    }
    let mut list = String::new();
    for (i, (policy, description)) in POLICIES.iter().enumerate() {
        let last = i + 1 == POLICIES.len();
        let joint = if i > 0 && !last { "" } else { " and" };
        let end = if last { ".\n" } else { "," };
        list.push_str(&format!("{joint} '{policy}' ({description}){end}"));
    }
    Err(alert(&[
        b"'",
        keyword,
        b"' passed an unknown CPU policy '",
        name,
        b"'. Supported values are:",
        list.as_bytes(),
    ]))
}

/// `cpu-set [reset] [drop-cpu <set>] [only-node <set>] ...`
pub(super) fn cpu_set_keyword(context: &mut Context, statement: &Statement) -> KeywordResult {
    const SUPPORTED: &[u8] = b" (only 'reset', 'only-cpu', 'drop-cpu', 'only-node', 'drop-node', \
        'only-cluster', 'drop-cluster', 'only-core', 'drop-core', 'only-thread', 'drop-thread' \
        supported).";
    let keyword = statement.arg(0);
    let mut at = 1;
    while !statement.arg(at).is_empty() {
        let directive = statement.arg(at);
        if directive == b"reset" {
            context.global.cpu.reset = true;
            at += 1;
            continue;
        }
        let (keep, kind) = match directive.split_at_checked(5) {
            Some((b"only-", kind)) => (true, kind),
            Some((b"drop-", kind)) => (false, kind),
            _ => (false, &b""[..]),
        };
        let (resource, name) = match kind {
            b"cpu" => (Resource::Cpu, "CPU"),
            b"node" => (Resource::Node, "node"),
            b"cluster" => (Resource::Cluster, "cluster"),
            b"core" => (Resource::Core, "core"),
            b"thread" => (Resource::Thread, "thread"),
            _ => {
                return Err(alert(&[
                    b"'",
                    keyword,
                    b"' passed an unknown directive '",
                    directive,
                    b"'",
                    SUPPORTED,
                ]));
            }
        };
        let value = statement.arg(at + 1);
        let parsed = if value.is_empty() {
            Err(msg!("missing {} set", name))
        } else {
            cpu_set([value])
        };
        let set = parsed
            .map_err(|error| alert(&[b"'", keyword, b" ", directive, b"': ", &error, b"\n."]))?;
        let selection = &mut context.global.cpu.selections[resource as usize];
        if keep {
            match &mut selection.only {
                Some(only) => only.retain(|n| set.contains(n)),
                None => selection.only = Some(set),
            }
        } else {
            selection.drop.extend(set);
        }
        at += 2;
    }
    if at == 1 {
        return Err(alert(&[
            b"'",
            keyword,
            b"' requires a directive and an optional value",
            SUPPORTED,
        ]));
    }
    Ok(())
}

/// `cpu-affinity <kind> [<option>]`
pub(super) fn cpu_affinity(context: &mut Context, statement: &Statement) -> KeywordResult {
    const NAMES: [(&str, Affinity); 5] = [
        ("per-core", Affinity::PER_CORE),
        ("per-group", Affinity::PER_GROUP),
        ("per-thread", Affinity::PER_THREAD),
        ("per-ccx", Affinity::PER_CCX),
        ("auto", Affinity::empty()),
    ];
    too_many(statement, 2)?;
    let (keyword, name, option) = (statement.arg(0), statement.arg(1), statement.arg(2));
    let Some(&(_, flags)) = NAMES.iter().find(|(n, _)| n.as_bytes() == name) else {
        let known: String = NAMES.iter().map(|(n, _)| format!(" {n}")).collect();
        return Err(alert(&[
            b"'",
            keyword,
            b"' parsed an unknown directive '",
            name,
            b"'. Known values are :",
            known.as_bytes(),
        ]));
    };
    context.global.cpu.affinity |= flags;
    let per_group = flags == Affinity::PER_GROUP;
    match option {
        b"" => {}
        b"auto" if per_group => {}
        b"loose" if per_group => context.global.cpu.affinity |= Affinity::PER_GROUP_LOOSE,
        _ => {
            let known: &[u8] = if per_group {
                b" Known values are : loose auto"
            } else {
                b""
            };
            return Err(alert(&[
                b"'",
                name,
                b"' provided with unknown optional argument '",
                option,
                b"'. ",
                known,
            ]));
        }
    }
    Ok(())
}
