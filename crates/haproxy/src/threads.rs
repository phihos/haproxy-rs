//! How many threads and thread groups run, and which processors they are
//! mapped to.
//!
//! C: `thread_detect_count()`, `cpu_policy_assign_threads()`,
//! `thread_map_to_groups()` and the `thread_detect_*()` warnings.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io;
use std::path::Path;

use hap_config::diag::Diagnostics;
use hap_config::global::{
    Assignments, CpuConfig, CpuMap, Global, GroupRange, MAX_GROUPS, MAX_THREADS,
    MAX_THREADS_PER_GROUP, POLICIES, ThreadGroup,
};

use crate::process;
use crate::topology::{self, Topology};

const GROUPS: usize = MAX_GROUPS as usize;
const THREADS: usize = MAX_THREADS as usize;
const PER_GROUP: usize = MAX_THREADS_PER_GROUP as usize;
/// Threads of a group unless configured.
const DEFAULT_PER_GROUP: usize = 16;

/// What the configuration asks for; 0 leaves a number to be detected.
#[derive(Debug, Default, Clone)]
pub struct Request {
    pub threads: usize,
    pub groups: usize,
    /// `max-threads-per-group`
    pub per_group: usize,
    /// `thread-hard-limit`
    pub limit: usize,
    pub cpu_maps: Vec<CpuMap>,
    /// `cpu-policy` and `cpu-set`
    pub cpu: CpuConfig,
    /// `no numa-cpu-mapping`
    pub no_numa_mapping: bool,
    /// The `thread-group` lines.
    pub assignments: Assignments,
}

impl Request {
    /// The one place that reads the thread settings of `global`.
    pub fn from_global(global: &Global) -> Self {
        let number = |n: Option<u32>| n.map_or(0, |n| n as usize);
        let threads = &global.threads;
        Self {
            threads: number(threads.count),
            groups: number(threads.groups),
            per_group: number(threads.max_per_group),
            limit: number(threads.hard_limit),
            cpu_maps: global.cpu_maps.clone(),
            cpu: global.cpu.clone(),
            no_numa_mapping: global.no_effect.numa_cpu_mapping == Some(false),
            assignments: threads.assignments.clone(),
        }
    }
}

/// The threads of a running process.
#[derive(Debug)]
pub struct Threads {
    pub count: usize,
    pub groups: usize,
    /// Threads of each group, when the CPU policy made them.
    sizes: Vec<usize>,
    /// Processors of each mapped (group, thread).
    map: BTreeMap<(usize, usize), BTreeSet<u16>>,
    /// Where every thread may run when thread 1 is not mapped.
    everywhere: Option<BTreeSet<u16>>,
    /// Processors the process was bound to at start.
    bound: BTreeSet<u16>,
    /// The `thread-group` lines, and the most threads a group may have.
    assignments: Assignments,
    per_group: usize,
}

fn set_bits(mask: u64) -> impl Iterator<Item = usize> {
    (0..64).filter(move |i| mask & (1 << i) != 0)
}

/// What the `cpu-map` lines say, by (group, thread).
fn configured_map(lines: &[CpuMap]) -> BTreeMap<(usize, usize), BTreeSet<u16>> {
    let mut map = BTreeMap::new();
    for line in lines {
        for group in set_bits(line.groups).filter(|&g| g < GROUPS) {
            let mut one_each = line.cpus.iter();
            for thread in set_bits(line.threads) {
                let cpus = if line.auto {
                    one_each.next().copied().into_iter().collect()
                } else {
                    line.cpus.clone()
                };
                map.insert((group, thread), cpus);
            }
        }
    }
    map.retain(|_, cpus| !cpus.is_empty());
    map
}

/// Decides the numbers. `affinity` is what the process was bound to.
pub fn detect(
    request: &Request,
    topology: &mut Topology,
    affinity: &BTreeSet<u16>,
    diag: &mut Diagnostics,
) -> Threads {
    let mut threads = request.threads;
    if request.limit != 0 && threads > request.limit {
        diag.warning(format!(
            "nbthread forced to a higher value ({threads}) than the configured thread-hard-limit \
             ({}), enforcing the limit. Please fix either value to remove this warning.",
            request.limit
        ));
        threads = request.limit;
    }
    let forced_threads = threads != 0;
    let forced_groups = request.groups != 0;
    let (mut thread_min, mut thread_max) = if forced_threads {
        (threads, threads)
    } else {
        (1, THREADS)
    };
    let (mut group_min, mut group_max) = (1, GROUPS);
    let per_group = if forced_groups {
        (group_min, group_max) = (request.groups, request.groups);
        if request.per_group != 0 {
            diag.notice(
                "max-threads-per-group is used to automatically calculate the optimal number of \
                 thread groups. It is ignored when thread-groups is set.",
            );
        }
        PER_GROUP
    } else if request.per_group != 0 {
        request.per_group
    } else {
        DEFAULT_PER_GROUP
    };

    let bound = affinity.len().clamp(1, THREADS);
    if thread_min <= bound && bound < thread_max {
        thread_max = bound;
    }
    if request.limit != 0 {
        thread_max = thread_max.min(request.limit);
    }
    let online = topology.online();
    if thread_min <= online && online < thread_max {
        thread_max = online;
    }
    if thread_min < group_min && thread_max >= group_min {
        thread_min = group_min;
    }
    if thread_min <= per_group * group_max && thread_max > per_group * group_max {
        thread_max = per_group * group_max;
    }
    let needed = thread_min.div_ceil(per_group);
    if group_min < needed {
        group_min = needed.min(group_max);
    }
    let mut map = configured_map(&request.cpu_maps);
    let mapped = !map.is_empty();
    let mut sizes = Vec::new();
    let mut everywhere = None;
    // `cpu_apply_policy()`
    let policy = POLICIES.get(request.cpu.policy).map_or("none", |p| p.0);
    let ignored = |diag: &mut Diagnostics, why: &str| {
        if request.cpu.policy_set {
            diag.notice(format!("cpu-policy {why}."));
        }
    };
    if mapped {
        ignored(diag, "is ignored when cpu-map is set");
    } else if policy == "none" {
    } else if policy == "first-usable-node" {
        if request.no_numa_mapping {
            ignored(diag, "is ignored when numa-cpu-mapping is set");
        } else if forced_threads {
            ignored(diag, "is ignored when nbthreads is set");
        } else if topology.restricted() {
            ignored(
                diag,
                "first-numa-node is ignored when CPUs were externally restricted",
            );
        } else if let Some(node) = topology.first_usable_node(request.cpu.one_thread_per_core) {
            if thread_min <= node.threads && node.threads < thread_max {
                thread_max = node.threads;
            }
            diag.diag_notice(format!(
                "Multi-socket cpu detected, automatically binding on active CPUs of '{}' ({} \
                 active cpu(s))",
                node.id,
                node.cpus.len()
            ));
            threads = thread_max;
            everywhere = Some(node.cpus);
        }
    } else if forced_threads {
        ignored(diag, "is ignored when nbthreads is set");
    } else if forced_groups {
        ignored(diag, "is ignored when thread-groups is set");
    } else {
        let groups = topology.policy_groups(&request.cpu, per_group, request.limit);
        for (group, bound) in groups.into_iter().enumerate() {
            sizes.push(bound.len());
            for (thread, cpus) in bound.into_iter().enumerate() {
                if !cpus.is_empty() {
                    map.insert((group, thread), cpus);
                }
            }
        }
        if sizes.is_empty() {
            diag.diag_notice("Could not determine any CPU cluster");
        } else {
            threads = sizes.iter().sum();
            diag.diag_notice(format!(
                "Created {threads} threads split into {} groups",
                sizes.len()
            ));
        }
    }
    let usable = topology.usable();
    if everywhere.is_none() && !map.contains_key(&(0, 0)) {
        // Thread 1 is not mapped: every thread may run anywhere usable,
        // whatever `cpu-map` said about the others.
        everywhere = Some(usable.clone());
        if thread_min <= usable.len() && usable.len() <= thread_max {
            thread_max = usable.len();
        }
    }
    if threads == 0 {
        threads = thread_max;
    }
    let groups = match (request.groups, sizes.len()) {
        (0, 0) => group_min,
        (0, made) => made,
        (forced, _) => forced,
    };

    // Numbers that only one of the two settings limits are worth a notice.
    let cpus = online.min(bound);
    let free = !mapped && (request.limit == 0 || threads < request.limit) && threads < cpus;
    let percent = threads * 100 / cpus.max(1);
    if forced_groups && !forced_threads && free && threads == per_group * groups {
        diag.notice(format!(
            "{cpus} usable CPUs detected but 'nbthread' capped at {threads} ({percent}%) due to \
             forced 'thread-groups' ({groups}). Remove 'thread-groups' for optimal tuning, or set \
             'nbthread' to force the value, or 'thread-hard-limit' if the goal was to enforce an \
             arbitrary limitation."
        ));
    }
    if !forced_groups && forced_threads && free && threads > 1 {
        diag.notice(format!(
            "{cpus} usable CPUs detected but 'nbthread' forced to {threads} ({percent}%). Remove \
             'nbthread' for optimal tuning."
        ));
    }
    if threads > per_group * groups {
        diag.diag_warning(format!(
            "nbthread too large or not set, found {threads} CPUs, limiting to {} threads (maximum \
             is {per_group} per thread group and {MAX_GROUPS} groups). Please set nbthreads and/or \
             increase thread-groups in the global section to silence this warning.",
            per_group * groups
        ));
        threads = per_group * groups;
    }
    Threads {
        count: threads,
        groups,
        sizes,
        map,
        everywhere,
        bound: affinity.clone(),
        assignments: request.assignments.clone(),
        per_group,
    }
}

/// The groups of a `layout`, for the checks of `thread` sets.
pub fn groups(layout: &[(usize, usize)]) -> Vec<ThreadGroup> {
    let count = layout.iter().map(|&(group, _)| group + 1).max();
    let of_group = |group: usize| {
        let mut threads = (0u32..).zip(layout).filter(|(_, at)| at.0 == group);
        let base = threads.next().map_or(0, |(thread, _)| thread);
        let count = layout.iter().filter(|at| at.0 == group).count() as u32;
        ThreadGroup { base, count }
    };
    (0..count.unwrap_or(0)).map(of_group).collect()
}

impl Threads {
    /// What each group holds. A `thread-group` line keeps its numbers where a
    /// later one took its threads: the group then has threads which are not
    /// its own, and a listener of it which nothing polls.
    pub fn ranges(&self, layout: &[(usize, usize)]) -> Vec<ThreadGroup> {
        let mut found = groups(layout);
        if !self.sizes.is_empty() {
            return found;
        }
        found.resize_with(self.groups, || ThreadGroup { base: 0, count: 0 });
        for (group, line) in found.iter_mut().zip(self.assignments.groups) {
            if line.count != 0 {
                group.base = line.base;
                group.count = line
                    .count
                    .min((self.count as u32).saturating_sub(line.base));
            }
        }
        found
    }

    /// `thread_map_to_groups()`: the (group, thread of the group) of every
    /// thread. `None` after the alert of an assignment that does not work.
    pub fn layout(&self, diag: &mut Diagnostics) -> Option<Vec<(usize, usize)>> {
        // The policy overrides what the `thread-group` lines assigned.
        if !self.sizes.is_empty() {
            let groups = self.sizes.iter().enumerate();
            let places =
                groups.flat_map(|(group, &size)| (0..size).map(move |thread| (group, thread)));
            return Some(places.collect());
        }
        let mut ranges = self.assignments.groups;
        let mut group_of: Vec<Option<usize>> = (0..self.count)
            .map(|t| self.assignments.thread_group.get(t).copied().flatten())
            .map(|g| g.map(|g| usize::from(g) - 1))
            .collect();
        let most = self.per_group as u32;
        let mut groups_left = 0;
        for (group, range) in ranges.iter().enumerate().take(self.groups) {
            if range.count == 0 {
                groups_left += 1;
            } else if range.count > most {
                diag.alert(format!(
                    "thread-group {group} assigned too many threads ({}, max={most})",
                    range.count as i32
                ));
                return None;
            }
        }
        let mut left = group_of.iter().filter(|g| g.is_none()).count();
        if groups_left > left {
            diag.alert(format!(
                "More unassigned thread-groups ({groups_left}) than threads ({left}). Please \
                 reduce thread-groups"
            ));
            return None;
        }
        let free = |group_of: &[Option<usize>], from: usize| {
            (from..group_of.len()).find(|&t| group_of[t].is_none())
        };
        let mut next = free(&group_of, 0);
        let mut group = 0;
        while groups_left > 0 && left > 0 {
            let share = left.div_ceil(groups_left);
            if share > self.per_group {
                diag.alert(format!(
                    "Too many remaining unassigned threads ({left}) for thread groups \
                     ({groups_left}). Please increase thread-groups or make sure to keep thread \
                     numbers contiguous"
                ));
                return None;
            }
            while left >= groups_left && ranges[group].count != 0 {
                group += 1;
            }
            // Contiguous threads only.
            while let Some(thread) = next {
                let range: &mut GroupRange = &mut ranges[group];
                let apart = range.count != 0 && thread as u32 != range.base + range.count;
                if left < groups_left || range.count as usize >= share || apart {
                    break;
                }
                if range.count == 0 {
                    range.base = thread as u32;
                    groups_left -= 1;
                }
                range.count += 1;
                group_of[thread] = Some(group);
                left -= 1;
                next = free(&group_of, thread + 1);
            }
        }
        if left > 0 {
            diag.alert(format!(
                "Remaining unassigned threads found ({left}) because all groups are in use. \
                 Please increase 'thread-groups', reduce 'nbthreads' or remove or extend \
                 'thread-group' enumerations."
            ));
            return None;
        }
        let count = self.count as u32;
        for (group, range) in ranges.iter().enumerate().take(self.groups) {
            let (first, last) = (range.base + 1, range.base.saturating_add(range.count));
            if range.base >= count {
                diag.alert(format!(
                    "Thread-group {} only references non-existing threads (max={count}, requested \
                     {first}-{last})",
                    group + 1
                ));
                return None;
            }
            if last > count {
                diag.warning(format!(
                    "Reducing thread-group {} to {} threads (requested {first}-{last}, using \
                     {first}-{count})",
                    group + 1,
                    count - range.base
                ));
            }
        }
        let places = group_of.iter().enumerate().map(|(thread, group)| {
            let group = group.unwrap_or_default();
            (group, thread.saturating_sub(ranges[group].base as usize))
        });
        Some(places.collect())
    }

    /// The processors the thread at `place` is mapped to.
    pub fn cpus(&self, place: (usize, usize)) -> Option<&BTreeSet<u16>> {
        let cpus = self.everywhere.as_ref().or_else(|| self.map.get(&place));
        cpus.filter(|c| !c.is_empty())
    }

    /// The thread bindings of `-dc`: one line for the threads of a group which follow each other and may run
    /// on the same processors.
    pub fn dump_bindings(&self, layout: &[(usize, usize)]) -> String {
        let mut text = String::from("Thread CPU Bindings:\n  Tgrp/Thr  Tid        CPU set\n");
        for (number, group) in (1..).zip(groups(layout)) {
            let base = group.base as usize;
            let cpus = |thread: usize| self.cpus((number - 1, thread));
            let count = group.count as usize;
            let mut first = 0;
            for last in 0..count {
                if last + 1 < count && cpus(first) == cpus(last + 1) {
                    continue;
                }
                let mut threads = format!("{number}/{}", first + 1);
                let mut tids = format!("{}", base + first + 1);
                if first != last {
                    let _ = write!(threads, "-{}", last + 1);
                    let _ = write!(tids, "-{}", base + last + 1);
                }
                let line = format!("{threads:<10}{tids}");
                let set = match cpus(last) {
                    Some(set) => format!("{}: {}", set.len(), cpu_ranges(set)),
                    None => "<all>".into(),
                };
                let _ = writeln!(text, "  {line:<21}{set}");
                first = last + 1;
            }
        }
        text
    }

    /// `thread_detect_binding_discrepancies()` and
    /// `thread_detect_more_than_cpus()`.
    pub fn check_binding(&self, layout: &[(usize, usize)], diag: &mut Diagnostics) {
        let cpus = |place: &(usize, usize)| self.cpus(*place);
        let bound: Vec<usize> = (0..layout.len())
            .filter(|&t| cpus(&layout[t]).is_some())
            .collect();
        let unbound = layout.len() - bound.len();
        if unbound > 0 && !bound.is_empty() {
            let first_unbound = (0..).find(|t| !bound.contains(t)).unwrap_or(0);
            diag.warning(format!(
                "Found {} thread(s) mapped to a CPU and {unbound} thread(s) not mapped to any CPU. \
                 This will result in some threads being randomly assigned to the same CPU, which \
                 will occasionally cause severe performance degradation. First thread bound is {} \
                 and first thread not bound is {first_unbound}. Please either bind all threads or \
                 none (maybe some cpu-map directives are missing?).",
                bound.len(),
                bound[0]
            ));
        }
        let mapped: BTreeSet<u16> = layout.iter().filter_map(cpus).flatten().copied().collect();
        let mut all = mapped.len();
        if bound.len() != self.count {
            all = mapped.union(&self.bound).count();
        }
        if !mapped.is_empty() && bound.len() > mapped.len() {
            diag.warning(format!(
                "This configuration binds {} threads to a total of {} CPUs via cpu-map \
                 directives. This means that some threads will compete for the same CPU, which \
                 will cause severe performance degradation. Please fix either the 'cpu-map' \
                 directives or set the global 'nbthread' value accordingly.",
                bound.len(),
                mapped.len()
            ));
        } else if all > 0 && self.count > all {
            diag.warning(format!(
                "This configuration enables {} threads running on a total of {all} CPUs. This \
                 means that some threads will compete for the same CPU, which will cause severe \
                 performance degradation. Please either the 'cpu-map' directives to adjust the \
                 CPUs to use, or fix the global 'nbthread' value.",
                self.count
            ));
        }
    }
}

/// The processors of the master's one thread: what the default CPU policy
/// leaves it, which on a machine with several nodes is not all it was bound to.
/// `global` is the master's, whose discovery reading has no thread settings.
pub fn master_cpus(global: &Global) -> Option<BTreeSet<u16>> {
    let bound = process::affinity();
    let cpus = process::configured_cpus();
    let mut topology = Topology::detect(Path::new(topology::SYSFS), cpus, &bound, &global.cpu);
    let request = Request {
        threads: 1,
        groups: 1,
        ..Request::from_global(global)
    };
    // Nothing is said: nothing was asked for which these could be at odds with.
    let mut silent = Diagnostics::new(Box::new(io::sink()), Box::new(io::sink()), None);
    let threads = detect(&request, &mut topology, &bound, &mut silent);
    threads.cpus((0, 0)).cloned()
}

/// What `-dc` prints in the master, which has one thread.
pub fn master_dump(config: &CpuConfig) -> String {
    let (topology, threads) = master_threads(config);
    let mut text = topology.dump();
    text.push_str(&threads.dump_bindings(&[(0, 0)]));
    text.push('\n');
    text
}

/// What ends `show dev` in the master.
pub fn master_summary(config: &CpuConfig) -> String {
    let (topology, threads) = master_threads(config);
    topology.summary(&threads, &[(0, 0)])
}

fn master_threads(config: &CpuConfig) -> (Topology, Threads) {
    let bound = process::affinity();
    let cpus = process::configured_cpus();
    let topology = Topology::detect(Path::new(topology::SYSFS), cpus, &bound, config);
    let usable = topology.usable();
    let threads = Threads {
        count: 1,
        groups: 1,
        sizes: Vec::new(),
        map: BTreeMap::new(),
        everywhere: Some(usable),
        bound,
        assignments: Assignments::default(),
        per_group: PER_GROUP,
    };
    (topology, threads)
}

/// `print_cpu_set()`: `0-3,5`.
fn cpu_ranges(set: &BTreeSet<u16>) -> String {
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    for &cpu in set {
        match ranges.last_mut() {
            Some((_, last)) if *last + 1 == cpu => *last = cpu,
            _ => ranges.push((cpu, cpu)),
        }
    }
    let ranges = ranges.iter().map(|&(first, last)| {
        if first == last {
            first.to_string()
        } else {
            format!("{first}-{last}")
        }
    });
    ranges.collect::<Vec<_>>().join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::tests::Tree;

    fn run(name: &str, cpus: u16, request: Request) -> (usize, usize, String) {
        let caches = vec![format!("0-{}", cpus - 1); cpus.into()];
        let caches: Vec<&str> = caches.iter().map(String::as_str).collect();
        let tree = Tree::new(name, &caches, &[]);
        let (mut diag, _, err) = Diagnostics::captured();
        diag.diag = true;
        let bound = (0..cpus).collect();
        let threads = detect(&request, &mut tree.detect(cpus), &bound, &mut diag);
        if let Some(layout) = threads.layout(&mut diag) {
            threads.check_binding(&layout, &mut diag);
        }
        (threads.count, threads.groups, err.text())
    }

    fn forced(threads: usize, groups: usize) -> Request {
        Request {
            threads,
            groups,
            ..Request::default()
        }
    }

    #[test]
    fn processors_as_ranges() {
        assert_eq!(cpu_ranges(&BTreeSet::from([0, 1, 2, 4, 6, 7])), "0-2,4,6-7");
    }

    #[test]
    fn detected_and_forced() {
        let (threads, groups, text) = run("policy", 20, Request::default());
        assert_eq!((threads, groups), (20, 2));
        assert!(text.contains("Created 20 threads split into 2 groups"));
        let (threads, groups, text) = run("forced", 4, forced(8, 0));
        assert_eq!((threads, groups), (8, 1));
        assert!(
            text.contains("binds 8 threads to a total of 4 CPUs"),
            "{text}"
        );
        let (.., text) = run("fewer", 4, forced(2, 0));
        assert!(text.contains("'nbthread' forced to 2 (50%)"), "{text}");
        let (threads, groups, text) = run("groups", 4, forced(2, 8));
        assert_eq!((threads, groups), (2, 8));
        assert!(text.contains("More unassigned thread-groups (8) than threads (2)"));
        assert_eq!(run("one", 4, forced(0, 1)).0, 4);
    }

    #[test]
    fn thread_group_lines() {
        let mut request = forced(4, 2);
        // `thread-group 2 3-4`
        request.assignments.groups[1] = GroupRange { base: 2, count: 2 };
        for thread in [2, 3] {
            request.assignments.thread_group[thread] = Some(2);
        }
        let (.., text) = run("lines", 4, request.clone());
        assert!(!text.contains("ALERT"), "{text}");
        request.threads = 8;
        request.groups = 1;
        let (.., text) = run("beyond", 4, request);
        // Group 1 cannot go on past the threads of group 2.
        assert!(
            text.contains("Remaining unassigned threads found (4)"),
            "{text}"
        );
        let mut request = forced(4, 1);
        request.assignments.groups[0] = GroupRange { base: 0, count: 2 };
        request.assignments.thread_group[0] = Some(1);
        request.assignments.thread_group[1] = Some(1);
        let (.., text) = run("left", 4, request);
        assert!(
            text.contains("Remaining unassigned threads found (2)"),
            "{text}"
        );
    }

    #[test]
    fn overlapping_thread_group_lines() {
        // `thread-group 2 1-5` then `thread-group 1 1-5`, with one thread.
        let mut request = forced(1, 2);
        request.assignments.groups = {
            let mut lines = request.assignments.groups;
            lines[0] = GroupRange { base: 0, count: 5 };
            lines[1] = GroupRange { base: 0, count: 5 };
            lines
        };
        request.assignments.thread_group[0] = Some(1);
        let tree = Tree::new("overlap", &["0"], &[]);
        let (mut diag, ..) = Diagnostics::captured();
        let bound = BTreeSet::from([0]);
        let threads = detect(&request, &mut tree.detect(1), &bound, &mut diag);
        let layout = threads.layout(&mut diag).expect("laid out");
        let one = ThreadGroup { base: 0, count: 1 };
        assert_eq!(threads.ranges(&layout), [one, one]);
    }

    #[test]
    fn cpu_map() {
        let line = |threads, cpus: &[u16]| CpuMap {
            groups: 1,
            threads,
            cpus: cpus.iter().copied().collect(),
            auto: false,
        };
        let request = |maps| Request {
            cpu_maps: maps,
            ..Request::default()
        };
        let (.., text) = run("partial", 4, request(vec![line(1, &[0])]));
        assert!(
            text.contains("Found 1 thread(s) mapped to a CPU and 3"),
            "{text}"
        );
        assert!(text.contains("First thread bound is 0 and first thread not bound is 1"));
        // A map that leaves thread 1 out is forgotten.
        let (.., text) = run("second", 4, request(vec![line(2, &[0])]));
        assert!(!text.contains("WARNING"), "{text}");
        let (.., text) = run("same", 4, request(vec![line(!0, &[0])]));
        assert!(
            text.contains("binds 4 threads to a total of 1 CPUs"),
            "{text}"
        );
    }
}
