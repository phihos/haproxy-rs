//! The processors as the kernel describes them, and how the default
//! `cpu-policy` (`performance`) makes thread groups of them.
//!
//! C: `cpu_detect_usable()`, `cpu_detect_topology()`, `cpu_fixup_topology()`,
//! `cpu_compose_clusters()`, `cpu_policy_performance()`.

use crate::threads::Threads;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use hap_config::global::{
    Affinity, CpuConfig, MAX_GROUPS, MAX_THREADS, POLICIES, Resource, Selection,
};

/// Where Linux describes processors and NUMA nodes.
pub const SYSFS: &str = "/sys/devices/system";

/// Unknown identifiers, as C keeps them.
const UNKNOWN: i32 = -1;

#[derive(Debug, Clone)]
struct Cpu {
    idx: u16,
    offline: bool,
    /// Not in the affinity mask at boot.
    unbound: bool,
    /// Left out by the policy.
    ignored: bool,
    /// Left out by `cpu-set`.
    dropped: bool,
    /// Cache instances of levels 0 to 4.
    ca: [i32; 5],
    /// The core.
    ts: i32,
    th_id: i32,
    th_cnt: i32,
    /// Cluster, globally and within its package and node.
    cl_gid: i32,
    cl_lid: i32,
    pk: i32,
    node: i32,
    /// C keeps it in 16 bits, and takes what wraps below zero for unknown.
    capa: i16,
}

impl Cpu {
    fn new(idx: u16) -> Self {
        Self {
            idx,
            offline: false,
            unbound: false,
            ignored: false,
            dropped: false,
            ca: [UNKNOWN; 5],
            ts: UNKNOWN,
            th_id: UNKNOWN,
            th_cnt: UNKNOWN,
            cl_gid: UNKNOWN,
            cl_lid: UNKNOWN,
            pk: UNKNOWN,
            node: UNKNOWN,
            capa: -1,
        }
    }

    /// Whether this processor is left out (`HA_CPU_F_EXCL_MASK`).
    fn excluded(&self) -> bool {
        self.offline || self.unbound || self.ignored || self.dropped
    }
}

/// The NUMA node `first-usable-node` keeps.
#[derive(Debug)]
pub struct Node {
    pub id: i32,
    pub cpus: BTreeSet<u16>,
    pub threads: usize,
}

/// A group the policy made: where each of its threads may run. A thread the
/// affinity found nothing for has an empty set.
pub type Group = Vec<BTreeSet<u16>>;

/// Most groups and threads the policy makes.
const GROUPS: usize = MAX_GROUPS as usize;
const THREADS: usize = MAX_THREADS as usize;

/// The processors one group key covers, as `cpu_policy_group_by_*()` collects
/// them.
struct Members {
    cpus: BTreeSet<u16>,
    threads: usize,
    /// Their cores.
    cores: BTreeSet<i32>,
    /// Their L3 caches.
    caches: BTreeSet<i32>,
}

/// The groups made so far, and what bounds them.
struct Assignment {
    affinity: Affinity,
    one_thread_per_core: bool,
    per_group: usize,
    /// `thread-hard-limit`, 0 without one.
    limit: usize,
    groups: Vec<Group>,
    threads: usize,
}

impl Assignment {
    fn full(&self) -> bool {
        self.groups.len() >= GROUPS
            || self.threads >= THREADS
            || (self.limit != 0 && self.threads >= self.limit)
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Cluster {
    /// Processors it can use.
    cpus: u32,
    cores: i32,
    capa: i32,
}

#[derive(Debug, Clone)]
pub struct Topology {
    /// In index order, up to the last online processor.
    cpus: Vec<Cpu>,
    /// By global cluster number.
    clusters: Vec<Cluster>,
    /// Processors were taken away before the process started.
    restricted: bool,
}

/// `parse_cpu_set()` of a list such as `0-3,5`.
fn cpu_list(text: &str) -> BTreeSet<u16> {
    let mut set = BTreeSet::new();
    for part in text.split([',', ' ']).filter(|p| !p.is_empty()) {
        let (low, high) = part.split_once('-').unwrap_or((part, part));
        if let (Ok(low), Ok(high)) = (low.parse::<u16>(), high.parse::<u16>()) {
            set.extend(low.min(high)..=low.max(high).min(1023));
        }
    }
    set
}

fn line(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    Some(text.lines().next().unwrap_or_default().to_string())
}

fn number(path: &Path) -> Option<i32> {
    line(path)?.trim().parse().ok()
}

/// One comparison of C's sort functions: unknown values decide nothing
/// against each other.
fn known(l: i32, r: i32) -> Ordering {
    if l >= 0 && l < r {
        Ordering::Less
    } else if l > r && r >= 0 {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

/// `_cmp_cpu_locality()`
fn by_locality(l: &Cpu, r: &Cpu) -> Ordering {
    compare(l, r, false)
}

/// `_cmp_cpu_cluster_capa()`
fn by_cluster_and_capacity(l: &Cpu, r: &Cpu) -> Ordering {
    compare(l, r, true)
}

fn compare(l: &Cpu, r: &Cpu, speed: bool) -> Ordering {
    let capacity = || {
        let (l, r) = (i32::from(l.capa), i32::from(r.capa));
        // Within 5% counts as the same.
        if speed && l > 0 && l * 19 > r * 20 {
            Ordering::Less
        } else if speed && r > 0 && l * 20 < r * 19 {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    };
    l.excluded()
        .cmp(&r.excluded())
        .then_with(|| known(l.pk, r.pk))
        .then_with(|| known(l.node, r.node))
        .then_with(|| known(l.ca[4], r.ca[4]))
        .then_with(|| known(l.ca[3], r.ca[3]))
        .then_with(|| known(l.cl_gid, r.cl_gid))
        .then_with(capacity)
        .then_with(|| known(l.ca[2], r.ca[2]))
        .then_with(|| known(l.ts, r.ts))
        .then_with(|| known(l.ca[1], r.ca[1]))
        .then_with(|| known(l.ca[0], r.ca[0]))
        .then_with(|| l.idx.cmp(&r.idx))
}

/// The C comparators are not transitive with unknown values, which the sort of
/// the standard library may reject; insertion sort takes any of them.
fn sort_with(cpus: &mut [Cpu], compare: fn(&Cpu, &Cpu) -> Ordering) {
    for i in 1..cpus.len() {
        let mut j = i;
        while j > 0 && compare(&cpus[j - 1], &cpus[j]) == Ordering::Greater {
            cpus.swap(j - 1, j);
            j -= 1;
        }
    }
}

impl Topology {
    /// The clusters, as `cpu_topo_dump_summary()` lists them.
    fn dump_clusters(&self) -> String {
        let mut text = String::from("CPU clusters:\n");
        let clusters = self.clusters.iter().enumerate();
        for (index, cluster) in clusters.filter(|c| c.1.cpus != 0) {
            let _ = writeln!(
                text,
                "  {index:3}  cpus={:3} cores={:3} capa={}",
                cluster.cpus, cluster.cores, cluster.capa
            );
        }
        text
    }

    /// What `-dc` prints about the processors and their clusters (`cpu_topo_debug`,
    /// `cpu_topo_dump_summary`).
    pub fn dump(&self) -> String {
        let mut cpus: Vec<&Cpu> = self.cpus.iter().collect();
        cpus.sort_by_key(|c| c.idx);
        let has_smt = cpus.iter().any(|c| c.th_cnt > 1);
        let mut text = String::new();
        for cpu in cpus.into_iter().filter(|c| !c.offline) {
            let state = if cpu.excluded() { "----" } else { "keep" };
            let _ = write!(
                text,
                "[{state}] cpu={:3} pk={:02} no={:02} cl={:03}({:03})",
                cpu.idx, cpu.pk, cpu.node, cpu.cl_gid, cpu.cl_lid
            );
            for (level, &cache) in cpu.ca.iter().enumerate().rev().filter(|c| *c.1 >= 0) {
                let width = if level < 3 { 2 } else { 3 };
                let _ = write!(text, " l{level}={cache:0width$}");
            }
            let _ = write!(text, " ts={:03} capa={}", cpu.ts, cpu.capa);
            if has_smt && cpu.th_cnt > 1 {
                let _ = write!(text, " smt={}/{}", cpu.th_id, cpu.th_cnt);
            } else if has_smt {
                let _ = write!(text, " smt={}", cpu.th_cnt);
            }
            text.push('\n');
        }
        text.push_str(&self.dump_clusters());
        text
    }

    /// `cpu_topo_dump_summary()`: what ends `show dev`, and `-dc` after its
    /// list of processors.
    pub fn summary(&self, threads: &Threads, layout: &[(usize, usize)]) -> String {
        self.dump_clusters() + &threads.dump_bindings(layout)
    }

    /// Reads `sys` for `configured` processors of which the process may run
    /// on `bound`, and applies `cpu-set`.
    pub fn detect(
        sys: &Path,
        configured: usize,
        bound: &BTreeSet<u16>,
        config: &CpuConfig,
    ) -> Self {
        let mut cpus: Vec<Cpu> = (0..configured.clamp(1, 1024) as u16)
            .map(Cpu::new)
            .collect();
        for cpu in &mut cpus {
            // `cpu-set reset` forgets how the process was bound.
            cpu.unbound = !config.reset && !bound.contains(&cpu.idx);
            cpu.dropped = !selected(config, Resource::Cpu, cpu.idx.into());
        }
        let online = line(&sys.join("cpu/online")).map(|l| cpu_list(&l));
        if let Some(online) = online.filter(|o| !o.is_empty()) {
            let last = cpus
                .iter()
                .rposition(|c| online.contains(&c.idx))
                .unwrap_or(cpus.len() - 1);
            cpus.truncate(last + 1);
            for cpu in &mut cpus {
                cpu.offline = !online.contains(&cpu.idx);
            }
        }
        read_cpus(sys, &mut cpus);
        read_nodes(sys, &mut cpus);
        fix_up(&mut cpus);
        let clusters = compose_clusters(&mut cpus);
        for cpu in &mut cpus {
            cpu.dropped |= !(selected(config, Resource::Node, cpu.node)
                && selected(config, Resource::Cluster, cpu.cl_lid)
                && selected(config, Resource::Core, cpu.ts)
                && selected(config, Resource::Thread, cpu.th_id));
        }
        // A processor that was online and is not bound was taken away.
        let restricted = cpus.iter().any(|c| !c.offline && c.unbound);
        Self {
            cpus,
            clusters,
            restricted,
        }
    }

    /// Processors that are not offline, bound or not.
    pub fn online(&self) -> usize {
        self.cpus.iter().filter(|c| !c.offline).count()
    }

    /// Processors threads may run on.
    pub fn usable(&self) -> BTreeSet<u16> {
        let usable = self.cpus.iter().filter(|c| !c.excluded());
        usable.map(|c| c.idx).collect()
    }

    pub fn restricted(&self) -> bool {
        self.restricted
    }

    /// Clusters with cores, the fastest core on average first, then the rest.
    fn by_average_speed(&self) -> Vec<usize> {
        let mut order: Vec<usize> = (0..self.clusters.len()).collect();
        order.sort_by(|&l, &r| {
            let (l, r) = (self.clusters[l], self.clusters[r]);
            if l.cores == 0 || r.cores == 0 {
                r.cores.cmp(&l.cores)
            } else {
                (i64::from(r.capa) * i64::from(l.cores))
                    .cmp(&(i64::from(l.capa) * i64::from(r.cores)))
            }
        });
        order
    }

    fn ignore_cluster(&mut self, index: usize) {
        for cpu in &mut self.cpus {
            cpu.ignored |= cpu.cl_gid == index as i32;
        }
    }

    /// Goes through the clusters in `order` and leaves out those `unwanted`
    /// after the speed per core of the one kept before.
    fn ignore_by_speed(&mut self, order: Vec<usize>, unwanted: fn(i64, i64) -> bool) {
        let mut capa = 0i64;
        for index in order {
            let cluster = self.clusters[index];
            let (total, cores) = (i64::from(cluster.capa), i64::from(cluster.cores));
            if capa != 0 && unwanted(total, cores * capa) {
                self.ignore_cluster(index);
            } else {
                capa = if cores != 0 { total / cores } else { 0 };
            }
        }
    }

    /// `cpu_policy_resource()`: only the smallest cluster stays.
    fn keep_smallest(&mut self) {
        let mut order: Vec<usize> = (0..self.clusters.len()).collect();
        order.sort_by_key(|&i| -i64::from(self.clusters[i].capa));
        let mut found = false;
        for &index in order.iter().rev() {
            if found {
                self.ignore_cluster(index);
            } else {
                found = self.clusters[index].capa != 0;
            }
        }
    }

    /// What the `cpu-policy` of `config` makes groups of. The policies `none`
    /// and `first-usable-node` make none.
    pub fn policy_groups(
        &mut self,
        config: &CpuConfig,
        per_group: usize,
        limit: usize,
    ) -> Vec<Group> {
        let name = POLICIES.get(config.policy).map_or("none", |p| p.0);
        // `group-by-<n>-ccx` and `group-by-<n>-clusters` take n at a time.
        let each = name.split('-').nth(2).and_then(|n| n.parse().ok());
        let each = each.unwrap_or(1);
        let by_cluster = name == "resource" || name.contains("cluster");
        match name {
            // Less than 80% of the speed of the cluster before.
            "performance" => {
                let order = self.by_average_speed();
                self.ignore_by_speed(order, |total, before| total * 10 < before * 8);
            }
            // At least 25% faster than the cluster before, slowest first.
            "efficiency" => {
                let mut order = self.by_average_speed();
                order.reverse();
                self.ignore_by_speed(order, |total, before| total * 8 >= before * 10);
            }
            "resource" => self.keep_smallest(),
            "none" | "first-usable-node" => return Vec::new(),
            _ => {}
        }
        let mut affinity = config.affinity;
        if affinity.is_empty() {
            affinity = if config.one_thread_per_core {
                Affinity::PER_CORE
            } else {
                Affinity::PER_GROUP
            };
        }
        let mut made = Assignment {
            affinity,
            one_thread_per_core: config.one_thread_per_core,
            per_group,
            limit,
            groups: Vec::new(),
            threads: 0,
        };
        let key = |c: &Cpu| if by_cluster { c.cl_gid } else { c.ca[3] } / each;
        self.group_by(&mut made, key);
        made.groups
    }

    /// `cpu_policy_group_by_ccx()` and `cpu_policy_group_by_cluster()`: one
    /// set for each `key`. A processor without a key joins the next set, if it
    /// comes before.
    fn group_by(&self, made: &mut Assignment, key: impl Fn(&Cpu) -> i32) {
        let mut visited = BTreeSet::new();
        let mut start = 0;
        while !made.full() {
            let mut current = UNKNOWN;
            let mut members = Members {
                cpus: BTreeSet::new(),
                threads: 0,
                cores: BTreeSet::new(),
                caches: BTreeSet::new(),
            };
            for (i, cpu) in self.cpus.iter().enumerate().skip(start) {
                if cpu.excluded() || visited.contains(&key(cpu)) {
                    continue;
                }
                if current < 0 {
                    current = key(cpu);
                    start = i + 1;
                } else if current != key(cpu) {
                    continue;
                }
                members.cpus.insert(cpu.idx);
                if cpu.ca[3] >= 0 {
                    members.caches.insert(cpu.ca[3]);
                }
                if members.cores.insert(cpu.ts) || !made.one_thread_per_core {
                    members.threads += 1;
                }
                if made.limit != 0 && made.threads + members.threads >= made.limit {
                    break;
                }
            }
            if current < 0 || members.cpus.is_empty() {
                return;
            }
            visited.insert(current);
            self.assign(made, members);
        }
    }

    /// `cpu_policy_assign_threads()`: the groups of `members`.
    fn assign(&self, made: &mut Assignment, members: Members) {
        let Members {
            cpus: mut left_cpus,
            threads: mut left,
            mut cores,
            mut caches,
        } = members;
        let count = left_cpus.len();
        let wanted = left
            .div_ceil(made.per_group)
            .min(GROUPS - made.groups.len());
        if wanted == 0 {
            return;
        }
        let each = left.div_ceil(wanted).min(made.per_group);
        let held = made.affinity & (Affinity::PER_GROUP | Affinity::PER_GROUP_LOOSE);
        let held = held == Affinity::PER_GROUP;
        let mut unused_caches = caches.clone();
        let (mut same, mut set) = (0i32, BTreeSet::new());
        // Processors of the set of a kind, in index order.
        let usable = |set: &BTreeSet<u16>, c: &Cpu| !c.excluded() && set.contains(&c.idx);
        for number in 0.. {
            if left == 0 || made.groups.len() >= GROUPS || made.threads >= THREADS {
                break;
            }
            let size = each.min(left).min(THREADS - made.threads);
            let share = count / wanted + usize::from(number < count % wanted);
            let group = if held {
                let mut group = BTreeSet::new();
                let (mut used_cores, mut used_caches) = (BTreeSet::new(), BTreeSet::new());
                while let Some(&cache) = unused_caches.first() {
                    for cpu in self.cpus.iter().filter(|c| c.ca[3] == cache) {
                        if group.len() >= share || !left_cpus.contains(&cpu.idx) {
                            continue;
                        }
                        for sibling in self.cpus.iter().filter(|c| c.ts == cpu.ts) {
                            if group.len() < share && left_cpus.remove(&sibling.idx) {
                                group.insert(sibling.idx);
                                used_cores.insert(cpu.ts);
                                used_caches.insert(cache);
                            }
                        }
                    }
                    if group.len() >= share {
                        break;
                    }
                    unused_caches.remove(&cache);
                }
                (cores, caches) = (used_cores, used_caches);
                group
            } else {
                left_cpus.clone()
            };
            let mut threads = Vec::with_capacity(size);
            for _ in 0..size {
                let bound = if made.affinity.contains(Affinity::PER_CORE) {
                    if same == 0 {
                        set.clear();
                        if let Some(core) = cores.pop_first() {
                            let siblings = self.cpus.iter().filter(|c| c.ts == core);
                            set.extend(siblings.filter(|c| usable(&group, c)).map(|c| c.idx));
                        }
                        same = if made.one_thread_per_core {
                            1
                        } else {
                            set.len() as i32
                        };
                    }
                    same -= 1;
                    set.clone()
                } else if made.affinity.contains(Affinity::PER_THREAD) {
                    if made.one_thread_per_core {
                        let core = cores.first().copied();
                        let found = self
                            .cpus
                            .iter()
                            .find(|c| Some(c.ts) == core && usable(&group, c));
                        if found.is_some() {
                            cores.pop_first();
                        }
                        found.map(|c| c.idx).into_iter().collect()
                    } else {
                        // C takes the first of the group again and again.
                        let first = group.first().copied();
                        if let Some(first) = first {
                            left_cpus.remove(&first);
                        }
                        first.into_iter().collect()
                    }
                } else if made.affinity.contains(Affinity::PER_CCX) {
                    while same == 0 {
                        let Some(cache) = caches.pop_first() else {
                            break;
                        };
                        set.clear();
                        let shared = self.cpus.iter().filter(|c| c.ca[3] == cache);
                        set.extend(shared.filter(|c| usable(&group, c)).map(|c| c.idx));
                        same += set.len() as i32;
                    }
                    same -= 1;
                    set.clone()
                } else {
                    group.clone()
                };
                threads.push(bound);
            }
            left -= size;
            made.threads += size;
            made.groups.push(threads);
        }
    }

    /// `cpu_policy_first_usable_node()`: with more than one NUMA node, keeps
    /// the first and returns it, its processors and the threads they take.
    pub fn first_usable_node(&mut self, one_thread_per_core: bool) -> Option<Node> {
        let mut nodes = self.cpus.iter().filter(|c| !c.excluded() && c.node >= 0);
        let first = nodes.next()?.node;
        nodes.find(|c| c.node != first)?;
        for cpu in &mut self.cpus {
            cpu.ignored |= cpu.node != first;
        }
        let members = self.cpus.iter().filter(|c| !c.excluded());
        let cpus: BTreeSet<u16> = members.clone().map(|c| c.idx).collect();
        let cores: BTreeSet<i32> = members.map(|c| c.ts).collect();
        let threads = if one_thread_per_core {
            cores.len()
        } else {
            cpus.len()
        };
        Some(Node {
            id: first,
            cpus,
            threads,
        })
    }
}

/// Whether `cpu-set` keeps number `id` of a kind.
fn selected(config: &CpuConfig, kind: Resource, id: i32) -> bool {
    let Selection { only, drop } = &config.selections[kind as usize];
    let id = u16::try_from(id).ok();
    !id.is_some_and(|id| drop.contains(&id))
        && only
            .as_ref()
            .is_none_or(|only| id.is_some_and(|id| only.contains(&id)))
}

/// Gives every processor the list in `file` names the next identifier of its
/// kind.
fn share(cpus: &mut [Cpu], set: &BTreeSet<u16>, mut assign: impl FnMut(&mut Cpu)) {
    cpus.iter_mut()
        .filter(|c| set.contains(&c.idx))
        .for_each(&mut assign);
}

fn read_cpus(sys: &Path, cpus: &mut [Cpu]) {
    let mut next_cache = [0i32; 5];
    let (mut next_core, mut next_cluster, mut next_package) = (0, 0, 0);
    for i in 0..cpus.len() {
        let dir = sys.join(format!("cpu/cpu{i}"));
        if cpus[i].offline || !dir.is_dir() {
            continue;
        }
        let mut next_level = 1;
        for index in 0..10 {
            let cache = dir.join(format!("cache/index{index}"));
            if !cache.is_dir() {
                break;
            }
            if line(&cache.join("type")).is_some_and(|t| t == "Instruction") {
                continue;
            }
            let mut level = next_level;
            if let Some(read) = number(&cache.join("level")) {
                level = read;
                next_level = read + 1;
            }
            let Some(level) = usize::try_from(level).ok().filter(|&l| l <= 4) else {
                continue;
            };
            if cpus[i].ca[level] >= 0 {
                continue;
            }
            if let Some(list) = line(&cache.join("shared_cpu_list")) {
                let id = next_cache[level];
                share(cpus, &cpu_list(&list), |c| c.ca[level] = id);
                next_cache[level] += 1;
            }
        }

        let topology = dir.join("topology");
        let mut siblings = BTreeSet::new();
        if (cpus[i].ts < 0 || cpus[i].cl_gid < 0)
            && let Some(list) = line(&topology.join("thread_siblings_list"))
        {
            siblings = cpu_list(&list);
            let count = siblings.len() as i32;
            let mut thread = 0;
            share(cpus, &siblings, |c| {
                c.ts = next_core;
                c.th_cnt = count;
                c.th_id = thread;
                thread += 1;
            });
            next_core += 1;
        }
        let first_of =
            |a: &str, b: &str| line(&topology.join(a)).or_else(|| line(&topology.join(b)));
        // A cluster that is one core, or one processor, tells nothing.
        if cpus[i].cl_gid < 0
            && let Some(list) = first_of("cluster_cpus_list", "core_siblings_list")
        {
            let set = cpu_list(&list);
            if set.len() > 1 && set != siblings {
                share(cpus, &set, |c| {
                    c.cl_gid = next_cluster;
                    c.cl_lid = next_cluster;
                });
                next_cluster += 1;
            }
        }
        if cpus[i].pk < 0
            && let Some(list) = first_of("package_cpus_list", "core_siblings_list")
        {
            share(cpus, &cpu_list(&list), |c| c.pk = next_package);
            next_package += 1;
        }
        if cpus[i].pk < 0
            && let Some(id) = number(&topology.join("physical_package_id"))
        {
            cpus[i].pk = id;
        }

        if cpus[i].capa < 0
            && let Some(capa) = number(&dir.join("cpu_capacity"))
        {
            cpus[i].capa = capa as i16;
        }
        if cpus[i].capa < 0
            && let Some(khz) = number(&dir.join("cpufreq/scaling_max_freq"))
        {
            let mhz = khz.saturating_add(999) / 1000;
            // Cores with several threads are the fast kind.
            let mhz = mhz as i16;
            cpus[i].capa = if cpus[i].th_cnt > 1 {
                (i32::from(mhz) * 3 / 2) as i16
            } else {
                mhz
            };
        }
        if cpus[i].capa < 0
            && let Some(capa) = number(&dir.join("acpi_cppc/nominal_perf"))
        {
            cpus[i].capa = capa as i16;
        }
    }
}

fn read_nodes(sys: &Path, cpus: &mut [Cpu]) {
    let Ok(entries) = fs::read_dir(sys.join("node")) else {
        return;
    };
    let mut nodes = BTreeMap::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let id = name.to_str().and_then(|n| n.strip_prefix("node"));
        if let Some(id) = id.and_then(|id| id.parse::<u16>().ok())
            && let Some(list) = line(&entry.path().join("cpulist"))
        {
            nodes.insert(id, cpu_list(&list));
        }
    }
    for (id, set) in nodes {
        share(cpus, &set, |c| c.node = i32::from(id));
    }
}

/// The smallest identifier that no processor has in `field`.
fn unused(cpus: &[Cpu], field: fn(&Cpu) -> i32) -> i32 {
    let used: BTreeSet<i32> = cpus.iter().map(field).collect();
    (0..).find(|id| !used.contains(id)).unwrap_or(0)
}

fn fix_up(cpus: &mut [Cpu]) {
    let package = unused(cpus, |c| c.pk);
    let node = unused(cpus, |c| c.node);
    let thread = unused(cpus, |c| c.th_id);
    for cpu in cpus.iter_mut() {
        if cpu.pk < 0 {
            cpu.pk = package;
        }
        if cpu.node < 0 {
            cpu.node = node;
        }
        if cpu.th_id < 0 {
            cpu.th_id = thread;
            cpu.th_cnt = thread + 1;
        }
    }

    // Many clusters of one or two processors are pointless.
    let mut sizes: BTreeMap<i32, usize> = BTreeMap::new();
    for cpu in cpus.iter().filter(|c| !c.excluded() && c.cl_gid >= 0) {
        *sizes.entry(cpu.cl_gid).or_default() += 1;
    }
    if sizes.values().filter(|&&n| n <= 2).count() >= 4 {
        for cpu in cpus.iter_mut().filter(|c| !c.excluded()) {
            if sizes.get(&cpu.cl_gid).is_some_and(|&n| n <= 2) {
                cpu.cl_gid = UNKNOWN;
            }
        }
    }

    for cpu in cpus.iter_mut() {
        if cpu.capa < 0 {
            cpu.capa = if cpu.th_cnt > 1 { 100 } else { 50 };
        }
    }

    // Three processors or more without an L3 cache, next to each other by
    // locality, are given one.
    sort_with(cpus, by_locality);
    let (mut seen, mut first) = (-1, 0);
    let place = |c: &Cpu| (c.pk, c.node, c.ca[4]);
    for i in 0..cpus.len() {
        if cpus[i].ca[3] >= 0 {
            continue;
        }
        if i == 0 || place(&cpus[i]) != place(&cpus[i - 1]) {
            (seen, first) = (0, i);
            continue;
        }
        seen += 1;
        if seen >= 2 {
            let here = place(&cpus[i]);
            for cpu in cpus[first..].iter_mut().filter(|c| place(c) == here) {
                if cpu.ca[3] < 0 {
                    cpu.ca[3] = 0;
                }
            }
        }
    }

    // Core numbers become contiguous within each package and node.
    let (mut current, mut previous) = (0, -2);
    for i in 0..cpus.len() {
        if i == 0 || cpus[i].pk != cpus[i - 1].pk || cpus[i].node != cpus[i - 1].node {
            current = 0;
        } else if cpus[i].ts != previous || other_cache(&cpus[i], &cpus[i - 1]) {
            current += 1;
        }
        previous = cpus[i].ts;
        cpus[i].ts = current;
    }
    cpus.sort_by_key(|c| c.idx);
}

/// Whether the highest cache level both may be compared by differs.
fn other_cache(cpu: &Cpu, before: &Cpu) -> bool {
    cpu.ca[4] != before.ca[4]
        || (cpu.ca[4] < 0
            && (cpu.ca[3] != before.ca[3] || (cpu.ca[3] < 0 && cpu.ca[2] != before.ca[2])))
}

fn compose_clusters(cpus: &mut [Cpu]) -> Vec<Cluster> {
    sort_with(cpus, by_cluster_and_capacity);
    let mut clusters = vec![Cluster::default(); cpus.len()];
    let (mut global, mut local, mut core, mut previous) = (-1i32, 0, -1, -2);
    for i in 0..cpus.len() {
        if i == 0 || cpus[i].pk != cpus[i - 1].pk || cpus[i].node != cpus[i - 1].node {
            global += 1;
            local = 0;
            core = -1;
        } else {
            let (cpu, before) = (&cpus[i], &cpus[i - 1]);
            let other_speed = cpu.capa > 0
                && before.capa > 0
                && (i64::from(cpu.capa) * 100 < i64::from(before.capa) * 95
                    || i64::from(cpu.capa) * 95 > i64::from(before.capa) * 100);
            if cpu.cl_gid != previous || other_cache(cpu, before) || other_speed {
                global += 1;
                local += 1;
            }
        }
        previous = cpus[i].cl_gid;
        cpus[i].cl_gid = global;
        cpus[i].cl_lid = local;
        let cpu = &cpus[i];
        if !cpu.excluded() {
            let cluster = &mut clusters[global as usize];
            cluster.cpus += 1;
            if cpu.ts != core {
                cluster.cores += 1;
                cluster.capa = cluster.capa.saturating_add(cpu.capa.into());
                core = cpu.ts;
            } else {
                // A second thread adds about a third.
                cluster.capa = cluster.capa.saturating_add(i32::from(cpu.capa) / 3);
            }
        }
    }
    cpus.sort_by_key(|c| c.idx);
    clusters
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A sysfs tree in a temporary directory.
    pub(crate) struct Tree(pub PathBuf);

    impl Tree {
        /// Processor `i` has the L3 `caches[i]` and the capacity `speed[i]`.
        pub(crate) fn new(name: &str, caches: &[&str], speed: &[i32]) -> Self {
            let root = std::env::temp_dir().join(format!("topology-{name}-{}", std::process::id()));
            let tree = Self(root);
            tree.write("cpu/online", &format!("0-{}", caches.len() - 1));
            for (i, cache) in caches.iter().enumerate() {
                let cpu = format!("cpu/cpu{i}");
                if !cache.is_empty() {
                    tree.write(&format!("{cpu}/cache/index0/level"), "3");
                    tree.write(&format!("{cpu}/cache/index0/shared_cpu_list"), cache);
                }
                tree.write(
                    &format!("{cpu}/topology/thread_siblings_list"),
                    &i.to_string(),
                );
                if let Some(speed) = speed.get(i) {
                    tree.write(&format!("{cpu}/cpu_capacity"), &speed.to_string());
                }
            }
            tree
        }

        fn write(&self, path: &str, text: &str) {
            let path = self.0.join(path);
            fs::create_dir_all(path.parent().expect("parent")).expect("directory");
            fs::write(path, format!("{text}\n")).expect("file");
        }

        pub(crate) fn detect(&self, cpus: u16) -> Topology {
            let config = CpuConfig::default();
            Topology::detect(&self.0, cpus.into(), &(0..cpus).collect(), &config)
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sizes(topology: &mut Topology) -> Vec<usize> {
        let groups = topology.policy_groups(&CpuConfig::default(), 16, 0);
        groups.iter().map(Vec::len).collect()
    }

    #[test]
    fn one_group_per_l3_and_slow_cores_left_out() {
        let tree = Tree::new("l3", &["0-1", "0-1", "2-3", "2-3"], &[]);
        assert_eq!(sizes(&mut tree.detect(4)), [2, 2]);
        let tree = Tree::new("slow", &["0-3"; 4], &[1024, 1024, 400, 400]);
        assert_eq!(sizes(&mut tree.detect(4)), [2]);
        let tree = Tree::new("close", &["0-3"; 4], &[1024, 1024, 900, 900]);
        assert_eq!(sizes(&mut tree.detect(4)), [4]);
    }

    #[test]
    fn without_l3() {
        // Two processors get no cache of their own, three do.
        assert_eq!(
            sizes(&mut Tree::new("two", &[""; 2], &[]).detect(2)),
            [0; 0]
        );
        assert_eq!(sizes(&mut Tree::new("three", &[""; 3], &[]).detect(3)), [3]);
    }

    #[test]
    fn affinity_and_online() {
        let tree = Tree::new("bound", &["0-3"; 4], &[]);
        let config = CpuConfig::default();
        let mut topology = Topology::detect(&tree.0, 8, &BTreeSet::from([1, 2]), &config);
        assert_eq!(topology.online(), 4);
        assert_eq!(topology.usable(), BTreeSet::from([1, 2]));
        assert_eq!(sizes(&mut topology), [2]);
        assert_eq!(cpu_list("0-2,5 7"), BTreeSet::from([0, 1, 2, 5, 7]));
    }

    #[test]
    fn cpu_set_and_other_policies() {
        let tree = Tree::new(
            "set",
            &["0-1", "0-1", "2-3", "2-3"],
            &[400, 400, 1024, 1024],
        );
        let mut config = CpuConfig::default();
        config.selections[Resource::Cpu as usize].drop = BTreeSet::from([3]);
        let mut topology = Topology::detect(&tree.0, 4, &(0..4).collect(), &config);
        assert_eq!(topology.usable(), BTreeSet::from([0, 1, 2]));
        for (name, sizes) in [("group-by-ccx", &[2, 1][..]), ("efficiency", &[2])] {
            config.policy = POLICIES.iter().position(|p| p.0 == name).unwrap_or(0);
            let groups = topology.clone().policy_groups(&config, 16, 0);
            let found: Vec<usize> = groups.iter().map(Vec::len).collect();
            assert_eq!(found, sizes, "{name}");
        }
        assert!(topology.first_usable_node(false).is_none());
    }
}
