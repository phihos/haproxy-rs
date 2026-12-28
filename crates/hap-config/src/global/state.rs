//! What applying a server state file does to the servers: the state they
//! start with and what is said about each change, which `-c` says too.
//! C: server_state.c: srv_state_srv_update(), server.c: srv_update_status()

use hap_core::number::{parse_i32, strtol};
use std::net::IpAddr;

use super::{Global, System};
use crate::diag::Diagnostics;
use crate::proxy::Proxy;
use crate::proxy::server::{Forced, InitState};
use crate::text::cat;

const FMAINT: u8 = 0x01;
const IMAINT: u8 = 0x02;
const CMAINT: u8 = 0x04;
const FDRAIN: u8 = 0x08;
const IDRAIN: u8 = 0x10;
const RMAINT: u8 = 0x20;
/// `CMAINT` only remembers what the line says.
const MAINT: u8 = FMAINT | IMAINT | RMAINT;
const DRAIN: u8 = FDRAIN | IDRAIN;

/// `SRV_ST_*`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operational {
    Stopped,
    Starting,
    Running,
    Stopping,
}

/// One of the two checks of a server, as far as a state file changes it.
#[derive(Debug, Clone)]
pub struct LoadedCheck {
    pub configured: bool,
    pub enabled: bool,
    pub paused: bool,
    pub health: i32,
    rise: i32,
    fall: i32,
    /// `HCHK_STATUS_*` and `CHK_RES_*` of the health check, where the file
    /// gave them.
    pub result: Option<(u8, u8)>,
    /// `port` of the check, 0 for none.
    pub port: u16,
    pub address: Option<IpAddr>,
}

/// What a server starts with in place of what its line configures.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub operational: Operational,
    pub forced_maint: bool,
    pub inherited_maint: bool,
    pub forced_drain: bool,
    pub inherited_drain: bool,
    pub weight: u16,
    /// The port of the server, where the file named one.
    pub port: Option<u16>,
    pub check: LoadedCheck,
    pub agent: LoadedCheck,
    /// Seconds since the last change of state, where the file named one or
    /// the state changed.
    pub changed_ago: Option<i64>,
    /// The age the weight of a slowstart is taken from, which is the file's
    /// also where the change of state starts anew.
    pub weighed_ago: Option<i64>,
    pub down_time: u64,
    pub down_transitions: u64,
    /// The last address, for `init-addr last`.
    pub last_address: Option<Vec<u8>>,
    /// The name is not the configured one.
    pub renamed: bool,
    /// What `srv_set_ssl()` leaves in `use_ssl`.
    pub use_ssl: Option<i8>,
    /// The name of a server which `SRV` records fill, which it keeps until a
    /// record with that target and its port takes it, or for too long.
    pub service_host: Option<Vec<u8>>,
    /// Its line says it is starting while it was down, by the configuration
    /// or by the server it tracks.
    pub started_down: bool,
}

/// Whether `name` can be written as DNS labels (`resolv_str_to_dn_label`).
fn labelled(name: &[u8]) -> bool {
    let name = name.strip_suffix(b".").unwrap_or(name);
    name.split(|&byte| byte == b'.')
        .all(|label| (1..=63).contains(&label.len()))
}

struct Node {
    loaded: Loaded,
    /// Whether anything was done to it.
    touched: bool,
    next: Operational,
    admin: u8,
    next_admin: u8,
    iweight: u16,
    init_state: InitState,
    slowstart: u32,
    backup: bool,
    tracked: Option<(usize, usize)>,
    trackers: Vec<(usize, usize)>,
    /// The `use_ssl` of the line and whether it has a context to switch.
    use_ssl: i8,
    has_ssl: bool,
    mapped: bool,
    /// The names of the backend and the server.
    proxy: Vec<u8>,
    name: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cause {
    None,
    StateFile,
}

/// The servers of all backends while their state files are applied.
pub(crate) struct Servers {
    nodes: Vec<Vec<Node>>,
    /// The usable servers of each backend as of the last change.
    live: Vec<(u32, u32)>,
    /// How often each backend lost its last server.
    downs: Vec<u64>,
}

/// Seconds as `strtol()` read them; one in the future counts as long ago for
/// `slowstart`.
fn over(ago: i64, slowstart: u32) -> bool {
    ago < 0 || ago >= i64::from(slowstart)
}

impl Servers {
    pub(crate) fn new(proxies: &[Proxy]) -> Self {
        let mut nodes: Vec<Vec<Node>> = proxies
            .iter()
            .map(|proxy| proxy.servers.iter().map(|s| Node::new(proxy, s)).collect())
            .collect();
        for (p, proxy) in proxies.iter().enumerate() {
            for (s, server) in proxy.servers.iter().enumerate() {
                if let Some((of, followed)) = server.tracked
                    && let Some(node) = nodes.get_mut(of).and_then(|n| n.get_mut(followed))
                {
                    // Each is put in front of those before it.
                    node.trackers.insert(0, (p, s));
                }
            }
        }
        let downs = vec![0; proxies.len()];
        let live = Vec::new();
        let mut servers = Self { nodes, live, downs };
        servers.live = (0..proxies.len()).map(|p| servers.counts(p)).collect();
        servers
    }

    fn node(&mut self, (p, s): (usize, usize)) -> &mut Node {
        &mut self.nodes[p][s]
    }

    /// The servers load balancing may choose, active and backup
    /// (`srv_willbe_usable`).
    fn counts(&self, proxy: usize) -> (u32, u32) {
        let mut counts = (0, 0);
        for node in &self.nodes[proxy] {
            let up = matches!(node.next, Operational::Running | Operational::Starting);
            if up && node.next_admin & (MAINT | DRAIN) == 0 && node.loaded.weight != 0 {
                if node.backup {
                    counts.1 += 1;
                } else {
                    counts.0 += 1;
                }
            }
        }
        counts
    }

    /// `srv_append_more`
    fn more(&self, at: (usize, usize), forced: bool) -> Vec<u8> {
        let node = &self.nodes[at.0][at.1];
        let mut out = Vec::new();
        if !forced && let Some((p, s)) = node.tracked {
            let followed = &self.nodes[p][s];
            out = cat(&[&b" via "[..], &followed.proxy, b"/", &followed.name]);
        }
        let (active, backup) = self.counts(at.0);
        let on_backup = if backup != 0 && active == 0 {
            " Running on backup."
        } else {
            ""
        };
        let tail = if node.next == Operational::Stopped {
            format!(
                ". {active} active and {backup} backup servers left.{on_backup} 0 sessions \
                 active, 0 requeued, 0 remaining in queue"
            )
        } else {
            format!(
                ". {active} active and {backup} backup servers online.{on_backup} 0 sessions \
                 requeued, 0 total in queue"
            )
        };
        out.extend_from_slice(tail.as_bytes());
        out
    }

    /// `[Backup ]Server backend/name`
    fn label(&self, (p, s): (usize, usize)) -> Vec<u8> {
        let node = &self.nodes[p][s];
        let backup: &[u8] = if node.backup { b"Backup " } else { b"" };
        cat(&[backup, b"Server ", &node.proxy, b"/", &node.name])
    }

    /// ` via backend/name` of the server it tracks, or nothing.
    fn via(&self, (p, s): (usize, usize)) -> Vec<u8> {
        match self.nodes[p][s].tracked {
            Some((p, s)) => {
                let followed = &self.nodes[p][s];
                cat(&[&b" via "[..], &followed.proxy, b"/", &followed.name])
            }
            None => Vec::new(),
        }
    }

    fn say(&self, at: (usize, usize), tail: &[u8], diag: &mut Diagnostics) {
        diag.warning(cat(&[&self.label(at), tail, b"."]));
    }

    /// `_srv_update_status_op`
    fn update_operational(&mut self, at: (usize, usize), cause: Cause, diag: &mut Diagnostics) {
        use Operational as Op;
        let node = self.node(at);
        let (current, next) = (node.loaded.operational, node.next);
        let what: &[u8] = if current != Op::Stopped && next == Op::Stopped {
            b" is DOWN"
        } else if current != Op::Stopping && next == Op::Stopping {
            b" is stopping"
        } else if current != Op::Running && next == Op::Running
            || current != Op::Starting && next == Op::Starting
        {
            self.recalculate(at);
            b" is UP"
        } else {
            return;
        };
        let cause: &[u8] = match cause {
            Cause::None => b"",
            Cause::StateFile => b", changed from server-state after a reload",
        };
        let tail = cat(&[what, cause, &self.more(at, false)]);
        self.say(at, &tail, diag);
    }

    /// `server_recalc_eweight`: a slowstart which is over ends.
    fn recalculate(&mut self, at: (usize, usize)) {
        let node = self.node(at);
        let ago = node.loaded.changed_ago.unwrap_or(0);
        if over(ago, node.slowstart)
            && node.loaded.operational != Operational::Stopped
            && node.next == Operational::Starting
        {
            node.next = Operational::Running;
        }
    }

    /// `_srv_update_status_adm`, of which C keeps quiet while it starts about
    /// going into maintenance or drain.
    fn update_admin(&mut self, at: (usize, usize), diag: &mut Diagnostics) {
        use Operational as Op;
        let tracked_next = {
            let tracked = self.node(at).tracked;
            tracked.map(|t| self.node(t).next)
        };
        let node = self.node(at);
        let (admin, next_admin) = (node.admin, node.next_admin);
        if admin & MAINT == 0 && next_admin & MAINT != 0 {
            let check = &mut node.loaded.check;
            if check.enabled {
                check.paused = true;
                check.health = 0;
            }
            if node.loaded.operational != Op::Stopped {
                node.loaded.check.health = 0;
                node.next = Op::Stopped;
            }
        } else if admin & MAINT != 0 && next_admin & MAINT == 0 {
            let check = &mut node.loaded.check;
            if check.enabled {
                check.paused = false;
                check.health = check.rise;
            }
            node.init();
            let (check, agent) = (&node.loaded.check, &node.loaded.agent);
            if node.init_state == InitState::None
                && tracked_next != Some(Op::Stopped)
                && (!agent.enabled || agent.health >= agent.rise)
                && (!check.enabled || check.health >= check.rise)
            {
                node.next = if tracked_next == Some(Op::Stopping) {
                    Op::Stopping
                } else if node.slowstart > 0 {
                    Op::Starting
                } else {
                    Op::Running
                };
            }
            let up = if node.next == Op::Stopped {
                "DOWN"
            } else {
                "UP"
            };
            let mode = if next_admin & DRAIN != 0 {
                "DRAIN"
            } else {
                "READY"
            };
            let left = if next_admin & IMAINT == 0 && admin & IMAINT != 0 {
                "leaving maintenance"
            } else if next_admin & FMAINT == 0 && admin & FMAINT != 0 {
                "leaving forced maintenance"
            } else {
                ""
            };
            let tail = format!(" is {up}/{mode} ({left})");
            self.say(at, tail.as_bytes(), diag);
            self.recalculate(at);
        } else if next_admin & MAINT != 0 {
            if next_admin & FMAINT == 0 && admin & FMAINT != 0 {
                let via = self.via(at);
                let tail = cat(&[
                    &b" is leaving forced maintenance but remains in maintenance"[..],
                    &via,
                ]);
                self.say(at, &tail, diag);
            }
            if next_admin & RMAINT != 0 && next_admin & IMAINT == 0 && admin & IMAINT != 0 {
                self.say(at, b" remains in forced maintenance", diag);
            }
        }
        let node = self.node(at);
        let (admin, next_admin) = (node.admin, node.next_admin);
        if next_admin & MAINT == 0 {
            if admin & DRAIN != 0 && next_admin & DRAIN == 0 {
                let up = if node.next == Op::Stopped {
                    "DOWN"
                } else {
                    "UP"
                };
                let tail = if admin & FDRAIN != 0 {
                    format!(" is {up} (leaving forced drain)").into_bytes()
                } else {
                    let via = self.via(at);
                    cat(&[
                        format!(" is {up} (leaving drain)").as_bytes(),
                        via.as_slice(),
                    ])
                };
                self.say(at, &tail, diag);
            } else if admin & DRAIN != 0 && next_admin & DRAIN != 0 {
                let tail = if next_admin & FDRAIN == 0 {
                    cat(&[&b" remains in drain mode"[..], &self.via(at)])
                } else {
                    b" remains in forced drain mode".to_vec()
                };
                self.say(at, &tail, diag);
            }
        }
    }

    /// `srv_update_status`
    fn update(&mut self, at: (usize, usize), admin: bool, cause: Cause, diag: &mut Diagnostics) {
        use Operational as Op;
        let had = self.live[at.0];
        let before = self.node(at).loaded.operational;
        if admin {
            self.update_admin(at, diag);
        } else {
            self.update_operational(at, cause, diag);
        }
        let node = self.node(at);
        node.loaded.operational = node.next;
        node.admin = node.next_admin;
        if before != node.next {
            let ago = node.loaded.changed_ago.unwrap_or(0);
            if before == Op::Stopped {
                node.loaded.down_time += u64::try_from(ago).unwrap_or(0);
            } else if node.next == Op::Stopped {
                node.loaded.down_transitions += 1;
            }
            node.loaded.changed_ago = Some(0);
        }
        let now = self.counts(at.0);
        self.live[at.0] = now;
        if had.0 + had.1 != 0 && now == (0, 0) {
            self.downs[at.0] += 1;
        }
    }

    /// `srv_set_stopped`, `srv_set_running` and `srv_set_stopping`, which the
    /// trackers follow.
    fn set(&mut self, at: (usize, usize), to: Operational, cause: Cause, diag: &mut Diagnostics) {
        use Operational as Op;
        let node = self.node(at);
        if node.next_admin & MAINT != 0 {
            return;
        }
        let already = match to {
            Op::Running => matches!(node.next, Op::Starting | Op::Running),
            _ => node.next == to,
        };
        if already {
            return;
        }
        node.touched = true;
        node.next = match to {
            Op::Running if node.slowstart > 0 => Op::Starting,
            other => other,
        };
        self.update(at, false, cause, diag);
        for tracker in self.node(at).trackers.clone() {
            self.set(tracker, to, Cause::None, diag);
        }
    }

    /// `srv_set_admin_flag`
    fn set_flag(&mut self, at: (usize, usize), flag: u8, diag: &mut Diagnostics) {
        let node = self.node(at);
        if node.next_admin & flag != 0 {
            return;
        }
        node.touched = true;
        node.next_admin |= flag;
        self.update(at, true, Cause::None, diag);
        let next = self.node(at).next_admin & !flag;
        if flag & MAINT != 0 && next & MAINT != 0 || flag & DRAIN != 0 && next & DRAIN != 0 {
            return;
        }
        let inherited = if flag & MAINT != 0 { IMAINT } else { IDRAIN };
        for tracker in self.node(at).trackers.clone() {
            self.set_flag(tracker, inherited, diag);
        }
    }

    /// `srv_clr_admin_flag`
    fn clear_flag(&mut self, at: (usize, usize), flag: u8, diag: &mut Diagnostics) {
        let node = self.node(at);
        if node.next_admin & flag == 0 {
            return;
        }
        node.touched = true;
        node.next_admin &= !flag;
        self.update(at, true, Cause::None, diag);
        let next = self.node(at).next_admin;
        if flag & MAINT != 0 && next & MAINT != 0 || flag & DRAIN != 0 && next & DRAIN != 0 {
            return;
        }
        let inherited = if flag & MAINT != 0 { IMAINT } else { IDRAIN };
        for tracker in self.node(at).trackers.clone() {
            self.clear_flag(tracker, inherited, diag);
        }
    }

    /// Applies the fields of one line, which are valid. `param` is the field
    /// at its place among those of a version, `None` for one which is not
    /// there. Returns what did not fit the server, which ends it there.
    pub(crate) fn apply(
        &mut self,
        at: (usize, usize),
        system: &dyn System,
        global: &Global,
        proxies: &mut [Proxy],
        param: &dyn Fn(usize) -> Option<Vec<u8>>,
        diag: &mut Diagnostics,
    ) -> Option<Vec<u8>> {
        use Operational as Op;
        let text = |i: usize| param(i).unwrap_or_default();
        let number = |i: usize| strtol(&text(i), 10).0;
        let (operational, admin) = (number(1), number(2) as u8);
        let fqdn_changed = admin & 0x40 != 0;
        // The inherited states and the change of name are recomputed.
        let admin = admin & !(IDRAIN | IMAINT | RMAINT | 0x40);
        let (uweight, iweight) = (number(3) as u16, number(4) as u16);
        let (rise, fall) = {
            let check = &self.node(at).loaded.check;
            (check.rise, check.fall)
        };
        self.node(at).touched = true;
        self.node(at).loaded.check.health = number(8) as i32;
        match operational as u8 {
            0 => {
                self.node(at).loaded.check.health = 0;
                self.set(at, Op::Stopped, Cause::StateFile, diag);
            }
            1 => {
                let node = self.node(at);
                node.loaded.started_down = node.loaded.operational == Op::Stopped;
                if rise == 1 {
                    self.node(at).loaded.check.health = rise + fall - 1;
                    self.set(at, Op::Running, Cause::None, diag);
                } else {
                    let node = self.node(at);
                    let health = &mut node.loaded.check.health;
                    if *health < 1 || *health >= rise {
                        *health = rise - 1;
                    }
                    node.next = Op::Starting;
                }
            }
            3 => {
                if fall == 1 {
                    self.node(at).loaded.check.health = 0;
                    self.set(at, Op::Stopped, Cause::StateFile, diag);
                } else {
                    let health = &mut self.node(at).loaded.check.health;
                    if *health < rise || *health > rise + fall - 2 {
                        *health = rise;
                    }
                    self.set(at, Op::Stopping, Cause::StateFile, diag);
                }
            }
            _ => {
                self.node(at).loaded.check.health = rise + fall - 1;
                self.set(at, Op::Running, Cause::None, diag);
            }
        }
        let configured = self.node(at).next_admin & CMAINT;
        if admin & CMAINT != configured {
            // The configuration changed, and wins.
            if configured != 0 {
                self.set_flag(at, FMAINT, diag);
            } else {
                self.ready(at, diag);
            }
        } else if admin & FMAINT != 0 && configured == 0 {
            self.set_flag(at, FMAINT, diag);
        } else if admin & FMAINT == 0 && configured != 0 {
            self.ready(at, diag);
        }
        let node = self.node(at);
        if node.next_admin & FMAINT == 0
            && admin & FDRAIN != 0
            && (iweight > 0 || node.iweight == 0)
        {
            self.set_flag(at, FDRAIN, diag);
        }
        let node = self.node(at);
        // `strtol()` of a `long`, as seconds before now.
        node.loaded.changed_ago = Some(number(5));
        node.loaded.weighed_ago = Some(number(5));
        node.loaded.check.result = Some((number(6) as u8, number(7) as u8));
        for (loaded, state) in [
            (&mut node.loaded.check, number(9)),
            (&mut node.loaded.agent, number(10)),
        ] {
            // `CHK_ST_CONFIGURED` and `CHK_ST_ENABLED`
            if loaded.configured && state & 0x02 != 0 && state & 0x04 == 0 {
                loaded.enabled = false;
            }
        }
        if iweight == node.iweight {
            node.loaded.weight = uweight;
        }
        // `server_recalc_eweight(srv, 1)`
        self.recalculate(at);
        self.update(at, false, Cause::None, diag);

        let node = &mut self.nodes[at.0][at.1];
        let server = &mut proxies[at.0].servers[at.1];
        let address = text(0);
        if address != b"-" {
            node.loaded.last_address = Some(address);
        }
        let fqdn = Some(text(13)).filter(|f| !f.starts_with(b"-"));
        let record = Some(text(15)).filter(|r| r.starts_with(b"_"));
        // The name of a server which SRV records name is the record's.
        let configured = server.address.fqdn.clone();
        let service = configured.as_ref().filter(|n| n.starts_with(b"_"));
        match (fqdn, configured.as_ref().filter(|n| !n.starts_with(b"_"))) {
            (Some(fqdn), Some(name)) => {
                if *name != fqdn && fqdn_changed {
                    // `srv_set_fqdn()` changes nothing without `resolvers`;
                    // the flag is set all the same.
                    if server.settings.resolvers.is_some() {
                        server.address.fqdn = Some(fqdn);
                    }
                    node.loaded.renamed = true;
                }
            }
            (Some(fqdn), None) => {
                if let Some(record) = record {
                    let Some(name) = service else {
                        return Some(cat(&[
                            &b"no SRV resolution for server '"[..],
                            &node.name,
                            b"'. Previous state not applied",
                        ]));
                    };
                    if *name != record {
                        return Some(cat(&[
                            &b"SRV record mismatch between configuration ('"[..],
                            name,
                            b"') and state file ('",
                            &record,
                            b") for server '",
                            &node.name,
                            b"'. Previous state not applied",
                        ]));
                    }
                    // `srv_prepare_for_resolution()`
                    if !labelled(&fqdn) {
                        return Some(cat(&[
                            &b"can't allocate memory for DNS resolution for server '"[..],
                            &node.name,
                            b"'",
                        ]));
                    }
                    node.loaded.service_host = Some(fqdn);
                    // The port of such a server stops being mapped.
                    node.mapped = false;
                }
            }
            (None, _) => {}
        }
        let (port, _) = hap_core::number::read_uint(&text(14));
        node.loaded.port = Some(port as u16);
        if let Some(value) = param(16) {
            let value = strtol(&value, 10).0 as i8;
            if node.has_ssl && value != node.use_ssl {
                node.loaded.use_ssl = Some(value);
            }
        }
        check_fields(node, system, global, param)
    }

    fn ready(&mut self, at: (usize, usize), diag: &mut Diagnostics) {
        self.clear_flag(at, FDRAIN, diag);
        self.clear_flag(at, FMAINT, diag);
    }

    fn tree_touched(&self, at: (usize, usize)) -> bool {
        let node = &self.nodes[at.0][at.1];
        node.touched || node.trackers.iter().any(|&t| self.tree_touched(t))
    }

    /// `srv_compute_all_admin_states()`, where a state file has a say: the
    /// trackers of a server in maintenance or drain are put there too.
    fn propagate(&mut self, diag: &mut Diagnostics) {
        for p in 0..self.nodes.len() {
            for s in 0..self.nodes[p].len() {
                let node = &self.nodes[p][s];
                if node.tracked.is_some() || !self.tree_touched((p, s)) {
                    continue;
                }
                let admin = node.next_admin;
                for tracker in node.trackers.clone() {
                    if admin & (MAINT | CMAINT) != 0 {
                        self.set_flag(tracker, IMAINT, diag);
                    }
                    if admin & DRAIN != 0 {
                        self.set_flag(tracker, IDRAIN, diag);
                    }
                }
            }
        }
    }

    /// Gives the servers what they start with.
    pub(crate) fn finish(mut self, proxies: &mut [Proxy], diag: &mut Diagnostics) {
        self.propagate(diag);
        for (proxy, (nodes, downs)) in proxies
            .iter_mut()
            .zip(self.nodes.into_iter().zip(self.downs))
        {
            proxy.server_state.downs = downs;
            for (at, node) in nodes.into_iter().enumerate() {
                if !node.touched {
                    continue;
                }
                let mut loaded = node.loaded;
                loaded.forced_maint = node.admin & FMAINT != 0;
                loaded.inherited_maint = node.admin & IMAINT != 0;
                loaded.forced_drain = node.admin & FDRAIN != 0;
                loaded.inherited_drain = node.admin & IDRAIN != 0;
                if let Some(server) = proxy.servers.get_mut(at) {
                    server.loaded = Some(Box::new(loaded));
                }
            }
        }
    }
}

/// The check and agent addresses and ports of a line, which come last
/// (`srv_update_check_addr_port`, `srv_update_agent_addr_port`).
fn check_fields(
    node: &mut Node,
    system: &dyn System,
    global: &Global,
    param: &dyn Fn(usize) -> Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    // Missing fields at the end are not the empty ones.
    let given = |at: usize, unset: &[u8]| param(at).filter(|value| value != unset);
    let (port, address) = (given(17, b"0"), given(18, b"-"));
    if port.is_some() || address.is_some() {
        if !node.loaded.check.enabled {
            return Some(b"health checks are not enabled on this server".to_vec());
        }
        // C gives `str2sa_range()` no kind of address to accept.
        if let Some(address) = address {
            return Some(cat(&[&b"invalid addr '"[..], &address, b"'"]));
        }
        if let Some(port) = port {
            match parse_i32(&port) {
                None => return Some(b"provided port is not an integer".to_vec()),
                Some(0) if node.mapped => {
                    let why = b"can't unset 'port' since MAPPORTS is in use";
                    return Some(why.to_vec());
                }
                Some(number @ 0..=65535) => node.loaded.check.port = number as u16,
                Some(_) => return Some(b"provided port is invalid".to_vec()),
            }
        }
    }
    let (address, port) = (given(19, b"-"), given(20, b"0"));
    if port.is_none() && address.is_none() {
        return None;
    }
    if !node.loaded.agent.enabled {
        return Some(b"agent checks are not enabled on this server".to_vec());
    }
    let mut parsed = None;
    if let Some(address) = address {
        let gai = global.getaddrinfo;
        let lookup = |name: &[u8], family| system.resolve(name, family, gai);
        match hap_core::addr::parse_ip(&address, None, Some(&lookup)) {
            Some(ip) => parsed = Some(ip),
            None => return Some(cat(&[&b"invalid addr '"[..], &address, b"'"])),
        }
    }
    let port = match port.map(|port| parse_i32(&port)) {
        Some(None) => return Some(b"provided port is not an integer".to_vec()),
        Some(Some(port)) if !(0..=65535).contains(&port) => {
            return Some(b"provided port is invalid".to_vec());
        }
        other => other.flatten(),
    };
    if parsed.is_some() {
        node.loaded.agent.address = parsed;
    }
    if let Some(port) = port {
        node.loaded.agent.port = port as u16;
    }
    None
}

impl Node {
    fn new(proxy: &Proxy, server: &crate::proxy::Server) -> Node {
        let settings = &server.settings;
        let disabled = settings.disabled;
        // What a script has done while it was loaded is there before the file is read.
        let scripted = server.scripted;
        let operational = match scripted.forced {
            Some(Forced::Up) => Operational::Running,
            Some(Forced::NoLb) => Operational::Stopping,
            Some(Forced::Down) => Operational::Stopped,
            None if disabled || settings.starts_down => Operational::Stopped,
            None => Operational::Running,
        };
        let mut admin = if disabled { CMAINT | FMAINT } else { 0 };
        if scripted.drain {
            admin |= FDRAIN;
        }
        let health = match scripted.forced {
            Some(Forced::Down) => 0,
            Some(Forced::Up | Forced::NoLb) => settings.check.rise + settings.check.fall - 1,
            None => settings.added_health,
        };
        let check = LoadedCheck {
            configured: server.check.is_some(),
            enabled: server.check.is_some(),
            paused: disabled,
            health,
            rise: settings.check.rise,
            fall: settings.check.fall,
            result: None,
            port: u16::try_from(settings.check.port).unwrap_or(0),
            address: None,
        };
        let agent = LoadedCheck {
            configured: server.agent.is_some(),
            enabled: server.agent.is_some(),
            paused: false,
            health: 1,
            rise: 1,
            fall: 1,
            result: None,
            port: settings.agent.port as u16,
            address: settings.agent.address,
        };
        Node {
            loaded: Loaded {
                operational,
                forced_maint: false,
                inherited_maint: false,
                forced_drain: scripted.drain,
                inherited_drain: false,
                weight: settings.weight,
                port: None,
                check,
                agent,
                changed_ago: None,
                weighed_ago: None,
                down_time: 0,
                down_transitions: 0,
                last_address: None,
                renamed: false,
                use_ssl: None,
                service_host: None,
                started_down: false,
            },
            touched: false,
            next: operational,
            admin,
            next_admin: admin,
            iweight: settings.weight,
            init_state: settings.init_state,
            slowstart: settings.slow_start,
            backup: settings.backup,
            tracked: server.tracked,
            trackers: Vec::new(),
            use_ssl: settings.ssl.enabled,
            has_ssl: settings.ssl.enabled == 1
                || settings.check.use_ssl == 1
                || settings.ssl.inherited,
            mapped: server.map_ports,
            proxy: proxy.name.clone(),
            name: server.name.to_vec(),
        }
    }

    /// `srv_set_init_state`
    fn init(&mut self) {
        if self.next_admin & (CMAINT | FMAINT) != 0 {
            return;
        }
        let check = &mut self.loaded.check;
        let (next, health) = match self.init_state {
            InitState::None => return,
            InitState::FullyUp => (Operational::Running, check.rise + check.fall - 1),
            InitState::Up => (Operational::Running, check.rise),
            InitState::Down => (Operational::Stopped, check.rise - 1),
            InitState::FullyDown => (Operational::Stopped, 0),
        };
        self.next = next;
        check.health = health;
    }
}
