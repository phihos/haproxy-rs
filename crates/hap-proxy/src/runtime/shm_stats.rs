//! `shm-stats-file`: the counters of what has a `guid`, in a file which all
//! processes using it map, and so keep counting across a reload.
//! C: stats-file.c (`shm_stats_file_*`), counters.c, stats-file-t.h
//!
//! The layout is C's: a header of 672 bytes with one slot per process, then
//! objects of 560 bytes, one per counted thing and thread group. Nothing read
//! from the file is taken for an index or a length without a check.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};

use hap_config::diag::Diagnostics;
use hap_config::global::StateFiles;
use hap_config::proxy::options::Flags;
use hap_config::proxy::{Caps, Proxies, Proxy};
use hap_core::freq::{FreqCtr, tick};
use hap_core::slots::Slots;
use hap_net::{SharedFile, SharedMap, monotonic_ns};
use parking_lot::Mutex;

use super::counters::{Backend, FreqCounter, Frontend, Shareable, epoch_seconds};
use super::shared::ProxyState;

/// `SHM_STATS_FILE_VER_MAJOR` and `_MINOR`.
const VERSION: (u8, u8) = (1, 3);
const HEADER: usize = 672;
const OBJECT: usize = 560;
/// Where in the header.
const GLOBAL_NOW_MS: usize = 4;
const GLOBAL_NOW_NS: usize = 8;
const SLOTS: usize = 24;
const SLOT_COUNT: i32 = 64;
const OBJECTS: usize = 536;
const OBJECTS_SLOTS: usize = 540;
/// Where in an object.
const GUID_LENGTH: usize = 128;
const TGID: usize = 128;
const TYPE: usize = 130;
const USERS: usize = 136;
const DATA: usize = 144;
/// Where in the counters of an object.
const LAST_STATE_CHANGE: usize = 148;
const LAST_SESSION: usize = 320;
const SESSION_RATE: usize = 136;
const CONNECTION_RATE: usize = 184;
const REQUEST_RATE: usize = 196;
const FRONT_SIZE: usize = 352;
const BACK_SIZE: usize = 328;

/// `SHM_STATS_FILE_MAX_OBJECTS`, per thread group.
const MAX_OBJECTS: i32 = 2000;
/// `SHM_STATS_FILE_HEARTBEAT_TIMEOUT`, in milliseconds.
const HEARTBEAT_TIMEOUT: u32 = 60_000;
/// Milliseconds after a reuse failed before the next is tried.
const REUSE_PAUSE: u32 = 50;
/// `BOOT_TIME_WRAP_SEC`
const BOOT_TIME_WRAP: u32 = 20;

static SEGMENT: OnceLock<Arc<Segment>> = OnceLock::new();

/// Where the objects of a GUID are, one per thread group. A listener and a
/// proxy or server go by the flag.
type Objects = HashMap<(Vec<u8>, bool), Box<[usize]>>;

/// The shared file of this process.
#[derive(Debug)]
pub struct Segment {
    map: SharedMap,
    path: Vec<u8>,
    /// The file is of another version: C writes its new objects into it all
    /// the same, without a slot of its own.
    foreign: bool,
    /// The place of this process in the header, -1 without one.
    slot: i32,
    groups: usize,
    /// All thread groups together.
    max_objects: i32,
    /// What makes `CLOCK_MONOTONIC` the clock the processes of the file share.
    offset: u64,
    /// The objects of each GUID and side, by thread group, 0 for none.
    objects: Mutex<Objects>,
    /// When a reuse last failed, 0 for not.
    last_failed: AtomicU32,
    released: AtomicBool,
}

/// The objects which hold the counters of one thing.
#[derive(Debug, Clone)]
pub(crate) struct Attached {
    segment: Arc<Segment>,
    /// Their offsets, by thread group, 0 for none.
    objects: Box<[usize]>,
}

/// What a GUID of the configuration names, as far as the file cares.
enum Named {
    /// With counters only under `option socket-stats`.
    Listener(bool),
    Server,
    Proxy,
}

fn ms_of(ns: u64) -> u32 {
    ((ns / 1_000_000) as u32).max(1)
}

/// The offset a process starting by itself has: its milliseconds wrap 20
/// seconds after boot (`clock_init_process_date`).
fn own_offset(monotonic: u64) -> u64 {
    let ms = (monotonic / 1_000_000) as u32;
    let seconds = (0_u32.wrapping_sub(ms) / 1000).wrapping_sub(BOOT_TIME_WRAP);
    u64::from(seconds) * 1_000_000_000
}

/// The text of an alert about the file.
fn about(before: &str, path: &[u8], after: &str) -> Vec<u8> {
    [before.as_bytes(), b"'", path, b"'", after.as_bytes()].concat()
}

/// `shm_stats_file_prepare()`: opens, maps and takes over the file of
/// `files`, if it names one, and finds the objects of what `proxies` names.
/// False ends the start.
pub fn prepare(
    files: &StateFiles,
    groups: usize,
    proxies: &Proxies,
    diag: &mut Diagnostics,
) -> bool {
    let Some(path) = &files.shm_stats_file else {
        return true;
    };
    let groups = groups.max(1);
    let factor = i32::try_from(groups).unwrap_or(i32::MAX);
    let max_objects = match files.shm_max_objects {
        -1 => MAX_OBJECTS,
        given => given,
    }
    .wrapping_mul(factor);
    let (file, made) = match SharedFile::open(OsStr::from_bytes(path).as_ref()) {
        Ok(opened) => opened,
        Err(error) => {
            let why = format!(": {}", hap_net::error_text(&error));
            diag.alert(about("config: cannot open shm stats file ", path, &why));
            return false;
        }
    };
    if made && file.grow(HEADER).is_err() {
        diag.alert(about("config: unable to resize shm stats file ", path, ""));
        return false;
    }
    // A negative number of objects is a huge size to `mmap`.
    let size = usize::try_from(max_objects)
        .ok()
        .and_then(|n| n.checked_mul(OBJECT))
        .and_then(|n| n.checked_add(HEADER));
    let Some(map) = size.and_then(|size| file.map(size).ok()) else {
        diag.alert(about("config: failed to map shm stats file ", path, ""));
        return false;
    };
    let monotonic = monotonic_ns();
    let mut segment = Segment {
        map,
        path: path.clone(),
        foreign: false,
        slot: -1,
        groups,
        max_objects,
        offset: own_offset(monotonic),
        objects: Mutex::default(),
        last_failed: AtomicU32::new(0),
        released: AtomicBool::new(false),
    };
    let now = monotonic.wrapping_add(segment.offset);
    let map = &segment.map;
    if made {
        map.zero(0, HEADER);
        map.store_u8(0, VERSION.0);
        map.store_u8(1, VERSION.1);
        map.store_u32(GLOBAL_NOW_MS, ms_of(now));
        map.store_u64(GLOBAL_NOW_NS, now);
    } else if (map.load_u8(0), map.load_u8(1)) != VERSION {
        diag.warning(about(
            "config: incompatible map shm stats file version ",
            path,
            "",
        ));
        segment.foreign = true;
    } else {
        segment.offset = map.load_u64(GLOBAL_NOW_NS).wrapping_sub(monotonic);
        segment.publish();
    }
    if !segment.foreign {
        // Without a process which is alive, what the file holds is old.
        if !made {
            segment.reset_if_abandoned();
        }
        let Some(slot) = segment.take_slot() else {
            let why = ", all slots are occupied\n";
            diag.warning(about(
                "config: failed to get shm stats file slot for ",
                path,
                why,
            ));
            return true;
        };
        segment.slot = slot;
        segment.preload(&names(proxies));
    }
    let _ = SEGMENT.set(Arc::new(segment));
    true
}

/// The `guid`s of the listeners of `proxy`, as `bind_generate_guid()` has
/// numbered them.
fn listener_guids(proxies: &Proxies, proxy: &Proxy) -> Vec<Vec<u8>> {
    let mut guids = Vec::new();
    for bind in &proxy.binds {
        let Some(prefix) = &bind.guid_prefix else {
            continue;
        };
        for number in 0.. {
            let guid = [&prefix[..], format!("-{number}").as_bytes()].concat();
            if !proxies.names_listener(&guid) {
                break;
            }
            guids.push(guid);
        }
    }
    guids
}

fn names(proxies: &Proxies) -> HashMap<Vec<u8>, Named> {
    let mut names = HashMap::new();
    for proxy in &proxies.list {
        if let Some(guid) = &proxy.guid {
            names.insert(guid.clone(), Named::Proxy);
        }
        let servers = proxy
            .servers
            .iter()
            .filter_map(|s| s.settings.guid.as_ref());
        names.extend(servers.map(|guid| (guid.clone(), Named::Server)));
        let counted = proxy.options.on.contains(Flags::SOCKET_STATS);
        let listeners = listener_guids(proxies, proxy);
        names.extend(listeners.into_iter().map(|g| (g, Named::Listener(counted))));
    }
    names
}

/// The post-checks which make the counters of what has a `guid`: makes the
/// objects the file has not had. False ends the start.
pub fn add_objects(proxies: &Proxies, diag: &mut Diagnostics) -> bool {
    let Some(segment) = SEGMENT.get() else {
        return true;
    };
    for proxy in proxies.list.iter().filter(|p| !p.disabled) {
        let name = String::from_utf8_lossy(&proxy.name);
        for server in &proxy.servers {
            let Some(guid) = &server.settings.guid else {
                continue;
            };
            if let Err(why) = segment.object(guid, true) {
                let server = String::from_utf8_lossy(&server.name);
                diag.alert(format!(
                    "memory error while setting up shared counters for {name}/{server} server : \
                     {why}"
                ));
                return false;
            }
        }
        let kind = proxy.type_name();
        if let Some(guid) = &proxy.guid {
            let sides = [
                (false, proxy.caps.contains(Caps::FE)),
                (true, proxy.caps.intersects(Caps::FE | Caps::BE)),
            ];
            for (backend, _) in sides.into_iter().filter(|&(_, has)| has) {
                if let Err(why) = segment.object(guid, backend) {
                    diag.alert(format!(
                        "out of memory while setting up shared counters for {kind} {name} : {why}"
                    ));
                    return false;
                }
            }
        }
        if proxy.options.on.contains(Flags::SOCKET_STATS) {
            for guid in listener_guids(proxies, proxy) {
                if let Err(why) = segment.object(&guid, false) {
                    diag.alert(format!(
                        "out of memory while setting up shared listener counters for {kind} \
                         {name} : {why}"
                    ));
                    return false;
                }
            }
        }
    }
    true
}

/// The objects of what `guid` names, if this process uses a shared file which
/// has some.
pub(crate) fn attached(guid: Option<&[u8]>, backend: bool) -> Option<Attached> {
    let segment = SEGMENT.get()?;
    let objects = segment
        .objects
        .lock()
        .get(&(guid?.to_vec(), backend))?
        .clone();
    Some(Attached {
        segment: segment.clone(),
        objects,
    })
}

/// The objects of a listener.
pub(crate) fn listener(guid: &[u8]) -> Option<Attached> {
    attached(Some(guid), false)
}

/// Gives the counters of the proxies and their servers their objects.
pub(crate) fn attach(proxies: &Slots<hap_config::proxy::Proxy>, states: &Slots<ProxyState>) {
    for (at, proxy) in proxies.live() {
        let state = &states[at];
        state.front.attach(attached(proxy.guid.as_deref(), false));
        state.back.attach(attached(proxy.guid.as_deref(), true));
        for (server, run) in proxy.servers.iter().zip(state.servers.iter()) {
            run.counters
                .attach(attached(server.settings.guid.as_deref(), true));
        }
    }
}

/// Forgets the objects of a server which is deleted: C leaves them to it,
/// and one added with the same `guid` gets others.
pub(crate) fn forget(guid: Option<&[u8]>) {
    if let (Some(segment), Some(guid)) = (SEGMENT.get(), guid) {
        segment.objects.lock().remove(&(guid.to_vec(), true));
    }
}

/// As [`attached`], for what is made while the process runs.
pub(crate) fn added(guid: Option<&[u8]>, backend: bool) -> Result<Option<Attached>, String> {
    let (Some(segment), Some(guid)) = (SEGMENT.get(), guid) else {
        return Ok(None);
    };
    segment.object(guid, backend)?;
    Ok(attached(Some(guid), backend))
}

/// `cleanup_shm_stats_file()`: the process ends and gives up its slot.
pub fn release() {
    if let Some(segment) = SEGMENT.get()
        && !segment.released.swap(true, Ordering::AcqRel)
    {
        // Dropping the counters, C adds this process to the users of their
        // objects once more, shifting a signed 32-bit 1.
        let again = 1_i32.wrapping_shl(segment.slot as u32) as i64 as u64;
        for objects in segment.objects.lock().values() {
            for &base in objects.iter().filter(|&&base| base != 0) {
                segment.map.or_u64(base + USERS, again);
            }
        }
        // Without a slot C writes before the first, into the header's padding.
        let slot = SLOTS.wrapping_add_signed(8 * segment.slot as isize);
        segment.map.store_u32(slot + 4, 0);
        segment.map.store_u32(slot, u32::MAX);
    }
}

/// The heartbeat of the slot, once a second (`shm_stats_file_hb`). `None`
/// without a file, `Some(false)` once the slot is no longer this process's.
pub(crate) fn heartbeat() -> Option<bool> {
    let segment = SEGMENT.get().filter(|s| !s.foreign)?;
    let at = SLOTS + 8 * segment.slot as usize + 4;
    let now = segment.now_ms();
    if tick::is_expired(segment.map.load_u32(at), now) {
        return Some(false);
    }
    segment.map.store_u32(at, tick::add(now, HEARTBEAT_TIMEOUT));
    segment.publish();
    Some(true)
}

impl Segment {
    fn now_ns(&self) -> u64 {
        monotonic_ns().wrapping_add(self.offset)
    }

    fn now_ms(&self) -> u32 {
        ms_of(self.now_ns())
    }

    fn now_seconds(&self) -> u32 {
        (self.now_ns() / 1_000_000_000) as u32
    }

    /// Moves the file's clock on to now; it never goes back.
    fn publish(&self) {
        if self.foreign {
            return;
        }
        let now = self.now_ns();
        let mut old = self.map.load_u64(GLOBAL_NOW_NS);
        // No closer than C keeps it: less contention.
        while old < now && (old ^ now) & !0x7fff != 0 {
            match self.map.compare_u64(GLOBAL_NOW_NS, old, now) {
                Ok(()) => break,
                Err(is) if is == old => break,
                Err(is) => old = is,
            }
        }
        let now = ms_of(now);
        let mut old = self.map.load_u32(GLOBAL_NOW_MS);
        while tick::is_before(old, now) {
            match self.map.compare_u32(GLOBAL_NOW_MS, old, now) {
                Ok(()) => break,
                Err(is) if is == old => break,
                Err(is) => old = is,
            }
        }
    }

    fn slot_is_free(&self, slot: i32) -> bool {
        let beat = self.map.load_u32(SLOTS + 8 * slot as usize + 4);
        beat == 0 || tick::is_expired(beat, self.now_ms())
    }

    fn reset_if_abandoned(&self) {
        // Another process adding meanwhile has us look again.
        for _ in 0..64 {
            let objects = self.map.load_u32(OBJECTS);
            if !(0..SLOT_COUNT).all(|slot| self.slot_is_free(slot))
                || self.map.compare_u32(OBJECTS, objects, 0).is_ok()
            {
                return;
            }
        }
    }

    /// `shm_stats_file_get_free_slot`
    fn take_slot(&self) -> Option<i32> {
        for slot in 0..SLOT_COUNT {
            let at = SLOTS + 8 * slot as usize;
            for _ in 0..64 {
                if !self.slot_is_free(slot) {
                    break;
                }
                let beat = self.map.load_u32(at + 4);
                let new = tick::add(self.now_ms(), HEARTBEAT_TIMEOUT);
                if self.map.compare_u32(at + 4, beat, new).is_ok() {
                    self.map.store_u32(at, std::process::id());
                    return Some(slot);
                }
            }
        }
        None
    }

    /// This process's bit among the users of an object. Without a slot C
    /// shifts by -1, which the processor takes for 63.
    fn user(&self) -> u64 {
        1 << (self.slot as u32 & 63)
    }

    /// How many objects the header says there are, as far as they can be.
    fn count(&self) -> usize {
        let count = self.map.load_u32(OBJECTS) as i32;
        count.clamp(0, self.max_objects.max(0)) as usize
    }

    /// `shm_stats_file_preload`: finds what the file holds of the things the
    /// configuration names.
    fn preload(&self, names: &HashMap<Vec<u8>, Named>) {
        let mut objects = self.objects.lock();
        for base in (0..self.count()).map(|n| HEADER + n * OBJECT) {
            if !self.map.holds(base + OBJECT) {
                break;
            }
            let users = self.map.or_u64(base + USERS, self.user());
            let group = usize::from(self.map.load_u16(base + TGID));
            let guid = self.map.text(base, GUID_LENGTH);
            let side = self.map.load_u8(base + TYPE);
            let taken = users != 0
                && (1..=self.groups).contains(&group)
                && match (names.get(&guid), side) {
                    // Kept, though nothing counts there.
                    (Some(Named::Listener(false)), 0) => true,
                    (Some(Named::Listener(true) | Named::Proxy), 0)
                    | (Some(Named::Server | Named::Proxy), 1) => {
                        let sides = objects
                            .entry((guid, side == 1))
                            .or_insert_with(|| vec![0; self.groups].into());
                        sides[group - 1] = base;
                        true
                    }
                    _ => false,
                };
            if !taken {
                self.map.and_u64(base + USERS, !self.user());
            }
        }
    }

    /// The objects of one side of `guid`, one per thread group, making those
    /// it has not, and saying that its state changed now
    /// (`_counters_shared_prepare`).
    fn object(&self, guid: &[u8], backend: bool) -> Result<(), String> {
        let mut objects = self.objects.lock();
        let entry = objects
            .entry((guid.to_vec(), backend))
            .or_insert_with(|| vec![0; self.groups].into());
        for (group, object) in entry.iter_mut().enumerate() {
            if *object != 0 {
                continue;
            }
            let base = self.new_object()?;
            let length = guid.len().min(GUID_LENGTH - 1);
            for (at, &byte) in guid[..length].iter().chain(&[0]).enumerate() {
                self.map.store_u8(base + at, byte);
            }
            self.map.store_u8(base + TYPE, u8::from(backend));
            // Last: whoever looks for objects asks for a group.
            self.map.store_u16(base + TGID, group as u16 + 1);
            *object = base;
        }
        let first = entry.first().copied().unwrap_or(0);
        self.map
            .store_u32(first + DATA + LAST_STATE_CHANGE, self.now_seconds());
        Ok(())
    }

    /// An object nobody alive uses, with what it last counted, or one more
    /// at the end (`shm_stats_file_add_object`).
    fn new_object(&self) -> Result<usize, String> {
        let now = self.now_ms();
        let failed = self.last_failed.load(Ordering::Relaxed);
        if failed == 0 || tick::is_expired(failed.wrapping_add(REUSE_PAUSE), now) {
            if let Some(base) = self.reuse() {
                self.last_failed.store(0, Ordering::Relaxed);
                return Ok(base);
            }
            self.last_failed.store(now, Ordering::Relaxed);
        }
        let path = String::from_utf8_lossy(&self.path);
        let full = || {
            let per_group = self.max_objects / i32::try_from(self.groups).unwrap_or(1).max(1);
            format!(
                "Cannot add additional object to '{path}' file, maximum number already reached \
                 ({per_group}). Adjust \"shm-stats-file-max-objects\" directive if needed."
            )
        };
        let grow = |why: std::io::Error| {
            let why = hap_net::error_text(&why);
            format!("Error when trying to increase shm stats file size for '{path}': {why}")
        };
        for _ in 0..1000 {
            let objects = self.map.load_u32(OBJECTS) as i32;
            if objects < 0 || objects >= self.max_objects {
                return Err(full());
            }
            let slots = self.map.load_u32(OBJECTS_SLOTS) as i32;
            if objects + 1 > slots {
                // Half a power of two more.
                let more = if slots < 2 {
                    slots.wrapping_add(1)
                } else if slots & slots.wrapping_sub(1) == 0 {
                    slots.saturating_add(slots / 2)
                } else {
                    (slots & slots.wrapping_sub(1)).saturating_mul(2)
                };
                let added = usize::try_from(more.wrapping_sub(slots)).unwrap_or(0);
                // Only a damaged header asks for more than can ever be used.
                if added > self.max_objects as usize + 1 {
                    return Err(full());
                }
                self.map.grow(added * OBJECT).map_err(grow)?;
                self.map.add_u32(OBJECTS_SLOTS, added as u32);
            }
            let base = HEADER + objects as usize * OBJECT;
            if !self.map.holds(base + OBJECT) {
                return Err(grow(std::io::ErrorKind::UnexpectedEof.into()));
            }
            self.map.zero(base, OBJECT);
            // Another process may have taken the place meanwhile.
            if self.map.add_u32(OBJECTS, 1) as i32 == objects
                && self.map.compare_u64(base + USERS, 0, self.user()).is_ok()
            {
                return Ok(base);
            }
        }
        Err(full())
    }

    /// `shm_stats_file_reuse_object`
    fn reuse(&self) -> Option<usize> {
        for base in (0..self.count()).map(|n| HEADER + n * OBJECT) {
            if !self.map.holds(base + OBJECT) {
                break;
            }
            let users = self.map.load_u64(base + USERS);
            let used =
                (0..SLOT_COUNT).any(|slot| users & (1 << slot) != 0 && !self.slot_is_free(slot));
            if !used && self.map.compare_u64(base + USERS, users, 0).is_ok() {
                self.map.store_u16(base + TGID, 0);
                if self.map.compare_u64(base + USERS, 0, self.user()).is_ok() {
                    return Some(base);
                }
            }
        }
        None
    }
}

/// One counter of an object: where it is and which field has it.
type Field<T> = (usize, fn(&mut T) -> &mut u64);

const FRONT: [Field<Frontend>; 35] = [
    (0, |c| &mut c.server_aborts),
    (16, |c| &mut c.internal_errors),
    (24, |c| &mut c.failed_rewrites),
    (32, |c| &mut c.bytes.req_in),
    (40, |c| &mut c.bytes.req_out),
    (48, |c| &mut c.bytes.res_in),
    (56, |c| &mut c.bytes.res_out),
    (64, |c| &mut c.denied_responses),
    (72, |c| &mut c.denied_requests),
    (80, |c| &mut c.sessions),
    // Of compression's pairs the second is that of responses.
    (96, |c| &mut c.compressed_in),
    (112, |c| &mut c.compressed_out),
    (128, |c| &mut c.bypassed),
    (152, |c| &mut c.denied_sessions),
    (160, |c| &mut c.denied_connections),
    (168, |c| &mut c.intercepted),
    (176, |c| &mut c.connections),
    (208, |c| &mut c.h1_sessions),
    (216, |c| &mut c.h2_sessions),
    (224, |c| &mut c.h3_sessions),
    (232, |c| &mut c.requests[0]),
    (240, |c| &mut c.requests[1]),
    (248, |c| &mut c.requests[2]),
    (256, |c| &mut c.requests[3]),
    (264, |c| &mut c.cache_hits),
    (272, |c| &mut c.cache_lookups),
    (280, |c| &mut c.cache_hint_hits),
    (288, |c| &mut c.compressed_responses),
    (296, |c| &mut c.responses[0]),
    (304, |c| &mut c.responses[1]),
    (312, |c| &mut c.responses[2]),
    (320, |c| &mut c.responses[3]),
    (328, |c| &mut c.responses[4]),
    (336, |c| &mut c.responses[5]),
    (344, |c| &mut c.failed_requests),
];

const BACK: [Field<Backend>; 35] = [
    (0, |c| &mut c.server_aborts),
    (8, |c| &mut c.client_aborts),
    (16, |c| &mut c.internal_errors),
    (24, |c| &mut c.failed_rewrites),
    (32, |c| &mut c.bytes.req_in),
    (40, |c| &mut c.bytes.req_out),
    (48, |c| &mut c.bytes.res_in),
    (56, |c| &mut c.bytes.res_out),
    (64, |c| &mut c.denied_responses),
    (72, |c| &mut c.denied_requests),
    (80, |c| &mut c.sessions),
    (96, |c| &mut c.compressed_in),
    (112, |c| &mut c.compressed_out),
    (128, |c| &mut c.bypassed),
    (152, |c| &mut c.balanced),
    (160, |c| &mut c.connects),
    (168, |c| &mut c.reuses),
    (176, |c| &mut c.failed_checks),
    (184, |c| &mut c.failed_hana),
    (192, |c| &mut c.down_transitions),
    (200, |c| &mut c.requests),
    (208, |c| &mut c.cache_hits),
    (216, |c| &mut c.cache_lookups),
    (224, |c| &mut c.cache_hint_hits),
    (232, |c| &mut c.compressed_responses),
    (240, |c| &mut c.responses[0]),
    (248, |c| &mut c.responses[1]),
    (256, |c| &mut c.responses[2]),
    (264, |c| &mut c.responses[3]),
    (272, |c| &mut c.responses[4]),
    (280, |c| &mut c.responses[5]),
    (288, |c| &mut c.redispatches),
    (296, |c| &mut c.retries),
    (304, |c| &mut c.failed_responses),
    (312, |c| &mut c.failed_connections),
];

impl Attached {
    fn objects(&self) -> impl Iterator<Item = usize> + '_ {
        let objects = self.objects.iter().filter(|&&base| base != 0);
        objects.map(|&base| base + DATA)
    }

    /// Where the calling thread counts: its group's object.
    fn own(&self) -> Option<usize> {
        let group = crate::runtime::current_thread().group;
        match self.objects.get(group) {
            Some(&base) if base != 0 => Some(base + DATA),
            _ => self.objects().next(),
        }
    }

    fn sum(&self, at: usize) -> u64 {
        let map = &self.segment.map;
        self.objects()
            .fold(0, |sum, data| sum.wrapping_add(map.load_u64(data + at)))
    }

    /// `read_freq_ctr` over all groups.
    fn rate(&self, at: usize) -> u32 {
        let map = &self.segment.map;
        let now = self.segment.now_ms();
        self.objects().fold(0, |sum, data| {
            let counter = FreqCtr {
                tick: map.load_u32(data + at),
                curr: map.load_u32(data + at + 4),
                prev: map.load_u32(data + at + 8),
            };
            sum.wrapping_add(counter.read(now, 1000))
        })
    }

    /// Tells a shared `struct freq_ctr` what `rate` has counted since
    /// `before` (`update_freq_ctr`, `preload_freq_ctr`).
    fn count(&self, at: usize, rate: &FreqCounter, before: &FreqCounter) {
        let Some(tick_at) = self.own().map(|data| data + at) else {
            return;
        };
        let map = &self.segment.map;
        let (curr, prev) = (tick_at + 4, tick_at + 8);
        let now = self.segment.now_ms();
        let (preloaded, events) = rate.news(before);
        if let Some(value) = preloaded {
            map.store_u32(tick_at, now);
            map.store_u32(curr, 0);
            map.store_u32(prev, value);
            return;
        }
        if events == 0 {
            return;
        }
        let events = events as u32;
        // The lowest bit of the tick locks a rotation. C waits for it for
        // ever; a process which died with it held must not stop this one.
        for _ in 0..1000 {
            let tick = map.load_u32(tick_at);
            if now.wrapping_sub(tick) < 1000 {
                break;
            }
            if tick & 1 != 0 || map.compare_u32(tick_at, tick, tick | 1).is_err() {
                std::hint::spin_loop();
                continue;
            }
            let last = map.swap_u32(curr, events);
            let mut start = tick.wrapping_add(1000);
            if now.wrapping_sub(start) >= 1000 {
                // At least two periods were missed.
                map.store_u32(prev, 0);
                start = now;
            } else {
                map.store_u32(prev, last);
            }
            map.store_u32(tick_at, start & !1);
            return;
        }
        map.add_u32(curr, events);
    }

    /// The most recent of the groups' times (`COUNTERS_SHARED_LAST`), as a
    /// date: the file counts on its own clock.
    fn time(&self, at: usize, never: u64) -> u64 {
        let map = &self.segment.map;
        let now = self.segment.now_seconds();
        let latest = self
            .objects()
            .map(|data| map.load_u32(data + at))
            .filter(|&then| then != 0)
            .min_by_key(|&then| now.wrapping_sub(then));
        match latest {
            Some(then) => epoch_seconds().saturating_sub(u64::from(now.wrapping_sub(then))),
            None => never,
        }
    }

    fn set_time(&self, at: usize, date: u64) {
        let ago = epoch_seconds().saturating_sub(date) as u32;
        let then = self.segment.now_seconds().wrapping_sub(ago);
        if let Some(data) = self.own() {
            self.segment.map.store_u32(data + at, then);
        }
    }

    fn clear(&self, size: usize) {
        for data in self.objects() {
            self.segment.map.zero(data, size);
        }
    }

    fn load_fields<T>(&self, fields: &[Field<T>], into: &mut T) {
        for &(at, field) in fields {
            *field(into) = self.sum(at);
        }
    }

    /// Adds what `after` has counted beyond `before`.
    fn store_fields<T: Copy>(&self, fields: &[Field<T>], after: &T, before: &T) {
        let Some(data) = self.own() else {
            return;
        };
        let (mut after, mut before) = (*after, *before);
        for &(at, field) in fields {
            let more = field(&mut after).wrapping_sub(*field(&mut before));
            if more != 0 {
                self.segment.map.add_u64(data + at, more);
            }
        }
    }
}

impl Shareable for Frontend {
    fn load(&mut self, from: &Attached) {
        from.load_fields(&FRONT, self);
        self.session_rate.now.show(from.rate(SESSION_RATE));
        self.conn_rate.now.show(from.rate(CONNECTION_RATE));
        self.request_rate.now.show(from.rate(REQUEST_RATE));
        self.cleared = false;
    }

    fn store(&self, before: &Self, to: &Attached) {
        let nothing = Frontend::default();
        let before = if self.cleared {
            to.clear(FRONT_SIZE);
            &nothing
        } else {
            before
        };
        to.store_fields(&FRONT, self, before);
        to.count(
            SESSION_RATE,
            &self.session_rate.now,
            &before.session_rate.now,
        );
        to.count(CONNECTION_RATE, &self.conn_rate.now, &before.conn_rate.now);
        to.count(
            REQUEST_RATE,
            &self.request_rate.now,
            &before.request_rate.now,
        );
        to.segment.publish();
    }
}

impl Shareable for Backend {
    fn load(&mut self, from: &Attached) {
        from.load_fields(&BACK, self);
        self.session_rate.now.show(from.rate(SESSION_RATE));
        let ages = from.segment.now_seconds();
        self.last_session = from.time(LAST_SESSION, 0);
        self.last_change = from.time(
            LAST_STATE_CHANGE,
            epoch_seconds().saturating_sub(u64::from(ages)),
        );
        self.cleared = false;
    }

    fn store(&self, before: &Self, to: &Attached) {
        let nothing = Backend::default();
        let before = if self.cleared {
            to.clear(BACK_SIZE);
            &nothing
        } else {
            before
        };
        to.store_fields(&BACK, self, before);
        to.count(
            SESSION_RATE,
            &self.session_rate.now,
            &before.session_rate.now,
        );
        if self.last_session != before.last_session && self.last_session != 0 {
            to.set_time(LAST_SESSION, self.last_session);
        }
        if self.last_change != before.last_change && self.last_change != 0 {
            to.set_time(LAST_STATE_CHANGE, self.last_change);
        }
        to.segment.publish();
    }
}
