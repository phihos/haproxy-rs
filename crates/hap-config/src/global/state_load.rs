//! What C says about the state files before it serves them: they are read at
//! the end of `-c` too. Nothing is applied: a start with one is refused.
//! C: server_state.c: apply_server_state(), stats-file.c: apply_stats_file(),
//! shm_stats_file_prepare()

use hap_core::msg;
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::io::{self, ErrorKind, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use hap_core::addr::parse_ip;
use hap_core::number::{atol, parse_i32, strtol};
use hap_core::text::{invalid_name_char, invalid_prefix_char};

use super::{Global, StatsSection, System};
use crate::diag::{Diagnostics, ErrorCode};
use crate::proxy::misc::StateSource;
use crate::proxy::server::Server;
use crate::proxy::{Caps, Proxy};
use crate::text::{cat, os_error};

/// `MAXPATHLEN`
const MAX_PATH: usize = 4096;
/// `LINESIZE`, the buffer `stats-file` lines are read into.
const STATS_LINE: usize = 2048;
/// `SRV_STATE_LINE_MAXLEN`
const STATE_LINE: usize = 2000;

fn path(name: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(name))
}

/// Cuts a file as repeated `fgets()` calls with a buffer of `size` bytes do.
/// A directory opens and gives nothing.
struct Lines<'a> {
    file: Box<dyn Read + 'a>,
    buffer: Vec<u8>,
    at: usize,
    done: bool,
    size: usize,
}

impl<'a> Lines<'a> {
    fn open(system: &'a dyn System, name: &[u8], size: usize) -> io::Result<Self> {
        let file = match system.open(path(name)) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::IsADirectory => Box::new(io::empty()),
            Err(e) => return Err(e),
        };
        Ok(Self {
            file,
            buffer: Vec::new(),
            at: 0,
            done: false,
            size,
        })
    }

    /// The next piece as a C string: it ends at its first NUL.
    fn next(&mut self) -> Option<Vec<u8>> {
        let most = self.size - 1;
        loop {
            let pending = &self.buffer[self.at..];
            let end = pending.iter().take(most).position(|&c| c == b'\n');
            let taken = match end {
                Some(at) => at + 1,
                None if pending.len() >= most => most,
                None if self.done && !pending.is_empty() => pending.len(),
                None if self.done => return None,
                None => {
                    self.buffer.drain(..self.at);
                    self.at = 0;
                    let mut chunk = [0; 4096];
                    match self.file.read(&mut chunk) {
                        Ok(0) | Err(_) => self.done = true,
                        Ok(n) => self.buffer.extend_from_slice(&chunk[..n]),
                    }
                    continue;
                }
            };
            let line = &pending[..taken];
            let line = line.split(|&c| c == 0).next().unwrap_or_default().to_vec();
            self.at += taken;
            return Some(line);
        }
    }
}

/// The type of object a `guid` names, by what `guid_name()` calls it.
fn is_listener(owner: &[u8]) -> bool {
    owner.starts_with(b"listener ")
}

fn is_server(owner: &[u8]) -> bool {
    owner.starts_with(b"server ")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Domain {
    Unset,
    Frontend,
    Backend,
}

/// `parse_header_line()`: false for a line that is not a header. An unknown
/// section keeps the domain there was.
fn header(line: &[u8], domain: &mut Domain) -> bool {
    let last = line.last().copied();
    let (token, rest) = match line.iter().position(|&c| c == b' ') {
        Some(at) => (&line[..at], &line[at + 1..]),
        None => (line, &line[line.len()..]),
    };
    let found = match token {
        b"#fe" => Domain::Frontend,
        b"#be" => Domain::Backend,
        _ => Domain::Unset,
    };
    let first = rest.split(|&c| c == b',').next().unwrap_or_default();
    if rest.is_empty()
        || token.len() == 1
        || last != Some(b',')
        || (first != b"guid" && found != Domain::Unset)
    {
        *domain = Domain::Unset;
        return false;
    }
    if found != Domain::Unset {
        *domain = found;
    }
    true
}

/// `apply_stats_file()`: what it warns about, and what it reads for the
/// runtime to put into the counters of those which have the GUIDs.
pub(crate) fn stats_file(
    system: &dyn System,
    name: &[u8],
    guids: &[(Vec<u8>, Vec<u8>)],
    diag: &mut Diagnostics,
) -> Vec<StatsSection> {
    let mut sections: Vec<StatsSection> = Vec::new();
    let about = |head: &[u8], tail: &str| cat(&[head, name, tail.as_bytes()]);
    let Ok(mut lines) = Lines::open(system, name, STATS_LINE) else {
        diag.warning(about(
            b"config: Can't load stats-file '",
            "': cannot open file.",
        ));
        return sections;
    };
    let guids: HashMap<&[u8], &[u8]> = guids
        .iter()
        .map(|(guid, owner)| (guid.as_slice(), owner.as_slice()))
        .collect();
    let invalid = about(b"config: Invalid stats-file format in file '", "'.");
    let mut valid = false;
    let mut domain = Domain::Unset;
    let mut number = 0u64;
    while let Some(line) = lines.next() {
        number += 1;
        let line = line.strip_suffix(b"\n").unwrap_or(&line);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() || line.starts_with(b"//") {
            continue;
        }
        if line[0] == b'#' {
            // `parse_header_line()` strips the line end once more.
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if !header(line, &mut domain) {
                if !valid {
                    diag.warning(&invalid);
                    break;
                }
                let head = msg!(
                    "config: Ignored stats-file header line '{}' in file '",
                    number
                );
                diag.warning(about(&head, "'."));
            } else if let Some(columns) = columns_of(line) {
                sections.push(StatsSection {
                    backend: domain == Domain::Backend,
                    columns,
                    lines: Vec::new(),
                });
            }
            valid = true;
        } else if domain != Domain::Unset {
            let guid = line.split(|&c| c == b',').next().unwrap_or_default();
            let fits = !guid.is_empty()
                && guid.len() <= 127
                && invalid_name_char(guid).is_none()
                && guids.get(guid).is_none_or(|owner| {
                    (!is_listener(owner) || domain == Domain::Frontend)
                        && (!is_server(owner) || domain == Domain::Backend)
                });
            if !fits {
                let head = msg!("config: Ignored stats-file line {} in file '", number);
                diag.warning(about(&head, "'."));
            } else if let Some(section) = sections.last_mut()
                && guids.contains_key(guid)
            {
                section.lines.push(line.to_vec());
            }
        } else if !valid {
            diag.warning(&invalid);
            break;
        }
    }
    sections
}

/// The columns a header names which starts a section of its own: one of an
/// unknown section leaves what was there.
fn columns_of(line: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (token, rest) = line.split_at(line.iter().position(|&c| c == b' ')?);
    if token != b"#fe" && token != b"#be" {
        return None;
    }
    let mut names = rest.get(1..)?.split(|&c| c == b',').map(<[u8]>::to_vec);
    names.next();
    Some(names.collect())
}

/// `srv_state_get_filepath()`
fn state_path(base: Option<&[u8]>, name: &[u8]) -> Option<Vec<u8>> {
    match base {
        Some(base) if !name.starts_with(b"/") => {
            let separator: &[u8] = if base.ends_with(b"/") { b"" } else { b"/" };
            let full = cat(&[base, separator, name]);
            (full.len() < MAX_PATH).then_some(full)
        }
        // C cuts a name without a base short and takes it as it then is.
        _ => Some(name[..name.len().min(MAX_PATH - 1)].to_vec()),
    }
}

/// One line of a state file.
struct StateLine {
    params: Vec<Vec<u8>>,
}

impl StateLine {
    fn param(&self, at: usize) -> &[u8] {
        self.params.get(at).map_or(b"", Vec::as_slice)
    }
}

/// `srv_state_parse_line()`: `Err` for a corrupted line, `None` for one that
/// says nothing.
fn state_line(line: &[u8]) -> Result<Option<StateLine>, ()> {
    let Some(line) = line.strip_suffix(b"\n") else {
        return Err(());
    };
    let blank = |c: u8| c == b' ' || c == b'\t';
    let start = line.iter().position(|&c| !blank(c)).unwrap_or(line.len());
    let line = &line[start..];
    if line.is_empty() || line[0] == b'#' {
        return Ok(None);
    }
    let mut params = Vec::new();
    let mut at = 0;
    // At most 25 fields; each ends at one blank, and further ones are skipped.
    while at < line.len() && params.len() < 25 {
        while at < line.len() && blank(line[at]) {
            at += 1;
        }
        let from = at;
        while at < line.len() && !blank(line[at]) {
            at += 1;
        }
        params.push(line[from..at].to_vec());
        at += 1;
    }
    if params.len() < 20 {
        return Err(());
    }
    Ok(Some(StateLine { params }))
}

/// The lines of one file, by C's key "backend server".
type Stored = BTreeMap<Vec<u8>, StateLine>;

fn atoi(text: &[u8]) -> i64 {
    i64::from(atol(text) as i32)
}

/// `srv_state_parse_and_store_line()`. `proxy` is the backend a local file
/// belongs to.
fn store(line: StateLine, proxy: Option<&Proxy>, stored: &mut Stored, diag: &mut Diagnostics) {
    let mut backend = line.param(1).to_vec();
    if let Some(proxy) = proxy {
        let same_id = atoi(line.param(0)) == i64::from(proxy.uuid as i32);
        let same_name = proxy.name == line.param(1);
        if !same_id && !same_name {
            return;
        }
        if !same_id {
            let message = [
                b"Proxy '",
                &proxy.name[..],
                b"': backend ID mismatch: from server state file: '",
                line.param(0),
                b"', from running config '",
                proxy.uuid.to_string().as_bytes(),
                b"'",
            ]
            .concat();
            diag.warning(message);
        } else if !same_name {
            let message = [
                b"Proxy '",
                &proxy.name[..],
                b"': backend name mismatch: from server state file: '",
                line.param(1),
                b"', from running config '",
                &proxy.name,
                b"'",
            ]
            .concat();
            diag.warning(message);
            // `PR_O_FORCED_ID`
            if atoi(line.param(15)) & 0x80 == 0 {
                return;
            }
        }
        backend = proxy.name.clone();
    }
    let key = cat(&[&backend, b" ", line.param(3)]);
    stored.entry(key).or_insert(line);
}

/// Why a file was not read to its end.
enum Unread {
    Open(io::Error),
    /// Said already.
    Refused,
}

/// Reads a state file into `stored`, saying what is wrong with it. `subject`
/// starts the messages and `what` names the file in them.
fn read_state(
    system: &dyn System,
    name: &[u8],
    (subject, what): (&[u8], &str),
    proxy: Option<&Proxy>,
    stored: &mut Stored,
    diag: &mut Diagnostics,
) -> Result<(), Unread> {
    let mut lines = Lines::open(system, name, STATE_LINE).map_err(Unread::Open)?;
    let about =
        |head: &[u8], tail: &[u8]| cat(&[subject, head, what.as_bytes(), b" '", name, tail]);
    let Some(first) = lines.next() else {
        diag.notice(about(b"Empty ", b"'."));
        return Err(Unread::Refused);
    };
    let (version, used) = strtol(&first, 10);
    if used == 0 || first.get(used) != Some(&b'\n') || version != 1 {
        diag.warning(about(b"Can't get version of the ", b"'."));
        return Err(Unread::Refused);
    }
    let mut number = 1u64;
    while let Some(line) = lines.next() {
        match state_line(&line) {
            Ok(Some(line)) => store(line, proxy, stored, diag),
            Ok(None) => {}
            Err(()) => {
                let tail = msg!("' at line {}.", number);
                diag.warning(about(b"corrupted ", &tail));
                return Err(Unread::Refused);
            }
        }
        number += 1;
    }
    Ok(())
}

/// A number as `strtol()` leaves it, `None` for no digits or `ERANGE`.
fn number(text: &[u8]) -> Option<i64> {
    let (value, used) = strtol(text, 10);
    (used != 0 && value != i64::MAX && value != i64::MIN).then_some(value)
}

/// The checks of `srv_state_srv_update()`: what is wrong with the fields.
fn refused(line: &StateLine) -> Vec<u8> {
    // What follows the backend and server names, as `params` of the C
    // function counts.
    let param = |at: usize| line.param(at + 4);
    let mut message = Vec::new();
    let mut check = |at: usize, name: &str, ok: bool| {
        if !ok {
            let head = msg!(", invalid {} value '", name);
            message.extend(cat(&[head.as_slice(), param(at), b"'"]));
        }
    };
    let among = |at: usize, fits: &dyn Fn(i64) -> bool| number(param(at)).is_some_and(fits);
    // The enums of both states are one byte wide.
    check(1, "srv_op_state", among(1, &|v| v as u8 <= 3));
    // The inherited states and `SRV_ADMF_FQDN_CHANGED` are recomputed.
    let admin = |v: i64| matches!(v as u8 & !0x72, 0 | 0x01 | 0x04 | 0x05 | 0x0c | 0x08);
    check(2, "srv_admin_state", among(2, &admin));
    let weight = |v: i64| v as u32 <= 256;
    check(3, "srv_uweight", among(3, &weight));
    check(4, "srv_iweight", among(4, &weight));
    check(5, "srv_last_time_change", among(5, &|_| true));
    let status = |v: i64| (1..=20).contains(&(v as i16));
    check(6, "srv_check_status", among(6, &status));
    let result = |v: i64| (0..=4).contains(&(v as u32));
    check(7, "srv_check_result", among(7, &result));
    check(8, "srv_check_health", among(8, &|_| true));
    let state = |v: i64| v as i32 & !0x1f == 0;
    check(9, "srv_check_state", among(9, &state));
    check(10, "srv_agent_state", among(10, &state));
    let flag = |v: i64| matches!(v as i32, 0 | 1);
    check(11, "bk_f_forced_id", among(11, &flag));
    check(12, "srv_f_forced_id", among(12, &flag));
    let fqdn = param(13);
    let fqdn_fits =
        fqdn.starts_with(b"-") || (fqdn.len() <= 255 && invalid_prefix_char(fqdn).is_none());
    check(13, "srv_fqdn", fqdn_fits);
    let (port, _) = hap_core::number::read_uint(param(14));
    check(14, "srv_port", port <= 65535);
    message
}

/// What the rest of `srv_state_srv_update()` complains about once the fields
/// are accepted and it applies them: the first thing that does not fit the
/// server as it is configured.
fn misfit(
    system: &dyn System,
    global: &Global,
    server: &Server,
    line: &StateLine,
) -> Option<Vec<u8>> {
    // Missing fields at the end are not the empty ones.
    let param = |at: usize| line.params.get(at + 4).map(Vec::as_slice);
    let given = |at: usize, unset: &[u8]| param(at).filter(|&value| value != unset);

    let fqdn = line.param(17);
    let record = line.param(19);
    let hostname = server.address.fqdn.as_deref();
    // The port of a server that SRV records name stops being mapped.
    let mut mapped = server.map_ports;
    if !fqdn.starts_with(b"-") && record.starts_with(b"_") {
        let srv = hostname.filter(|name| name.starts_with(b"_"));
        match srv {
            None if hostname.is_none() => {
                let head = b"no SRV resolution for server '";
                return Some(cat(&[head, &server.name, b"'. Previous state not applied"]));
            }
            Some(name) if name != record => {
                return Some(cat(&[
                    b"SRV record mismatch between configuration ('",
                    name,
                    b"') and state file ('",
                    record,
                    b") for server '",
                    &server.name,
                    b"'. Previous state not applied",
                ]));
            }
            Some(_) => mapped = false,
            None => {}
        }
    }

    let (port, address) = (given(17, b"0"), given(18, b"-"));
    if port.is_some() || address.is_some() {
        if !server.settings.check.enabled {
            return Some(b"health checks are not enabled on this server".to_vec());
        }
        // C gives `str2sa_range()` no kind of address to accept.
        if let Some(address) = address {
            return Some(cat(&[b"invalid addr '", address, b"'"]));
        }
        if let Some(port) = port {
            match parse_i32(port) {
                None => return Some(b"provided port is not an integer".to_vec()),
                Some(0) if mapped => {
                    let why = b"can't unset 'port' since MAPPORTS is in use";
                    return Some(why.to_vec());
                }
                Some(0..=65535) => {}
                Some(_) => return Some(b"provided port is invalid".to_vec()),
            }
        }
    }

    let (address, port) = (given(19, b"-"), given(20, b"0"));
    if port.is_none() && address.is_none() {
        return None;
    }
    if !server.settings.agent.enabled {
        return Some(b"agent checks are not enabled on this server".to_vec());
    }
    if let Some(address) = address {
        let gai = global.getaddrinfo;
        let lookup = |name: &[u8], family| system.resolve(name, family, gai);
        if parse_ip(address, None, Some(&lookup)).is_none() {
            return Some(cat(&[b"invalid addr '", address, b"'"]));
        }
    }
    match port.map(parse_i32) {
        Some(None) => Some(b"provided port is not an integer".to_vec()),
        Some(Some(port)) if !(0..=65535).contains(&port) => {
            Some(b"provided port is invalid".to_vec())
        }
        _ => None,
    }
}

/// `srv_state_px_update()`: takes the lines of the servers of `proxy` out of
/// `stored` and says which are refused.
fn update(
    system: &dyn System,
    global: &Global,
    proxy: &Proxy,
    stored: &mut Stored,
    diag: &mut Diagnostics,
) {
    for server in &proxy.servers {
        let key = cat(&[&proxy.name, b" ", &server.name]);
        let Some(line) = stored.remove(&key) else {
            continue;
        };
        let mut how = "application failed";
        let mut why = refused(&line);
        if why.is_empty()
            && let Some(misfit) = misfit(system, global, server, &line)
        {
            how = "partially applied";
            why = [&b", "[..], &misfit].concat();
        }
        if !why.is_empty() {
            let head = msg!("server-state {} for server '", how);
            let message = [head.as_slice(), &proxy.name, b"/", &server.name, b"'", &why].concat();
            diag.warning(message);
        }
    }
}

/// `apply_server_state()`
pub(crate) fn server_state(
    system: &dyn System,
    global: &Global,
    proxies: &[Proxy],
    diag: &mut Diagnostics,
) {
    let files = &global.state_files;
    let base = files.server_state_base.as_deref();
    let mut shared = Stored::new();
    let mut shared_read = false;
    if let Some(name) = &files.server_state_file {
        match state_path(base, name) {
            None => diag.warning("config: Can't load global server state file: file too long."),
            Some(name) => {
                let about = (&b"config: "[..], "global server state file");
                match read_state(system, &name, about, None, &mut shared, diag) {
                    Ok(()) => shared_read = true,
                    Err(Unread::Refused) => {}
                    Err(Unread::Open(error)) => {
                        let tail = [b"': ", os_error(&error).as_bytes()].concat();
                        let head = b"config: Can't open global server state file '";
                        let message = cat(&[head, &name, &tail]);
                        if error.kind() == ErrorKind::NotFound {
                            diag.notice(message);
                        } else {
                            diag.warning(message);
                        }
                    }
                }
            }
        }
    }
    let backends = proxies
        .iter()
        .filter(|p| p.caps.contains(Caps::BE) && !p.disabled && !p.servers.is_empty());
    for proxy in backends {
        match proxy.server_state.source {
            StateSource::None => {}
            StateSource::Global => {
                if shared_read {
                    update(system, global, proxy, &mut shared, diag);
                }
            }
            StateSource::Local => local_state(system, global, proxy, diag),
        }
    }
}

fn local_state(system: &dyn System, global: &Global, proxy: &Proxy, diag: &mut Diagnostics) {
    let base = global.state_files.server_state_base.as_deref();
    let subject = cat(&[b"Proxy '", &proxy.name, b"': "]);
    let name = proxy
        .server_state
        .file_name
        .as_deref()
        .unwrap_or(&proxy.name);
    let Some(name) = state_path(base, name) else {
        diag.warning(cat(&[
            &subject,
            b"Can't load local server state file: file too long.",
        ]));
        return;
    };
    let mut stored = Stored::new();
    let about = (subject.as_slice(), "server state file");
    match read_state(system, &name, about, Some(proxy), &mut stored, diag) {
        Ok(()) => {}
        Err(Unread::Refused) => return,
        Err(Unread::Open(error)) => {
            let text = os_error(&error);
            let message = cat(&[
                &subject,
                b"Can't open server state file '",
                &name,
                b"': ",
                text.as_bytes(),
                b".",
            ]);
            if error.kind() == ErrorKind::NotFound {
                diag.notice(message);
            } else {
                diag.warning(message);
            }
            return;
        }
    }
    update(system, global, proxy, &mut stored, diag);
    // What is left, in the order of C's tree of hashes.
    let mut left: Vec<_> = stored
        .iter()
        .map(|(key, line)| (hap_core::hash::xxh3(key, 0), line))
        .collect();
    left.sort_by_key(|&(hash, _)| hash);
    for (_, line) in left {
        let message = [
            &subject,
            &b"can't find server '"[..],
            line.param(3),
            b"' in backend '",
            &proxy.name,
            b"'",
        ]
        .concat();
        diag.warning(message);
    }
}

/// `shm_stats_file_prepare()`: whether the file could be opened, and whether
/// one that is there has our version. It is not created here.
pub(crate) fn shm_stats_file(
    system: &dyn System,
    name: &[u8],
    diag: &mut Diagnostics,
) -> ErrorCode {
    let cannot = |diag: &mut Diagnostics, error: &io::Error| {
        let text = os_error(error);
        diag.alert(cat(&[
            b"config: cannot open shm stats file '",
            name,
            b"': ",
            text.as_bytes(),
        ]));
        ErrorCode::ALERT_FATAL
    };
    match system.is_dir(path(name)) {
        Ok(true) => cannot(diag, &io::Error::from_raw_os_error(21)),
        Ok(false) => {
            let mut version = [0; 2];
            let read = system
                .open(path(name))
                .and_then(|mut file| file.read_exact(&mut version));
            // `SHM_STATS_FILE_VER_MAJOR` and `_MINOR`
            if read.is_ok() && version != [1, 3] {
                diag.warning(cat(&[
                    b"config: incompatible map shm stats file version '",
                    name,
                    b"'",
                ]));
                return ErrorCode::WARN;
            }
            ErrorCode::empty()
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let parent = path(name).parent().filter(|p| !p.as_os_str().is_empty());
            match parent.map(|parent| system.is_dir(parent)) {
                Some(Ok(false)) => cannot(diag, &io::Error::from_raw_os_error(20)),
                Some(Err(error)) => cannot(diag, &error),
                _ => ErrorCode::empty(),
            }
        }
        Err(error) => cannot(diag, &error),
    }
}

#[cfg(test)]
mod tests;
