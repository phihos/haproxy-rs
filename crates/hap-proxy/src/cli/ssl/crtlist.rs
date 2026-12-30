//! `add`, `del` and `show ssl crt-list`.
//! C: ssl_crtlist.c: cli_parse_add_crtlist() and its neighbours

use std::sync::Arc;

use hap_config::bind::{AccessLevel, BindTls, CliBrackets, ClientVerify};
use hap_tls::server::Instance as Served;
use hap_tls::store::{CliLine, Report, Stored, parse_cli_line};

use super::build::{self, Change};
use super::commit::{self, about_line};
use super::state::{Instance, ListEntry, Lock, State, bind_line};
use super::{lock, notice, refused};
use crate::cli::command::{Answer, Args, Client, Dump, PART, Reply};

/// The name of a list: without its trailing slashes.
fn list_name(mut name: &[u8]) -> &[u8] {
    while let Some(shorter) = name.strip_suffix(b"/") {
        name = shorter;
    }
    name
}

/// What a line of `add ssl crt-list` says, checked and ready to be added.
struct Adding {
    list: Vec<u8>,
    certificate: Vec<u8>,
    settings: Option<Arc<BindTls>>,
    filters: Vec<Vec<u8>>,
    /// How the certificate is to be described from now on, when this line is
    /// the first to do so.
    described: Option<Stored>,
}

/// Reads the line, holding the lock, and tells what is wrong with it.
/// `MAXPATHLEN`
const MAX_PATH: usize = 4096;

fn read(
    client: &Client,
    state: &mut State,
    args: &Args<'_>,
    name: &[u8],
) -> Result<Adding, Vec<u8>> {
    let text = |parts: &[&[u8]]| parts.concat();
    let Some(list) = state.lists.get(name) else {
        return Err(text(&[b"crt-list '", name, b"' does not exist!"]));
    };
    let directory = list.directory;
    let global = &client.shared.global;
    let line = match args.payload {
        Some(payload) => {
            if payload.contains(&b'\n') {
                return Err(b"only one line of payload is supported!".to_vec());
            }
            // `CRT_LINESIZE - 1`
            if payload.len() >= 65535 {
                return Err(b"parsing [CLI:1]: line too long, limit is 65535 characters".to_vec());
            }
            let ca_files = &state.ca_files;
            let known = |path: &[u8]| ca_files.get(path).is_some_and(|c| c.file.is_some());
            let mut brackets = CliBrackets {
                global,
                known: &known,
            };
            let mut reports: Vec<Report> = Vec::new();
            parse_cli_line(&mut state.store, &mut reports, payload, &mut brackets)?
        }
        None => Some(CliLine {
            certificate: args.get(4).to_vec(),
            settings: None,
            options: Default::default(),
            filters: Vec::new(),
        }),
    };
    let Some(line) = line else {
        return Err(
            b"'add ssl crtlist' should contain the certificate name in the payload".to_vec(),
        );
    };
    let mut path = line.certificate;
    if !path.starts_with(b"@")
        && !path.starts_with(b"/")
        && let Some(base) = &global.ssl.crt_base
    {
        path = text(&[base, b"/", &path]);
        // `char path[MAXPATHLEN+1]`: one byte more than fits is cut off.
        if path.len() > MAX_PATH + 1 {
            let written = &path[base.len() + 1..];
            return Err(text(&[b"'", written, b"' : path too long"]));
        }
        path.truncate(MAX_PATH);
    }
    let Some(certificate) = state.certificates.get(&path) else {
        return Err(text(&[b"certificate '", &path, b"' does not exist!"]));
    };
    if certificate.parts.certificate.is_none() {
        return Err(text(&[b"certificate '", &path, b"' is empty!"]));
    }
    let options = line.options;
    let mut described = None;
    if state.instances_of_certificate(&path).is_empty()
        && state.servers_of_certificate(&path).is_empty()
        && !certificate.described.from_store
    {
        // Files which the line names are not read while the process runs; C
        // only keeps the names.
        if let [word, ..] = options.unserved()[..] {
            return Err(text(&[b"'", word.as_bytes(), b"' is not served yet"]));
        }
        described = Some(options.clone());
    } else if let Some(how) = certificate.described.differs_from(&options) {
        return Err(text(&[
            b"'",
            &path,
            b"' is already instantiated with incompatible parameters:\n ",
            &how,
        ]));
    }
    let settings = line.settings;
    let list = &state.lists[name];
    if directory {
        if list.entries.iter().any(|e| e.certificate == path) {
            return Err(b"file already exists in this directory!".to_vec());
        }
        if settings.is_some() || !line.filters.is_empty() || options.used {
            return Err(
                b"this is a directory, SSL configuration, crt-store keywords and filters are not \
                  allowed"
                    .to_vec(),
            );
        }
    }
    Ok(Adding {
        list: name.to_vec(),
        certificate: path,
        settings: settings.map(Arc::new),
        filters: line.filters,
        described,
    })
}

/// The answer of an `add`, which holds the lock: an instance for each line
/// that uses the list, one at a time.
struct Add {
    lock: Lock,
    entry: Adding,
    /// The lines, the last to name the list first.
    binds: Vec<usize>,
    next: Option<usize>,
    made: Vec<Option<Arc<Served>>>,
}

impl Add {
    fn instance(&self, state: &State) -> Instance {
        Instance {
            certificate: self.entry.certificate.clone(),
            settings: self.entry.settings.clone(),
            filters: self.entry.filters.clone(),
            default: false,
            entry: Some((self.entry.list.clone(), state.next_entry)),
        }
    }

    fn apply(&mut self) {
        let shared = self.lock.0.clone();
        let mut state = self.lock.state();
        let state = &mut *state;
        if let Some(described) = self.entry.described.take()
            && let Some(certificate) = state.certificates.get_mut(&self.entry.certificate)
        {
            certificate.jwt |= described.jwt;
            certificate.described = described;
            // Nor is it known any longer where it was loaded from.
            certificate.configured = false;
        }
        let id = state.next_entry;
        for (&at, made) in self.binds.iter().zip(std::mem::take(&mut self.made)) {
            // `next_entry` is still `id`.
            let instance = self.instance(state);
            let certificate = state.certificates.get(&self.entry.certificate);
            let Some(data) = certificate.and_then(|c| c.data.as_ref()) else {
                continue;
            };
            let line = &mut state.binds[at];
            let number = line.instances.len();
            let warnings = line.names.add(
                &number,
                &data.certificate,
                &instance.filters,
                false,
                &instance.certificate,
            );
            for warning in warnings {
                let warning = about_line(&shared, line.proxy, line.bind, &warning);
                commit::warn(&shared, &warning);
            }
            line.instances.push(Some(instance));
            if let Some(served) = shared.tls.line(line.proxy, line.bind)
                && let Some(made) = made
            {
                let new = served.replaced(line.names.clone(), [(number, Some(made))]);
                shared.tls.replace(line.proxy, line.bind, Arc::new(new));
            }
        }
        state.next_entry += 1;
        if let Some(list) = state.lists.get_mut(&self.entry.list) {
            list.lines += 1;
            list.entries.push(ListEntry {
                id,
                certificate: self.entry.certificate.clone(),
                line: list.lines,
                settings: self.entry.settings.clone(),
                filters: self.entry.filters.clone(),
            });
        }
    }

    fn step(&mut self, out: &mut Vec<u8>) -> bool {
        let Some(next) = self.next else {
            out.extend_from_slice(
                &[
                    b"Inserting certificate '",
                    &self.entry.certificate[..],
                    b"' in crt-list '",
                    &self.entry.list,
                    b"'",
                ]
                .concat(),
            );
            self.next = Some(0);
            return true;
        };
        if let Some(&at) = self.binds.get(next) {
            out.push(b'.');
            let made = {
                let state = self.lock.state();
                let line = &state.binds[at];
                let instance = self.instance(&state);
                let change = Change {
                    update: self.entry.described.as_ref().and_then(|d| d.ocsp_update),
                    ..Change::default()
                };
                build::instance(&self.lock.0, &state, change, line, &instance)
            };
            match made {
                Ok(made) => self.made.push(made),
                Err(why) => {
                    out.extend_from_slice(&[b"\n", &why[..], b"Failed!\n"].concat());
                    return false;
                }
            }
            self.next = Some(next + 1);
            return true;
        }
        self.apply();
        out.extend_from_slice(b"\nSuccess!\n");
        false
    }
}

pub(super) fn add(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let name = args.get(3);
    if name.is_empty() || args.payload.is_none() && args.get(4).is_empty() {
        return Err(refused(&[
            b"'add ssl crtlist' expects a filename and a certificate name\n",
        ]));
    }
    let name = list_name(name);
    let lock = crate::cli::ssl::state::Lock::take(&client.shared)
        .ok_or_else(|| refused(&[b"Operations on certificates are currently locked!\n"]))?;
    let entry = read(client, &mut lock.state(), args, name)
        .map_err(|why| refused(&[b"Can't edit the crt-list: ", &why, b"\n"]))?;
    let binds = {
        let state = lock.state();
        let list = state.lists.get(name);
        list.map_or_else(Vec::new, |l| l.binds.iter().rev().copied().collect())
    };
    let mut add = Add {
        lock,
        entry,
        binds,
        next: None,
        made: Vec::new(),
    };
    Ok(Reply::Dump(Dump::new(move |out| add.step(out))))
}

/// The instances of an entry, by line and number.
fn instances_of(state: &State, list: &[u8], id: u64) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    for (at, bind) in state.binds.iter().enumerate() {
        for (number, instance) in bind.instances.iter().enumerate() {
            let entry = instance.as_ref().and_then(|i| i.entry.as_ref());
            if entry.is_some_and(|(name, entry)| name == list && *entry == id) {
                found.push((at, number));
            }
        }
    }
    found
}

/// Takes the entry `certificate` names out of the list `name`; the error says
/// why not.
fn remove(
    client: &Client,
    state: &mut State,
    name: &[u8],
    certificate: &[u8],
    number: i64,
) -> Result<(), Vec<u8>> {
    let text = |parts: &[&[u8]]| parts.concat();
    let Some(list) = state.lists.get(name) else {
        return Err(text(&[b"crt-list '", name, b"' does not exist!"]));
    };
    let Some(found) = state.certificates.get(certificate) else {
        return Err(text(&[b"certificate '", certificate, b"' does not exist!"]));
    };
    if found.parts.certificate.is_none() {
        return Err(text(&[b"certificate '", certificate, b"' is empty!"]));
    }
    let entries: Vec<&ListEntry> = list
        .entries
        .iter()
        .filter(|e| e.certificate == certificate)
        .collect();
    if entries.is_empty() {
        return Err(text(&[
            b"certificate '",
            certificate,
            b"' can't be found in crt-list '",
            name,
            b"'!",
        ]));
    }
    let lines: Vec<String> = entries.iter().map(|e| e.line.to_string()).collect();
    let lines = lines.join(", ");
    let chosen = entries
        .iter()
        .find(|e| number == 0 || i64::from(e.line) == number);
    let Some(&chosen) = chosen else {
        return Err(text(&[
            b"found a certificate '",
            certificate,
            b"' but the line number is incorrect, please specify a correct line number preceded \
              by colons (",
            lines.as_bytes(),
            b")!",
        ]));
    };
    if number == 0 && entries.len() > 1 {
        return Err(text(&[
            b"found the certificate '",
            certificate,
            b"' in several entries, please specify a line number preceded by colons (",
            lines.as_bytes(),
            b")!",
        ]));
    }
    let id = chosen.id;
    let instances = instances_of(state, name, id);
    let mut defaults = Vec::new();
    for &(at, instance) in &instances {
        let bind = &state.binds[at];
        let proxy = client.shared.proxies.get(bind.proxy);
        let (_, line) = bind_line(&client.shared.global, proxy, bind.bind);
        let is_default = bind.instances[instance].as_ref().is_some_and(|i| i.default);
        if is_default && !line.tls.strict_sni {
            let place = format!(":{}\n", line.line);
            defaults.extend(text(&[b"\t- ", &line.file, place.as_bytes()]));
        }
    }
    if !defaults.is_empty() {
        return Err(text(&[
            b"certificate '",
            certificate,
            b"' cannot be deleted, it is used as default certificate by the following \
              frontends:\n",
            &defaults,
        ]));
    }
    for (at, instance) in instances {
        let line = &mut state.binds[at];
        line.instances[instance] = None;
        line.names.remove(|&target| target == instance);
        if let Some(served) = client.shared.tls.line(line.proxy, line.bind) {
            let new = served.replaced(line.names.clone(), [(instance, None)]);
            client
                .shared
                .tls
                .replace(line.proxy, line.bind, Arc::new(new));
        }
    }
    if let Some(list) = state.lists.get_mut(name) {
        list.entries.retain(|e| e.id != id);
    }
    Ok(())
}

pub(super) fn delete(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let (name, mut certificate) = (args.get(3), args.get(4));
    if name.is_empty() || certificate.is_empty() {
        return Err(refused(&[
            b"'del ssl crtlist' expects a filename and a certificate name\n",
        ]));
    }
    let lock = lock(client, "delete")?;
    let failed = |why: &[u8]| refused(&[b"Can't delete the entry: ", why, b"\n"]);
    let mut number = 0;
    if let Some(at) = certificate.iter().position(|&c| c == b':') {
        let digits = &certificate[at + 1..];
        let (value, end) = hap_core::number::strtol(digits, 10);
        if end == 0 || end != digits.len() {
            return Err(failed(
                &[b"wrong line number after colons in '", certificate, b"'!"].concat(),
            ));
        }
        number = value;
        certificate = &certificate[..at];
    }
    let name = list_name(name);
    remove(client, &mut lock.state(), name, certificate, number).map_err(|why| failed(&why))?;
    Ok(notice(&[
        b"Entry '",
        certificate,
        b"' deleted in crtlist '",
        name,
        b"'!\n",
    ]))
}

/// The wire form of a protocol list, shown with commas. C ends it with a NUL.
fn protocols(out: &mut Vec<u8>, keyword: &[u8], wire: &[u8]) {
    out.extend_from_slice(keyword);
    let mut rest = wire;
    let mut first = true;
    while let Some((&length, tail)) = rest.split_first() {
        let Some((name, tail)) = tail.split_at_checked(length.into()) else {
            break;
        };
        if !first {
            out.push(b',');
        }
        out.extend_from_slice(name);
        rest = tail;
        first = false;
    }
    out.push(0);
}

const VERSIONS: [&str; 6] = ["", "SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"];

/// The brackets of an entry: the options of its line, then those of its
/// certificate. `dump_crtlist_conf()`
fn options(out: &mut Vec<u8>, settings: Option<&BindTls>, described: &Stored) {
    if settings.is_none() && !described.used {
        return;
    }
    let mut words: Vec<Vec<u8>> = Vec::new();
    if let Some(tls) = settings {
        if let Some(wire) = &tls.npn {
            let mut word = Vec::new();
            protocols(&mut word, b"npn ", wire);
            words.push(word);
        }
        if let Some(wire) = &tls.alpn {
            let mut word = Vec::new();
            let keyword: &[u8] = if wire.is_empty() {
                b"no-alpn"
            } else {
                b"alpn "
            };
            protocols(&mut word, keyword, wire);
            words.push(word);
        }
        if tls.verify_given {
            let mode = match tls.verify {
                ClientVerify::None => "none",
                ClientVerify::Optional => "optional",
                ClientVerify::Required => "required",
            };
            words.push(format!("verify {mode}").into_bytes());
        }
        if tls.no_ca_names {
            words.push(b"no-ca-names".to_vec());
        }
        if tls.early_data {
            words.push(b"allow-0rtt".to_vec());
        }
        let values = [
            ("ca-file", &tls.ca_file),
            ("crl-file", &tls.crl_file),
            ("ciphers", &tls.ciphers),
            ("ciphersuites", &tls.ciphersuites),
            ("curves", &tls.curves),
            ("ecdhe", &tls.ecdhe),
            ("client-sigalgs", &tls.client_sigalgs),
            ("sigalgs", &tls.sigalgs),
        ];
        for (keyword, value) in values {
            if let Some(value) = value {
                words.push([keyword.as_bytes(), b" ", value].concat());
            }
        }
        let limits = [
            ("ssl-min-ver", tls.versions.min),
            ("ssl-max-ver", tls.versions.max),
        ];
        for (keyword, version) in limits {
            let name = VERSIONS.get(usize::from(version)).copied().unwrap_or("");
            if !name.is_empty() {
                words.push(format!("{keyword} {name}").into_bytes());
            }
        }
    }
    if described.used
        && let Some(update) = described.ocsp_update
    {
        let mode = if update { "on" } else { "off" };
        words.push(format!("ocsp-update {mode}").into_bytes());
    }
    out.extend_from_slice(b" [");
    out.extend_from_slice(&words.join(&b' '));
    out.push(b']');
}

pub(super) fn show(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let numbered = args.get(3) == b"-n";
    let name = args.get(if numbered { 4 } else { 3 });
    if numbered && name.is_empty() {
        return Err(refused(&[
            b"'show ssl crt-list -n' expects a filename or a directory\n",
        ]));
    }
    let state = client.shared.tls.certificates.state();
    let mut out = Vec::new();
    if name.is_empty() {
        for name in state.lists.keys() {
            out.extend_from_slice(name);
            out.push(b'\n');
        }
        return Ok(Reply::Output(out));
    }
    let name = list_name(name).to_vec();
    if !state.lists.contains_key(&name) {
        return Err(refused(&[b"didn't find the specified filename\n"]));
    }
    drop(state);
    let shared = client.shared.clone();
    // The entries are numbered as they are made, so the number of the last one
    // shown says where to go on, whatever has been deleted since.
    let mut last = None;
    Ok(Reply::Dump(Dump::new(move |out| {
        let state = shared.tls.certificates.state();
        let Some(list) = state.lists.get(&name) else {
            return false;
        };
        if last.is_none() {
            out.extend_from_slice(&[b"# ", &name[..], b"\n"].concat());
        }
        let from = last.map_or(0, |last| list.entries.partition_point(|e| e.id <= last));
        for entry in &list.entries[from..] {
            if out.len() >= PART {
                return true;
            }
            last = Some(entry.id);
            out.extend_from_slice(&entry.certificate);
            if numbered {
                out.extend_from_slice(format!(":{}", entry.line).as_bytes());
            }
            let described = state.certificates.get(&entry.certificate);
            let described = described.map(|c| c.described.clone()).unwrap_or_default();
            options(out, entry.settings.as_deref(), &described);
            for filter in &entry.filters {
                out.push(b' ');
                out.extend_from_slice(filter);
            }
            out.push(b'\n');
        }
        false
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brackets_show_the_line_then_the_certificate() {
        let shown = |tls: Option<&BindTls>, described: &Stored| {
            let mut out = Vec::new();
            options(&mut out, tls, described);
            out
        };
        let plain = Stored::default();
        assert_eq!(shown(None, &plain), b"");
        let tls = BindTls {
            alpn: Some(b"\x02h2\x08http/1.1".to_vec()),
            verify: ClientVerify::Required,
            verify_given: true,
            ciphers: Some(b"ALL".to_vec()),
            ..BindTls::default()
        };
        // C ends the protocols with a NUL.
        assert_eq!(
            shown(Some(&tls), &plain),
            b" [alpn h2,http/1.1\0 verify required ciphers ALL]"
        );
        let described = Stored {
            used: true,
            ocsp_update: Some(false),
            ..Stored::default()
        };
        assert_eq!(shown(None, &described), b" [ocsp-update off]");
    }

    #[test]
    fn a_list_is_named_without_trailing_slashes() {
        assert_eq!(list_name(b"/a/list//"), b"/a/list");
        assert_eq!(list_name(b"/"), b"");
    }
}
