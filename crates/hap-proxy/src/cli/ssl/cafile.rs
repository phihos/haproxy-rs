//! `new`, `add`, `set`, `commit`, `abort`, `del` and `show` of `ssl ca-file`
//! and `ssl crl-file`.
//! C: ssl_ckch.c: cli_parse_set_cafile() and its neighbours

use std::sync::Arc;

use hap_config::bind::AccessLevel;
use hap_tls::store::{CaFile, CaKind, CaObject};
use hap_tls::x509::crl_text;

use super::commit::{self, What};
use super::show;
use super::state::{CaEntry, State};
use super::{file, level_or_memory, lock, notice, refused};
use crate::cli::command::{Answer, Args, Client, Reply};

/// How the two kinds differ in what their commands say.
struct Kind {
    kind: CaKind,
    /// `ca-file` or `crl-file`
    word: &'static str,
    /// `CA file` or `CRL file`
    name: &'static str,
    /// `CA` or `CRL`
    short: &'static str,
}

const CA: Kind = Kind {
    kind: CaKind::Certificates,
    word: "ca-file",
    name: "CA file",
    short: "CA",
};

const CRL: Kind = Kind {
    kind: CaKind::RevocationLists,
    word: "crl-file",
    name: "CRL file",
    short: "CRL",
};

impl Kind {
    fn revocations(&self) -> bool {
        self.kind == CaKind::RevocationLists
    }

    fn change<'a>(&self, state: &'a mut State) -> &'a mut Option<(Vec<u8>, Arc<CaFile>)> {
        if self.revocations() {
            &mut state.crl_change
        } else {
            &mut state.ca_change
        }
    }

    fn transaction<'a>(&self, state: &'a State) -> Option<&'a (Vec<u8>, Arc<CaFile>)> {
        if self.revocations() {
            state.crl_change.as_ref()
        } else {
            state.ca_change.as_ref()
        }
    }
}

fn create(client: &mut Client, args: &Args<'_>, kind: &Kind) -> Answer {
    client.require(AccessLevel::Admin)?;
    let expected = format!("'new ssl {}' expects a filename\n", kind.word);
    let path = file(args, 3, &expected)?;
    let lock = lock(client, &format!("create a {}", kind.name))?;
    let mut state = lock.state();
    if state.ca_files.contains_key(path) {
        let name = format!("{} '", kind.name);
        return Err(refused(&[name.as_bytes(), path, b"' already exists!\n"]));
    }
    let entry = CaEntry {
        kind: kind.kind,
        file: None,
    };
    state.ca_files.insert(path.to_vec(), entry);
    let done = format!("New {} created '", kind.name);
    Ok(notice(&[done.as_bytes(), path, b"'!\n"]))
}

/// `set`, and with `append` `add`, of which there is none for CRL files.
fn change(client: &mut Client, args: &Args<'_>, kind: &Kind, append: bool) -> Answer {
    client.require(AccessLevel::Admin)?;
    let name = args.get(3);
    let Some(payload) = args.payload.filter(|_| !name.is_empty()) else {
        let what = if kind.revocations() { "CRLs" } else { "CAs" };
        let text = format!(
            "'set ssl {}' expects a filename and {what} as a payload\n",
            kind.word
        );
        return Err(refused(&[text.as_bytes()]));
    };
    let lock = lock(client, &format!("update the {}", kind.name))?;
    let mut state = lock.state();
    let failed = |why: &[u8]| refused(&[why, b"Can't update ", name, b"!\n"]);
    let pending = kind.transaction(&state).cloned();
    if let Some((path, _)) = &pending
        && path != name
    {
        return Err(failed(
            &[
                b"The ongoing transaction is about '",
                &path[..],
                b"' but you are trying to set '",
                name,
                b"'\n",
            ]
            .concat(),
        ));
    }
    let Some(entry) = state.ca_files.get(name) else {
        let text = format!(
            "Can't replace a {} which is not referenced by the configuration!\n",
            kind.name
        );
        return Err(failed(text.as_bytes()));
    };
    let base = pending
        .as_ref()
        .map(|(_, file)| file)
        .or(entry.file.as_ref());
    let mut new = match base.filter(|_| append) {
        Some(file) => CaFile::clone(file),
        None => CaFile::new(entry.kind),
    };
    if !new.add_payload(payload) {
        return Err(failed(b"Invalid payload\n"));
    }
    let done = if pending.is_some() {
        "updated"
    } else {
        "created"
    };
    let done = format!("transaction {done} for {} ", kind.short);
    let answer = notice(&[done.as_bytes(), name, b"!\n"]);
    *kind.change(&mut state) = Some((name.to_vec(), Arc::new(new)));
    Ok(answer)
}

fn apply(client: &mut Client, args: &Args<'_>, kind: &Kind) -> Answer {
    client.require(AccessLevel::Admin)?;
    // C names the CA file command for both.
    let name = file(args, 3, "'commit ssl ca-file' expects a filename\n")?;
    let lock = lock(client, &format!("commit the {}", kind.name))?;
    let failed = |why: &[u8]| refused(&[why, b"Can't commit ", name, b"!\n"]);
    let pending = kind
        .transaction(&lock.state())
        .map(|(path, _)| path.clone());
    let Some(path) = pending else {
        return Err(failed(b"No ongoing transaction! !\n"));
    };
    if path != name {
        return Err(failed(
            &[
                b"The ongoing transaction is about '",
                &path[..],
                b"' but you are trying to set '",
                name,
                b"'\n",
            ]
            .concat(),
        ));
    }
    let revocations = kind.revocations();
    Ok(commit::run(lock, What::Ca { path, revocations }))
}

fn abort(client: &mut Client, args: &Args<'_>, kind: &Kind) -> Answer {
    client.require(AccessLevel::Admin)?;
    let expected = format!("'abort ssl {}' expects a filename\n", kind.word);
    let name = file(args, 3, &expected)?;
    let lock = lock(client, "abort")?;
    let mut state = lock.state();
    let Some((path, _)) = kind.transaction(&state) else {
        return Err(refused(&[b"No ongoing transaction!\n"]));
    };
    if path != name {
        return Err(refused(&[
            b"The ongoing transaction is about '",
            path,
            b"' but you are trying to abort a transaction for '",
            name,
            b"'\n",
        ]));
    }
    *kind.change(&mut state) = None;
    Ok(notice(&[
        b"Transaction aborted for certificate '",
        name,
        b"'!\n",
    ]))
}

fn delete(client: &mut Client, args: &Args<'_>, kind: &Kind) -> Answer {
    client.require(AccessLevel::Admin)?;
    let expected = format!("'del ssl {}' expects a {} name\n", kind.word, kind.name);
    let name = file(args, 3, &expected)?;
    let lock = lock(client, &format!("delete the {}", kind.name))?;
    let mut state = lock.state();
    let cannot = |why: &[u8]| {
        let start = format!("Can't remove the {}: ", kind.name);
        refused(&[start.as_bytes(), why])
    };
    let quoted = |before: &str, after: &str| [before.as_bytes(), name, after.as_bytes()].concat();
    if kind
        .transaction(&state)
        .is_some_and(|(path, _)| path == name)
    {
        let before = format!("ongoing transaction for the {} '", kind.name);
        return Err(cannot(&quoted(&before, "'")));
    }
    let start = format!("{} '", kind.name);
    let Some(entry) = state.ca_files.get(name) else {
        return Err(cannot(&quoted(&start, "' doesn't exist!\n")));
    };
    if kind.revocations() && entry.kind != CaKind::RevocationLists {
        return Err(cannot(b"'del ssl crl-file' does not work on CA files!\n"));
    }
    if state.ca_used(&client.shared.proxies, name) {
        return Err(cannot(&quoted(&start, "' in use, can't be deleted!\n")));
    }
    state.ca_files.remove(name);
    Ok(notice(&[start.as_bytes(), name, b"' deleted!\n"]))
}

fn details(path: &[u8], file: Option<&CaFile>, kind: &Kind, status: &str, index: usize) -> Vec<u8> {
    let star: &[u8] = if status == "Uncommitted" { b"*" } else { b"" };
    let status = if file.is_none() { "Empty" } else { status };
    let mut out = [
        b"Filename: ",
        star,
        path,
        b"\nStatus: ",
        status.as_bytes(),
        b"\n",
    ]
    .concat();
    let Some(file) = file else {
        // C forgets to send the head of an empty CA file.
        return if kind.revocations() { out } else { Vec::new() };
    };
    let mut shown = false;
    for (at, object) in file.objects.iter().enumerate() {
        let number = (at + 1).to_string();
        match *object {
            CaObject::Certificate(i) if !kind.revocations() => {
                if index != 0 && at + 1 < index {
                    continue;
                }
                out.extend_from_slice(b" \nCertificate #");
                out.extend_from_slice(number.as_bytes());
                out.extend_from_slice(b":\n");
                show::details(&mut out, &file.certificates[i], &[], None);
                shown = true;
                if index != 0 {
                    break;
                }
            }
            CaObject::RevocationList(i) if kind.revocations() => {
                if index != 0 && at + 1 != index {
                    continue;
                }
                out.extend_from_slice(b" \nCertificate Revocation List #");
                out.extend_from_slice(number.as_bytes());
                out.extend_from_slice(b":\n");
                crl_text(&mut out, &file.revocation_lists[i]);
            }
            _ => {}
        }
    }
    // The head of a CA file goes with its first certificate.
    if !shown && !kind.revocations() {
        out.clear();
    }
    out
}

fn list(client: &mut Client, args: &Args<'_>, kind: &Kind) -> Answer {
    level_or_memory(client, AccessLevel::Operator)?;
    let lock = lock(client, "show")?;
    let state = lock.state();
    let mut word = args.get(3);
    if word.is_empty() {
        let mut out = Vec::new();
        if let Some((path, file)) = kind.transaction(&state) {
            out.extend_from_slice(&[b"# transaction\n*", &path[..]].concat());
            if !kind.revocations() {
                let count = format!(" - {} certificate(s)", file.objects.len());
                out.extend_from_slice(count.as_bytes());
            }
            out.push(b'\n');
        }
        // Sent with the first entry of either kind.
        if !state.ca_files.is_empty() {
            out.extend_from_slice(b"# filename\n");
        }
        for (path, entry) in state.ca_files.iter().filter(|(_, e)| e.kind == kind.kind) {
            out.extend_from_slice(path);
            if !kind.revocations() {
                let count = entry.file.as_ref().map_or(0, |f| f.objects.len());
                out.extend_from_slice(format!(" - {count} certificate(s)").as_bytes());
            }
            out.push(b'\n');
        }
        return Ok(Reply::Output(out));
    }
    let mut index = 0;
    if let Some(at) = word.iter().position(|&c| c == b':') {
        let digits = &word[at + 1..];
        let (number, end) = hap_core::number::strtol(digits, 10);
        if end == 0 || end != digits.len() || number <= 0 {
            let start = format!("wrong {} index after colons in '", kind.short);
            return Err(refused(&[start.as_bytes(), word, b"'!\n"]));
        }
        index = usize::try_from(number).unwrap_or(usize::MAX);
        word = &word[..at];
    }
    let not_found = || {
        let text = format!("Can't display the {} : Not found!\n", kind.name);
        refused(&[text.as_bytes()])
    };
    let literal = |name: &[u8]| name.strip_prefix(b"\\").unwrap_or(name).to_vec();
    let out = match word.strip_prefix(b"*") {
        Some(name) => {
            let (path, file) = kind.transaction(&state).ok_or_else(not_found)?;
            if &literal(name) != path {
                return Err(not_found());
            }
            details(path, Some(file), kind, "Uncommitted", index)
        }
        None => {
            let name = literal(word);
            let entry = state.ca_files.get(&name).filter(|e| e.kind == kind.kind);
            let entry = entry.ok_or_else(not_found)?;
            let status = if state.ca_used(&client.shared.proxies, &name) {
                "Used"
            } else {
                "Unused"
            };
            details(&name, entry.file.as_deref(), kind, status, index)
        }
    };
    Ok(Reply::Output(out))
}

macro_rules! commands {
    ($($name:ident = $of:ident($kind:ident $(, $more:expr)?);)*) => {
        $(pub(super) fn $name(client: &mut Client, args: &Args<'_>) -> Answer {
            $of(client, args, &$kind $(, $more)?)
        })*
    };
}

commands! {
    new_ca = create(CA);
    add_ca = change(CA, true);
    set_ca = change(CA, false);
    commit_ca = apply(CA);
    abort_ca = abort(CA);
    delete_ca = delete(CA);
    show_ca = list(CA);
    new_crl = create(CRL);
    set_crl = change(CRL, false);
    commit_crl = apply(CRL);
    abort_crl = abort(CRL);
    delete_crl = delete(CRL);
    show_crl = list(CRL);
}
