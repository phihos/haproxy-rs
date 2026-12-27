//! `new`, `set`, `commit`, `abort`, `del` and `show ssl cert`, and the
//! certificates of JWT.
//! C: ssl_ckch.c: cli_parse_set_cert() and its neighbours

use std::sync::Arc;

use hap_config::bind::AccessLevel;
use hap_tls::store::{Parts, PayloadKind, Report, Stored, pem};

use super::commit::{self, What};
use super::show;
use super::state::{Certificate, Lock, State};
use super::{file, level_or_memory, lock, notice, refused};
use crate::cli::command::{Answer, Args, Client, Dump, Reply};
use crate::runtime::Shared;

const NOT_FOUND: &str =
    "Can't display the certificate: Not found or the certificate is a bundle!\n";

pub(super) fn new(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let path = file(args, 3, "'new ssl cert' expects a filename\n")?;
    // C: ckch_store_create()
    let lock =
        lock(client, "create a certificate").inspect_err(|_| Lock::release(&client.shared))?;
    let mut state = lock.state();
    if state.certificates.contains_key(path) {
        return Err(refused(&[b"Certificate '", path, b"' already exists!\n"]));
    }
    let empty = Certificate::new(Parts::default(), Stored::default());
    state.certificates.insert(path.to_vec(), empty);
    client
        .shared
        .jwt
        .change(|tree| tree.create(path, None, None));
    Ok(notice(&[b"New empty certificate store '", path, b"'!\n"]))
}

/// The suffixes that say which part of a certificate a payload replaces.
const SUFFIXES: [(&[u8], PayloadKind); 4] = [
    (b".key", PayloadKind::Key),
    (b".ocsp", PayloadKind::Ocsp),
    (b".sctl", PayloadKind::Sctl),
    (b".issuer", PayloadKind::Issuer),
];

fn kind_of(name: &[u8]) -> (&[u8], PayloadKind) {
    SUFFIXES
        .iter()
        .find_map(|&(suffix, kind)| Some((name.strip_suffix(suffix)?, kind)))
        .unwrap_or((name, PayloadKind::Pem))
}

/// The certificate the payload is for, by the name in the command: that of
/// the transaction, or one there is.
fn target(state: &State, name: &[u8], kind: PayloadKind) -> Result<Vec<u8>, Vec<u8>> {
    // With `ssl-load-extra-del-ext` the parts of `a.crt` are named without
    // its suffix.
    let with_crt = (kind != PayloadKind::Pem && state.noext).then(|| [name, b".crt"].concat());
    if let Some((path, _)) = &state.certificate_change {
        if path == name || with_crt.as_ref() == Some(path) {
            return Ok(path.clone());
        }
        // C does not get the added `.crt` off the name it prints.
        return Err([
            b"The ongoing transaction is about '",
            &path[..],
            b"' but you are trying to set '",
            with_crt.as_deref().unwrap_or(name),
            b"'\n",
        ]
        .concat());
    }
    if state.certificates.contains_key(name) {
        return Ok(name.to_vec());
    }
    with_crt
        .filter(|path| state.certificates.contains_key(path))
        .ok_or_else(|| {
            b"Can't replace a certificate which is not referenced by the configuration!\n".to_vec()
        })
}

pub(super) fn set(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let name = args.get(3);
    let Some(payload) = args.payload.filter(|_| !name.is_empty()) else {
        return Err(refused(&[
            b"'set ssl cert' expects a filename and a certificate as a payload\n",
        ]));
    };
    let failed = |why: &[u8]| refused(&[why, b"Can't update ", name, b"!\n"]);
    let lock = lock(client, "update the certificate").map_err(|_| {
        failed(b"Can't update the certificate!\nOperations on certificates are currently locked!\n")
    })?;
    let mut state = lock.state();
    let (stem, kind) = kind_of(name);
    let path = target(&state, stem, kind).map_err(|why| failed(&why))?;
    let updated = state.certificate_change.is_some();
    let mut parts = match &state.certificate_change {
        Some((_, parts)) => parts.clone(),
        None => state
            .certificates
            .get(&path)
            .map(|c| c.parts.clone())
            .unwrap_or_default(),
    };
    let mut reports: Vec<Report> = Vec::new();
    let files = state.files.clone();
    let loaded = state
        .store
        .load_payload(&*files, &path, kind, payload, &mut parts, &mut reports);
    for report in reports {
        let text = report.message.strip_suffix(b"\n");
        let text = text.unwrap_or(&report.message);
        if report.alert {
            crate::usermsgs::say("ALERT", b"", text, false);
        } else {
            commit::warn(&client.shared, text);
        }
    }
    if let Err(mut why) = loaded {
        why.extend_from_slice(b"Can't load the payload\n");
        return Err(failed(&why));
    }
    let done: &[u8] = if updated {
        b"Transaction updated for certificate "
    } else {
        b"Transaction created for certificate "
    };
    let answer = notice(&[done, &path, b"!\n"]);
    state.certificate_change = Some((path, parts));
    Ok(answer)
}

pub(super) fn commit(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let name = file(args, 3, "'commit ssl cert' expects a filename\n")?;
    let failed = |why: &[u8]| refused(&[why, b"Can't commit ", name, b"!\n"]);
    let lock = lock(client, "commit the certificate").map_err(|_| {
        failed(b"Can't commit the certificate!\nOperations on certificates are currently locked!\n")
    })?;
    let change = lock.state().certificate_change.clone();
    let Some((path, parts)) = change else {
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
    if parts.inconsistent() {
        return Err(failed(
            &[
                b"inconsistencies between private key and certificate loaded '",
                &path[..],
                b"'.\n",
            ]
            .concat(),
        ));
    }
    let data = parts.complete().map(Arc::new);
    let parts = Box::new(parts);
    Ok(commit::run(lock, What::Certificate { path, parts, data }))
}

pub(super) fn abort(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let name = file(args, 3, "'abort ssl cert' expects a filename\n")?;
    let lock = lock(client, "abort")?;
    let mut state = lock.state();
    let Some((path, _)) = &state.certificate_change else {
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
    state.certificate_change = None;
    Ok(notice(&[
        b"Transaction aborted for certificate '",
        name,
        b"'!\n",
    ]))
}

pub(super) fn delete(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let name = file(args, 3, "'del ssl cert' expects a certificate name\n")?;
    let lock = lock(client, "delete the certificate")?;
    let mut state = lock.state();
    let cannot = |why: &[u8]| refused(&[b"Can't remove the certificate: ", why]);
    let quoted = |before: &str, after: &str| [before.as_bytes(), name, after.as_bytes()].concat();
    if state
        .certificate_change
        .as_ref()
        .is_some_and(|(path, _)| path == name)
    {
        return Err(cannot(&quoted(
            "ongoing transaction for the certificate '",
            "'",
        )));
    }
    let Some(certificate) = state.certificates.get(name) else {
        return Err(cannot(&quoted("certificate '", "' doesn't exist!\n")));
    };
    if certificate.jwt {
        return Err(cannot(&quoted(
            "certificate '",
            "' in use for JWT validation, can't be deleted!\n",
        )));
    }
    if state.certificate_used(name) {
        return Err(cannot(&quoted(
            "certificate '",
            "' in use, can't be deleted!\n",
        )));
    }
    state.certificates.remove(name);
    client.shared.jwt.change(|tree| tree.delete(name));
    Ok(notice(&[b"Certificate '", name, b"' deleted!\n"]))
}

/// A name may be written with a `\` in front, to keep a `*` for itself.
fn literal(name: &[u8]) -> &[u8] {
    name.strip_prefix(b"\\").unwrap_or(name)
}

pub(super) fn show(client: &mut Client, args: &Args<'_>) -> Answer {
    level_or_memory(client, AccessLevel::Operator)?;
    let lock = lock(client, "show")?;
    let state = lock.state();
    let mut word = args.get(3);
    if word.is_empty() {
        let mut out = Vec::new();
        if let Some((path, _)) = &state.certificate_change {
            out.extend_from_slice(&[b"# transaction\n*", &path[..], b"\n"].concat());
        }
        // C makes the title but sends it with the first entry only.
        if !state.certificates.is_empty() {
            out.extend_from_slice(b"# filename\n");
        }
        for path in state.certificates.keys() {
            out.extend_from_slice(path);
            out.push(b'\n');
        }
        return Ok(Reply::Output(out));
    }
    let response = word.strip_suffix(b".ocsp");
    if let Some(stem) = response {
        word = stem;
    }
    let not_found = || refused(&[NOT_FOUND.as_bytes()]);
    let (path, parts, uncommitted) = match word.strip_prefix(b"*") {
        Some(name) => {
            let (path, parts) = state.certificate_change.as_ref().ok_or_else(not_found)?;
            if literal(name) != path {
                return Err(not_found());
            }
            (path.as_slice(), parts, true)
        }
        None => {
            let name = literal(word);
            let found = state.certificates.get_key_value(name);
            let (path, certificate) = found.ok_or_else(not_found)?;
            (path.as_slice(), &certificate.parts, false)
        }
    };
    if response.is_some() {
        // The transaction's own response, else that of the entry.
        let response = uncommitted
            .then(|| parts.ocsp.response())
            .flatten()
            .or_else(|| {
                let (_, _, response) = state.store.ocsp.get(&parts.ocsp.key()?)?;
                Some(response)
            });
        let size = client.shared.global.tls.store.options.buffer_size;
        let text = response.and_then(|r| hap_tls::ocsp::response_text(&r, size));
        return Ok(Reply::Output(text.unwrap_or_default()));
    }
    Ok(Reply::Output(show::certificate(
        &state,
        path,
        parts,
        uncommitted,
    )))
}

/// Each block is written through a buffer of `tune.bufsize`.
fn block(out: &mut Vec<u8>, mut pem: Vec<u8>, limit: usize) {
    pem.truncate(limit);
    out.extend(pem);
}

/// The only answer with a private key in it.
pub(super) fn dump(client: &mut Client, args: &Args<'_>) -> Answer {
    level_or_memory(client, AccessLevel::Admin)?;
    let lock = lock(client, "show")?;
    let state = lock.state();
    let word = args.get(3);
    let found = match word.strip_prefix(b"*") {
        Some(name) => state
            .certificate_change
            .as_ref()
            .and_then(|(path, parts)| (name == path).then_some(parts)),
        None => state.certificates.get(word).map(|c| &c.parts),
    };
    let parts = found
        .filter(|_| !word.is_empty())
        .ok_or_else(|| refused(&[NOT_FOUND.as_bytes()]))?;
    if parts.encrypted {
        return Err(refused(&[
            b"Can't display the contents of an encrypted certificate!\n",
        ]));
    }
    let limit = (client.shared.global.tune.bufsize as usize).saturating_sub(1);
    let mut out = Vec::new();
    if let Some(key) = &parts.key {
        match key.pem() {
            Some(pem) => block(&mut out, pem, limit),
            None => return Ok(Reply::Silent),
        }
    }
    if let Some(certificate) = &parts.certificate {
        for certificate in std::iter::once(certificate).chain(&parts.chain) {
            block(&mut out, pem(b"CERTIFICATE", &certificate.der), limit);
        }
    }
    // Unlike other replies, this kind shows nothing of itself to `Debug`.
    Ok(Reply::Dump(Dump::new(move |answer| {
        answer.append(&mut out);
        false
    })))
}

fn set_jwt(client: &mut Client, args: &Args<'_>, value: bool) -> Answer {
    level_or_memory(client, AccessLevel::Admin)?;
    let name = args.get(3);
    if name.is_empty() {
        return Err(refused(&[
            b"'",
            args.get(0),
            b" ssl cert' expects a filename\n",
        ]));
    }
    let lock = lock(client, "show")?;
    let mut state = lock.state();
    let certificate = state.certificates.get_mut(name);
    let certificate = certificate.ok_or_else(|| refused(&[NOT_FOUND.as_bytes()]))?;
    certificate.jwt = value;
    let (public, private) = certificate.jwt_keys();
    client
        .shared
        .jwt
        .change(|tree| tree.update(name, public, private));
    Ok(Reply::Silent)
}

pub(super) fn add_jwt(client: &mut Client, args: &Args<'_>) -> Answer {
    set_jwt(client, args, true)
}

pub(super) fn del_jwt(client: &mut Client, args: &Args<'_>) -> Answer {
    set_jwt(client, args, false)
}

pub(super) fn show_jwt(client: &mut Client, _: &Args<'_>) -> Answer {
    level_or_memory(client, AccessLevel::Operator)?;
    let lock = lock(client, "show")?;
    let state = lock.state();
    let mut out = Vec::new();
    if !state.certificates.is_empty() {
        out.extend_from_slice(b"# filename\n");
    }
    for (path, _) in state.certificates.iter().filter(|(_, c)| c.jwt) {
        out.extend_from_slice(path);
        out.push(b'\n');
    }
    Ok(Reply::Output(out))
}

/// The suffixes `CertCache.set` knows as field names (`cert_exts`).
const FIELDS: [(&[u8], PayloadKind); 5] = [
    (b"", PayloadKind::Pem),
    (b"key", PayloadKind::Key),
    (b"ocsp", PayloadKind::Ocsp),
    (b"sctl", PayloadKind::Sctl),
    (b"issuer", PayloadKind::Issuer),
];

/// `CertCache.set`: `set ssl cert` and `commit ssl cert` in one, without a transaction of the command line.
/// `fields` are the entries of the script's table in the order it gives them.
/// C: hlua_ckch_set()
pub(crate) fn set_from_script(
    shared: &Arc<Shared>,
    filename: Option<&[u8]>,
    fields: &[(Vec<u8>, Option<Vec<u8>>)],
) -> Result<(), Vec<u8>> {
    let lock = Lock::take(shared).ok_or_else(|| b"CertCache already under lock".to_vec())?;
    let path = filename.ok_or_else(|| b"No filename specified!".to_vec())?;
    let mut reports: Vec<Report> = Vec::new();
    let parts = {
        let mut state = lock.state();
        let mut parts = match state.certificates.get(path) {
            Some(certificate) => certificate.parts.clone(),
            None => {
                let why =
                    "Can't replace a certificate which is not referenced by the configuration!";
                return Err(why.into());
            }
        };
        // A name C does not know is loaded as the one before it was.
        let mut known = None;
        for (name, value) in fields {
            if name == b"filename" {
                continue;
            }
            known = FIELDS.iter().find(|f| f.0 == &name[..]).or(known);
            let Some(&(suffix, kind)) = known else {
                return Err([&b"Unsupported field '"[..], name, b"'"].concat());
            };
            // C would read through a null pointer for what is no string.
            let loaded = match value {
                Some(value) => {
                    let files = state.files.clone();
                    state
                        .store
                        .load_payload(&*files, path, kind, value, &mut parts, &mut reports)
                }
                None => Err(Vec::new()),
            };
            if let Err(mut why) = loaded {
                why.extend_from_slice(b"Can't load the payload for '");
                why.extend_from_slice(suffix);
                why.push(b'\'');
                return Err(why);
            }
        }
        parts
    };
    for report in reports {
        let text = report.message.strip_suffix(b"\n");
        commit::warn(shared, text.unwrap_or(&report.message));
    }
    // C does not compare the key with the certificate here. A `server` line does when it is made anew;
    // a `bind` line takes what does not fit and fails its handshakes.
    let data = parts.complete().map(Arc::new);
    let what = What::Certificate {
        path: path.to_vec(),
        parts: Box::new(parts),
        data,
    };
    commit::now(lock, what)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_suffix_says_which_part_a_payload_replaces() {
        assert_eq!(kind_of(b"a.pem"), (&b"a.pem"[..], PayloadKind::Pem));
        assert_eq!(kind_of(b"a.pem.key"), (&b"a.pem"[..], PayloadKind::Key));
        assert_eq!(kind_of(b"a.issuer"), (&b"a"[..], PayloadKind::Issuer));
    }

    #[test]
    fn a_payload_names_the_transaction_or_a_certificate() {
        let mut state = State {
            noext: true,
            ..State::default()
        };
        let empty = Certificate::new(Parts::default(), Stored::default());
        state.certificates.insert(b"a.crt".to_vec(), empty);
        let found = |state: &State, name: &[u8], kind| target(state, name, kind).ok();
        assert_eq!(
            found(&state, b"a", PayloadKind::Key),
            Some(b"a.crt".to_vec())
        );
        assert_eq!(found(&state, b"a", PayloadKind::Pem), None);
        state.certificate_change = Some((b"b".to_vec(), Parts::default()));
        assert_eq!(found(&state, b"a.crt", PayloadKind::Pem), None);
        assert_eq!(found(&state, b"b", PayloadKind::Pem), Some(b"b".to_vec()));
    }
}
