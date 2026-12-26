//! The commands on the OCSP responses and their updates.
//! C: ssl_ocsp.c: its `cli_kw_list`

use std::time::{SystemTime, UNIX_EPOCH};

use hap_config::bind::AccessLevel;
use hap_core::time::{gmt_offset, gmtime, log_date_local};
use hap_tls::ocsp::{Key, Table, UpdateInfo, certid_text, key as key_of, response_text};

use super::super::command::{Answer, Args, Client, Reply, error, info};
use super::{Lock, refused};

/// What each status of an update is called (`ocsp_update_errors`).
pub(crate) const UPDATE_STATUSES: [&str; 6] = [
    "Unknown",
    "Update successful",
    "HTTP error",
    "Missing \"ocsp-response\" header",
    "OCSP response check failure",
    "Error during insertion",
];

fn unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn hex(out: &mut Vec<u8>, bytes: &[u8]) {
    for byte in bytes {
        out.extend_from_slice(format!("{byte:02x}").as_bytes());
    }
}

/// `update ssl ocsp-response <certfile>`
pub(super) fn update(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let name = args.get(3);
    if name.is_empty() {
        return Err(error("'update ssl ocsp-response' expects a filename\n"));
    }
    let failed = |why: &str| {
        let parts: [&[u8]; 4] = [
            why.as_bytes(),
            b"Can't send ocsp request for ",
            name,
            b"!\n",
        ];
        refused(&parts)
    };
    let Some(lock) = Lock::take(&client.shared) else {
        return Err(failed(
            "Can't update the certificate!\nOperations on certificates are currently locked!\n",
        ));
    };
    let (table, key) = {
        let state = lock.state();
        let Some(certificate) = state.certificates.get(name) else {
            return Err(failed(
                "Unknown certificate! 'update ssl ocsp-response' expects an already known \
                 certificate file name.\n",
            ));
        };
        (state.store.ocsp.clone(), certificate.parts.ocsp.key())
    };
    drop(lock);
    if !key.is_some_and(|key| table.request_update(&key)) {
        return Err(failed(
            "'update ssl ocsp-response' only works on certificates that already have a known \
             OCSP response.\n",
        ));
    }
    table.enable();
    Ok(Reply::Silent)
}

/// `set ssl ocsp-response <response|payload>`
pub(super) fn set(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let payload = args.payload.unwrap_or_else(|| args.get(3));
    // A C string, without its line breaks.
    let text: Vec<u8> = payload
        .iter()
        .copied()
        .take_while(|&c| c != 0)
        .filter(|&c| c != b'\r' && c != b'\n')
        .collect();
    if payload.first().is_none_or(|&c| c == 0) {
        return Err(error(
            "'set ssl ocsp-response' expects response in base64 encoding.\n",
        ));
    }
    let size = client.shared.global.tls.store.options.buffer_size;
    let response = hap_core::base64::decode(&text)
        .ok()
        .filter(|r| r.len() <= size)
        .ok_or_else(|| {
            error("'set ssl ocsp-response' received invalid base64 encoded response.\n")
        })?;
    let table = client.shared.tls.certificates.state().store.ocsp.clone();
    table
        .load(&response, None, None, unix_time(), &mut None)
        .map_err(|why| error(format!("{}.\n", why.message)))?;
    Ok(info("OCSP Response updated!\n"))
}

/// The entry that `word` names: an identifier in hexadecimal, or the path of
/// a certificate.
fn named(client: &Client, word: &[u8]) -> Result<Option<Key>, Reply> {
    let digits = |c: u8| char::from(c).to_digit(16);
    if word.len() <= 2 * hap_tls::ocsp::KEY_LENGTH && word.len() % 2 == 0 {
        let bytes: Option<Vec<u8>> = word
            .chunks_exact(2)
            .map(|p| Some((digits(p[0])? * 16 + digits(p[1])?) as u8))
            .collect();
        if let Some(bytes) = bytes {
            return Ok(key_of(&bytes));
        }
    }
    let Some(lock) = Lock::take(&client.shared) else {
        return Err(error("Operations on certificates are currently locked!\n"));
    };
    let state = lock.state();
    let found = state.certificates.get(word);
    match found.and_then(|c| c.parts.ocsp.key()) {
        Some(key) => Ok(Some(key)),
        None => Err(error(
            "'show ssl ocsp-response' expects a valid certid or certificate path.\n",
        )),
    }
}

fn listing(table: &Table) -> Vec<u8> {
    let mut out = b"# Certificate IDs\n".to_vec();
    for key in table.keys() {
        let Some((id, path, _)) = table.get(&key) else {
            continue;
        };
        out.extend_from_slice(b"Certificate ID key : ");
        hex(&mut out, &id);
        out.extend_from_slice(b"\nCertificate path : ");
        out.extend_from_slice(&path);
        out.push(b'\n');
        let Some(text) = certid_text(&id) else {
            break;
        };
        out.extend(text);
        out.push(b'\n');
    }
    out
}

/// `show ssl ocsp-response [[text|base64] <id>]`
pub(super) fn show(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let table = client.shared.tls.certificates.state().store.ocsp.clone();
    if args.get(3).is_empty() {
        return Ok(Reply::Output(listing(&table)));
    }
    let base64 = args.get(3) == b"base64";
    let formatted = base64 || args.get(3) == b"text";
    let word = args.get(if formatted { 4 } else { 3 });
    if formatted && word.is_empty() {
        return Err(error(
            "'show ssl ocsp-response [text|base64]' expects a valid certid.\n",
        ));
    }
    let entry = named(client, word)?.and_then(|key| table.get(&key));
    let Some((_, _, response)) = entry else {
        return Err(error(
            "Certificate ID or path does not match any certificate.\n",
        ));
    };
    let size = client.shared.global.tls.store.options.buffer_size;
    let out = if base64 {
        let mut out = hap_core::base64::encode(&response);
        if out.len() < size {
            out.push(b'\n');
            out
        } else {
            Vec::new()
        }
    } else {
        response_text(&response, size).unwrap_or_default()
    };
    Ok(Reply::Output(out))
}

fn date(client: &Client, seconds: i64) -> String {
    let local = (client.shared.local_time)(seconds);
    let offset = gmt_offset(&local.tm, &gmtime(seconds));
    log_date_local(&local.tm, &offset).unwrap_or_default()
}

fn update_line(client: &Client, out: &mut Vec<u8>, entry: &UpdateInfo) {
    hex(out, &entry.id);
    out.extend_from_slice(b" | ");
    out.extend_from_slice(&entry.path);
    let next = match entry.next_update {
        0 => unix_time(),
        at => at,
    };
    let last = match entry.last_update {
        0 => "-".to_string(),
        at => date(client, at),
    };
    let status = UPDATE_STATUSES.get(usize::from(entry.status));
    let mut said = status.copied().unwrap_or("-").to_string();
    if let Some(error) = &entry.error {
        said += &format!(" ({error})");
    }
    let rest = format!(
        " | {} | {last} | {} | {} | {} | {said}\n",
        date(client, next),
        entry.successes as i32,
        entry.failures as i32,
        entry.status,
    );
    out.extend_from_slice(rest.as_bytes());
}

/// `show ssl ocsp-updates`
pub(super) fn updates(client: &mut Client, _: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let table = client.shared.tls.certificates.state().store.ocsp.clone();
    let mut out = b"OCSP Certid | Path | Next Update | Last Update | Successes | Failures | \
                    Last Update Status | Last Update Status (str)\n"
        .to_vec();
    for entry in table.updates() {
        update_line(client, &mut out, &entry);
    }
    Ok(Reply::Output(out))
}
