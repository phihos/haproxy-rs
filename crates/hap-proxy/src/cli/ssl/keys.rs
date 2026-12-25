//! `show tls-keys`, `set ssl tls-key` and `show ssl providers`.
//! C: ssl_sock.c: cli_parse_show_tlskeys(), cli_parse_set_tlskeys(),
//! cli_io_handler_show_providers()

use std::sync::Arc;

use hap_config::bind::AccessLevel;
use hap_core::number::strtol;
use hap_tls::server::TicketKeys;

use super::refused;
use crate::cli::command::{Answer, Args, Client, Reply, Severity};

/// The keys of the file named, or numbered with `#`:
/// `tlskeys_ref_lookup_ref()`.
type Named<'a> = (usize, &'a (Vec<u8>, Arc<TicketKeys>));

fn lookup<'a>(client: &'a Client, name: &[u8]) -> Option<Named<'a>> {
    let mut files = client.shared.tls.ticket_files.iter().enumerate();
    match name.strip_prefix(b"#") {
        Some(number) => {
            let (number, end) = strtol(number, 10);
            (end == name.len() - 1)
                .then(|| usize::try_from(number).ok())
                .flatten()
                .and_then(|number| files.nth(number))
        }
        None => files.find(|(_, (file, _))| file == name),
    }
}

pub(super) fn show(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let name = args.get(2);
    let dump = !name.is_empty();
    let all: Vec<_> = if dump && !name.starts_with(b"*") {
        let not_found = || refused(&[b"'show tls-keys' unable to locate referenced filename\n"]);
        vec![lookup(client, name).ok_or_else(not_found)?]
    } else {
        client.shared.tls.ticket_files.iter().enumerate().collect()
    };
    let mut out = if dump {
        b"# id secret\n".to_vec()
    } else {
        b"# id (file)\n".to_vec()
    };
    for (id, (file, keys)) in all {
        if dump {
            out.extend_from_slice(b"# ");
        }
        out.extend_from_slice(format!("{id} (").as_bytes());
        out.extend_from_slice(file);
        out.extend_from_slice(b")\n");
        if dump {
            for (at, line) in keys.lines().iter().enumerate() {
                let line = hap_core::base64::encode(line);
                out.extend_from_slice(format!("{id}.{at} ").as_bytes());
                out.extend_from_slice(line.as_ref());
                out.push(b'\n');
            }
        }
    }
    Ok(Reply::Output(out))
}

pub(super) fn set(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let (name, key) = (args.get(3), args.get(4));
    if name.is_empty() || key.is_empty() {
        return Err(refused(&[
            b"'set ssl tls-key' expects a filename and the new TLS key in base64 encoding.\n",
        ]));
    }
    let not_found = || refused(&[b"'set ssl tls-key' unable to locate referenced filename\n"]);
    let (_, (_, keys)) = lookup(client, name).ok_or_else(not_found)?;
    let key = hap_core::base64::decode(key)
        .map_err(|_| refused(&[b"'set ssl tls-key' received invalid base64 encoded TLS key.\n"]))?;
    if !keys.rotate(&key) {
        return Err(refused(&[
            b"'set ssl tls-key' received a key of wrong size.\n",
        ]));
    }
    Ok(Reply::Message(
        Severity::Info,
        b"TLS ticket key updated!\n".to_vec(),
    ))
}

/// What the reference loads. No provider of OpenSSL is behind it here.
pub(super) fn providers(_: &mut Client, _: &Args<'_>) -> Answer {
    Ok(Reply::Output(
        b"Loaded providers : \n\t- default\n".to_vec(),
    ))
}
