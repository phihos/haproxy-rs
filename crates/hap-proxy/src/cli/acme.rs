//! `acme renew`, `acme status` and `acme challenge_ready`.
//! C: acme.c: cli_acme_*()

use hap_config::bind::AccessLevel;

use super::acme_store;
use super::command::{Answer, Args, Client, Command, Reply, error, info};
use crate::acme::{schedule, start_task};

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["acme", "renew"],
        "acme renew <certfile>                   : renew a certificate using the ACME protocol",
        renew,
    ),
    Command::new(
        &["acme", "status"],
        "acme status                             : show status of certificates configured with ACME",
        status,
    ),
    Command::new(
        &["acme", "challenge_ready"],
        "acme challenge_ready <certfile> domain <domain> : notify HAProxy that the ACME challenge is ready",
        challenge_ready,
    ),
];

fn renew(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let name = args.get(2);
    if name.is_empty() {
        // C unlocks the certificates here without having locked them, after
        // which nobody gets the lock again.
        acme_store::keep_locked(&client.shared);
        return Err(error(": not enough parameters\n"));
    }
    let Some(certificates) = acme_store::certificates(&client.shared) else {
        return Err(error(
            "Can't update: operations on certificates are currently locked!\n",
        ));
    };
    let state = certificates.state();
    let said = |parts: &[&[u8]]| Err(error(parts.concat()));
    let Some((described, parts)) = state.certificate(name) else {
        return said(&[b"Can't find the certificate '", name, b"'.\n"]);
    };
    if described.acme.is_none() {
        return said(&[b"No ACME configuration defined for file '", name, b"'.\n"]);
    }
    match start_task(&client.shared, name, described, parts) {
        Ok(()) => Ok(Reply::Silent),
        Err(why) => Err(error(why)),
    }
}

fn status(client: &mut Client, _: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    // C says nothing at all while the certificates are being changed.
    let Some(certificates) = acme_store::certificates(&client.shared) else {
        return Ok(Reply::Silent);
    };
    let acme = &client.shared.acme;
    let mut out = b"# certificate\tsection\tstate\texpiration date (UTC)\texpires in\tscheduled date (UTC)\tscheduled in\n".to_vec();
    for renewed in certificates.state().renewed() {
        let running = acme.running(renewed.name);
        let state = match running {
            true => "Running",
            false if acme.scheduler => "Scheduled",
            false => "Stopped",
        };
        let end = schedule::not_after(renewed.certificate);
        let section = renewed.described.acme.as_deref().unwrap_or_default();
        let columns: [&[u8]; 3] = [renewed.name, section, state.as_bytes()];
        out.extend(columns.join(&b'\t'));
        let expiry = format!("\t{}\t{}\t", schedule::text(end), schedule::left(end));
        out.extend(expiry.into_bytes());
        // A running task has no date yet.
        let next = match running || !acme.scheduler {
            true => 0,
            false => schedule::date(renewed.certificate),
        };
        let when = match next {
            0 => "-\t-\n".to_owned(),
            _ => format!("{}\t{}\n", schedule::text(next), schedule::left(next)),
        };
        out.extend(when.into_bytes());
    }
    Ok(Reply::Output(out))
}

fn challenge_ready(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let (name, domain) = (args.get(2), args.get(4));
    if name.is_empty() || args.get(3).is_empty() || domain.is_empty() {
        return Err(error(
            "Not enough parameters: \"acme challenge_ready <certfile> domain <domain>\"\n",
        ));
    }
    let said = |parts: &[&[u8]]| parts.concat();
    match client.shared.acme.challenge_ready(name, domain) {
        Ok(0) => Ok(info(said(&[
            b"'",
            name,
            b"' challenges ready! All challenges ready, starting challenges validation!",
        ]))),
        Ok(remain) => {
            let tail = format!("' challenge(s) ready! Remaining challenges to deploy: {remain}");
            Ok(info(said(&[b"'", name, tail.as_bytes()])))
        }
        Err(_) => Err(error(said(&[
            b"Couldn't find an ACME task using crt \"",
            name,
            b"\" and dns \"",
            domain,
            b"\" to set as ready!\n",
        ]))),
    }
}
