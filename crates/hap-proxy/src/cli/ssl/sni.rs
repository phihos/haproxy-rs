//! `show ssl sni`: the names of the `bind` lines and what answers to them.
//! C: ssl_ckch.c: cli_parse_show_sni(), cli_io_handler_show_sni()

use std::time::{SystemTime, UNIX_EPOCH};

use hap_config::proxy::Caps;
use hap_core::units::{TimeError, TimeUnit, parse_time};
use hap_tls::x509::{Algorithm, Certificate, date_text, unix_time};

use super::state::State;
use super::{lock, refused};
use crate::cli::command::{Answer, Args, Client, Reply};

/// What is asked for.
#[derive(Default)]
struct Filter {
    /// `-f`
    frontend: Option<usize>,
    /// `-A`: only what has expired.
    expired: bool,
    /// `-t`: or will have so many seconds from now.
    ahead: u32,
}

fn filter(client: &Client, args: &Args<'_>) -> Result<Filter, Reply> {
    let mut filter = Filter::default();
    let mut at = 3;
    while !args.get(at).is_empty() {
        let value = args.get(at + 1);
        match args.get(at) {
            b"-f" => {
                if value.is_empty() {
                    return Err(refused(&[b"'-f' requires a frontend name!\n"]));
                }
                let found = client
                    .shared
                    .proxies
                    .live()
                    .find(|(_, p)| p.caps.contains(Caps::FE) && p.name == value)
                    .map(|(at, _)| at);
                let not_found = || refused(&[b"Couldn't find the specified frontend!\n"]);
                filter.frontend = Some(found.ok_or_else(not_found)?);
                at += 1;
            }
            b"-A" => filter.expired = true,
            b"-t" => {
                if value.is_empty() {
                    return Err(refused(&[b"'-t' requires an offset argument!\n"]));
                }
                let offset = parse_time(value, TimeUnit::Seconds)
                    .value(|w| client.time_warning(&w))
                    .map_err(|e| match e {
                        TimeError::Overflow => refused(&[
                            b"offset overflow '",
                            value,
                            b"' (maximum value is 2147483647s or ~24855 days)",
                        ]),
                        TimeError::Underflow => refused(&[
                            b"timer underflow '",
                            value,
                            b"' (minimum non-null value is 1s)",
                        ]),
                        TimeError::Invalid(at) => {
                            let c = [value.get(at).copied().unwrap_or_default()];
                            refused(&[b"'-t ", value, b"' : unexpected character '", &c, b"'"])
                        }
                    })?;
                if offset == 0 {
                    return Err(refused(&[b"'-t' expects a positive value"]));
                }
                filter.ahead = offset;
                at += 1;
            }
            _ => {
                return Err(refused(&[
                    b"Invalid parameters, 'show ssl sni' only supports '-f', '-A' or '-t' \
                      options!\n",
                ]));
            }
        }
        at += 1;
    }
    Ok(filter)
}

fn key_kind(certificate: &Certificate) -> &'static str {
    match certificate.public_key.algorithm {
        Algorithm::Ec(_) => "ecdsa",
        Algorithm::Rsa => "rsa",
        _ => "dsa",
    }
}

fn frontend(out: &mut Vec<u8>, client: &Client, state: &State, at: usize, filter: &Filter) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let limit = i64::try_from(now + u64::from(filter.ahead)).unwrap_or(i64::MAX);
    let proxy = &client.shared.proxies[at];
    for bind in state.binds.iter().filter(|b| b.proxy == at) {
        let line = &proxy.binds[bind.bind];
        for (wildcard, name, entry) in bind.names.entries() {
            if entry.negated {
                continue;
            }
            let instance = bind.instances.get(entry.target).and_then(Option::as_ref);
            let Some(instance) = instance else {
                continue;
            };
            let certificate = state.certificates.get(&instance.certificate);
            let Some(data) = certificate.and_then(|c| c.data.as_ref()) else {
                continue;
            };
            let end = &data.certificate.not_after;
            if filter.expired && unix_time(end).is_some_and(|end| limit <= end) {
                continue;
            }
            out.extend_from_slice(&proxy.name);
            out.push(b'/');
            out.extend_from_slice(&line.file);
            out.extend_from_slice(format!(":{}\t", line.line).as_bytes());
            if wildcard {
                out.push(b'*');
            }
            out.extend_from_slice(name);
            out.push(b'\t');
            // The names a wildcard is not for.
            let mut excluded: Vec<(usize, &[u8])> = bind
                .names
                .entries()
                .filter(|(_, _, e)| wildcard && e.negated && e.target == entry.target)
                .map(|(_, name, e)| (e.order, name))
                .collect();
            excluded.sort_unstable();
            for (_, name) in &excluded {
                out.push(b'!');
                out.extend_from_slice(name);
                out.push(b' ');
            }
            if excluded.is_empty() {
                out.push(b'-');
            }
            out.push(b'\t');
            out.extend_from_slice(key_kind(&data.certificate).as_bytes());
            out.push(b'\t');
            out.extend_from_slice(&instance.certificate);
            for time in [end, &data.certificate.not_before] {
                out.push(b'\t');
                out.extend_from_slice(date_text(time).unwrap_or_default().as_bytes());
            }
            out.push(b'\n');
        }
    }
}

pub(super) fn show(client: &mut Client, args: &Args<'_>) -> Answer {
    let filter = filter(client, args)?;
    let lock = lock(client, "list SNIs").map_err(|_| {
        refused(&[b"Can't list SNIs\nOperations on certificates are currently locked!\n"])
    })?;
    let state = lock.state();
    let mut out =
        b"# Frontend/Bind\tSNI\tNegative Filter\tType\tFilename\tNotAfter\tNotBefore\n".to_vec();
    let proxies = &client.shared.proxies;
    for (at, proxy) in proxies.live() {
        if proxy.caps.contains(Caps::FE) && filter.frontend.is_none_or(|f| f == at) {
            frontend(&mut out, client, &state, at, &filter);
        }
    }
    Ok(Reply::Output(out))
}
