//! `show ssl sni`: the names of the `bind` lines and what answers to them.
//! C: ssl_ckch.c: cli_parse_show_sni(), cli_io_handler_show_sni()

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hap_config::proxy::Caps;
use hap_core::units::{TimeError, TimeUnit, parse_time};
use hap_tls::x509::{Algorithm, Certificate, date_text, unix_time};

use super::state::{Bind, Lock, State};
use super::{lock, refused};
use crate::cli::command::{Answer, Args, Client, Dump, PART, Reply};
use crate::runtime::Shared;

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

/// The negative names by the certificate they are of, each with its place on
/// the line.
type Excluded = HashMap<usize, Vec<(usize, Vec<u8>)>>;

/// Where the listing has come to.
#[derive(Default)]
struct At {
    frontend: usize,
    /// The place among the frontend's lines of `State::binds`, and the names
    /// of that line which have been listed.
    line: usize,
    name: usize,
    /// The names of the line which its wildcards are not for, by certificate,
    /// gathered once.
    excluded: Option<Excluded>,
}

/// The names of a `bind` line, a part at a time.
struct Listing {
    shared: Arc<Shared>,
    lock: Lock,
    filter: Filter,
    frontends: Vec<usize>,
    at: At,
}

impl Listing {
    /// Appends names until a part is full; false once none is left.
    fn part(&mut self, out: &mut Vec<u8>) -> bool {
        let state = self.lock.state();
        while let Some(&proxy) = self.frontends.get(self.at.frontend) {
            let lines = state.binds.iter().filter(|b| b.proxy == proxy);
            for bind in lines.skip(self.at.line) {
                let excluded = self.at.excluded.get_or_insert_with(|| excluded(bind));
                if !names(
                    out,
                    &self.shared,
                    &state,
                    bind,
                    excluded,
                    &self.filter,
                    &mut self.at.name,
                ) {
                    return true;
                }
                self.at.line += 1;
                self.at.name = 0;
                self.at.excluded = None;
            }
            self.at.frontend += 1;
            self.at.line = 0;
        }
        false
    }
}

/// The negative names of a line by what they are of, in their order.
fn excluded(bind: &Bind) -> Excluded {
    let mut found: Excluded = HashMap::new();
    for (_, name, entry) in bind.names.entries() {
        if entry.negated {
            let of = found.entry(entry.target).or_default();
            of.push((entry.order, name.to_vec()));
        }
    }
    for of in found.values_mut() {
        of.sort_unstable();
    }
    found
}

/// The names of one line from `done` on; false where the part is full first.
fn names(
    out: &mut Vec<u8>,
    shared: &Shared,
    state: &State,
    bind: &Bind,
    excluded: &Excluded,
    filter: &Filter,
    done: &mut usize,
) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let limit = i64::try_from(now + u64::from(filter.ahead)).unwrap_or(i64::MAX);
    let proxy = &shared.proxies[bind.proxy];
    let line = &proxy.binds[bind.bind];
    for (wildcard, name, entry) in bind.names.entries().skip(*done) {
        if out.len() >= PART {
            return false;
        }
        *done += 1;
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
        let excluded = excluded.get(&entry.target).filter(|_| wildcard);
        for (_, name) in excluded.into_iter().flatten() {
            out.push(b'!');
            out.extend_from_slice(name);
            out.push(b' ');
        }
        if excluded.is_none() {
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
    true
}

pub(super) fn show(client: &mut Client, args: &Args<'_>) -> Answer {
    let filter = filter(client, args)?;
    let lock = lock(client, "list SNIs").map_err(|_| {
        refused(&[b"Can't list SNIs\nOperations on certificates are currently locked!\n"])
    })?;
    let shared = client.shared.clone();
    let frontends = shared
        .proxies
        .live()
        .filter(|(at, p)| p.caps.contains(Caps::FE) && filter.frontend.is_none_or(|f| f == *at))
        .map(|(at, _)| at)
        .collect();
    let mut listing = Listing {
        shared,
        lock,
        filter,
        frontends,
        at: At::default(),
    };
    let mut title = true;
    Ok(Reply::Dump(Dump::new(move |out| {
        if std::mem::take(&mut title) {
            out.extend_from_slice(
                b"# Frontend/Bind\tSNI\tNegative Filter\tType\tFilename\tNotAfter\tNotBefore\n",
            );
        }
        listing.part(out)
    })))
}
