//! What a challenge over DNS waits for before it is put to the server: the
//! operator, a delay, and `TXT` records which can be resolved.
//! C: acme.c: acme_process(), acme_resolvers.c

use std::sync::Arc;
use std::time::Duration;

use hap_config::sections::acme::ready;
use parking_lot::Mutex;
use tokio::sync::Notify;

use super::task::{State, Step, Task, pause};
use super::{NOTICE, log};
use crate::resolvers::{Lookup, NoLookup, Text};
use crate::runtime::Shared;

/// How many lookups of a task have not ended (`dnstasks`). One which ends
/// twice before the others is counted twice, as in C.
#[derive(Default)]
pub(super) struct Pending {
    left: Mutex<u32>,
    done: Notify,
}

/// What a lookup found, or `RSLV_STATUS_*`.
struct Found {
    pending: Arc<Pending>,
    texts: Mutex<Result<Vec<Vec<u8>>, u8>>,
}

impl std::fmt::Debug for Found {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Found")
    }
}

impl Text for Found {
    fn answered(&self, texts: Result<Vec<Vec<u8>>, u8>) {
        *self.texts.lock() = texts;
        let mut left = self.pending.left.lock();
        *left = left.wrapping_sub(1);
        if *left == 0 {
            self.pending.done.notify_one();
        }
    }
}

/// What the lookup of one authorization brought.
struct Looked {
    at: usize,
    texts: Result<Vec<Vec<u8>>, u8>,
}

impl Task {
    fn persistent(&self) -> bool {
        let challenge = &self.section.config.challenge;
        challenge.eq_ignore_ascii_case(b"dns-persist-01")
    }

    /// The name the records of `domain` are at.
    fn record_name(&self, domain: &[u8]) -> Vec<u8> {
        let prefix: &[u8] = if self.persistent() {
            b"_validation-persist."
        } else {
            b"_acme-challenge."
        };
        [prefix, domain].concat()
    }

    /// Asks for the records of every authorization which is not ready, and
    /// waits for all of the answers.
    async fn look_up(&self, shared: &Arc<Shared>) -> Result<Vec<Looked>, Step> {
        let cond = self.section.cond();
        let wanted: Vec<(usize, Vec<u8>)> = {
            let state = self.progress.state.lock();
            let list = state.list.iter().enumerate();
            let list = list.filter(|(_, a)| a.ready != cond);
            list.map(|(at, a)| (at, self.record_name(&a.dns))).collect()
        };
        let mut lookups = Vec::with_capacity(wanted.len());
        for (at, name) in wanted {
            let found = Arc::new(Found {
                pending: self.pending.clone(),
                texts: Mutex::new(Err(0)),
            });
            {
                let mut left = self.pending.left.lock();
                *left = left.wrapping_add(1);
            }
            let why = |parts: &[&[u8]]| Step::Abort(parts.concat());
            if name.len() > 255 {
                return Err(why(&[b"hostname \"", &name, b"\" too long!\n"]));
            }
            let lookup = Lookup::new(shared, b"default", &name, found.clone());
            let lookup = lookup.map_err(|error| match error {
                NoLookup::Section => {
                    why(&[b"couldn't find the \"default\" resolvers section!\n"])
                }
                NoLookup::Name => why(&[
                    b"couldn't convert hostname \"",
                    &name,
                    b"\" into dn label\n",
                ]),
            })?;
            lookups.push((at, lookup, found));
        }
        loop {
            if *self.pending.left.lock() == 0 {
                break;
            }
            self.pending.done.notified().await;
        }
        let looked = lookups.into_iter().map(|(at, lookup, found)| {
            drop(lookup);
            let texts = std::mem::replace(&mut *found.texts.lock(), Err(0));
            Looked { at, texts }
        });
        Ok(looked.collect())
    }

    /// The first look, which spares the waiting where the records are there
    /// already (`ACME_INITIAL_RSLV_*`).
    pub(super) async fn initial_check(&mut self, shared: &Arc<Shared>) -> Result<Step, Step> {
        if self.section.cond() & ready::INITIAL_DNS == 0 {
            return Ok(Step::Next(State::CliWait));
        }
        if self.progress.all_ready() {
            return Ok(Step::Next(State::Challenge));
        }
        let looked = self.look_up(shared).await?;
        let persistent = self.persistent();
        let mut all = true;
        {
            let mut state = self.progress.state.lock();
            for one in &looked {
                match &one.texts {
                    Ok(_) if persistent => state.list[one.at].ready |= ready::INITIAL_DNS,
                    Ok(_) => {}
                    Err(_) => all = false,
                }
            }
        }
        if all {
            // Nothing else is waited for, from now on for the whole section.
            self.section.set_cond(ready::INITIAL_DNS);
            self.at = 0;
            return Ok(Step::Next(State::Challenge));
        }
        let cond = self.section.cond();
        self.section.set_cond(cond & !ready::INITIAL_DNS);
        Ok(Step::Next(State::CliWait))
    }

    /// Waits for `acme challenge_ready` (`ACME_CLI_WAIT`).
    pub(super) async fn cli_wait(&mut self) -> Result<Step, Step> {
        loop {
            self.progress.state.lock().cli_wait = true;
            if self.progress.all_ready() {
                self.progress.state.lock().cli_wait = false;
                return Ok(Step::Next(State::Challenge));
            }
            if !self.progress.wants_cli() {
                self.progress.state.lock().cli_wait = false;
                return Ok(Step::Next(State::InitialDelay));
            }
            self.progress.wake.notified().await;
        }
    }

    fn delay(&self) -> Duration {
        pause(self.section.config.dns_delay as i32)
    }

    /// `dns-delay` before the first resolution (`ACME_INITIAL_DELAY`).
    pub(super) async fn initial_delay(&mut self, shared: &Arc<Shared>) -> Result<Step, Step> {
        if self.progress.all_ready() {
            return Ok(Step::Next(State::Challenge));
        }
        let cond = self.section.cond();
        if cond & ready::DELAY == 0 {
            return Ok(Step::Next(State::Lookup));
        }
        for one in &mut self.progress.state.lock().list {
            one.ready |= ready::DELAY;
        }
        let waiting = format!(": waiting {}s", self.section.config.dns_delay as i32);
        let challenge = &self.section.config.challenge;
        let name = self.name();
        log(
            shared,
            NOTICE,
            &[b"acme: ", name, b": ", challenge, waiting.as_bytes()],
        );
        tokio::time::sleep(self.delay()).await;
        Ok(Step::Next(match cond & ready::DNS {
            0 => State::Challenge,
            _ => State::Lookup,
        }))
    }

    /// `dns-delay` between resolutions, within `dns-timeout`
    /// (`ACME_RSLV_RETRY_DELAY`).
    pub(super) async fn retry_delay(&mut self, shared: &Arc<Shared>) -> Result<Step, Step> {
        if self.progress.all_ready() {
            return Ok(Step::Next(State::Challenge));
        }
        let config = &self.section.config;
        let late = self.first_lookup.is_some_and(|start| {
            let next = self.seconds(shared).wrapping_add(config.dns_delay);
            next > start.wrapping_add(config.dns_timeout)
        });
        if late {
            let why = format!(
                "dns-01: Couldn't resolve the TXT records in {}s.",
                config.dns_timeout as i32
            );
            return Err(Step::Abort(why.into_bytes()));
        }
        let delay = format!(
            ": dns-01: retrying the resolution in {}s",
            config.dns_delay as i32
        );
        log(
            shared,
            NOTICE,
            &[b"acme: ", self.name(), delay.as_bytes()],
        );
        tokio::time::sleep(self.delay()).await;
        Ok(Step::Next(State::Lookup))
    }

    /// Whole seconds of the clock `dns-timeout` counts in.
    fn seconds(&self, shared: &Shared) -> u32 {
        shared.started.elapsed().as_secs() as u32
    }

    /// Looks the records up and compares them (`ACME_RSLV_*`).
    pub(super) async fn resolve(&mut self, shared: &Arc<Shared>) -> Result<Step, Step> {
        if self.first_lookup.is_none() {
            self.first_lookup = Some(self.seconds(shared));
        }
        let looked = self.look_up(shared).await?;
        let persistent = self.persistent();
        let mut all = true;
        for one in looked {
            let domain = self.progress.state.lock().list[one.at].dns.clone();
            match one.texts {
                Ok(texts) => {
                    let token = self.authorizations[one.at].token.as_deref();
                    let token = token.unwrap_or_default();
                    // For `dns-persist-01`, that there is a record will do.
                    if persistent || texts.iter().any(|t| t == token) {
                        self.progress.state.lock().list[one.at].ready |= ready::DNS;
                        continue;
                    }
                    all = false;
                    log(
                        shared,
                        NOTICE,
                        &[
                            b"acme: ",
                            self.name(),
                            b": dns-01: no matching TXT record for \"_acme-challenge.",
                            &domain,
                            b"\": expected \"",
                            token,
                            b"\"",
                        ],
                    );
                }
                Err(status) => {
                    all = false;
                    let status = format!("\" (status={status})");
                    log(
                        shared,
                        NOTICE,
                        &[
                            b"acme: ",
                            self.name(),
                            b": ",
                            &self.section.config.challenge,
                            b": Couldn't get the TXT record for \"",
                            &self.record_name(&domain),
                            status.as_bytes(),
                        ],
                    );
                }
            }
        }
        if all {
            self.at = 0;
            return Ok(Step::Next(State::Challenge));
        }
        Ok(Step::Next(State::RetryDelay))
    }
}
