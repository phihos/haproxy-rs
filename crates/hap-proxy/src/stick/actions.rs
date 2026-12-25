//! `track-sc*`, `sc-inc-gpc*`, `sc-add-gpc` and `sc-set-gpt*` in the rule
//! sets.
//! C: tcp_rules.c: tcp_action_track_sc; http_act.c: http_action_track_sc;
//! stick_table.c: action_inc_gpc*, action_add_gpc, action_set_gpt*

use hap_config::proxy::http_rules::{Action, Gpc, IntValue};
use hap_sample::table::key_of;
use hap_sample::{Data, Sample, SmpType, flag, opt};
use hap_stick::{Counter, DataType, EntryRef, Event};

use super::now;
use crate::stream::Stream;

/// The rule set an action is in (`rule->from`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    /// `tcp-request connection` and `session`, where there is no stream yet.
    Session,
    TcpContent,
    TcpResponse,
    HttpRequest,
    /// `http-response` and `http-after-response`.
    HttpResponse,
}

impl Source {
    fn direction(self) -> u32 {
        match self {
            Source::TcpResponse | Source::HttpResponse => opt::DIR_RES,
            _ => opt::DIR_REQ,
        }
    }
}

/// `LOG_ERR` and `LOG_WARNING`
const WARNING: u8 = 4;

impl Stream<'_> {
    /// The entry counter `number` tracks: the stream's own or the session's.
    pub(crate) fn tracked_entry(&self, number: usize) -> Option<&EntryRef> {
        let own = self.counters.get(number);
        own.or_else(|| self.session.counters.get(number))
    }

    /// Runs a table action of a rule of `proxy`. True if the rule has to wait
    /// for what may still arrive, which only one that is not `last` does.
    pub(crate) fn table_action(
        &mut self,
        action: &Action,
        proxy: &[u8],
        source: Source,
        last: bool,
    ) -> bool {
        match action {
            Action::TrackSc {
                counter,
                key,
                table,
            } => {
                let number = *counter as usize;
                if self.tracked_entry(number).is_some() {
                    return false;
                }
                let finality = if last { opt::FINAL } else { 0 };
                let mut sample = Sample::new(source.direction() | finality);
                let found = key.process(&mut sample, self);
                if !last && sample.flags & flag::MAY_CHANGE != 0 {
                    return true;
                }
                if !found {
                    return false;
                }
                let name = table.as_deref().unwrap_or(proxy);
                self.track(number, name, &mut sample.data, source);
            }
            Action::ScIncGpc { counter, gpc } => {
                let which = match gpc {
                    Gpc::Gpc0 => Counter::Zero,
                    Gpc::Gpc1 => Counter::One,
                    Gpc::Element(index) => Counter::Element(*index),
                };
                let now = now(self.shared.clock);
                if let Some(entry) = self.tracked_entry(*counter as usize) {
                    entry.increment(which, now);
                }
            }
            Action::ScAddGpc {
                counter,
                index,
                value,
            } => {
                let number = *counter as usize;
                let stored = self.tracked_entry(number).is_some_and(|entry| {
                    let table = entry.table();
                    *index < table.elements(DataType::Gpc)
                        || *index < table.elements(DataType::GpcRate)
                });
                if !stored {
                    return false;
                }
                let what = format!("gpc{index}");
                if let Some(value) = self.number(value, proxy, source, &what) {
                    let now = now(self.shared.clock);
                    if let Some(entry) = self.tracked_entry(number) {
                        entry.add(*index, value, now);
                    }
                }
            }
            Action::ScSetGpt {
                counter,
                index,
                value,
            } => {
                let number = *counter as usize;
                let which = index.map_or(Counter::Zero, Counter::Element);
                let stored = self.tracked_entry(number).is_some_and(|entry| {
                    let table = entry.table();
                    index.is_none() && table.stores(DataType::Gpt0)
                        || index.unwrap_or(0) < table.elements(DataType::Gpt)
                });
                if !stored {
                    return false;
                }
                let what = format!("gpt{}", index.unwrap_or(0));
                if let Some(value) = self.number(value, proxy, source, &what) {
                    let now = now(self.shared.clock);
                    if let Some(entry) = self.tracked_entry(number) {
                        entry.set_gpt(which, value, now);
                    }
                }
            }
            _ => {}
        }
        false
    }

    /// Tracks the entry of the key `data` in the table `name`, if it can be
    /// one and the table has room.
    fn track(&mut self, number: usize, name: &[u8], data: &mut Data, source: Source) {
        let clock = self.shared.clock;
        let now = now(clock);
        let Some(table) = self.shared.tables.named(name) else {
            return;
        };
        let Some(key) = key_of(table, data) else {
            return;
        };
        let Some(entry) = table.entry(&key, now) else {
            return;
        };
        if source == Source::Session {
            self.session.counters.track(number, entry, false, clock);
            return;
        }
        let backend = self.backend != self.session.frontend;
        self.counters.track(number, entry, backend, clock);
        // The request has been counted before these rules; an error too
        // before the response rules see it.
        let Some(entry) = self.counters.get(number) else {
            return;
        };
        if matches!(source, Source::HttpRequest | Source::HttpResponse) {
            entry.count(Event::HttpReq, now);
        }
        if source == Source::HttpResponse {
            let global = &self.shared.global;
            if global.http_err_codes.contains(u32::from(self.status)) {
                entry.count(Event::HttpErr, now);
            }
            if global.http_fail_codes.contains(u32::from(self.status)) {
                entry.count(Event::HttpFail, now);
            }
        }
    }

    /// The value of `sc-add-gpc` or `sc-set-gpt`, or what it says of an
    /// expression which gives none.
    fn number(
        &mut self,
        value: &IntValue,
        proxy: &[u8],
        source: Source,
        what: &str,
    ) -> Option<u32> {
        let expr = match value {
            IntValue::Constant(value) => return Some(*value),
            IntValue::Expression(expr) => expr,
        };
        let options = source.direction() | opt::FINAL;
        if let Some(sample) = expr.fetch_as(options, SmpType::Sint, self) {
            return Some(sample.data.sint() as u32);
        }
        let message = format!("stick table: invalid expression or data type while setting {what}.");
        let shared = &self.shared;
        if let Some(at) = shared.proxies.iter().position(|p| p.name == proxy) {
            shared.logs.send(
                at,
                WARNING,
                shared.proxies[at].logging.tag.as_deref(),
                message.as_bytes(),
                b"- ",
                shared.local_time,
            );
        }
        if !shared.quiet {
            eprintln!("[ALERT]    ({}) : {message}", std::process::id());
        }
        None
    }
}
