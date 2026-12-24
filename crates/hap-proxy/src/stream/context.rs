//! What expressions and log-formats ask the stream.

use std::net::SocketAddr;
use std::sync::Arc;

use hap_core::time::Tm;
use hap_http::message::Message;
use hap_sample::logformat::{Counts, Endpoint, LogAddress, LogContext, Timing};
use hap_sample::vars::{VarLimits, VarScopes};
use hap_sample::{Addresses, Direction, LocalTime, Names};

use super::Stream;
use crate::http_rules::Target;
use crate::runtime::{Shared, is_untrusted};

impl hap_sample::Context for Stream<'_> {
    fn bufsize(&self) -> usize {
        self.shared.global.tune.bufsize as usize
    }

    fn local_time(&self, seconds: i64) -> LocalTime {
        (self.shared.local_time)(seconds)
    }

    fn random(&mut self) -> u32 {
        crate::runtime::random()
    }

    fn env_var(&self, name: &[u8]) -> Option<&[u8]> {
        self.shared.env.get(name)
    }

    fn hostname(&self) -> &[u8] {
        &self.shared.hostname
    }

    fn thread(&self) -> (i64, i64) {
        (
            self.session.thread.index as i64,
            self.session.thread.group as i64 + 1,
        )
    }

    fn uptime(&self) -> i64 {
        self.shared.started.elapsed().as_secs() as i64
    }

    fn stopping(&self) -> bool {
        self.shared.stopping()
    }

    fn message(&self, direction: Direction) -> Option<&Message> {
        Some(match direction {
            Direction::Request => &self.request,
            Direction::Response => &self.response,
        })
    }

    fn first_request(&self) -> bool {
        self.first
    }

    fn client(&self) -> Addresses {
        Addresses {
            source: self.session.source,
            destination: self.session.destination,
        }
    }

    fn names(&self) -> Names<'_> {
        let name = |at: usize| {
            let proxy = &self.shared.proxies[at];
            (proxy.name.as_slice(), i64::from(proxy.uuid))
        };
        Names {
            frontend: Some(name(self.session.frontend)),
            backend: Some(name(self.backend)),
            server: self.server.map(|at| {
                let server = &self.shared.proxies[self.backend].servers[at];
                (server.name.as_slice(), i64::from(server.id))
            }),
            listener: None,
        }
    }

    fn as_log(&mut self) -> Option<&mut dyn LogContext> {
        Some(self)
    }

    fn body_size(&self, direction: Direction) -> u64 {
        self.body_sizes[usize::from(direction == Direction::Response)]
    }

    fn set_capture(&mut self, direction: Direction, index: usize, value: &[u8]) -> bool {
        let frontend = &self.shared.proxies[self.session.frontend];
        self.captured.set(frontend, direction, index, value)
    }

    fn with_vars(&mut self, f: &mut dyn FnMut(&mut VarScopes<'_>, &VarLimits)) {
        let mut scopes = VarScopes {
            proc: &mut self.shared.proc_vars.lock(),
            sess: Some(&mut self.session.vars),
            txn: Some(&mut self.vars),
            reqres: Some(&mut self.message_vars),
        };
        f(&mut scopes, &self.shared.var_limits);
    }
}

impl LogContext for Stream<'_> {
    fn log_address(&self, end: Endpoint) -> Option<LogAddress> {
        let inet = |a: Option<SocketAddr>| a.map(LogAddress::Ip);
        match end {
            Endpoint::Client => inet(self.session.source),
            Endpoint::Frontend => inet(self.session.destination),
            Endpoint::BackendSource | Endpoint::Server => None,
        }
    }

    fn timing(&self) -> Timing {
        Timing {
            accept: self.session.accepted,
            ..Timing::default()
        }
    }

    fn counts(&self) -> Counts {
        Counts::default()
    }

    fn request_captures(&self) -> Option<&[Option<Vec<u8>>]> {
        self.captured.request.values()
    }

    fn response_captures(&self) -> Option<&[Option<Vec<u8>>]> {
        self.captured.response.values()
    }

    fn status(&self) -> i64 {
        self.status.into()
    }

    fn request_line(&self) -> Option<&[u8]> {
        self.uri.as_deref()
    }

    fn termination(&self) -> [u8; 2] {
        self.termination
    }
}

impl Target for Stream<'_> {
    fn message_mut(&mut self, direction: Direction) -> &mut Message {
        match direction {
            Direction::Request => &mut self.request,
            Direction::Response => &mut self.response,
        }
    }

    fn error_message(&mut self, status: u16) -> Option<Message> {
        let shared = self.shared.clone();
        self.reply_sources(&shared).error_message(status, self).ok()
    }

    fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    fn frontend_name(&self) -> &[u8] {
        &self.shared.proxies[self.session.frontend].name
    }

    fn rejects_ctl(&self) -> bool {
        let mut options = self.shared.client_parser;
        if self.session.source.is_some_and(|a| is_untrusted(a.ip())) {
            options.hardening = hap_http::h1::Hardening::UNTRUSTED;
        }
        options
            .hardening
            .has(hap_http::h1::Hardening::REJ_CTL_IN_HDR)
    }
}

/// The request line as C keeps it for logs, cut to `size` bytes
/// (`http_fmt_req_line`).
pub fn format_request_line(line: &hap_http::message::RequestLine, size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for part in [&line.name, &line.uri, &line.version] {
        if !out.is_empty() {
            if out.len() + 1 > size {
                break;
            }
            out.push(b' ');
        }
        out.extend_from_slice(&part[..part.len().min(size - out.len())]);
    }
    out
}

/// Keeps `Tm` in the signature of [`LocalTime`] providers in one place.
pub fn utc(seconds: i64) -> LocalTime {
    let tm: Tm = hap_core::time::gmtime(seconds);
    LocalTime {
        tm,
        seconds,
        offset: 0,
        zone: "UTC".to_string(),
    }
}
