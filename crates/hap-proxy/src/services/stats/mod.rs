//! The statistics page: a service which answers the requests for `stats uri`
//! with the counters of the proxies, as HTML, CSV, typed or JSON, and takes
//! the form which changes servers.
//! C: http_ana.c: http_stats_check_uri, http_handle_stats; stats-html.c:
//! http_stats_io_handler

mod admin;
mod html;
mod view;

use std::sync::Arc;

use tokio::time::Instant;

use hap_config::proxy::Caps;
use hap_config::proxy::stats::{DEFAULT_REALM, Show, StatsPage};
use hap_http::message::{Block, LineFlags, Message, StatusLine};
use hap_http::method::Method;
use hap_http::uri;
use hap_sample::{Context, opt};

use crate::cli::stats::proxy::{TYPE_SO, TYPE_SV, next_line, prologue, write_line};
use crate::cli::stats::{Form, Format, SCHEMA, Selection};
use crate::http_rules::{Target, challenge};
use crate::runtime::Shared;
use crate::server::millis;
use crate::service::{Io, Service, Step};
use view::{Kind, Status, View};

/// What logs show in the server's place.
pub(crate) const NAME: &[u8] = b"<STATS>";

/// Pieces after which others get their turn, should a long run of proxies
/// show nothing.
const PIECES_A_TURN: usize = 4096;

const APPLET_SLACK: usize = 48;

/// Whether the request is one for the page (`http_stats_check_uri`).
pub(crate) fn wants(page: &StatsPage, request: &Message) -> bool {
    let Some(line) = request.request_line() else {
        return false;
    };
    if !matches!(line.method, Method::Get | Method::Head | Method::Post) {
        return false;
    }
    let target = match page.uri.first() {
        Some(b'/') => uri::path(&line.uri).unwrap_or_default(),
        _ => &line.uri,
    };
    target.starts_with(&page.uri)
}

/// The `401` which asks for one of the accounts of `stats auth`, unless the
/// request has one. C makes a rule of them (`proxy_finalize`).
pub(crate) fn refusal(page: &StatsPage, stream: &mut dyn Target) -> Option<Result<Message, ()>> {
    if page.users.is_empty() {
        return None;
    }
    let request = stream.message_mut(hap_sample::Direction::Request).clone();
    let account = {
        let context: &dyn Context = stream;
        hap_sample::basic_credentials(context, &request)
    };
    let known =
        account.is_some_and(|(user, password)| crate::auth::page_account(page, &user, &password));
    let realm = page.realm.as_deref().unwrap_or(DEFAULT_REALM);
    (!known).then(|| challenge(realm, stream).map_err(|_| ()))
}

/// Whether a form comes from the page itself, as far as its headers tell
/// (`stats_check_same_origin`).
fn same_origin(request: &Message) -> bool {
    let value = |name: &[u8]| {
        let found = request.find_header(name, None, true)?;
        Some(request.header_value(&found))
    };
    // A client which is no browser names neither.
    let Some(source) = value(b"origin").or_else(|| value(b"referer")) else {
        return true;
    };
    matches!(uri::Form::of(source), uri::Form::AbsoluteOrAuthority)
        && uri::split(source)
            .authority
            .eq_ignore_ascii_case(value(b"host").unwrap_or_default())
}

/// What the service does with a request.
enum Task {
    /// The head of the page and nothing more.
    Head,
    Dump,
    /// Waits for the form and does what it says.
    Form,
    /// Sends the browser back to the page, which says this.
    Redirect(Status),
}

/// Where the page stands.
#[derive(Debug, Clone, Copy)]
enum At {
    Head,
    Info,
    Proxy(usize),
    /// The lines of the proxy, from the cursor of [`next_line`].
    Rows(usize, usize),
    ProxyEnd(usize),
    End,
    Done,
}

struct Page {
    shared: Arc<Shared>,
    page: Arc<StatsPage>,
    /// The proxy whose page it is.
    owner: usize,
    view: View,
    /// A `stats admin` rule holds.
    admin: bool,
    /// The request came as HTTP/1.1 and not with `HEAD`.
    chunked: bool,
    task: Task,
    started: bool,
    at: At,
    /// A line has been written, which JSON separates the next one from.
    listed: bool,
    /// Until when the form may take (`timeout http-request`), once awaited.
    form_deadline: Option<Instant>,
    /// What has been made and not yet found room.
    pending: Vec<u8>,
    written: usize,
    /// It is a listener, a server or the head of a proxy, before which C looks
    /// whether what it holds is almost full (`stats_is_full`).
    may_wait: bool,
}

/// The service for a request which [`wants`] the page of the proxy at `owner`,
/// whose rules may still refuse it (`http_handle_stats`).
pub(crate) fn service(
    owner: usize,
    page: Arc<StatsPage>,
    stream: &mut dyn Target,
) -> Box<dyn Service> {
    let shared = stream.shared().clone();
    // The conditions see the request as it came.
    let admin = page.admin.iter().any(|condition| {
        let context: &mut dyn Context = stream;
        condition.holds(opt::DIR_REQ | opt::FINAL, context) == Some(true)
    });
    let request = stream.message_mut(hap_sample::Direction::Request);
    let same_origin = same_origin(request);
    let line = request.request_line();
    let method = line.map_or(Method::Other, |l| l.method);
    let version_11 = line.is_some_and(|l| l.flags.has(LineFlags::VER_11));
    let target = line.map_or(&[][..], |l| l.uri.as_slice());
    let view = View::of(target, page.uri.len(), page.refresh > 0);
    let mut chunked = version_11 && method != Method::Head;
    let task = match method {
        Method::Head => Task::Head,
        Method::Post if admin && same_origin => Task::Form,
        // Without the right to it, or forged by another site.
        Method::Post => {
            chunked = false;
            Task::Redirect(Status::Deny)
        }
        _ => Task::Dump,
    };
    Box::new(Page {
        shared,
        page,
        owner,
        view,
        admin,
        chunked,
        task,
        started: false,
        at: At::Head,
        listed: false,
        form_deadline: None,
        pending: Vec::new(),
        written: 0,
        may_wait: false,
    })
}

impl Page {
    /// The status line and headers of the page.
    fn head(&self, response: &mut Message) {
        let mut flags = LineFlags::IS_RESP | LineFlags::VER_11;
        if self.chunked {
            flags |= LineFlags::XFER_ENC | LineFlags::XFER_LEN | LineFlags::CHNK;
        }
        let kind: &[u8] = match self.view.kind {
            Kind::Html => b"text/html",
            Kind::Schema | Kind::Rows(Format::Json) => b"application/json",
            Kind::Rows(_) => b"text/plain",
        };
        let refresh = self.page.refresh.to_string();
        let mut headers: Vec<(&[u8], &[u8])> =
            vec![(b"cache-control", b"no-cache"), (b"content-type", kind)];
        if self.page.refresh > 0 && !self.view.no_refresh {
            headers.push((b"refresh", refresh.as_bytes()));
        }
        if self.chunked {
            headers.push((b"transfer-encoding", b"chunked"));
        }
        push_head(response, flags, (200, b"OK"), &headers);
    }

    /// The `303` which keeps a reload of the browser from posting again
    /// (`stats_send_http_redirect`).
    fn redirect(&self, status: Status, response: &mut Message) {
        let flags = LineFlags::IS_RESP
            | LineFlags::VER_11
            | LineFlags::XFER_LEN
            | LineFlags::CLEN
            | LineFlags::BODYLESS;
        let mut location = [&self.page.uri[..], b";st=", status.code().as_bytes()].concat();
        if self.view.hide_down {
            location.extend_from_slice(b";up");
        }
        if self.view.no_refresh {
            location.extend_from_slice(b";norefresh");
        }
        location.extend(self.view.scope_query());
        let headers: [(&[u8], &[u8]); 4] = [
            (b"cache-control", b"no-cache"),
            (b"content-type", b"text/plain"),
            (b"content-length", b"0"),
            (b"location", &location),
        ];
        push_head(response, flags, (303, b"See Other"), &headers);
    }

    /// Whether the page shows the proxy at `at`.
    fn shows(&self, at: usize) -> bool {
        let proxy = &self.shared.proxies[at];
        if proxy.disabled || proxy.uuid == 0 || proxy.caps.contains(Caps::INT) {
            return false;
        }
        let scope = self.view.scope.as_slice();
        admin::in_scope(&self.shared, &self.page, self.owner, at)
            && (scope.is_empty()
                || proxy
                    .name
                    .windows(scope.len())
                    .any(|w| w.eq_ignore_ascii_case(scope)))
    }

    /// The first proxy from `at` on which is shown.
    fn proxy_from(&self, at: usize) -> At {
        match (at..self.shared.proxies.len()).find(|&at| self.shows(at)) {
            Some(at) => At::Proxy(at),
            None => At::End,
        }
    }

    /// Makes the next piece of the page. False once there is none.
    fn produce(&mut self) -> bool {
        let shared = self.shared.clone();
        let size = shared.global.tune.bufsize as usize;
        let html = self.view.kind == Kind::Html;
        let form = Form {
            format: match self.view.kind {
                Kind::Rows(format) => format,
                Kind::Html | Kind::Schema => Format::Plain,
            },
            descriptions: false,
        };
        let out = &mut self.pending;
        match self.at {
            At::Head => {
                self.at = At::Info;
                match self.view.kind {
                    Kind::Html => html::head(out, &shared, &self.page),
                    Kind::Schema => {
                        out.extend_from_slice(SCHEMA);
                        self.at = At::Done;
                    }
                    Kind::Rows(_) => *out = prologue(form, size),
                }
            }
            At::Info => {
                if html {
                    html::info(out, &shared, &self.page, &self.view);
                }
                self.at = self.proxy_from(0);
            }
            At::Proxy(at) => {
                self.may_wait = true;
                if html {
                    let proxy = &shared.proxies[at];
                    html::proxy_header(out, proxy, self.page.show, self.admin);
                }
                self.at = At::Rows(at, 0);
            }
            At::Rows(at, mut cursor) => {
                let selection = Selection {
                    bound: None,
                    hide_maintenance: self.view.hide_maintenance,
                    hide_down: self.view.hide_down,
                    legends: self.page.show.contains(Show::LEGENDS),
                };
                let line = next_line(&shared, at, &selection, &mut cursor);
                self.may_wait = line
                    .as_ref()
                    .is_some_and(|l| matches!(l.kind, TYPE_SV | TYPE_SO));
                match line {
                    Some(line) if html => {
                        html::row(out, &line, self.page.show, self.admin);
                        self.at = At::Rows(at, cursor);
                    }
                    Some(line) => {
                        if form.format == Format::Json && self.listed {
                            out.push(b',');
                        }
                        self.listed = true;
                        write_line(out, &line, form, size);
                        self.at = At::Rows(at, cursor);
                    }
                    None => self.at = At::ProxyEnd(at),
                }
            }
            At::ProxyEnd(at) => {
                if html {
                    html::proxy_end(out, &shared.proxies[at], self.admin);
                }
                self.at = self.proxy_from(at + 1);
            }
            At::End => {
                if html {
                    html::end(out);
                } else if form.format == Format::Json {
                    out.extend_from_slice(b"]\n");
                }
                self.at = At::Done;
            }
            At::Done => return false,
        }
        true
    }

    /// Waits for more of the form, for as long as `timeout http-request`
    /// allows (`http_wait_for_request_body`).
    fn await_form(&mut self, io: &mut Io, stream: &mut dyn Target) -> Step {
        let now = Instant::now();
        if self.form_deadline.is_none() {
            let backend = &self.shared.proxies[stream.backend_index()];
            self.form_deadline = millis(backend.timeouts.http_request).map(|t| now + t);
        }
        if self.form_deadline.is_some_and(|at| at <= now) {
            if let Some(message) = stream.error_message(408) {
                io.response = message;
            }
            return Step::Done;
        }
        Step::Wait(self.form_deadline)
    }

    /// Writes as much of the page as there is room for, so that no more than a
    /// buffer of it is held whatever its length and however slow the client.
    fn dump(&mut self, io: &mut Io) -> Step {
        for _ in 0..PIECES_A_TURN {
            if self.written < self.pending.len() {
                // C adds a piece as a whole, to be sent with what is there
                // unless it has to wait for the next turn.
                let response = &io.response;
                if io.http && self.written == 0 && !response.is_empty() {
                    let full = self.may_wait && response.free() < response.capacity() / 4;
                    if full || self.pending.len() > response.free_data() {
                        return Step::Wait(None);
                    }
                }
                self.written += io.write(&self.pending[self.written..]);
                if self.written < self.pending.len() {
                    return Step::Wait(None);
                }
            }
            self.pending.clear();
            self.written = 0;
            self.may_wait = false;
            if !self.produce() {
                return Step::Done;
            }
        }
        Step::Yield
    }
}

fn push_head(
    response: &mut Message,
    flags: u32,
    (status, reason): (u16, &[u8]),
    headers: &[(&[u8], &[u8])],
) {
    let line = StatusLine {
        flags: LineFlags(flags),
        status,
        version: b"HTTP/1.1".into(),
        code: status.to_string().into_bytes().into(),
        reason: reason.into(),
    };
    // What does not fit leaves the response without its end, which the
    // stream answers for.
    let _ = response.push(Block::Response(line));
    for (name, value) in headers {
        let _ = response.add_header(name, value, false);
    }
    let _ = response.push(Block::EndOfHeaders);
}

impl Service for Page {
    fn forwards(&self) -> bool {
        true
    }

    fn name(&self) -> &[u8] {
        NAME
    }

    fn skips_response_rules(&self) -> bool {
        true
    }

    fn silence_status(&self) -> u16 {
        408
    }

    fn run(&mut self, io: &mut Io, stream: &mut dyn Target) -> Step {
        if let Task::Form = self.task {
            // The form has to fit in one buffer with the head of the request.
            // Measured against the reference: its buffer takes that much less
            // than the request's message has left here.
            let room = io.head.free_data().saturating_sub(APPLET_SLACK);
            io.limit = room + 1;
            let status = if io.input().len() > room {
                Status::Excd
            } else if io.input_ended {
                admin::apply(&self.shared, &self.page, self.owner, io.input())
            } else {
                return self.await_form(io, stream);
            };
            self.task = Task::Redirect(status);
        }
        if !self.started {
            self.started = true;
            match self.task {
                Task::Redirect(status) => self.redirect(status, &mut io.response),
                _ => self.head(&mut io.response),
            }
        }
        match self.task {
            Task::Dump => {
                // The body is forwarded as it is, with no room kept in it.
                io.reserve = 0;
                self.dump(io)
            }
            _ => Step::Done,
        }
    }
}

#[cfg(test)]
mod tests;
