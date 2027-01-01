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
use hap_http::message::{BLOCK_OVERHEAD, Block, LineFlags, Message, StatusLine};
use hap_http::method::Method;
use hap_http::uri;
use hap_sample::{Context, opt};

use crate::cli::stats::proxy::{TYPE_SO, TYPE_SV, Writing, next_line, prologue, write_line};
use crate::cli::stats::{Chunk, Format, Selection, schema};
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

/// What C keeps of a buffer for the message which the pieces go into
/// (`HTX_BUF_OVERHEAD`); its chunk has the rest.
const BUFFER_OVERHEAD: usize = 56;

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
    writing: Writing,
    /// Until when the form may take (`timeout http-request`), once awaited.
    form_deadline: Option<Instant>,
    /// What has been made and not yet found room.
    chunk: Chunk,
    written: usize,
    /// The chunk is to be sent.
    ready: bool,
    /// How much of it C would drop should it have to wait: what stayed of
    /// lines which did not fit.
    carried: usize,
    /// Proxies which show nothing follow the last one shown, which in C
    /// empties the chunk.
    emptied: bool,
    /// It is a listener, a server or the head of a proxy, before which C looks
    /// whether what it holds is almost full (`stats_is_full`).
    may_wait: bool,
    /// A piece has gone past the stream.
    passed_pieces: bool,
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
    let size = (shared.global.tune.bufsize as usize).saturating_sub(BUFFER_OVERHEAD);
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
        writing: Writing::default(),
        form_deadline: None,
        chunk: Chunk::new(size),
        written: 0,
        ready: false,
        carried: 0,
        emptied: false,
        may_wait: false,
        passed_pieces: false,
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
    fn proxy_from(&mut self, at: usize) -> At {
        match (at..self.shared.proxies.len()).find(|&at| self.shows(at)) {
            Some(at) => At::Proxy(at),
            None => {
                self.emptied = (at..self.shared.proxies.len()).any(|at| {
                    let proxy = &self.shared.proxies[at];
                    !(proxy.disabled || proxy.uuid == 0 || proxy.caps.contains(Caps::INT))
                });
                At::End
            }
        }
    }

    /// Makes the next piece of the page. False once there is none.
    fn produce(&mut self) -> bool {
        let shared = self.shared.clone();
        let size = shared.global.tune.bufsize as usize;
        let html = self.view.kind == Kind::Html;
        let format = match self.view.kind {
            Kind::Rows(format) => format,
            Kind::Html | Kind::Schema => Format::Plain,
        };
        self.ready = true;
        match self.at {
            At::Head => {
                self.at = At::Info;
                match self.view.kind {
                    Kind::Html => html::head(&mut self.chunk, &shared, &self.page),
                    Kind::Schema => {
                        let room = size.saturating_sub(BUFFER_OVERHEAD);
                        self.chunk.data = schema(room);
                        self.at = At::Done;
                    }
                    Kind::Rows(_) => prologue(&mut self.chunk, format),
                }
            }
            At::Info => {
                if html {
                    html::info(&mut self.chunk, &shared, &self.page, &self.view);
                }
                self.at = self.proxy_from(0);
            }
            At::Proxy(at) => {
                self.may_wait = true;
                self.chunk.data.clear();
                if html {
                    let proxy = &shared.proxies[at];
                    html::proxy_header(&mut self.chunk, proxy, self.page.show, self.admin);
                }
                self.at = At::Rows(at, 0);
            }
            At::Rows(at, cursor) => {
                let selection = Selection {
                    bound: None,
                    hide_maintenance: self.view.hide_maintenance,
                    hide_down: self.view.hide_down,
                    legends: self.page.show.contains(Show::LEGENDS),
                };
                let mut after = cursor;
                let line = next_line(&shared, at, &selection, &mut after);
                self.may_wait = line
                    .as_ref()
                    .is_some_and(|l| matches!(l.kind, TYPE_SV | TYPE_SO));
                match line {
                    Some(line) if html => {
                        html::row(&mut self.chunk, &line, self.page.show, self.admin);
                        self.at = At::Rows(at, after);
                    }
                    Some(line) => {
                        self.ready =
                            write_line(&mut self.chunk, &line, format, false, &mut self.writing);
                        if self.ready {
                            self.writing.listed = true;
                        } else {
                            self.carried = self.chunk.data.len();
                        }
                        // A line which goes on is made again.
                        let goes_on = self.ready && self.writing.field != 0;
                        self.at = At::Rows(at, if goes_on { cursor } else { after });
                    }
                    None => {
                        self.ready = false;
                        self.at = At::ProxyEnd(at);
                    }
                }
            }
            At::ProxyEnd(at) => {
                self.ready = html;
                if html {
                    html::proxy_end(&mut self.chunk, &shared.proxies[at], self.admin);
                }
                self.at = self.proxy_from(at + 1);
            }
            At::End => {
                // C looks whether the buffer is almost full before each proxy of its list, and
                // behind those which are shown it still has its own (`<HTTPCLIENT>`), so that the
                // end waits like a proxy. C: stats_dump_proxies, stats_is_full
                self.may_wait = true;
                if self.emptied && !html {
                    self.chunk.data.clear();
                }
                if html {
                    html::end(&mut self.chunk);
                } else if format == Format::Json {
                    self.chunk.append(b"]\n");
                } else {
                    self.ready = false;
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
        if self
            .form_deadline
            .is_some_and(crate::runtime::timer::is_over)
        {
            if let Some(message) = stream.error_message(408) {
                io.response = message;
            }
            return Step::Done;
        }
        Step::Wait(self.form_deadline)
    }

    /// How much data may still go with the head of the response. The stream
    /// takes no more of the first buffer than leaves `tune.maxrewrite` free
    /// (`appctx_htx_rcv_buf`), so that the rest is sent behind it.
    fn first_room(&self, io: &Io) -> usize {
        let response = &io.response;
        if !io.http || response.status_line().is_none() {
            return usize::MAX;
        }
        let max_rewrite = self.shared.global.tune.max_rewrite.max(0) as usize;
        let used = response.capacity().saturating_sub(response.free());
        // The data's block costs its metadata too.
        let block = match response.blocks().any(|b| matches!(b, Block::Data(_))) {
            true => 0,
            false => BLOCK_OVERHEAD,
        };
        // The capacity is a buffer's without its header already.
        let limit = response.capacity().saturating_sub(max_rewrite);
        limit.saturating_sub(used + block)
    }

    /// The room of C's buffer of the client's side behind the room for a chunk's size line and,
    /// from the second such piece on, for the end of the chunk before it (`h1_nego_ff`).
    fn room_past_stream(&self) -> usize {
        let line = if self.passed_pieces { 12 } else { 10 };
        (self.shared.global.tune.bufsize as usize).saturating_sub(line)
    }

    /// Writes as much of the page as there is room for, so that no more than a
    /// buffer of it is held whatever its length and however slow the client.
    fn dump(&mut self, io: &mut Io) -> Step {
        for _ in 0..PIECES_A_TURN {
            if self.ready {
                if self.written < self.chunk.data.len() {
                    // C adds a piece as a whole, to be sent with what is
                    // there unless it has to wait for the next turn.
                    let response = &io.response;
                    if io.past_stream && self.written == 0 && !response.is_empty() {
                        let room = self.room_past_stream();
                        let data = response.data_len();
                        // `buffer_almost_full`, then what no longer fits.
                        if self.may_wait && data >= room * 3 / 4
                            || self.chunk.data.len()
                                > room.saturating_sub(data).min(response.free_data())
                        {
                            self.chunk.data.drain(..std::mem::take(&mut self.carried));
                            return Step::Wait(None);
                        }
                    } else if io.http && self.written == 0 && !response.is_empty() {
                        // Both are the room of one message, without its buffer's
                        // header (`htx_almost_full`, `htx_free_data_space`).
                        let full = self.may_wait && response.free() < response.capacity() / 4;
                        if full || self.chunk.data.len() > response.free_data() {
                            self.chunk.data.drain(..std::mem::take(&mut self.carried));
                            return Step::Wait(None);
                        }
                    }
                    let rest = &self.chunk.data[self.written..];
                    let count = rest.len().min(self.first_room(io));
                    self.written += io.write(&rest[..count]);
                    if self.written < self.chunk.data.len() {
                        return Step::Wait(None);
                    }
                }
                self.chunk.data.clear();
                self.written = 0;
                self.carried = 0;
                self.ready = false;
            }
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
        let step = self.answer(io, stream);
        self.passed_pieces |= io.past_stream && !io.response.is_empty();
        step
    }
}

impl Page {
    fn answer(&mut self, io: &mut Io, stream: &mut dyn Target) -> Step {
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
                // Past the stream C writes into a buffer which has no message's header.
                if io.past_stream {
                    let bufsize = self.shared.global.tune.bufsize as usize;
                    // The room of the message is not what limits it there.
                    io.response.grow(bufsize + 2 * BLOCK_OVERHEAD);
                }
                self.dump(io)
            }
            _ => Step::Done,
        }
    }
}

#[cfg(test)]
mod tests;
