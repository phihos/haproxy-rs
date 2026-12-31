//! What the running function asks of its stream and of the process.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hap_config::proxy::Caps;
use hap_config::proxy::http_rules::LinePart;
use hap_http::message::{BLOCK_OVERHEAD, Block, LineFlags, Message, NameMatch, StatusLine};
use hap_lua::api::{
    Applet, BodyEdit, CertificateUpdate, ChannelEdit, ChannelState, Coroutine, Edit, Host,
    HttpCall, HttpRefusal, HttpRequest, MessageState, OwnProxy, Part, PatternError, PatternOp,
    Reply, Scalar, Signal, Socket, Subscribed, Txn,
};
use hap_sample::pattern::{File, lookup_name};
use hap_sample::vars::{VarDesc, cond};
use hap_sample::{Context, Data, Direction, Objects, SmpType};

use super::{send_error, send_line};
use crate::filters::Window;
use crate::filters::body::Body;
use crate::http_rules::{Target, remove_headers, rewrite};
use crate::runtime::Shared;
use crate::tcp::pipe::Side;

/// The connection which sends what goes `direction`.
pub(crate) fn pipe_side(direction: Direction) -> Side {
    side(direction == Direction::Response)
}

/// What the callback of a filter which runs sees of its stream.
pub(crate) struct FilterView<'a> {
    /// The direction the callback is for.
    pub direction: Direction,
    /// It is the payload callback, which may look at the data and change it.
    pub payload: bool,
    /// The bodies of the directions are being filtered.
    pub in_body: [bool; 2],
    /// What the last payload callback of each had in front of it.
    pub seen: [Window; 2],
    /// What the callback which runs has in front of it, without the head.
    pub window: &'a mut Window,
    /// The size of the head, which the first call of the payload callback counts in front of the window.
    pub headers: usize,
    /// The body, of an HTTP stream in the payload callback.
    pub body: Option<&'a mut Body>,
    /// Nothing more comes from where the message comes from.
    pub closed: bool,
    /// Where the message goes to takes nothing any more.
    pub shut: bool,
}

impl FilterView<'_> {
    /// Whether an object of `direction` is the one whose data the callback may change.
    fn owns(&self, response: bool, own: bool) -> bool {
        own && self.payload && self.direction == direction(response)
    }
}

/// The payload of `message` as HTX counts it.
fn htx_data(message: &Message) -> usize {
    message.blocks().map(|b| b.size() - BLOCK_OVERHEAD).sum()
}

fn side(response: bool) -> Side {
    if response { Side::Server } else { Side::Client }
}

fn direction(response: bool) -> Direction {
    if response {
        Direction::Response
    } else {
        Direction::Request
    }
}

pub(super) struct StreamHost<'a> {
    pub target: &'a mut dyn Target,
    /// The proxy whose rules run the function.
    pub rules: usize,
    /// What `txn:done` has made: `Some(None)` closes without a response.
    pub done: Option<Option<Box<Message>>>,
    /// The buffers of the service which runs.
    pub applet: Option<&'a mut dyn Applet>,
    /// The callback of a filter which runs.
    pub filter: Option<FilterView<'a>>,
}

/// `hlua_smp2lua`
pub(super) fn scalar(data: Data, bool_as_integer: bool) -> Scalar {
    match data {
        Data::Sint(i) => Scalar::Int(i),
        Data::Bool(i) if bool_as_integer => Scalar::Int(i),
        Data::Bool(i) => Scalar::Bool(i != 0),
        Data::Str(bytes) | Data::Bin(bytes) => Scalar::Bytes(bytes),
        mut other => {
            if other.convert(SmpType::Str) {
                Scalar::Bytes(other.take_bytes())
            } else {
                Scalar::Nil
            }
        }
    }
}

pub(super) fn data(value: Scalar) -> Option<Data> {
    match value {
        Scalar::Nil => None,
        Scalar::Bool(b) => Some(Data::Bool(b.into())),
        Scalar::Int(i) => Some(Data::Sint(i)),
        Scalar::Bytes(bytes) => Some(Data::Str(bytes)),
    }
}

/// `ha_alert()`
pub(super) fn alert(message: &[u8]) {
    crate::usermsgs::say("ALERT", b"", message, false);
}

/// `ha_warning()`
pub(super) fn warning(message: &[u8]) {
    crate::usermsgs::say("WARNING", b"", message, false);
}

/// `core.get_var`
pub(super) fn proc_var(shared: &Shared, name: &[u8]) -> Option<Scalar> {
    let desc = VarDesc::lookup(name)?;
    let value = shared.proc_vars.lock().get(desc.hash).cloned()?;
    Some(scalar(value, shared.global.lua.settings().bool_as_integer))
}

/// `core.set_map` and the like.
pub(super) fn change_pattern(
    shared: &Shared,
    op: PatternOp,
    file: &[u8],
    key: &[u8],
    value: &[u8],
) -> Result<(), PatternError> {
    let size = shared.global.tune.bufsize as usize;
    hap_config::global::change_pattern(&shared.patterns, op, file, key, value, size)
}

impl Host for StreamHost<'_> {
    fn log(&mut self, of_stream: bool, level: u8, message: &[u8]) {
        let shared = self.target.shared().clone();
        let proxy = of_stream.then(|| self.target.backend_index());
        send_line(&shared, proxy, level, message);
    }

    fn warning(&mut self, message: &[u8]) {
        warning(message);
    }

    fn process_alert(&mut self, message: &[u8]) {
        alert(message);
    }

    fn spawn(&mut self, task: Coroutine) {
        super::task::spawn(self.target.shared().clone(), task);
    }

    fn signal(&mut self) -> Option<Arc<dyn Signal>> {
        Some(self.target.lua_signal())
    }

    fn sockets(&mut self) -> bool {
        true
    }

    fn connect_socket(&mut self, socket: Arc<Socket>, to: SocketAddr) {
        super::socket::connect(self.target.shared(), socket, to);
    }

    fn subscribe(&mut self, subscribed: Subscribed) {
        super::events::subscribe(self.target.shared(), subscribed);
    }

    fn now(&mut self) -> (i64, u32) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        (now.as_secs() as i64, now.subsec_micros())
    }

    fn proc_var(&mut self, name: &[u8]) -> Option<Scalar> {
        proc_var(self.target.shared(), name)
    }

    fn pattern(
        &mut self,
        op: PatternOp,
        file: &[u8],
        key: &[u8],
        value: &[u8],
    ) -> Result<(), PatternError> {
        change_pattern(self.target.shared(), op, file, key, value)
    }

    fn alert(&mut self, message: &[u8]) {
        let shared = self.target.shared().clone();
        let proxy = self.target.backend_index();
        send_error(&shared, Some(proxy), &[message]);
    }

    fn txn(&mut self) -> Option<&mut dyn Txn> {
        Some(self)
    }

    fn pattern_file(&mut self, name: &[u8]) -> Option<Arc<File>> {
        lookup_name(&self.target.shared().patterns, name).cloned()
    }

    fn set_certificate(&mut self, update: &CertificateUpdate) -> Result<(), Vec<u8>> {
        super::set_certificate(self.target.shared(), update)
    }

    fn bufsize(&mut self) -> usize {
        self.target.shared().global.tune.bufsize as usize
    }

    fn max_headers(&mut self) -> usize {
        self.target.shared().global.tune.max_http_headers.into()
    }

    fn start_http(&mut self, request: HttpRequest) -> Result<Arc<HttpCall>, HttpRefusal> {
        super::httpclient::start(self.target.shared(), request)
    }

    fn applet(&mut self) -> Option<&mut dyn Applet> {
        match &mut self.applet {
            Some(applet) => Some(&mut **applet),
            None => None,
        }
    }
}

/// What the arguments of a fetch may name.
impl Objects for StreamHost<'_> {
    fn has_userlist(&self, name: &[u8]) -> bool {
        let shared = self.target.shared();
        let page = shared.proxies[self.rules].stats.as_ref();
        let accounts = page.is_some_and(|p| !p.users.is_empty());
        accounts && name == hap_config::proxy::stats::STATS_USERLIST
            || shared.accounts.has_list(name)
    }

    fn has_frontend(&self, name: &[u8]) -> bool {
        self.proxy_with(name, Caps::FE).is_some()
    }

    fn has_backend(&self, name: &[u8]) -> bool {
        self.proxy_with(name, Caps::BE).is_some()
    }

    fn has_server(&self, backend: &[u8], server: &[u8]) -> bool {
        self.proxy_with(backend, Caps::BE).is_some_and(|at| {
            let servers = &self.target.shared().proxies[at].servers;
            servers.live().any(|(_, s)| s.name == server)
        })
    }
}

impl Txn for StreamHost<'_> {
    fn is_http(&self) -> bool {
        self.target.is_http()
    }

    fn set_mark(&mut self, mark: u32) {
        self.target.set_mark(false, mark);
    }

    fn set_tos(&mut self, tos: i32) {
        self.target.set_tos(false, tos);
    }

    fn default_log_level(&mut self) -> Option<u8> {
        self.target.default_log_level()
    }

    fn set_log_level(&mut self, level: Option<u8>) {
        self.target.set_log_level(level);
    }

    fn sample(&mut self) -> Option<&mut dyn Context> {
        let context: &mut dyn Context = &mut *self.target;
        Some(context)
    }

    fn proxy(&self) -> OwnProxy<'_> {
        let proxy = &self.target.shared().proxies[self.rules];
        OwnProxy {
            name: &proxy.name,
            frontend: proxy.caps.contains(Caps::FE),
            backend: proxy.caps.contains(Caps::BE),
        }
    }

    fn channel(&mut self, response: bool, own: bool) -> ChannelState {
        let size = self.target.shared().global.tune.bufsize as usize;
        let http = self.target.is_http();
        let window = self
            .filter
            .as_ref()
            .filter(|view| view.owns(response, own))
            .map(|view| *view.window);
        let filter = own && self.filter.is_some();
        match self.target.tcp_pipe() {
            Some(pipe) => {
                let side = side(response);
                let input = pipe.received(side).len();
                let output = pipe.output(side);
                ChannelState {
                    filter,
                    http,
                    input: window.map_or(input, |w| w.len),
                    output: output + window.map_or(0, |w| w.offset),
                    room: pipe.room(side),
                    size,
                    may_recv: input + output < pipe.limit(side),
                    input_closed: pipe.ended(side),
                    output_closed: !pipe.takes_from(side),
                }
            }
            None => {
                let used = htx_data(self.target.message_mut(direction(response)));
                // C: the whole of a buffer with a message in it counts as its input.
                let input = match self.filter.as_ref() {
                    // Once a body is filtered, what has been there has gone on.
                    Some(view) if filter && !view.owns(response, own) => {
                        match used > 0 && !view.in_body[usize::from(response)] {
                            true => size,
                            false => 0,
                        }
                    }
                    _ => used,
                };
                ChannelState {
                    filter,
                    http: true,
                    input,
                    room: size.saturating_sub(used),
                    size,
                    may_recv: used < size,
                    ..ChannelState::default()
                }
            }
        }
    }

    fn channel_input(&mut self, response: bool, own: bool) -> Vec<u8> {
        let window = self
            .filter
            .as_ref()
            .filter(|view| view.owns(response, own))
            .map(|view| *view.window);
        let Some(pipe) = self.target.tcp_pipe() else {
            return Vec::new();
        };
        let input = pipe.received(side(response));
        match window {
            Some(window) => {
                let from = window.offset.min(input.len());
                input[from..window.end().min(input.len())].to_vec()
            }
            None => input.to_vec(),
        }
    }

    fn channel_edit(&mut self, response: bool, own: bool, edit: ChannelEdit) {
        let view = self.filter.as_mut().filter(|view| view.owns(response, own));
        let Some(pipe) = self.target.tcp_pipe() else {
            return;
        };
        let side = side(response);
        let Some(view) = view else {
            match edit {
                ChannelEdit::Splice { at, remove, insert } => {
                    pipe.rewrite(side, at, remove, &insert);
                }
                ChannelEdit::Send(data) => pipe.send(side, &data),
                ChannelEdit::Forward(count) => pipe.forward(side, count),
            }
            return;
        };
        // A filter works on its window, and what it sends or forwards it has no more in front of it.
        let window = &mut *view.window;
        match edit {
            ChannelEdit::Splice { at, remove, insert } => {
                pipe.rewrite(side, window.offset + at, remove, &insert);
                window.len = window.len + insert.len() - remove;
            }
            ChannelEdit::Send(data) => {
                pipe.rewrite(side, window.offset, 0, &data);
                window.offset += data.len();
            }
            ChannelEdit::Forward(count) => {
                let count = count.min(window.len);
                window.offset += count;
                window.len -= count;
            }
        }
    }

    fn in_payload(&mut self, response: bool, own: bool) -> bool {
        self.filter
            .as_ref()
            .is_some_and(|view| view.owns(response, own))
    }

    fn message_state(&mut self, response: bool, own: bool) -> MessageState {
        let capacity = self.target.shared().message_capacity();
        let message = self.target.message_mut(direction(response));
        let (used, eom, taken) = (htx_data(message), message.eom(), message.used());
        let Some(view) = &self.filter else {
            return MessageState::default();
        };
        let at = usize::from(response);
        let running = view.direction == direction(response);
        let in_body = view.in_body[at];
        let body = view.body.as_deref().filter(|_| running);
        // What this filter has in front of it, or had in its last payload callback.
        let window = if running && view.payload && own {
            Window {
                offset: view.window.offset + view.headers,
                len: view.window.len,
            }
        } else if in_body && own {
            view.seen[at]
        } else {
            Window {
                offset: 0,
                len: used,
            }
        };
        let (visible, ended, held) = match body {
            Some(body) => (view.window.end() >= body.len(), body.ended, body.len()),
            // Only a message which has ended is passed on as a whole.
            None => (true, eom || in_body, used),
        };
        // What the filters have in front of them is no longer in the message, which still has what
        // waits for the server's connection.
        let buffered = match body {
            Some(_) => taken.saturating_add(held),
            None => taken.max(held),
        };
        let room = capacity.saturating_sub(buffered);
        // C wants more than `tune.maxrewrite` of HTX's free data space, which is short of the room by the
        // entry of the data and the one kept for another block.
        let rewrite = self.target.shared().global.tune.max_rewrite.max(0) as usize;
        // The head is still in the buffer at the first call, beside the data and with the entries
        // of its blocks.
        let free = if running && view.payload && view.headers > 0 {
            capacity.saturating_sub(taken.saturating_add(held))
        } else {
            room
        };
        let may_recv = free > rewrite + 2 * hap_http::message::BLOCK_OVERHEAD;
        MessageState {
            in_body,
            input: window.len,
            output: window.offset,
            visible,
            ended,
            closed: view.closed,
            may_recv,
            full: room == 0,
            output_closed: view.shut,
            room,
        }
    }

    fn body(&mut self, _response: bool) -> Vec<u8> {
        let Some(view) = &self.filter else {
            return Vec::new();
        };
        let body = view.body.as_deref();
        body.map_or_else(Vec::new, |body| {
            body.data(view.window.offset, view.window.end()).to_vec()
        })
    }

    fn body_edit(&mut self, _response: bool, edit: BodyEdit) {
        let Some(view) = &mut self.filter else {
            return;
        };
        let Some(body) = view.body.as_deref_mut() else {
            return;
        };
        let window = &mut *view.window;
        match edit {
            BodyEdit::Splice { at, remove, insert } => {
                let from = window.offset + at;
                let before = body.len();
                let to = (from + remove).min(window.end());
                // C: _hlua_http_msg_delete
                body.emptied |=
                    body.ended && from == 0 && to > 0 && to == body.data_len() && to == body.len();
                body.splice(from, to, &insert);
                window.len = (window.len + body.len()).saturating_sub(before);
            }
            BodyEdit::Pass(count) => {
                let count = count.min(window.len);
                window.offset += count;
                window.len -= count;
            }
            BodyEdit::Ended(ended) => body.ended = ended,
        }
    }

    fn start_line(&mut self, response: bool) -> Option<[Vec<u8>; 3]> {
        let message = self.target.message_mut(direction(response));
        if response {
            let line = message.status_line()?;
            Some([
                line.version.clone().into(),
                line.code.clone().into(),
                line.reason.clone().into(),
            ])
        } else {
            let line = message.request_line()?;
            Some([
                line.name.clone().into(),
                line.uri.clone().into(),
                line.version.clone().into(),
            ])
        }
    }

    fn set_body_len(&mut self, response: bool, length: Option<u64>) -> bool {
        let message = self.target.message_mut(direction(response));
        let flags = |message: &Message| {
            let line = message.status_line().map(|l| l.flags);
            line.or_else(|| message.request_line().map(|l| l.flags))
        };
        let Some(flags) = flags(message) else {
            return false;
        };
        let framing = LineFlags::VER_11 | LineFlags::XFER_LEN;
        match length {
            None => {
                if flags.has(LineFlags::CHNK) {
                    return true;
                }
                if message
                    .add_header(b"transfer-encoding", b"chunked", true)
                    .is_err()
                {
                    return false;
                }
                remove_headers(message, NameMatch::Exact(b"content-length"));
                message.change_line_flags(
                    framing | LineFlags::XFER_ENC | LineFlags::CHNK,
                    LineFlags::CLEN,
                );
            }
            Some(length) => {
                remove_headers(message, NameMatch::Exact(b"content-length"));
                let length = length.to_string();
                if message
                    .add_header(b"content-length", length.as_bytes(), true)
                    .is_err()
                {
                    return false;
                }
                // `BODYLESS` stays: a request without a body which is now said to be chunked has both
                // framings for C's mux, which closes the connection to the server after it.
                let mut clear = 0;
                if flags.has(LineFlags::CHNK) {
                    remove_headers(message, NameMatch::Exact(b"transfer-encoding"));
                    clear |= LineFlags::XFER_ENC | LineFlags::CHNK;
                }
                message.change_line_flags(framing | LineFlags::CLEN, clear);
            }
        }
        true
    }

    fn headers(&mut self, response: bool) -> Vec<(Vec<u8>, Vec<u8>)> {
        let message = self.target.message_mut(direction(response));
        let headers = message.blocks().map_while(|block| match block {
            Block::EndOfHeaders => None,
            block => Some(block),
        });
        // HTX keeps the names in lower case.
        headers
            .filter_map(|block| match block {
                Block::Header(field) => {
                    Some((field.name.to_ascii_lowercase(), field.value.to_vec()))
                }
                _ => None,
            })
            .collect()
    }

    fn edit(&mut self, response: bool, edit: Edit) -> bool {
        let size = self.target.shared().global.tune.bufsize as usize;
        let rejects = self.target.rejects_ctl();
        let message = self.target.message_mut(direction(response));
        match edit {
            Edit::DelHeaders(name) => {
                remove_headers(message, NameMatch::Exact(&name));
                true
            }
            Edit::AddHeader(name, value) => message.add_header(&name, &value, true).is_ok(),
            Edit::ReplaceHeader {
                name,
                regex,
                value,
                whole,
            } => rewrite::headers(message, &name, &regex, &value, whole, size, rejects).is_ok(),
            Edit::Line(Part::Method, value) => message.replace_request_method(&value).is_ok(),
            Edit::Line(part, value) => {
                let (part, value) = match part {
                    Part::Query if value.len() + 1 > size => return false,
                    Part::Query => (LinePart::Query, [b"?", &value[..]].concat().into()),
                    Part::Path => (LinePart::Path, value),
                    _ => (LinePart::Uri, value),
                };
                rewrite::set_part(message, part, &value).is_ok()
            }
            Edit::Status(status, reason) => {
                let reason = reason.unwrap_or_else(|| {
                    let status = u16::try_from(status).unwrap_or(0);
                    hap_http::status::reason(status).as_bytes().into()
                });
                let code = status.to_string();
                message
                    .replace_response_status(code.as_bytes(), Some(&reason))
                    .is_ok()
            }
        }
    }

    fn get_var(&mut self, name: &[u8]) -> Option<Scalar> {
        let desc = VarDesc::lookup(name)?;
        let bool_as_integer = self.target.shared().global.lua.settings().bool_as_integer;
        let mut found = None;
        self.target
            .with_vars(&mut |scopes, _| found = scopes.get(&desc));
        found.map(|data| scalar(data, bool_as_integer))
    }

    fn set_var(&mut self, name: &[u8], value: Scalar, ifexist: bool) -> bool {
        let Ok(desc) = VarDesc::parse(name) else {
            return false;
        };
        // Only variables of the process are not to be created this way.
        let flags = if ifexist && desc.scope == hap_sample::vars::Scope::Proc {
            cond::IFEXISTS
        } else {
            0
        };
        let mut data = data(value);
        let mut set = false;
        self.target.with_vars(&mut |scopes, limits| {
            set = match data.take() {
                Some(data) => scopes.set_owned(&desc, data, flags, limits),
                None => scopes.set(&desc, None, flags, limits),
            };
        });
        set
    }

    fn unset_var(&mut self, name: &[u8]) -> bool {
        let Some(desc) = VarDesc::lookup(name) else {
            return false;
        };
        let mut unset = false;
        self.target
            .with_vars(&mut |scopes, limits| unset = scopes.unset(&desc, limits));
        unset
    }

    fn declare_var(&mut self, var: &VarDesc) -> bool {
        let mut declared = false;
        self.target.with_vars(&mut |scopes, limits| {
            declared = scopes.set(var, None, cond::CREATEONLY | cond::PERMANENT, limits);
        });
        declared
    }

    fn set_priority(&mut self, class: bool, value: i64) {
        self.target.set_priority(class, value);
    }

    fn done(&mut self, reply: Option<Reply>) -> bool {
        let Some(reply) = reply else {
            self.done = Some(None);
            return true;
        };
        let Some(message) = self.response(&reply) else {
            return false;
        };
        self.done = Some(Some(Box::new(message)));
        true
    }
}

impl StreamHost<'_> {
    /// The proxy of this name which has the side `caps`.
    fn proxy_with(&self, name: &[u8], caps: Caps) -> Option<usize> {
        let proxies = &self.target.shared().proxies;
        proxies
            .live()
            .find(|(_, p)| p.caps.contains(caps) && p.name == name)
            .map(|(at, _)| at)
    }

    /// The message of a reply (`hlua_txn_forward_reply`); `None` if it does not fit in a buffer.
    fn response(&mut self, reply: &Reply) -> Option<Message> {
        let version_11 = self.target.client_is_11();
        let capacity = self.target.shared().message_capacity();
        let body = reply.body.as_deref().unwrap_or_default();
        let chunked = reply.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case(b"transfer-encoding")
                && value
                    .split(|&c| c == b',')
                    .any(|v| v.trim_ascii().eq_ignore_ascii_case(b"chunked"))
        });
        let encoded = reply
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(b"transfer-encoding"));
        let mut flags = LineFlags::IS_RESP | LineFlags::XFER_LEN;
        if version_11 {
            flags |= LineFlags::VER_11;
        }
        if chunked {
            flags |= LineFlags::CHNK;
        } else {
            flags |= LineFlags::CLEN;
            if body.is_empty() {
                flags |= LineFlags::BODYLESS;
            }
        }
        if encoded {
            flags |= LineFlags::XFER_ENC;
        }
        let version: &[u8] = if version_11 { b"HTTP/1.1" } else { b"HTTP/1.0" };
        let mut message = Message::new(capacity);
        message
            .push(Block::Response(StatusLine {
                flags: LineFlags(flags),
                status: reply.status,
                version: version.into(),
                code: reply.status.to_string().into_bytes().into(),
                reason: reply.reason.clone().into(),
            }))
            .ok()?;
        for (name, value) in &reply.headers {
            message.add_header(name, value, false).ok()?;
        }
        if !chunked {
            let length = body.len().to_string();
            message
                .add_header(b"content-length", length.as_bytes(), false)
                .ok()?;
        }
        message.push(Block::EndOfHeaders).ok()?;
        if !body.is_empty() && message.push_data(body, false) != body.len() {
            return None;
        }
        message.set_eom();
        Some(message)
    }
}
