//! What the running function asks of its stream and of the process.

use std::time::{SystemTime, UNIX_EPOCH};

use hap_config::proxy::Caps;
use hap_config::proxy::http_rules::LinePart;
use hap_http::message::{BLOCK_OVERHEAD, Block, LineFlags, Message, NameMatch, StatusLine};
use hap_lua::api::{
    Applet, ChannelEdit, ChannelState, Coroutine, Edit, Host, OwnProxy, Part, PatternError,
    PatternOp, Reply, Scalar, Txn,
};
use hap_sample::vars::{VarDesc, cond};
use hap_sample::{Context, Data, Direction, Objects, SmpType};

use super::{send_error, send_line};
use crate::http_rules::{Target, remove_headers, rewrite};
use crate::runtime::Shared;
use crate::tcp::pipe::Side;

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
}

/// `hlua_smp2lua`
fn scalar(data: Data, bool_as_integer: bool) -> Scalar {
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

fn data(value: Scalar) -> Option<Data> {
    match value {
        Scalar::Nil => None,
        Scalar::Bool(b) => Some(Data::Bool(b.into())),
        Scalar::Int(i) => Some(Data::Sint(i)),
        Scalar::Bytes(bytes) => Some(Data::Str(bytes)),
    }
}

/// `ha_warning()`
pub(super) fn warning(message: &[u8]) {
    let head = format!("[WARNING]  ({}) : ", std::process::id());
    super::eprint_bytes(&[head.as_bytes(), message, b"\n"].concat());
}

/// `core.get_var`
pub(super) fn proc_var(shared: &Shared, name: &[u8]) -> Option<Scalar> {
    let desc = VarDesc::parse(name).ok()?;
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

    fn spawn(&mut self, task: Coroutine) {
        super::task::spawn(self.target.shared().clone(), task);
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

    fn applet(&mut self) -> Option<&mut dyn Applet> {
        match &mut self.applet {
            Some(applet) => Some(&mut **applet),
            None => None,
        }
    }
}

/// What the arguments of a fetch may name.
impl Objects for StreamHost<'_> {
    fn has_frontend(&self, name: &[u8]) -> bool {
        self.proxy_with(name, Caps::FE).is_some()
    }

    fn has_backend(&self, name: &[u8]) -> bool {
        self.proxy_with(name, Caps::BE).is_some()
    }

    fn has_server(&self, backend: &[u8], server: &[u8]) -> bool {
        self.proxy_with(backend, Caps::BE).is_some_and(|at| {
            let servers = &self.target.shared().proxies[at].servers;
            servers.iter().any(|s| s.name == server)
        })
    }
}

impl Txn for StreamHost<'_> {
    fn is_http(&self) -> bool {
        self.target.is_http()
    }

    fn sample(&mut self) -> Option<&mut dyn Context> {
        let context: &mut dyn Context = &mut *self.target;
        Some(context)
    }

    fn proxy(&self) -> OwnProxy {
        let proxy = &self.target.shared().proxies[self.rules];
        OwnProxy {
            name: proxy.name.clone(),
            frontend: proxy.caps.contains(Caps::FE),
            backend: proxy.caps.contains(Caps::BE),
        }
    }

    fn channel(&mut self, response: bool) -> ChannelState {
        let size = self.target.shared().global.tune.bufsize as usize;
        let http = self.target.is_http();
        match self.target.tcp_pipe() {
            Some(pipe) => {
                let side = side(response);
                let input = pipe.received(side).len();
                let output = pipe.output(side);
                ChannelState {
                    http,
                    input,
                    output,
                    room: pipe.room(side),
                    size,
                    may_recv: input + output < pipe.limit(side),
                    input_closed: pipe.ended(side),
                    output_closed: !pipe.takes_from(side),
                }
            }
            None => {
                // `htx->data`, without what the blocks themselves take.
                let message = self.target.message_mut(direction(response));
                let used: usize = message.blocks().map(|b| b.size() - BLOCK_OVERHEAD).sum();
                ChannelState {
                    http: true,
                    input: used,
                    room: size.saturating_sub(used),
                    size,
                    may_recv: used < size,
                    ..ChannelState::default()
                }
            }
        }
    }

    fn channel_input(&mut self, response: bool) -> Vec<u8> {
        let pipe = self.target.tcp_pipe();
        pipe.map_or_else(Vec::new, |pipe| pipe.received(side(response)).to_vec())
    }

    fn channel_edit(&mut self, response: bool, edit: ChannelEdit) {
        let Some(pipe) = self.target.tcp_pipe() else {
            return;
        };
        let side = side(response);
        match edit {
            ChannelEdit::Splice { at, remove, insert } => pipe.rewrite(side, at, remove, &insert),
            ChannelEdit::Send(data) => pipe.send(side, &data),
            ChannelEdit::Forward(count) => pipe.forward(side, count),
        }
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
                    Some((field.name.to_ascii_lowercase(), field.value.clone()))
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
                    Part::Query => (LinePart::Query, [b"?", &value[..]].concat()),
                    Part::Path => (LinePart::Path, value),
                    _ => (LinePart::Uri, value),
                };
                rewrite::set_part(message, part, &value).is_ok()
            }
            Edit::Status(status, reason) => {
                let reason = reason.unwrap_or_else(|| {
                    let status = u16::try_from(status).unwrap_or(0);
                    hap_http::status::reason(status).into()
                });
                let code = status.to_string();
                message
                    .replace_response_status(code.as_bytes(), Some(&reason))
                    .is_ok()
            }
        }
    }

    fn get_var(&mut self, name: &[u8]) -> Option<Scalar> {
        let desc = VarDesc::parse(name).ok()?;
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
        let data = data(value);
        let mut set = false;
        self.target.with_vars(&mut |scopes, limits| {
            set = scopes.set(&desc, data.as_ref(), flags, limits);
        });
        set
    }

    fn unset_var(&mut self, name: &[u8]) -> bool {
        let Ok(desc) = VarDesc::parse(name) else {
            return false;
        };
        let mut unset = false;
        self.target
            .with_vars(&mut |scopes, limits| unset = scopes.unset(&desc, limits));
        unset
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
            .iter()
            .position(|p| p.caps.contains(caps) && p.name == name)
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
                version: version.to_vec(),
                code: reply.status.to_string().into_bytes(),
                reason: reply.reason.clone(),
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
