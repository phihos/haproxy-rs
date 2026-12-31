//! `use-service lua.<name>` (`hlua_applet_{http,tcp}_init` and `_fct`).

use std::sync::Arc;
use std::time::Duration;

use hap_http::message::{Block, LineFlags, Message, StatusLine};
use hap_lua::api::{
    Applet, Call, Coroutine, Outcome, RequestHead, ResponseHead, ServiceCall, Wake,
};
use tokio::time::Instant;

use super::{StreamHost, send_error};
use crate::http_rules::Target;
use crate::runtime::Shared;
use crate::service::{Io, Service, Step};

/// One run of a registered service.
struct LuaService {
    shared: Arc<Shared>,
    /// The name it is registered with, without `lua.`.
    keyword: Vec<u8>,
    /// `<lua.name>`
    shown: Vec<u8>,
    state: usize,
    coroutine: Option<Coroutine>,
    /// The request is HTTP/1.1 or newer.
    version_11: bool,
    /// The head of the response is in the buffer.
    responded: bool,
}

/// The service `lua.<name>` for the stream of `target`, or `None` if no state has it.
pub(crate) fn service(target: &mut dyn Target, name: &[u8]) -> Option<Box<dyn Service>> {
    let shared = target.shared().clone();
    let Some(state) = shared.lua.state_of_service(name, target.thread_index()) else {
        let kind = if target.is_http() { "http" } else { "tcp" };
        let message = [
            format!("Lua applet {kind} '<lua.").as_bytes(),
            name,
            b">': can't initialize Lua context.",
        ]
        .concat();
        send_error(&shared, Some(target.backend_index()), &[&message]);
        return None;
    };
    Some(Box::new(LuaService {
        shared,
        keyword: name.to_vec(),
        shown: [b"<lua.", name, b">"].concat(),
        state,
        coroutine: None,
        version_11: false,
        responded: false,
    }))
}

/// The request as the service is told of it.
fn request_head(head: &Message) -> RequestHead {
    let mut request = RequestHead::default();
    let headers = head.blocks().filter_map(|block| match block {
        Block::Header(field) => Some((field.name.to_ascii_lowercase(), field.value.to_vec())),
        _ => None,
    });
    request.headers = headers.collect();
    if let Some(line) = head.request_line() {
        request.method = line.name.clone().into();
        request.version = line.version.clone().into();
        if let Some(path) = hap_http::uri::path(&line.uri) {
            let query = path.iter().position(|&c| c == b'?');
            let (path, query) = match query {
                Some(at) => (&path[..at], &path[at + 1..]),
                None => (path, &path[..0]),
            };
            request.target = Some((path.to_vec(), query.to_vec()));
        }
    }
    request
}

/// The buffers as the methods of the applet see them.
struct Buffers<'a> {
    io: &'a mut Io,
    version_11: bool,
    responded: &'a mut bool,
    /// What the head may take.
    head_room: usize,
}

/// `HTTP/1.x <status>`, the headers and their end; `None` if that does not fit in `room`.
fn response_message(head: &ResponseHead, version_11: bool, room: usize) -> Option<Message> {
    let mut flags = LineFlags::IS_RESP;
    for (on, flag) in [
        (version_11, LineFlags::VER_11),
        (head.length_known, LineFlags::XFER_LEN),
        (head.transfer_encoding, LineFlags::XFER_ENC),
        (head.chunked, LineFlags::CHNK),
        (head.content_length, LineFlags::CLEN),
        (head.bodyless, LineFlags::BODYLESS),
    ] {
        if on {
            flags |= flag;
        }
    }
    let version: &[u8] = if version_11 { b"HTTP/1.1" } else { b"HTTP/1.0" };
    let reason = match &head.reason {
        Some(reason) => reason.as_slice(),
        None => hap_http::status::reason(head.status).as_bytes(),
    };
    // `set_status` takes nothing above 599.
    let code = [100, 10, 1].map(|unit| b'0' + (head.status / unit % 10) as u8);
    let mut message = Message::new(room);
    message.expect_blocks(head.headers.len() + 2);
    message
        .push(Block::Response(StatusLine {
            flags: LineFlags(flags),
            status: head.status,
            version: version.into(),
            code: code.as_slice().into(),
            reason: reason.into(),
        }))
        .ok()?;
    for (name, value) in &head.headers {
        message.add_header(name, value, false).ok()?;
    }
    message.push(Block::EndOfHeaders).ok()?;
    Some(message)
}

impl Applet for Buffers<'_> {
    fn input(&self) -> &[u8] {
        self.io.input()
    }

    fn consume(&mut self, count: usize) {
        self.io.consume(count);
    }

    fn input_ended(&self) -> bool {
        self.io.input_ended
    }

    fn input_full(&self) -> bool {
        self.io.input_full()
    }

    fn consuming(&mut self, on: bool) {
        self.io.declined = !on;
    }

    fn write(&mut self, data: &[u8]) -> usize {
        self.io.write(data)
    }

    fn respond(&mut self, head: ResponseHead) -> bool {
        let Some(mut message) = response_message(&head, self.version_11, self.head_room) else {
            return false;
        };
        // The head, and the data which follows it.
        self.io.response.expect_blocks(head.headers.len() + 3);
        while let Some(block) = message.pop_front() {
            if self.io.response.push(block).is_err() {
                return false;
            }
        }
        *self.responded = true;
        true
    }

    fn responded(&self) -> bool {
        *self.responded
    }
}

impl LuaService {
    fn fail(&self, stream: &mut dyn Target, text: &[u8]) -> Step {
        let kind: &[u8] = if stream.is_http() { b"http" } else { b"tcp" };
        let message = [b"Lua applet ", kind, b" '", &self.shown, b"'", text].concat();
        send_error(&self.shared, Some(stream.backend_index()), &[&message]);
        Step::Failed
    }
}

impl Service for LuaService {
    fn made_in_pieces(&self) -> bool {
        false
    }

    fn name(&self) -> &[u8] {
        &self.shown
    }

    fn run(&mut self, io: &mut Io, stream: &mut dyn Target) -> Step {
        let shared = self.shared.clone();
        let Some(mut state) = shared.lua.lock(self.state) else {
            return self.fail(stream, b": can't initialize Lua context.");
        };
        if self.coroutine.is_none() {
            let request = io.http.then(|| request_head(&io.head));
            self.version_11 = request
                .as_ref()
                .is_some_and(|r| r.version.as_slice() >= b"HTTP/1.1".as_slice());
            let call = Call {
                args: Vec::new(),
                http: io.http,
                service: Some(Box::new(ServiceCall {
                    name: self.shown.clone(),
                    request,
                })),
            };
            match state.start_service(&self.keyword, call) {
                Some(Ok(coroutine)) => self.coroutine = Some(coroutine),
                Some(Err(_)) => return self.fail(stream, b": out of memory error."),
                None => return self.fail(stream, b": can't initialize Lua context."),
            }
        }
        let Some(coroutine) = self.coroutine.as_mut() else {
            return Step::Done;
        };
        let at = usize::from(self.state != 0);
        let mut context = std::mem::take(&mut stream.lua_contexts()[at]);
        let rules = stream.backend_index();
        let tune = &shared.global.tune;
        let mut buffers = Buffers {
            io,
            version_11: self.version_11,
            responded: &mut self.responded,
            head_room: (tune.bufsize as usize).saturating_sub(tune.max_rewrite.max(0) as usize),
        };
        let outcome = {
            let mut host = StreamHost {
                target: &mut *stream,
                rules,
                done: None,
                applet: Some(&mut buffers),
                filter: None,
            };
            state.resume(coroutine, &mut context, &mut host, true)
        };
        crate::clock::renew();
        stream.lua_contexts()[at] = context;
        if !matches!(outcome, Outcome::Again(_))
            && let Some(coroutine) = self.coroutine.take()
        {
            state.finish(coroutine);
        }
        drop(state);
        match outcome {
            Outcome::Done { .. } => Step::Done,
            Outcome::Again(Wake::Now) => Step::Yield,
            Outcome::Again(Wake::After(millis)) => {
                Step::Wait(Some(Instant::now() + Duration::from_millis(millis)))
            }
            Outcome::Again(Wake::Event | Wake::Sent) => Step::Wait(None),
            Outcome::Error(text) | Outcome::Panic(text) => {
                self.fail(stream, &[b": ", &text[..], b"."].concat())
            }
            Outcome::Timeout => self.fail(stream, b": execution timeout."),
            Outcome::BurstTimeout => self.fail(stream, b": burst timeout."),
            Outcome::OutOfMemory => self.fail(stream, b": out of memory error."),
            Outcome::NotAllowed => self.fail(stream, b": yield not allowed."),
        }
    }
}

impl Drop for LuaService {
    fn drop(&mut self) {
        if let Some(coroutine) = self.coroutine.take()
            && let Some(mut state) = self.shared.lua.lock(self.state)
        {
            state.finish(coroutine);
        }
    }
}
