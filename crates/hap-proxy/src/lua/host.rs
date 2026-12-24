//! What the running function asks of its stream and of the process.

use std::time::{SystemTime, UNIX_EPOCH};

use hap_http::message::{Block, LineFlags, Message, StatusLine};
use hap_lua::api::{Host, PatternError, PatternOp, Reply, Scalar, Txn};
use hap_sample::vars::{VarDesc, cond};
use hap_sample::{Data, SmpType};

use super::send_line;
use crate::http_rules::Target;

pub(super) struct StreamHost<'a> {
    pub target: &'a mut dyn Target,
    /// What `txn:done` has made: `Some(None)` closes without a response.
    pub done: Option<Option<Box<Message>>>,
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

impl Host for StreamHost<'_> {
    fn log(&mut self, of_stream: bool, level: u8, message: &[u8]) {
        let shared = self.target.shared().clone();
        let proxy = of_stream.then(|| self.target.backend_index());
        send_line(&shared, proxy, level, message);
    }

    fn warning(&mut self, message: &[u8]) {
        let head = format!("[WARNING]  ({}) : ", std::process::id());
        super::eprint_bytes(&[head.as_bytes(), message, b"\n"].concat());
    }

    fn now(&mut self) -> (i64, u32) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        (now.as_secs() as i64, now.subsec_micros())
    }

    fn proc_var(&mut self, name: &[u8]) -> Option<Scalar> {
        let desc = VarDesc::parse(name).ok()?;
        let shared = self.target.shared();
        let value = shared.proc_vars.lock().get(desc.hash).cloned()?;
        Some(scalar(value, shared.global.lua.settings().bool_as_integer))
    }

    fn pattern(
        &mut self,
        op: PatternOp,
        file: &[u8],
        key: &[u8],
        value: &[u8],
    ) -> Result<(), PatternError> {
        let shared = self.target.shared();
        let size = shared.global.tune.bufsize as usize;
        hap_config::global::change_pattern(&shared.patterns, op, file, key, value, size)
    }

    fn txn(&mut self) -> Option<&mut dyn Txn> {
        Some(self)
    }
}

impl Txn for StreamHost<'_> {
    fn is_http(&self) -> bool {
        self.target.is_http()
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
