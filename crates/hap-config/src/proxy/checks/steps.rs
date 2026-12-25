//! The steps of a ruleset.
//! C: tcpcheck-t.h

use std::sync::Arc;

use hap_core::addr::ParsedAddr;
use hap_sample::expr::Expr;
use hap_sample::logformat::LogFormat;
use hap_sample::regex::Regex;

use crate::proxy::http_rules::Action as Rule;
use crate::proxy::server::Mux;

/// One step (`struct tcpcheck_rule`).
#[derive(Debug, Clone)]
pub struct Step {
    /// The number messages and the statistics give it.
    pub index: u32,
    /// What `comment` said, here or in the line before.
    pub comment: Option<Arc<[u8]>>,
    pub action: Action,
}

#[derive(Debug, Clone)]
pub enum Action {
    Connect(Box<Connect>),
    Send(Send),
    Expect(Box<Expect>),
    /// `set-var`, `set-var-fmt`, `unset-var` and `set-vars-from-map`.
    Variable(Box<Rule>),
    /// `comment`, which finishing the ruleset gives to the steps after it.
    Comment(Arc<[u8]>),
}

impl Action {
    /// Whether it talks to the server, which comments and variables do not.
    pub(super) fn talks(&self) -> bool {
        !matches!(self, Action::Variable(_) | Action::Comment(_))
    }
}

/// `connect`
#[derive(Debug, Default, Clone)]
pub struct Connect {
    /// The rules had none, so this one was added before them.
    pub implicit: bool,
    /// `default`: as the server's settings say.
    pub default: bool,
    /// 0 is the port of the check.
    pub port: u16,
    /// `port` given as an expression.
    pub port_expr: Option<Arc<Expr>>,
    /// `addr`
    pub address: Option<ParsedAddr>,
    pub send_proxy: bool,
    pub via_socks4: bool,
    pub linger: bool,
    pub tls: bool,
    pub sni: Option<Vec<u8>>,
    /// The `Host` header of the request that follows, taken as server name by
    /// an implicit connect.
    pub sni_format: Option<Arc<LogFormat>>,
    /// In wire form.
    pub alpn: Option<Vec<u8>>,
    pub mux: Option<&'static Mux>,
    /// A `send` follows.
    pub has_data: bool,
}

/// `send` and its relatives.
#[derive(Debug, Clone)]
pub enum Send {
    Data(Vec<u8>),
    /// `send-lf` and `send-binary-lf`, the latter giving hexadecimal digits.
    Format {
        format: Arc<LogFormat>,
        binary: bool,
    },
    Http(Box<HttpSend>),
}

/// A text that may be a log-format string.
#[derive(Debug, Clone)]
pub enum Text {
    Plain(Vec<u8>),
    Format(Arc<LogFormat>),
}

/// An HTTP request.
#[derive(Debug, Default, Clone)]
pub struct HttpSend {
    /// It comes from `option httpchk`.
    pub from_option: bool,
    /// `OPTIONS` if `None`.
    pub method: Option<Vec<u8>>,
    /// `/` if `None`.
    pub uri: Option<Text>,
    /// `HTTP/1.0` if `None`.
    pub version: Option<Vec<u8>>,
    pub headers: Vec<(Vec<u8>, Arc<LogFormat>)>,
    pub body: Option<Text>,
}

/// The status a check ends with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    L4Ok,
    L4Timeout,
    L4Connection,
    L6Ok,
    L6Timeout,
    L6Response,
    L7Timeout,
    L7Response,
    L7Ok,
    L7OkConditional,
    L7Status,
}

/// The replies a protocol's preset rules understand themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Custom {
    MysqlHandshake,
    MysqlOk,
    MysqlAuth,
    MysqlAuthDone,
    LdapBind,
    SpopHello,
    AgentReply,
    /// `expect custom` in a configuration, which has no function.
    Unset,
}

/// How `hdr` compares a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameMethod {
    Exact,
    Prefix,
    Suffix,
    Substring,
}

pub type ValueMethod = NameMethod;

#[derive(Debug, Clone)]
pub enum HeaderName {
    Compare(NameMethod, Text),
    Regex(Arc<Regex>),
}

#[derive(Debug, Clone)]
pub enum HeaderValue {
    Compare(ValueMethod, Text),
    Regex(Arc<Regex>),
}

/// `expect ... hdr` and `fhdr`.
#[derive(Debug, Clone)]
pub struct HeaderMatch {
    pub name: HeaderName,
    /// Only the header must be there if `None`.
    pub value: Option<HeaderValue>,
    /// `fhdr`: commas do not split the value.
    pub full: bool,
}

/// What `expect` looks for.
#[derive(Debug, Clone)]
pub enum Matcher {
    String(Vec<u8>),
    StringRegex(Arc<Regex>),
    StringFormat(Arc<LogFormat>),
    Binary(Vec<u8>),
    /// Matched against the hexadecimal digits of the reply.
    BinaryRegex(Arc<Regex>),
    BinaryFormat(Arc<LogFormat>),
    /// Ranges of status codes.
    Status(Vec<(u32, u32)>),
    StatusRegex(Arc<Regex>),
    Header(Box<HeaderMatch>),
    Body(Vec<u8>),
    BodyRegex(Arc<Regex>),
    BodyFormat(Arc<LogFormat>),
    Custom(Custom),
}

/// `expect`
#[derive(Debug, Clone)]
pub struct Expect {
    pub matcher: Matcher,
    /// `!`
    pub inverted: bool,
    /// Bytes to wait for, -1 if `min-recv` is not said.
    pub min_recv: i32,
    /// A custom matcher is also run on an empty reply.
    pub allow_empty: bool,
    /// `L7OK` unless said.
    pub ok_status: Option<CheckStatus>,
    /// `L7RSP` unless said.
    pub error_status: Option<CheckStatus>,
    /// `L7TOUT` unless said.
    pub timeout_status: Option<CheckStatus>,
    /// `status-code`
    pub status_code: Option<Arc<Expr>>,
    pub on_success: Option<Arc<LogFormat>>,
    pub on_error: Option<Arc<LogFormat>>,
    /// The position of the first inverted `expect` of the run of them this
    /// one is in, else its own.
    pub head: usize,
}

impl Step {
    /// The log-format strings of the step.
    pub(crate) fn formats(&mut self) -> Vec<&mut Arc<LogFormat>> {
        fn text(text: &mut Text) -> Option<&mut Arc<LogFormat>> {
            match text {
                Text::Format(format) => Some(format),
                Text::Plain(_) => None,
            }
        }
        match &mut self.action {
            Action::Connect(connect) => connect.sni_format.iter_mut().collect(),
            Action::Send(Send::Format { format, .. }) => vec![format],
            Action::Send(Send::Http(send)) => {
                let headers = send.headers.iter_mut().map(|(_, value)| value);
                let uri = send.uri.iter_mut().filter_map(text);
                let body = send.body.iter_mut().filter_map(text);
                headers.chain(uri).chain(body).collect()
            }
            Action::Expect(expect) => {
                let matcher = match &mut expect.matcher {
                    Matcher::StringFormat(format)
                    | Matcher::BinaryFormat(format)
                    | Matcher::BodyFormat(format) => vec![format],
                    Matcher::Header(header) => {
                        let name = match &mut header.name {
                            HeaderName::Compare(_, name) => text(name),
                            HeaderName::Regex(_) => None,
                        };
                        let value = match &mut header.value {
                            Some(HeaderValue::Compare(_, value)) => text(value),
                            _ => None,
                        };
                        name.into_iter().chain(value).collect()
                    }
                    _ => Vec::new(),
                };
                let messages = expect.on_success.iter_mut().chain(&mut expect.on_error);
                matcher.into_iter().chain(messages).collect()
            }
            Action::Send(Send::Data(_)) | Action::Variable(_) | Action::Comment(_) => Vec::new(),
        }
    }
}

impl Expect {
    pub(super) fn new(matcher: Matcher) -> Expect {
        Expect {
            matcher,
            inverted: false,
            min_recv: -1,
            allow_empty: false,
            ok_status: None,
            error_status: None,
            timeout_status: None,
            status_code: None,
            on_success: None,
            on_error: None,
            head: 0,
        }
    }
}
