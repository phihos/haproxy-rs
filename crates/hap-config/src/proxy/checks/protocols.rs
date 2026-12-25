//! The rules `option *-check` and the `type` of a `healthcheck` section bring.
//! C: tcpcheck.c: proxy_parse_*_opt(), do_parse_*_opt()

use std::sync::Arc;

use hap_sample::expr::ArgContext;
use hap_sample::logformat;
use hap_sample::place::val;
use hap_sample::regex::Regex;

use super::lines::{add_http_rule, own_ruleset};
use super::rules::Source;
use super::steps::{
    Action, CheckStatus, Connect, Custom, Expect, HttpSend, Matcher, Send, Step, Text,
};
use super::{Method, PresetValue, PresetVar, Protocol, RulesetId};
use crate::parse::{Context, Statement};
use crate::proxy::keywords::{Failure, Line, Outcome, alert};
use crate::proxy::sample::with_env;
use crate::proxy::{Caps, Proxy};

/// The check an option or a `type` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Tcp,
    Http,
    SslHello,
    Smtp,
    Pgsql,
    Redis,
    Mysql,
    Ldap,
    Spop,
}

impl Kind {
    /// By the word of `option` and `type`.
    pub fn named(word: &[u8]) -> Option<Kind> {
        Some(match word {
            b"tcp-check" => Kind::Tcp,
            b"httpchk" => Kind::Http,
            b"ssl-hello-chk" => Kind::SslHello,
            b"smtpchk" => Kind::Smtp,
            b"pgsql-check" => Kind::Pgsql,
            b"redis-check" => Kind::Redis,
            b"mysql-check" => Kind::Mysql,
            b"ldap-check" => Kind::Ldap,
            b"spop-check" => Kind::Spop,
            _ => return None,
        })
    }

    pub fn protocol(self) -> Protocol {
        match self {
            Kind::Tcp => Protocol::Tcp,
            Kind::Http => Protocol::Http,
            Kind::SslHello => Protocol::SslHello,
            Kind::Smtp => Protocol::Smtp,
            Kind::Pgsql => Protocol::Pgsql,
            Kind::Redis => Protocol::Redis,
            Kind::Mysql => Protocol::Mysql,
            Kind::Ldap => Protocol::Ldap,
            Kind::Spop => Protocol::Spop,
        }
    }

    /// How many words may follow the option's name.
    fn words(self) -> usize {
        match self {
            Kind::Http => 4,
            Kind::Smtp | Kind::Pgsql => 2,
            Kind::Mysql => 3,
            _ => 0,
        }
    }
}

/// The names of the four `option mysql-check` rulesets.
const MYSQL_VARIANTS: [(&[u8], &str); 4] = [
    (b"post-41", "*mysql41-check"),
    (b"pre-41", "*mysql40-check"),
    (b"post-80", "*mysql80-check"),
    (b"post-80-sha2", "*mysql80-sha2-check"),
];

/// What the option `mysql-check` refuses before anything is done, which ends
/// the reading but is no fatal error.
fn mysql_words(line: &mut Line) -> Option<&'static str> {
    let [user, name, variant] = [2, 3, 4].map(|i| line.statement.arg(i));
    let mut refuse = |parts: &[&[u8]]| {
        line.context.alert(&[b" : ", &parts.concat()]);
        None
    };
    if user.is_empty() {
        return Some("*mysql-check");
    }
    if user != b"user" {
        return refuse(&[
            b"'option mysql-check' only supports optional values: 'user' (got '",
            user,
            b"').",
        ]);
    }
    if name.is_empty() {
        return refuse(&[b"'option mysql-check user' expects <username> as argument."]);
    }
    let wanted = if variant.is_empty() {
        b"post-41"
    } else {
        variant
    };
    let found = MYSQL_VARIANTS.iter().find(|(v, _)| *v == wanted);
    match found {
        Some((_, ruleset)) => Some(ruleset),
        None => refuse(&[
            b"keyword 'user' only supports 'post-41', 'pre-41', 'post-80' and 'post-80-sha2' \
              (got '",
            variant,
            b"').",
        ]),
    }
}

/// An `option` which chooses a check (`proxy_parse_*_opt()`). `warned` says a
/// warning is out already.
pub(crate) fn option(line: &mut Line, kind: Kind) -> Outcome {
    let name = line.statement.arg(1);
    let warned = line.warn_named(name, Caps::BE, "");
    if let extra @ [_, ..] = line.statement.arg(kind.words() + 2) {
        return Err(alert(&[
            b"'option ",
            name,
            b"' cannot handle unexpected argument '",
            extra,
            b"'.",
        ]));
    }
    let owner = line.proxy.name.clone();
    let fixed = match kind {
        Kind::Tcp => None,
        Kind::Http => None,
        Kind::SslHello => Some("*ssl-hello-check"),
        Kind::Smtp => Some("*smtp-check"),
        Kind::Pgsql => Some("*pgsql-check"),
        Kind::Redis => Some("*redis-check"),
        Kind::Ldap => Some("*ldap-check"),
        Kind::Spop => Some("*spop-check"),
        // These errors are printed but do not count as fatal.
        Kind::Mysql => match mysql_words(line) {
            Some(ruleset) => Some(ruleset),
            None if warned => return Err(Failure::Warned),
            None => return Ok(()),
        },
    };
    let id = match fixed {
        Some(ruleset) => line.context.proxies.rulesets.find_or_create(
            ruleset.as_bytes(),
            kind.protocol(),
            &owner,
        ),
        None => own_ruleset(line.context, line.proxy, kind.protocol()),
    };
    line.context.not_served(&[b"option ", name].concat());
    apply(line.context, line.proxy, line.statement, kind, id)
        .map_err(|message| alert(&[&message]))?;
    if warned { Err(Failure::Warned) } else { Ok(()) }
}

/// `do_parse_*_opt()`: makes `id` the ruleset of the proxy, with the steps of
/// `kind` if it has none yet. The words are those from the third on.
pub(crate) fn apply(
    context: &mut Context,
    proxy: &mut Proxy,
    statement: &Statement,
    kind: Kind,
    id: RulesetId,
) -> Result<(), Vec<u8>> {
    proxy.checks.method = Some(Method::Rules);
    proxy.checks.vars.clear();
    proxy.checks.rules = Some(id);
    let first = statement.arg(2);
    let second = statement.arg(3);
    let about = [statement.arg(0), b" ", statement.arg(1)].concat();
    let mut variant: &[u8] = b"";
    match kind {
        Kind::Tcp => {
            proxy.checks.unused_tcp = false;
            return Ok(());
        }
        Kind::Http => {
            proxy.checks.unused_http = false;
            let step = request(context, proxy, statement)
                .map_err(|why| [b"'", &about[..], b"' : ", &why, b"."].concat())?;
            let Some(ruleset) = context.proxies.rulesets.get_mut(id) else {
                return Ok(());
            };
            return add_http_rule(&mut ruleset.steps, step)
                .map_err(|why| [b"'", &about[..], b"' : ", &why, b"."].concat());
        }
        Kind::Smtp => {
            let hello = matches!(first, b"EHLO" | b"HELO") && !second.is_empty();
            let command = if hello {
                [first, b" ", second].concat()
            } else {
                b"HELO localhost".to_vec()
            };
            preset(proxy, "check.smtp_cmd", PresetValue::Str(command));
        }
        Kind::Pgsql => {
            if first.is_empty() || second.is_empty() {
                return Err([
                    b"'",
                    &about[..],
                    b"' expects 'user <username>' as argument.",
                ]
                .concat());
            }
            if first != b"user" {
                return Err([
                    b"'",
                    &about[..],
                    b"' only supports optional values: 'user'.",
                ]
                .concat());
            }
            preset(proxy, "check.username", PresetValue::Str(second.to_vec()));
            preset(
                proxy,
                "check.plen",
                PresetValue::Int(15 + second.len() as i64),
            );
        }
        Kind::Mysql if !first.is_empty() => {
            if first != b"user" {
                return Err([
                    b"'",
                    &about[..],
                    b"' only supports optional values: 'user' (got '",
                    first,
                    b"').",
                ]
                .concat());
            }
            if second.is_empty() {
                return Err([
                    b"'",
                    &about[..],
                    b" ",
                    first,
                    b"' expects <username> as argument.",
                ]
                .concat());
            }
            variant = match statement.arg(4) {
                [] => b"post-41",
                word => word,
            };
            let extra = match variant {
                b"post-41" => 7 + 27,
                b"pre-41" => 7,
                b"post-80" | b"post-80-sha2" => 7 + 27 + 22,
                _ => {
                    return Err([
                        b"keyword '",
                        first,
                        b"' only supports 'post-41', 'pre-41', 'post-80' and 'post-80-sha2' \
                          (got '",
                        variant,
                        b"').",
                    ]
                    .concat());
                }
            };
            let length = (second.len() + extra) as u32;
            let mut header = length.to_le_bytes().to_vec();
            header[3] = 1;
            preset(proxy, "check.header", PresetValue::Str(header));
            preset(proxy, "check.username", PresetValue::Str(second.to_vec()));
        }
        _ => {}
    }
    let empty = context
        .proxies
        .rulesets
        .get(id)
        .is_none_or(|r| r.steps.is_empty());
    if !empty {
        return Ok(());
    }
    let mut source = Source {
        context,
        proxy,
        statement,
    };
    let steps = steps(&mut source, kind, variant)?;
    if let Some(ruleset) = context.proxies.rulesets.get_mut(id) {
        ruleset.steps = steps;
    }
    Ok(())
}

fn preset(proxy: &mut Proxy, name: &'static str, value: PresetValue) {
    proxy.checks.vars.push(PresetVar { name, value });
}

/// The request of `option httpchk [[<method>] <uri> [<version> [<host>]]]`.
fn request(
    context: &mut Context,
    proxy: &mut Proxy,
    statement: &Statement,
) -> Result<Step, Vec<u8>> {
    let [first, second, version, host] = [2, 3, 4, 5].map(|i| statement.arg(i));
    if version.windows(2).any(|w| w == b"\r\n") {
        return Err(
            b"hiding headers or body at the end of the version string is unsupported.Use \
              'http-check send' directive instead."
                .to_vec(),
        );
    }
    let word = |bytes: &[u8]| (!bytes.is_empty()).then(|| bytes.to_vec());
    let (method, uri) = if second.is_empty() {
        (None, word(first))
    } else {
        (word(first), word(second))
    };
    let mut send = HttpSend {
        from_option: true,
        method,
        uri: uri.map(Text::Plain),
        version: word(version),
        ..HttpSend::default()
    };
    if !host.is_empty() {
        let format = with_env(context, proxy, ArgContext::Tck, |env| {
            logformat::compile(host, env, 0, val::BE_CHK_RUL)
        })
        .map_err(String::into_bytes)?;
        send.headers.push((b"host".to_vec(), Arc::new(format)));
    }
    Ok(Step {
        index: 0,
        comment: None,
        action: Action::Send(Send::Http(Box::new(send))),
    })
}

/// The steps of the protocols which speak bytes.
fn steps(source: &mut Source, kind: Kind, variant: &[u8]) -> Result<Vec<Step>, Vec<u8>> {
    let mut build = Build {
        source,
        steps: Vec::new(),
    };
    match kind {
        Kind::Tcp | Kind::Http => {}
        Kind::Redis => {
            build.send(b"*1\r\n$4\r\nPING\r\n");
            let mut expect = Expect::new(Matcher::String(b"+PONG\r\n".to_vec()));
            expect.error_status = Some(CheckStatus::L7Status);
            expect.on_error = Some(build.format(b"%[res.payload(0,0),cut_crlf]")?);
            expect.on_success = Some(build.format(b"Redis server is ok")?);
            build.expect(expect);
        }
        Kind::SslHello => {
            build.send_format(SSL_HELLO.concat(), true)?;
            let mut expect = Expect::new(Matcher::BinaryRegex(regex("^1[56]")?));
            expect.min_recv = 5;
            expect.ok_status = Some(CheckStatus::L6Ok);
            expect.error_status = Some(CheckStatus::L6Response);
            expect.timeout_status = Some(CheckStatus::L6Timeout);
            build.expect(expect);
        }
        Kind::Smtp => smtp(&mut build)?,
        Kind::Pgsql => {
            build.connect();
            build.send_format(PGSQL_REQUEST, true)?;
            let mut expect = Expect::new(Matcher::StringRegex(regex("^E")?));
            expect.inverted = true;
            expect.min_recv = 5;
            expect.error_status = Some(CheckStatus::L7Response);
            expect.on_error = Some(build.format(b"%[res.payload(6,0)]")?);
            build.expect(expect);
            let pattern = "^52000000[A-Z0-9]{2}000000(00|02|03|04|05|06|07|09|0A)";
            let mut expect = Expect::new(Matcher::BinaryRegex(regex(pattern)?));
            expect.min_recv = 9;
            expect.error_status = Some(CheckStatus::L7Status);
            expect.on_success = Some(build.format(b"PostgreSQL server is ok")?);
            expect.on_error = Some(build.format(b"PostgreSQL unknown error")?);
            build.expect(expect);
        }
        Kind::Mysql => mysql(&mut build, variant)?,
        Kind::Ldap => {
            build.send(&[
                0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00,
            ]);
            let mut expect = Expect::new(Matcher::BinaryRegex(regex("^30")?));
            expect.min_recv = 14;
            expect.on_error = Some(build.format(b"Not LDAPv3 protocol")?);
            build.expect(expect);
            build.custom(Custom::LdapBind);
        }
        Kind::Spop => {
            build.push(Action::Connect(Box::new(Connect {
                default: true,
                mux: crate::proxy::server::MUXES
                    .iter()
                    .find(|m| m.name == "none"),
                ..Connect::default()
            })));
            build.send(SPOP_HELLO);
            build.custom(Custom::SpopHello);
        }
    }
    Ok(build.steps)
}

/// The `HELLO` frame of SPOP health checks.
const SPOP_HELLO: &[u8] = b"\x00\x00\x00\x4e\x01\x00\x00\x00\x01\x00\x00\x12supported-versions\
\x08\x032.0\x0emax-frame-size\x03\xfc\xf0\x06\x0ccapabilities\x08\x00\x0bhealthcheck\x11";

/// The `CLIENT HELLO` of SSLv3, as a log-format string of hexadecimal digits.
const SSL_HELLO: &[&str] = &[
    "1603000079010000750300",
    "%[date(),htonl,hex]",
    "%[str(HAPROXYSSLCHK\nHAPROXYSSLCHK\n),hex]",
    "00",
    "004E",
    "0001000200030004",
    "0005000600070008",
    "0009000A000B000C",
    "000D000E000F0010",
    "0011001200130014",
    "0015001600170018",
    "0019001A001B002F",
    "0030003100320033",
    "0034003500360037",
    "00380039003A",
    "01",
    "00",
];

const PGSQL_REQUEST: &str = "%[var(check.plen),htonl,hex]00030000757365720\
0%[var(check.username),hex]0000";

fn regex(pattern: &str) -> Result<Arc<Regex>, Vec<u8>> {
    Regex::new(pattern.as_bytes(), false)
        .map(Arc::new)
        .map_err(String::into_bytes)
}

/// Writes the steps of a protocol.
struct Build<'b, 'a, 'c, 's> {
    source: &'b mut Source<'a, 'c, 's>,
    steps: Vec<Step>,
}

impl Build<'_, '_, '_, '_> {
    fn push(&mut self, action: Action) {
        let index = self.steps.len() as u32;
        self.steps.push(Step {
            index,
            comment: None,
            action,
        });
    }

    /// `connect default linger`
    fn connect(&mut self) {
        self.push(Action::Connect(Box::new(Connect {
            default: true,
            linger: true,
            ..Connect::default()
        })));
    }

    fn send(&mut self, data: &[u8]) {
        self.push(Action::Send(Send::Data(data.to_vec())));
    }

    fn format(&mut self, text: &[u8]) -> Result<Arc<hap_sample::logformat::LogFormat>, Vec<u8>> {
        self.source.log_format(text)
    }

    fn send_format(&mut self, text: impl AsRef<[u8]>, binary: bool) -> Result<(), Vec<u8>> {
        let format = self.format(text.as_ref())?;
        self.push(Action::Send(Send::Format { format, binary }));
        Ok(())
    }

    fn expect(&mut self, expect: Expect) {
        self.push(Action::Expect(Box::new(expect)));
    }

    fn custom(&mut self, custom: Custom) {
        self.expect(Expect::new(Matcher::Custom(custom)));
    }
}

fn smtp(build: &mut Build) -> Result<(), Vec<u8>> {
    const REASON: &[u8] = b"%[res.payload(4,0),ltrim(' '),cut_crlf]";
    // Code and reason of a reply, as the status and the message of the check.
    let answer = |build: &mut Build, pattern: &str, min_recv: i32| -> Result<Expect, Vec<u8>> {
        let mut expect = Expect::new(Matcher::StringRegex(regex(pattern)?));
        expect.min_recv = min_recv;
        expect.error_status = Some(CheckStatus::L7Status);
        expect.on_error = Some(build.format(REASON)?);
        expect.status_code = Some(
            build
                .source
                .expression(b"res.payload(0,3)", "status-code")?,
        );
        Ok(expect)
    };
    build.connect();
    let mut greeting = Expect::new(Matcher::StringRegex(regex("^[0-9]{3}[ \r]")?));
    greeting.min_recv = 4;
    greeting.error_status = Some(CheckStatus::L7Response);
    greeting.on_error = Some(build.format(b"%[res.payload(0,0),cut_crlf]")?);
    build.expect(greeting);
    let ready = answer(build, "^2[0-9]{2}[ \r]", 4)?;
    build.expect(ready);
    build.send_format(b"%[var(check.smtp_cmd)]\r\n", false)?;
    let mut hello = answer(build, "^(2[0-9]{2}-[^\r]*\r\n)*2[0-9]{2}[ \r]", -1)?;
    hello.on_success = Some(build.format(REASON)?);
    build.expect(hello);
    // Say goodbye.
    build.send(b"QUIT\r\n");
    let mut bye = answer(build, "^2[0-9]{2}[- \r]", 4)?;
    bye.on_success = Some(build.format(REASON)?);
    build.expect(bye);
    Ok(())
}

/// The client's first packet: header and username come from variables.
fn mysql_request(variant: &[u8]) -> String {
    const QUIT: &str = "0100000001";
    const NAME: &str = "%[var(check.username),hex]00";
    // Character set and 23 zeroes.
    let charset = format!("21{}", "00".repeat(23));
    let header = "%[var(check.header),hex]";
    let plugin = |name: &[u8]| name.iter().map(|b| format!("{b:02x}")).collect::<String>();
    match variant {
        b"pre-41" => format!("{header}0080000001{NAME}00{QUIT}"),
        b"post-41" => format!("{header}0082000000800001{charset}{NAME}00{QUIT}"),
        _ => {
            let name: &[u8] = if variant == b"post-80" {
                b"mysql_native_password\0"
            } else {
                b"caching_sha2_password\0"
            };
            format!("{header}0082080000800001{charset}{NAME}00{}", plugin(name))
        }
    }
}

fn mysql(build: &mut Build, variant: &[u8]) -> Result<(), Vec<u8>> {
    build.connect();
    if !variant.is_empty() {
        build.send_format(mysql_request(variant), true)?;
    }
    build.custom(Custom::MysqlHandshake);
    match variant {
        b"" => {}
        b"post-41" | b"pre-41" => build.custom(Custom::MysqlOk),
        _ => {
            build.custom(Custom::MysqlAuth);
            build.send_format(b"%[var(check.authreply),hex]", true)?;
            let mut done = Expect::new(Matcher::Custom(Custom::MysqlAuthDone));
            done.allow_empty = true;
            build.expect(done);
        }
    }
    Ok(())
}
