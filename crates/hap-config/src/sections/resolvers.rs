//! `resolvers` sections, and what is said about them and about the servers
//! that name them once everything has been read.
//! C: resolvers.c: cfg_parse_resolvers(), resolvers_create_default(),
//! resolvers_finalize_config()

use hap_core::msg;
use std::net::IpAddr;
use std::path::Path;

use hap_core::addr::{
    AddrOpts, AddrRequest, Address, IpFamily, ParsedAddr, SockType, parse_address, parse_ip,
};
use hap_core::number::atol;
use hap_core::text::invalid_name_char;
use hap_core::units::{TimeError, TimeUnit, parse_time};
use hap_sample::logformat::Node;

use crate::diag::{Diagnostics, ErrorCode};
use crate::global::Global;
use crate::global::{Datagram, ParserEnv, System};
use crate::parse::{Context, Section, Statement};
use crate::proxy::prepare_peer_tls;
use crate::proxy::{Caps, Proxy, Server, server_line};
use crate::text::c_str;

pub const SECTION: Section = Section {
    name: "resolvers",
    parse,
    post: None,
};

/// The file `parse-resolv-conf` and the implicit section read.
const RESOLV_CONF: &str = "/etc/resolv.conf";

/// `DNS_HEADER_SIZE` and `DNS_MAX_MSG_SIZE`
const PAYLOAD_SIZES: std::ops::RangeInclusive<i32> = 12..=65535;

/// The DNS port.
const PORT: i32 = 53;

/// How long an answer of each kind is kept, in milliseconds (`hold`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hold {
    pub valid: u32,
    pub nx: u32,
    pub refused: u32,
    pub timeout: u32,
    pub other: u32,
    pub obsolete: u32,
}

impl Default for Hold {
    fn default() -> Hold {
        Hold {
            valid: 10_000,
            nx: 30_000,
            refused: 30_000,
            timeout: 30_000,
            other: 30_000,
            obsolete: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Nameserver {
    pub name: Vec<u8>,
    pub file: Vec<u8>,
    pub line: u32,
    /// Where datagrams go; `None` for a server reached over a stream.
    pub datagram: Option<ParsedAddr>,
    /// The server of a `tcp@` address.
    pub stream: Option<Box<Server>>,
    /// Truncated answers are asked for again over TCP, at the address of
    /// `datagram`: a nameserver given without a protocol.
    pub tcp_fallback: bool,
}

/// One `resolvers` section.
#[derive(Debug)]
pub struct Resolvers {
    pub name: Vec<u8>,
    pub file: Vec<u8>,
    pub line: u32,
    /// The `default` section nobody wrote.
    pub implicit: bool,
    /// In order of declaration.
    pub nameservers: Vec<Nameserver>,
    pub accepted_payload_size: u32,
    pub hold: Hold,
    /// `timeout resolve` and `timeout retry` in milliseconds.
    pub timeout_resolve: u32,
    pub timeout_retry: u32,
    pub retries: i32,
    /// What holds the servers of the `tcp@` nameservers.
    pub proxy: Box<Proxy>,
}

impl Resolvers {
    fn new(name: &[u8], file: &[u8], line: u32) -> Resolvers {
        // Messages about its servers name a proxy without a name.
        let mut proxy = Proxy::internal(b"(null)", Caps::LISTEN | Caps::INT, 0);
        proxy.file = file.to_vec();
        proxy.line = line;
        proxy.timeouts.connect = 1000;
        Resolvers {
            name: name.to_vec(),
            file: file.to_vec(),
            line,
            implicit: false,
            nameservers: Vec::new(),
            accepted_payload_size: 512,
            hold: Hold::default(),
            timeout_resolve: 1000,
            timeout_retry: 1000,
            retries: 3,
            proxy: Box::new(proxy),
        }
    }

    fn nameserver(&self, name: &[u8]) -> Option<&Nameserver> {
        self.nameservers.iter().find(|n| n.name == name)
    }
}

/// The `resolvers` sections.
#[derive(Debug, Default)]
pub struct ResolversSections {
    /// In order of declaration, the implicit one last.
    pub list: Vec<Resolvers>,
}

impl ResolversSections {
    pub fn find(&self, name: &[u8]) -> Option<&Resolvers> {
        self.list.iter().find(|r| r.name == name)
    }

    /// Makes the TLS contexts of the name servers reached with `ssl`, which
    /// C does after the configuration has been checked: `-c` says nothing of
    /// them. False ends the start.
    /// C: cfg_post_check_resolvers()
    pub(crate) fn prepare_tls(
        &self,
        global: &mut Global,
        system: &dyn System,
        diag: &mut Diagnostics,
    ) -> bool {
        let mut certificates = std::mem::take(&mut global.tls);
        certificates.store.options.buffer_size = global.tune.bufsize as usize;
        let mut prepared = true;
        for section in &self.list {
            let servers = section.proxy.servers.iter();
            // A section ends with the first server which cannot.
            let failed = servers
                .filter(|server| server.settings.ssl.enabled == 1)
                .find(|server| {
                    prepare_peer_tls(
                        &section.proxy,
                        &server.name,
                        &server.settings,
                        global,
                        system,
                        &mut certificates,
                        diag,
                    ) > 0
                });
            if let Some(server) = failed {
                diag.alert(msg!(
                    "unable to prepare SSL for server '{}' in resolvers section '{}'.",
                    server.name,
                    section.name
                ));
                prepared = false;
            }
        }
        global.tls = certificates;
        prepared
    }

    /// Makes the section `default` from `/etc/resolv.conf` if there is none
    /// and the file has a nameserver. Nothing is said about it.
    pub(crate) fn create_default(
        &mut self,
        system: &dyn System,
        gai: bool,
        diag: &mut Diagnostics,
    ) {
        if self.find(b"default").is_some() {
            return;
        }
        let Ok(content) = read_resolv_conf(system) else {
            return;
        };
        let mut section = Resolvers::new(b"default", b"<internal>", 0);
        section.implicit = true;
        // Its warnings are kept back, but not what the server's line says.
        let (_, bad) = add_from_file(&mut section, &content, system, gai);
        if let Some(bad) = &bad {
            diag.alert(bad.complaint());
        }
        if bad.is_none() && !section.nameservers.is_empty() {
            self.list.push(section);
        }
    }

    /// The warning about sections without a nameserver.
    pub(crate) fn warn_empty(&self, diag: &mut Diagnostics) -> ErrorCode {
        let mut status = ErrorCode::empty();
        for section in self.list.iter().filter(|r| r.nameservers.is_empty()) {
            let place = msg!(":{}] has no nameservers configured!", section.line);
            let message = [
                b"resolvers '",
                &section.name[..],
                b"' [",
                &section.file,
                place.as_slice(),
            ];
            diag.warning(message.concat());
            status |= ErrorCode::WARN;
        }
        status
    }

    /// Tries the sockets of the nameservers and looks up the sections that
    /// the servers of `proxies` name.
    pub(crate) fn finalize(
        &self,
        proxies: &[Proxy],
        system: &dyn System,
        diag: &mut Diagnostics,
    ) -> ErrorCode {
        let mut status = ErrorCode::empty();
        for section in &self.list {
            // Nothing is said about the sockets of the implicit one.
            let written = self.list.iter().filter(|r| !r.implicit);
            if written.into_iter().any(|r| std::ptr::eq(r, section)) {
                status |= section.try_sockets(system, diag);
            }
        }
        // C: the internal proxies are not in `main_proxies`.
        let proxies = proxies.iter().filter(|p| !p.caps.contains(Caps::INT));
        for proxy in proxies.filter(|p| !p.disabled) {
            status |= self.check_servers(proxy, diag);
        }
        status
    }

    fn check_servers(&self, proxy: &Proxy, diag: &mut Diagnostics) -> ErrorCode {
        let mut status = ErrorCode::empty();
        // Servers of one `SRV` name share its request, and so its section.
        let mut requests: Vec<(&[u8], &[u8])> = Vec::new();
        for server in &proxy.servers {
            let Some(name) = &server.settings.resolvers else {
                continue;
            };
            let about = [
                proxy.type_name().as_bytes(),
                b" '",
                &proxy.name,
                b"', server '",
                &server.name,
                b"': ",
            ]
            .concat();
            if self.find(name).is_none() {
                let tail = [b"unable to find required resolvers '", &name[..], b"'"].concat();
                diag.alert([about, tail].concat());
                status |= ErrorCode::ALERT_FATAL | ErrorCode::ABORT;
                continue;
            }
            let fqdn = server.address.fqdn.as_deref();
            let Some(record) = fqdn.filter(|f| f.starts_with(b"_")) else {
                continue;
            };
            match requests.iter().find(|(r, _)| *r == record) {
                None => requests.push((record, name)),
                Some(&(_, first)) if first != name => {
                    let tail = [
                        b"all servers using SRV record '",
                        record,
                        b"' must use the same resolvers section ('",
                        first,
                        b"' was already used).",
                    ]
                    .concat();
                    diag.alert([about, tail].concat());
                    status |= ErrorCode::ALERT_FATAL | ErrorCode::ABORT;
                }
                Some(_) => {}
            }
        }
        status
    }
}

impl Resolvers {
    fn try_sockets(&self, system: &dyn System, diag: &mut Diagnostics) -> ErrorCode {
        let mut status = ErrorCode::empty();
        for nameserver in &self.nameservers {
            let Some(address) = &nameserver.datagram else {
                continue;
            };
            let outcome = system.datagram_socket(&address.address, address.port);
            let what: &[u8] = match outcome {
                Datagram::Ready => continue,
                Datagram::NoSocket => b"create",
                Datagram::NoConnect => b"connect",
            };
            let message = [
                b"resolvers '",
                &self.name[..],
                b"': can't ",
                what,
                b" socket for nameserver '",
                &nameserver.name,
                b"'.",
            ]
            .concat();
            if outcome == Datagram::NoSocket {
                diag.alert(message);
                status |= ErrorCode::ALERT_FATAL | ErrorCode::ABORT;
            } else {
                diag.warning(message);
                status |= ErrorCode::WARN;
            }
        }
        status
    }
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    let keyword = statement.arg(0);
    if keyword == b"resolvers" {
        return header(context, statement);
    }
    // A header that was refused ends the reading.
    let Some(mut section) = context.sections.resolvers.list.pop() else {
        return ErrorCode::empty();
    };
    let status = match keyword {
        b"nameserver" => nameserver(context, &mut section, statement),
        b"parse-resolv-conf" => parse_resolv_conf(context, &mut section),
        b"hold" => hold(context, &mut section, statement),
        b"accepted_payload_size" => payload_size(context, &mut section, statement),
        b"resolution_pool_size" => fail(
            context,
            &[
                b"'",
                keyword,
                b"' directive is not supported anymore (it never appeared in a stable release).",
            ],
        ),
        b"resolve_retries" => retries(context, &mut section, statement),
        b"timeout" => timeout(context, &mut section, statement),
        _ => fail(
            context,
            &[b"unknown keyword '", keyword, b"' in 'resolvers' section"],
        ),
    };
    context.sections.resolvers.list.push(section);
    status
}

fn fail(context: &mut Context, message: &[&[u8]]) -> ErrorCode {
    context.alert(&[b" : ", &message.concat()]);
    ErrorCode::ALERT_FATAL
}

/// A mistake after which nothing more of the configuration is read.
fn abort(context: &mut Context, message: &[&[u8]]) -> ErrorCode {
    context.alert(&[b" : ", &message.concat()]);
    ErrorCode::ALERT | ErrorCode::ABORT
}

/// `Parsing [file:line]: <rest>`, with C's capital.
fn alert_capital(context: &mut Context, rest: &[&[u8]]) {
    let at = msg!(":{}]: ", context.line);
    let message = [b"Parsing [", context.file, at.as_slice(), &rest.concat()].concat();
    context.diag.alert(message);
}

fn header(context: &mut Context, statement: &Statement) -> ErrorCode {
    let name = statement.arg(1);
    if name.is_empty() {
        return abort(context, &[b"missing name for resolvers section."]);
    }
    if let Some(bad) = invalid_name_char(name) {
        return abort(
            context,
            &[
                b"character '",
                name.get(bad..=bad).unwrap_or_default(),
                b"' is not permitted in 'resolvers' name '",
                name,
                b"'.",
            ],
        );
    }
    if let Some(other) = context.sections.resolvers.find(name) {
        let place = msg!(":{}).", other.line);
        let file = other.file.clone();
        alert_capital(
            context,
            &[
                b"resolvers '",
                name,
                b"' has same name as another resolvers (declared at ",
                &file,
                place.as_slice(),
            ],
        );
        return ErrorCode::ALERT | ErrorCode::ABORT;
    }
    let section = Resolvers::new(name, context.file, context.line);
    context.sections.resolvers.list.push(section);
    ErrorCode::empty()
}

/// `nameserver <name> <addr>[:<port>] [server options]`
fn nameserver(context: &mut Context, section: &mut Resolvers, statement: &Statement) -> ErrorCode {
    let (keyword, name, address) = (statement.arg(0), statement.arg(1), statement.arg(2));
    if address.is_empty() {
        return fail(
            context,
            &[
                b"'",
                keyword,
                b"' expects <name> and <addr>[:<port>] as arguments.",
            ],
        );
    }
    if let Some(bad) = invalid_name_char(name) {
        return fail(
            context,
            &[
                b"character '",
                name.get(bad..=bad).unwrap_or_default(),
                b"' is not permitted in server name '",
                name,
                b"'.",
            ],
        );
    }
    if let Some(other) = section.nameserver(name) {
        let place = msg!(":{}).", other.line);
        alert_capital(
            context,
            &[
                b"nameserver '",
                name,
                b"' has same name as another nameserver (declared at ",
                &other.file,
                place.as_slice(),
            ],
        );
        return ErrorCode::ALERT_FATAL;
    }
    let parsed = {
        let request = AddrRequest {
            opts: AddrOpts::RESOLVE
                | AddrOpts::PORT_OK
                | AddrOpts::PORT_MAND
                | AddrOpts::DGRAM
                | AddrOpts::STREAM
                | AddrOpts::DEFAULT_DGRAM,
            want_protocol: true,
            experimental: context.global.experimental_allowed,
            ..AddrRequest::default()
        };
        let env = ParserEnv {
            env: context.env,
            system: context.system,
            gai: context.global.getaddrinfo,
        };
        parse_address(address, &request, &env)
    };
    let parsed = match parsed {
        Ok(parsed) => parsed,
        Err(why) => return fail(context, &[b"'", keyword, b" ", name, b"' : ", &why]),
    };
    context.global.experimental_used |= parsed.used_experimental;
    let mut new = Nameserver {
        name: name.to_vec(),
        file: context.file.to_vec(),
        line: context.line,
        datagram: None,
        stream: None,
        tcp_fallback: false,
    };
    let mut status = ErrorCode::empty();
    if parsed.protocol.is_some() && parsed.transport == SockType::Stream {
        // The line is that of a server, and its mistakes end the reading.
        let before = section.proxy.servers.len();
        status = server_line(context, &mut section.proxy, statement, "resolvers");
        if status.intersects(ErrorCode::FATAL | ErrorCode::ABORT) {
            return status | ErrorCode::ABORT;
        }
        new.stream = section.proxy.servers.get(before).cloned().map(Box::new);
        for what in new.stream.iter().flat_map(|server| unanswerable(server)) {
            context.not_served(&what);
        }
    } else {
        if !statement.arg(3).is_empty() {
            context.warning(&[
                b" : '",
                keyword,
                b" ",
                name,
                b"' : arguments following the address are ignored for datagram nameservers, \
                  they are only supported with 'tcp@' addresses.",
            ]);
            status = ErrorCode::WARN;
        }
        let inet = matches!(parsed.address, Address::V4(_) | Address::V6(_));
        new.tcp_fallback = !parsed.explicit_type && inet;
        new.datagram = Some(parsed);
    }
    section.nameservers.push(new);
    status
}

/// The fetches with a required argument which an `sni` or a TLV format of a
/// `nameserver` line may use: what each gives where no client is can be
/// answered for a name server.
const WITH_ARGUMENTS: &[&str] = &[
    "bin",
    "bool",
    "capture.req.hdr",
    "env",
    "fc_pp_tlv",
    "http_auth",
    "http_auth_group",
    "int",
    "internal.htx_blk.data",
    "internal.htx_blk.hdrname",
    "internal.htx_blk.hdrval",
    "internal.htx_blk.size",
    "internal.htx_blk.start_line",
    "internal.htx_blk.type",
    "ipv4",
    "meth",
    "req.hdr",
    "sc1_clr_gpc",
    "sc_bytes_in_rate",
    "sc_bytes_out_rate",
    "sc_clr_gpc0",
    "sc_clr_gpc1",
    "sc_conn_cnt",
    "sc_conn_cur",
    "sc_conn_rate",
    "sc_get_gpc0",
    "sc_get_gpc1",
    "sc_get_gpt0",
    "sc_glitch_cnt",
    "sc_glitch_rate",
    "sc_gpc0_rate",
    "sc_gpc1_rate",
    "sc_http_err_cnt",
    "sc_http_err_rate",
    "sc_http_fail_cnt",
    "sc_http_fail_rate",
    "sc_http_req_cnt",
    "sc_http_req_rate",
    "sc_inc_gpc0",
    "sc_inc_gpc1",
    "sc_kbytes_in",
    "sc_kbytes_out",
    "sc_key",
    "sc_sess_cnt",
    "sc_sess_rate",
    "sc_tracked",
    "sc_trackers",
    "src_bytes_in_rate",
    "src_bytes_out_rate",
    "src_clr_gpc",
    "src_clr_gpc0",
    "src_clr_gpc1",
    "src_conn_cnt",
    "src_conn_cur",
    "src_conn_rate",
    "src_get_gpc",
    "src_get_gpc0",
    "src_get_gpc1",
    "src_get_gpt",
    "src_get_gpt0",
    "src_glitch_cnt",
    "src_glitch_rate",
    "src_gpc0_rate",
    "src_gpc1_rate",
    "src_gpc_rate",
    "src_http_err_cnt",
    "src_http_err_rate",
    "src_http_fail_cnt",
    "src_http_fail_rate",
    "src_http_req_cnt",
    "src_http_req_rate",
    "src_inc_gpc",
    "src_inc_gpc0",
    "src_inc_gpc1",
    "src_kbytes_in",
    "src_kbytes_out",
    "src_sess_cnt",
    "src_sess_rate",
    "src_updt_conn_cnt",
    "str",
    "var",
];

/// The fetches without one whose value a name server's connection does not
/// have here, where it has one in C.
const UNANSWERED: &[&str] = &[
    "bc_rtt",
    "bc_rttvar",
    "capture.res.ver",
    "dst_conn",
    "dst_is_local",
    "fc_dst_is_local",
    "fc_src_is_local",
    "http_first_req",
    "so_id",
    "so_name",
    "src_is_local",
];

/// What the line of a `tcp@` nameserver asks for and its connections cannot
/// do.
fn unanswerable(server: &Server) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    // HTTP/1 and HTTP/2 do not carry name queries in C either; `fcgi` is
    // refused by the checks of the section.
    if let Some(mux) = server
        .settings
        .mux
        .filter(|m| !matches!(m.name, "none" | "fcgi"))
    {
        found.push(format!("server proto {} on a nameserver", mux.name).into_bytes());
    }
    let formats = server.settings.tlvs.iter();
    let formats = formats.filter_map(|tlv| tlv.compiled.as_deref());
    let nodes = formats.flat_map(|format| format.nodes.iter());
    let exprs = nodes.filter_map(|node| match node {
        Node::Expr(expr, _) => Some(("set-proxy-v2-tlv-fmt", &**expr)),
        _ => None,
    });
    let sni = server.sni.iter().map(|expr| ("sni", expr));
    for (keyword, expr) in sni.chain(exprs) {
        let lua = expr.convs.iter().any(|c| c.conv.name.starts_with("lua."));
        let name = expr.fetch.name;
        let answered = match expr.fetch.args.min {
            0 => !UNANSWERED.contains(&name),
            _ => WITH_ARGUMENTS.contains(&name),
        };
        if !answered || lua {
            found.push(format!("{keyword} {name} on a nameserver").into_bytes());
        }
    }
    found
}

fn read_resolv_conf(system: &dyn System) -> std::io::Result<Vec<u8>> {
    match system.read_file(Path::new(RESOLV_CONF)) {
        // A directory opens and has no lines.
        Err(e) if e.kind() == std::io::ErrorKind::IsADirectory => Ok(Vec::new()),
        read => read,
    }
}

/// A nameserver of the file whose address no server may be named after, which
/// ends the reading.
struct BadName {
    line: u32,
    address: Vec<u8>,
    at: usize,
}

/// Adds the nameservers of the file (`parse_resolve_conf()`) and returns what
/// there is to warn about, and the address it stopped at.
fn add_from_file(
    section: &mut Resolvers,
    content: &[u8],
    system: &dyn System,
    gai: bool,
) -> (Vec<Vec<u8>>, Option<BadName>) {
    let resolve = |name: &[u8], family: Option<IpFamily>| system.resolve(name, family, gai);
    let mut warnings = Vec::new();
    let space = |c: &u8| b"\r\n\t ".contains(c);
    // As `fgets()` reads, in pieces of `LINESIZE` bytes.
    let lines = content
        .split_inclusive(|&c| c == b'\n')
        .flat_map(|line| line.chunks(crate::parse::LINE_SIZE - 1));
    for (number, line) in (1u32..).zip(lines) {
        let Some(rest) = c_str(line).strip_prefix(b"nameserver") else {
            continue;
        };
        let start = rest.iter().position(|c| !space(c));
        // Nothing separates the keyword from what follows.
        if start == Some(0) {
            continue;
        }
        let at = |what: &[&[u8]]| {
            let place = msg!("[{}:{}] : ", RESOLV_CONF, number);
            [b"arsing ", place.as_slice(), &what.concat()].concat()
        };
        let Some(start) = start else {
            warnings.push([&b"p"[..], &at(&[b"nameserver line is missing address."])].concat());
            continue;
        };
        let rest = &rest[start..];
        let end = rest.iter().position(space).unwrap_or(rest.len());
        let address = &rest[..end];
        if let Some(other) = section.nameserver(address) {
            let place = msg!(":{}), it appears to be a duplicate", other.line);
            let message = at(&[
                b"generated name for /etc/resolv.conf nameserver '",
                address,
                b"' conflicts with another nameserver (declared at ",
                &other.file,
                place.as_slice(),
                b" and will be excluded.",
            ]);
            warnings.push([&b"P"[..], &message].concat());
            continue;
        }
        let Some(ip) = parse_ip(address, None, Some(&resolve)) else {
            let message = at(&[
                b"address '",
                address,
                b"' could not be recognized, nameserver will be excluded.",
            ]);
            warnings.push([&b"p"[..], &message].concat());
            continue;
        };
        // The server of the TCP fallback is named after the address.
        if let Some(at) = invalid_name_char(address) {
            let bad = BadName {
                line: number,
                address: address.to_vec(),
                at,
            };
            return (warnings, Some(bad));
        }
        section.nameservers.push(Nameserver {
            name: address.to_vec(),
            file: RESOLV_CONF.into(),
            line: number,
            datagram: Some(dns_address(ip)),
            stream: None,
            tcp_fallback: true,
        });
    }
    (warnings, None)
}

fn dns_address(ip: IpAddr) -> ParsedAddr {
    ParsedAddr {
        address: match ip {
            IpAddr::V4(ip) => Address::V4(ip),
            IpAddr::V6(ip) => Address::V6(ip),
        },
        port: PORT,
        port_low: PORT,
        port_high: PORT,
        fd: None,
        fqdn: None,
        sock_type: SockType::Dgram,
        transport: SockType::Dgram,
        explicit_type: false,
        alt: false,
        protocol: None,
        used_experimental: false,
    }
}

fn parse_resolv_conf(context: &mut Context, section: &mut Resolvers) -> ErrorCode {
    let Ok(content) = read_resolv_conf(context.system) else {
        context.alert(&[b": failed to open /etc/resolv.conf."]);
        return ErrorCode::ALERT_FATAL;
    };
    let gai = context.global.getaddrinfo;
    let (warnings, bad) = add_from_file(section, &content, context.system, gai);
    // The server's line complains first, the warnings come after it.
    if let Some(bad) = &bad {
        context.diag.alert(bad.complaint());
    }
    let status = match warnings.as_slice() {
        [] => ErrorCode::empty(),
        [one] => {
            context.warning(&[b": ", one]);
            ErrorCode::WARN
        }
        several => {
            let lines: Vec<u8> = several
                .iter()
                .flat_map(|w| [b"\n        ", w.as_slice()].concat())
                .collect();
            context.warning(&[b": ", &lines]);
            ErrorCode::WARN
        }
    };
    let Some(bad) = bad else {
        return status;
    };
    let place = msg!(": parsing [{}:{}] : ", RESOLV_CONF, bad.line);
    context.alert(&[
        place.as_slice(),
        b"failed to initialize TCP fallback for nameserver '",
        &bad.address,
        b"'.",
    ]);
    status | ErrorCode::ALERT_FATAL | ErrorCode::ABORT
}

impl BadName {
    fn complaint(&self) -> Vec<u8> {
        let place = msg!("[{}:{}] : ", RESOLV_CONF, self.line);
        [
            place.as_slice(),
            b"character '",
            self.address.get(self.at..=self.at).unwrap_or_default(),
            b"' is not permitted in nameserver name '",
            &self.address,
            b"'.",
        ]
        .concat()
    }
}

/// The time of a `hold` or `timeout` line, or what is wrong with it, `named`
/// being what overflows are about and `keyword` what other mistakes name.
fn time(
    context: &mut Context,
    value: &[u8],
    named: &[&[u8]; 2],
    keyword: &[u8],
) -> Result<u32, ErrorCode> {
    let parsed = parse_time(value, TimeUnit::Millis);
    let [argument, about] = named;
    let limit: &[u8] = match parsed.value(|w| context.diag.warning(w)) {
        Ok(time) => return Ok(time),
        Err(TimeError::Overflow) => {
            b"overflow in argument <%>, maximum value is 2147483647 ms (~24.8 days)."
        }
        Err(TimeError::Underflow) => b"underflow in argument <%>, minimum non-null value is 1 ms.",
        Err(TimeError::Invalid(at)) => {
            context.alert(&[
                b": unexpected character '",
                value.get(at..=at).unwrap_or_default(),
                b"' in argument to <",
                keyword,
                b">.",
            ]);
            return Err(ErrorCode::ALERT_FATAL);
        }
    };
    let mut halves = limit.splitn(2, |&c| c == b'%');
    let head = halves.next().unwrap_or_default();
    let tail = halves
        .next()
        .unwrap_or_default()
        .strip_prefix(b">")
        .unwrap_or_default();
    context.alert(&[b": timer ", head, argument, b"> to <", about, b">", tail]);
    Err(ErrorCode::ALERT_FATAL)
}

/// A time in milliseconds written without a unit which is probably meant in
/// seconds (`warn_if_lower(value, 100)`).
fn suspicious(context: &mut Context, value: &[u8], words: &[&[u8]], time: u32) -> ErrorCode {
    let plain = value.iter().all(u8::is_ascii_digit);
    if !plain || !(1..100).contains(&atol(value)) {
        return ErrorCode::empty();
    }
    let tail = msg!(
        " {}' looks suspiciously small for a value in milliseconds. Please use an explicit \
         unit ('{}ms') if that was the intent.",
        time,
        time
    );
    context.alert(&[b" : '", &words.join(&b' '), tail.as_slice()]);
    ErrorCode::WARN
}

/// `hold <event> <time>`
fn hold(context: &mut Context, section: &mut Resolvers, statement: &Statement) -> ErrorCode {
    let (keyword, event, value) = (statement.arg(0), statement.arg(1), statement.arg(2));
    if value.is_empty() {
        let status = fail(
            context,
            &[
                b"'",
                keyword,
                b"' expects an <event> and a <time> as arguments.",
            ],
        );
        context
            .diag
            .alert("<event> can be either 'valid', 'nx', 'refused', 'timeout', or 'other'");
        return status;
    }
    let time = match time(context, value, &[event, keyword], keyword) {
        Ok(time) => time,
        Err(status) => return status,
    };
    let hold = &mut section.hold;
    let field = match event {
        b"nx" => &mut hold.nx,
        b"other" => &mut hold.other,
        b"refused" => &mut hold.refused,
        b"timeout" => &mut hold.timeout,
        b"valid" => &mut hold.valid,
        b"obsolete" => &mut hold.obsolete,
        _ => {
            return fail(
                context,
                &[
                    b"'",
                    keyword,
                    b"' unknown <event>: '",
                    event,
                    b"', expects either 'nx', 'timeout', 'valid', 'obsolete' or 'other'.",
                ],
            );
        }
    };
    *field = time;
    suspicious(context, value, &[keyword, event], time)
}

fn payload_size(
    context: &mut Context,
    section: &mut Resolvers,
    statement: &Statement,
) -> ErrorCode {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if value.is_empty() {
        return fail(context, &[b"'", keyword, b"' expects <nb> as argument."]);
    }
    // `atoi()`
    let size = atol(value) as i32;
    if !PAYLOAD_SIZES.contains(&size) {
        let range = msg!(
            "' must be between {} and {} inclusive (was ",
            PAYLOAD_SIZES.start(),
            PAYLOAD_SIZES.end()
        );
        return fail(context, &[b"'", keyword, range.as_slice(), value, b")."]);
    }
    section.accepted_payload_size = size.unsigned_abs();
    ErrorCode::empty()
}

fn retries(context: &mut Context, section: &mut Resolvers, statement: &Statement) -> ErrorCode {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if value.is_empty() {
        return fail(context, &[b"'", keyword, b"' expects <nb> as argument."]);
    }
    section.retries = atol(value) as i32;
    if section.retries < 1 {
        return fail(
            context,
            &[
                b"'",
                keyword,
                b"' expects a strictly positive integer as argument (was '",
                value,
                b"').",
            ],
        );
    }
    ErrorCode::empty()
}

/// `timeout resolve|retry <time>`
fn timeout(context: &mut Context, section: &mut Resolvers, statement: &Statement) -> ErrorCode {
    let (keyword, what, value) = (statement.arg(0), statement.arg(1), statement.arg(2));
    const EXPECTS: &[u8] = b"' expects 'retry' or 'resolve' and <time> as arguments";
    if what.is_empty() {
        return fail(context, &[b"'", keyword, EXPECTS, b"."]);
    }
    if what != b"retry" && what != b"resolve" {
        return fail(context, &[b"'", keyword, EXPECTS, b" got '", what, b"'."]);
    }
    if value.is_empty() {
        return fail(
            context,
            &[b"'", keyword, b" ", what, b"' expects <time> as argument."],
        );
    }
    let about = [keyword, b" ", what].concat();
    let time = match time(context, value, &[value, &about], &about) {
        Ok(0) => {
            context.alert(&[b": <", &about, b"> must not be null."]);
            return ErrorCode::ALERT_FATAL;
        }
        Ok(time) => time,
        Err(status) => return status,
    };
    if what == b"retry" {
        section.timeout_retry = time;
    } else {
        section.timeout_resolve = time;
        section.proxy.timeouts.connect = time;
    }
    suspicious(context, value, &[keyword, what], time)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::global::FakeSystem;

    #[test]
    fn the_nameservers_of_resolv_conf() {
        let mut section = Resolvers::new(b"r", b"t.cfg", 1);
        let content = b"nameserver 10.0.0.1\n nameserver 10.0.0.2\nnameserver10.0.0.3\n\
                        nameserver\t10.0.0.4 x\nnameserver 10.0.0.1\nnameserver\nnameserver z\n";
        let (warnings, _) = add_from_file(&mut section, content, &FakeSystem::default(), true);
        let names: Vec<_> = section.nameservers.iter().map(|n| n.name.clone()).collect();
        assert_eq!(names, [b"10.0.0.1".to_vec(), b"10.0.0.4".to_vec()]);
        let lines: Vec<_> = warnings
            .iter()
            .map(|w| String::from_utf8_lossy(w).into_owned())
            .collect();
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[0].starts_with("Parsing [/etc/resolv.conf:5] : generated name"));
        assert_eq!(
            lines[1],
            "parsing [/etc/resolv.conf:6] : nameserver line is missing address."
        );
        assert!(lines[2].contains("address 'z' could not be recognized"));
    }

    #[test]
    fn an_address_which_cannot_name_a_server_ends_the_reading() {
        let mut section = Resolvers::new(b"r", b"t.cfg", 1);
        let file = b"nameserver\nnameserver 10.0.0.1\nnameserver *\nnameserver 10.0.0.2\n";
        let (warnings, bad) = add_from_file(&mut section, file, &FakeSystem::default(), false);
        assert_eq!((warnings.len(), section.nameservers.len()), (1, 1));
        let said = bad.expect("a bad name").complaint();
        assert_eq!(
            said,
            b"[/etc/resolv.conf:3] : character '*' is not permitted in nameserver name '*'."
        );
    }
}
