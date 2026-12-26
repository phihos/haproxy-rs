//! How a server is reached: the source address, proxies on the way, the PROXY
//! protocol, TCP settings and name resolution.
//! C: server.c, cfgparse-tcp.c: srv_kws

use hap_core::msg;
use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use hap_core::addr::{AddrOpts, AddrRequest, IpFamily, ParsedAddr, parse_address};
use hap_core::ip::{parse_net4, parse_net6, prefix_mask6};
use hap_core::number::{strl2ic, strtoul};
use hap_core::units::TimeError;

use super::options::time;
use super::settings::{ProxyProtocol, Tlv, UseSource};
use super::target::{Problem, Target, fatal};
use crate::global::ParserEnv;
use crate::parse::Context;

pub(super) fn path(name: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(name))
}

pub(super) fn address_env<'a>(t: &'a Target) -> ParserEnv<'a> {
    ParserEnv {
        env: t.context.env,
        system: t.context.system,
        gai: t.context.global.getaddrinfo,
    }
}

/// Name lookup for what `str2ip()` takes.
pub(super) fn lookup<'a>(t: &'a Target) -> impl Fn(&[u8], Option<IpFamily>) -> Option<IpAddr> + 'a {
    let (system, gai) = (t.context.system, t.context.global.getaddrinfo);
    move |name, family| system.resolve(name, family, gai)
}

/// An address that connections are made from or through.
pub(in crate::proxy) fn source_address(
    context: &Context,
    text: &[u8],
    opts: AddrOpts,
) -> Result<ParsedAddr, Vec<u8>> {
    let request = AddrRequest {
        opts: AddrOpts::RESOLVE | AddrOpts::PORT_OK | AddrOpts::STREAM | AddrOpts::CONNECT | opts,
        experimental: context.global.experimental_allowed,
        ..AddrRequest::default()
    };
    let env = ParserEnv {
        env: context.env,
        system: context.system,
        gai: context.global.getaddrinfo,
    };
    parse_address(text, &request, &env)
}

fn address(t: &Target, text: &[u8], opts: AddrOpts) -> Result<ParsedAddr, Vec<u8>> {
    source_address(t.context, text, opts)
}

/// `'<keyword> <address>' : <why>`
fn bad_address(t: &Target, text: &[u8], why: &[u8]) -> Problem {
    Problem::Fatal([b"'", t.word(), b" ", text, b"' : ", why].concat())
}

pub(super) fn send_proxy(t: &mut Target) -> Result<(), Problem> {
    t.settings.proxy_protocol |= ProxyProtocol::V1;
    Ok(())
}

pub(super) fn send_proxy_v2(t: &mut Target) -> Result<(), Problem> {
    t.settings.proxy_protocol |= ProxyProtocol::V2;
    Ok(())
}

pub(super) fn no_send_proxy(t: &mut Target) -> Result<(), Problem> {
    t.settings.proxy_protocol.remove(ProxyProtocol::V1);
    Ok(())
}

pub(super) fn no_send_proxy_v2(t: &mut Target) -> Result<(), Problem> {
    t.settings.proxy_protocol.remove(ProxyProtocol::V2);
    Ok(())
}

pub(super) fn proxy_v2_options(t: &mut Target) -> Result<(), Problem> {
    use ProxyProtocol as P;
    let value = t.value().to_vec();
    for option in value.split(|&c| c == b',') {
        t.settings.proxy_protocol |= match option {
            b"ssl" => P::SSL,
            b"cert-cn" => P::SSL | P::SSL_CN,
            b"cert-key" => P::SSL | P::KEY_ALG,
            b"cert-sig" => P::SSL | P::SIG_ALG,
            b"ssl-cipher" => P::SSL | P::SSL_CIPHER,
            b"authority" => P::AUTHORITY,
            b"crc32c" => P::CRC32C,
            b"unique-id" => P::UNIQUE_ID,
            _ => {
                return Err(Problem::Fatal(
                    [b"'", option, b"' : proxy v2 option not implemented"].concat(),
                ));
            }
        };
    }
    Ok(())
}

/// `set-proxy-v2-tlv-fmt(<id>) <format>`
pub(super) fn tlv_format(t: &mut Target) -> Result<(), Problem> {
    let word = t.word().to_vec();
    let keyword = &word;
    let rest = word.get("set-proxy-v2-tlv-fmt".len()..).unwrap_or_default();
    let mut id = 0;
    if let Some(digits) = rest.strip_prefix(b"(") {
        // C: an `unsigned int` takes what `strtoul()` gives, so higher bits are lost.
        let Some((value, end)) = strtoul(digits) else {
            return fatal(msg!("'{}' : could not convert TLV ID", keyword));
        };
        if digits.get(end) != Some(&b')') {
            return fatal(msg!("'{}' : expects set-proxy-v2-tlv(<TLV ID>)", keyword));
        }
        let Ok(value) = u8::try_from(value as u32) else {
            return fatal(msg!("'{}' : the maximum allowed TLV ID is 255", keyword));
        };
        id = value;
    }
    let format = t.value().to_vec();
    t.settings.tlvs.push(Tlv {
        id,
        format,
        compiled: None,
    });
    Ok(())
}

pub(super) fn source(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!(
            "'{}' expects <addr>[:<port>[-<port>]], and optionally 'usesrc' <addr>, and \
             'interface' <name> as argument.",
            keyword
        ));
    }
    let text = t.value().to_vec();
    let from = address(t, &text, AddrOpts::PORT_RANGE).map_err(|e| bad_address(t, &text, &e))?;
    if from.port_low != from.port_high {
        let port = |port: i32| u16::try_from(port).unwrap_or(0);
        t.settings.source.ports = Some((port(from.port_low), port(from.port_high)));
    }
    t.settings.source.address = Some(from);
    let mut at = t.at + 2;
    loop {
        let word = t.statement.arg(at).to_vec();
        let value = t.statement.arg(at + 1).to_vec();
        // The word an error without a message of its own names.
        let failed = || Problem::Unexplained(word.clone());
        match word.as_slice() {
            b"usesrc" => {
                if value.is_empty() {
                    t.alert(
                        b"'usesrc' expects <addr>[:<port>], 'client', 'clientip', or \
                          'hdr_ip(name,#)' as argument.",
                    );
                    return Err(failed());
                }
                t.settings.source.usesrc = Some(if value == b"client" {
                    UseSource::Client
                } else if value == b"clientip" {
                    UseSource::ClientIp
                } else if let Some(header) = value.strip_prefix(b"hdr_ip(") {
                    let header = header_source(header);
                    if matches!(header, UseSource::Header { occurrence, .. } if occurrence < -10) {
                        t.alert(
                            b"usesrc hdr_ip(name,num) does not support negative occurrences \
                              values smaller than 10.",
                        );
                        return Err(failed());
                    }
                    header
                } else {
                    match address(t, &value, AddrOpts::empty()) {
                        Ok(a) => UseSource::Address(a),
                        Err(why) => {
                            let message = [b"'usesrc ", &value[..], b"' : ", &why].concat();
                            t.alert(&message);
                            return Err(failed());
                        }
                    }
                });
                t.context.global.net_admin_needed = true;
            }
            b"interface" => {
                if value.is_empty() {
                    t.alert(b"'server' : missing interface name.");
                    return Err(failed());
                }
                t.settings.source.interface = Some(value);
                t.context.global.net_admin_needed = true;
            }
            _ => break,
        }
        at += 2;
    }
    t.used = at - t.at - 1;
    Ok(())
}

/// `hdr_ip(name,occurrence)` after the parenthesis.
pub(in crate::proxy) fn header_source(text: &[u8]) -> UseSource {
    let space = |c: &u8| hap_core::number::is_space(*c);
    let start = text.iter().position(|c| !space(c)).unwrap_or(text.len());
    let text = &text[start..];
    let end = text
        .iter()
        .position(|c| space(c) || *c == b',' || *c == b')')
        .unwrap_or(text.len());
    let (name, rest) = text.split_at(end);
    let start = rest.iter().position(|c| !space(c)).unwrap_or(rest.len());
    let mut occurrence = -1;
    if let Some(number) = rest[start..].strip_prefix(b",") {
        let sign = usize::from(number.first() == Some(&b'-'));
        let digits = number[sign..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count();
        occurrence = strl2ic(&number[..sign + digits]);
    }
    UseSource::Header {
        name: name.to_vec(),
        occurrence,
    }
}

pub(super) fn socks4(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!("'{}' expects <addr>:<port> as argument.", keyword));
    }
    let text = t.value().to_vec();
    let through = address(t, &text, AddrOpts::PORT_MAND).map_err(|e| bad_address(t, &text, &e))?;
    t.settings.socks4 = Some(through);
    Ok(())
}

pub(super) fn resolvers(t: &mut Target) -> Result<(), Problem> {
    t.settings.resolvers = Some(t.value().to_vec());
    Ok(())
}

/// The most networks `resolve-net` lists.
const MAX_PREFERRED_NETS: usize = 5;

pub(super) fn resolve_net(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!("'{}' expects a list of networks.", keyword));
    }
    let value = t.value().to_vec();
    let mut networks: Vec<&[u8]> = value.split(|&c| c == b',').collect();
    if networks.len() > 1 && networks.last().is_some_and(|n| n.is_empty()) {
        networks.pop();
    }
    for network in networks {
        if t.settings.resolve.preferred_nets.len() >= MAX_PREFERRED_NETS {
            return fatal(msg!(
                "'{}' exceed {} networks.",
                keyword,
                MAX_PREFERRED_NETS
            ));
        }
        let parsed: Option<(IpAddr, IpAddr)> = parse_net4(network, |_| None::<Ipv4Addr>)
            .map(|(a, m)| (a.into(), m.into()))
            .or_else(|| {
                parse_net6(network)
                    .map(|(a, bits): (Ipv6Addr, u8)| (a.into(), prefix_mask6(bits.into()).into()))
            });
        let Some(parsed) = parsed else {
            return Err(Problem::Fatal(
                [&b"'"[..], &keyword, b"' invalid network '", network, b"'."].concat(),
            ));
        };
        t.settings.resolve.preferred_nets.push(parsed);
    }
    Ok(())
}

pub(super) fn resolve_opts(t: &mut Target) -> Result<(), Problem> {
    let value = t.value().to_vec();
    let mut options: Vec<&[u8]> = value.split(|&c| c == b',').collect();
    if options.last().is_some_and(|o| o.is_empty()) {
        options.pop();
    }
    for option in options {
        match option {
            b"allow-dup-ip" => t.settings.resolve.allow_duplicate_ip = true,
            b"ignore-weight" => t.settings.resolve.ignore_weight = true,
            b"prevent-dup-ip" => t.settings.resolve.allow_duplicate_ip = false,
            _ => {
                return fatal(msg!(
                    "'{}' : unknown resolve-opts option '{}', supported methods are \
                     'allow-dup-ip', 'ignore-weight', and 'prevent-dup-ip'.",
                    t.keyword(),
                    option
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn resolve_prefer(t: &mut Target) -> Result<(), Problem> {
    t.settings.resolve.prefer_ipv4 = match t.value() {
        b"ipv4" => Some(true),
        b"ipv6" => Some(false),
        _ => {
            return fatal(msg!(
                "'{}' expects either ipv4 or ipv6 as argument.",
                t.keyword()
            ));
        }
    };
    Ok(())
}

pub(super) fn congestion_control(t: &mut Target) -> Result<(), Problem> {
    if t.value().is_empty() {
        return fatal(msg!(
            "'{}' : missing TCP congestion control algorithm",
            t.keyword()
        ));
    }
    t.settings.congestion_control = Some(t.value().to_vec());
    Ok(())
}

/// `TCP_MD5SIG_MAXKEYLEN`
const MAX_MD5_KEY: usize = 80;

pub(super) fn tcp_md5sig(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!("'{}' : missing TCP MD5 signature password", keyword));
    }
    if t.inet {
        if t.value().len() > MAX_MD5_KEY {
            // An abort that does not end the line.
            let message = msg!(
                "'{}' : password too long (at most {} characters expected)",
                keyword,
                MAX_MD5_KEY
            );
            return Err(Problem::Alert(message));
        }
        t.settings.tcp_md5sig = Some(t.value().to_vec());
    }
    Ok(())
}

pub(super) fn tcp_user_timeout(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!("'{}' : missing TCP User Timeout value", keyword));
    }
    let value = t.shown();
    let timeout = match time(t) {
        Ok(timeout) => timeout,
        Err(TimeError::Overflow) => {
            return fatal(msg!(
                "timer overflow in argument '{}' to '{}' (maximum value is \
                 2147483647 ms or ~24.8 days)",
                value,
                keyword
            ));
        }
        Err(TimeError::Underflow) => {
            return fatal(msg!(
                "timer underflow in argument '{}' to '{}' (minimum non-null value \
                 is 1 ms)",
                value,
                keyword
            ));
        }
        Err(TimeError::Invalid(_)) => {
            return fatal(msg!(
                "'{}' : expects a positive delay in milliseconds",
                keyword
            ));
        }
    };
    if t.inet {
        t.settings.tcp_user_timeout = timeout;
    }
    Ok(())
}
