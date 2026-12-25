//! Runs one case of the comparison with the C functions and prints the result
//! as the C harness does. A case is an operation and hex encoded arguments,
//! separated by tabs.

use std::net::{IpAddr, Ipv4Addr};

use hap_core::addr::{
    AddrEnv, AddrOpts, AddrRequest, Address, IpFamily, Protocol, SockType, SocketInfo,
    parse_address,
};
use hap_core::cbor::{Cbor, CborForm};
use hap_core::encode::{self, CsvLines, CsvQuote};
use hap_core::time::{self, Tm};
use hap_core::units::{self, TimeError, TimeUnit};
use hap_core::{anon, base64, dump, env, ip, number};

/// The environment the harness sets up.
struct Env;

impl AddrEnv for Env {
    fn var(&self, name: &[u8]) -> Option<Vec<u8>> {
        match name {
            b"PORT" => Some(b"81".to_vec()),
            b"HOST" => Some(b"10.1.2.3".to_vec()),
            b"E" => Some(Vec::new()),
            _ => None,
        }
    }

    fn resolve(&self, name: &[u8], _: Option<IpFamily>) -> Option<IpAddr> {
        (name == b"localhost").then_some(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }

    fn socket(&self, fd: i32) -> Result<SocketInfo, String> {
        let (address, stream) = match fd {
            0..=2 => return Err("Socket operation on non-socket".into()),
            100 => (Address::V4(Ipv4Addr::UNSPECIFIED), true),
            101 => (Address::V4(Ipv4Addr::UNSPECIFIED), false),
            _ => return Err("Bad file descriptor".into()),
        };
        Ok(SocketInfo {
            address,
            port: 0,
            stream: Some(stream),
        })
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap_or(0))
        .collect()
}

fn or_dash<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| "-".to_owned(), |v| v.to_string())
}

/// A C string ends at the first zero.
fn cstr(data: &[u8]) -> &[u8] {
    data.split(|&c| c == 0).next().unwrap_or_default()
}

fn int(data: &[u8]) -> i64 {
    std::str::from_utf8(data)
        .ok()
        .and_then(|t| t.parse().ok())
        .unwrap_or(0)
}

fn address_text(address: &Address, port: i32) -> String {
    let port = port as u16;
    match address {
        Address::Unresolved(None) => "unres".into(),
        Address::Unresolved(Some(IpFamily::V4)) => format!("v4 0.0.0.0 {port}"),
        Address::Unresolved(Some(IpFamily::V6)) => format!("v6 :: {port}"),
        Address::V4(a) => format!("v4 {a} {port}"),
        Address::V6(a) => format!("v6 {} {port}", ip::format_ip(IpAddr::V6(*a))),
        Address::Unix(path) => format!("unix {}", hex(cstr(path))),
        Address::Abns(name) => format!("abns {}", hex(cstr(name))),
        Address::Abnsz(name) => format!("abnsz {}", hex(cstr(name))),
        Address::Fd(fd) => format!("fd {fd}"),
        Address::Sockpair(fd) => format!("sockpair {fd}"),
        Address::Rhttp => "rhttp".into(),
    }
}

fn protocol_name(protocol: Option<Protocol>) -> &'static str {
    use Protocol as P;
    match protocol {
        None => "-",
        Some(P::Tcp4) => "tcpv4",
        Some(P::Tcp6) => "tcpv6",
        Some(P::Mptcp4) => "mptcpv4",
        Some(P::Mptcp6) => "mptcpv6",
        Some(P::Udp4) => "udp4",
        Some(P::Udp6) => "udp6",
        Some(P::Quic4) => "quic4",
        Some(P::Quic6) => "quic6",
        Some(P::UnixStream) => "unix_stream",
        Some(P::UnixDgram) => "uxdg",
        Some(P::AbnsStream) => "abns_stream",
        Some(P::AbnsDgram) => "abns_dgram",
        Some(P::AbnszStream) => "abnsz_stream",
        Some(P::AbnszDgram) => "abnsz_dgram",
        Some(P::Sockpair) => "sockpair",
        Some(P::Rhttp) => "rev",
    }
}

fn address_case(a: &[Vec<u8>]) -> String {
    let request = AddrRequest {
        opts: AddrOpts::from_bits_truncate(int(&a[0]) as u32),
        want_protocol: int(&a[1]) != 0,
        want_fqdn: int(&a[2]) != 0,
        experimental: int(&a[3]) != 0,
        path_prefix: (!a[4].is_empty()).then_some(&a[4]),
    };
    match parse_address(&a[5], &request, &Env) {
        Err(message) => format!("E {}", hex(&message)),
        Ok(p) => {
            let dgram = |t| u8::from(t == SockType::Dgram);
            format!(
                "{} port={},{},{} fd={} t={},{},{} alt={} proto={} fqdn={}",
                address_text(&p.address, p.port),
                p.port,
                p.port_low,
                p.port_high,
                p.fd.unwrap_or(-1),
                dgram(p.sock_type),
                dgram(p.transport),
                u8::from(p.explicit_type),
                u8::from(p.alt),
                // C only hands the protocol out when asked for it.
                protocol_name(p.protocol.filter(|_| request.want_protocol)),
                or_dash(p.fqdn.as_deref().map(hex)),
            )
        }
    }
}

fn time_case(a: &[Vec<u8>]) -> String {
    let unit = match int(&a[0]) {
        0 => TimeUnit::Micros,
        1 => TimeUnit::Millis,
        2 => TimeUnit::Seconds,
        3 => TimeUnit::Minutes,
        4 => TimeUnit::Hours,
        _ => TimeUnit::Days,
    };
    match units::parse_time(&a[1], unit).value(|_| ()) {
        Ok(v) => format!("ok {v}"),
        Err(TimeError::Overflow) => "over".into(),
        Err(TimeError::Underflow) => "under".into(),
        Err(TimeError::Invalid(at)) => format!("at {at}"),
    }
}

fn size_case(data: &[u8]) -> String {
    let short = match units::parse_size_u32(data) {
        Ok(v) => v.to_string(),
        Err(at) => format!("at {at}"),
    };
    match units::parse_size_u64(data) {
        Ok(v) => format!("{short} {v}"),
        Err(at) => format!("{short} at {at}"),
    }
}

fn int_case(data: &[u8]) -> String {
    let text = cstr(data);
    let (u, used_u) = number::read_uint(data);
    let (l, used_l) = number::read_u64(data);
    let (s, used_s) = if data.is_empty() {
        (0, 0)
    } else {
        number::read_i64(data)
    };
    format!(
        "{},{},{},{} {u}:{used_u} {l}:{used_l} {s}:{used_s} {} {} {} {} {} {} {} {} {}",
        number::str2ui_unchecked(text),
        number::read_uint(text).0,
        number::read_uint(data).0,
        number::strl2ic(data),
        or_dash(number::parse_u32(text)),
        or_dash(number::parse_i32(text)),
        or_dash(number::parse_i32(data)),
        or_dash(number::parse_u64(text)),
        or_dash(number::parse_u64(text)),
        or_dash(number::parse_i64(text)),
        or_dash(number::parse_i64(text)),
        or_dash(number::parse_i64(data)),
        or_dash(number::parse_dotted_version(data)),
    )
}

fn base64_case(data: &[u8]) -> String {
    let dash = |r: Result<Vec<u8>, base64::DecodeError>| r.map_or("-".into(), |v| hex(&v));
    let thirty = match data.len() {
        0..5 => "x".into(),
        _ => base64::decode_30bits(data).map_or("-1".into(), |v| v.to_string()),
    };
    format!(
        "{} {} {} {} {thirty}",
        hex(&base64::encode(data)),
        hex(&base64::encode_url(data)),
        dash(base64::decode(data)),
        dash(base64::decode_url(data)),
    )
}

fn encoding_case(a: &[Vec<u8>]) -> String {
    let size = int(&a[0]) as usize;
    let data = &a[1];
    let mut out = String::new();
    let maps = [
        &encode::HEADER_MAP,
        &encode::URL_MAP,
        &encode::HTTP_MAP,
        &encode::QUERY_MAP,
    ];
    for map in maps {
        for truncate in [false, true] {
            for (input, escape) in [(data.as_slice(), b'%'), (cstr(data), b'#')] {
                let mut o = Vec::new();
                match encode::encode_bytes(&mut o, input, escape, map, size, truncate) {
                    Ok(()) => out += &hex(&o),
                    Err(_) => out.push('-'),
                }
                out.push(' ');
            }
        }
    }
    for map in [&encode::RFC5424_MAP, &encode::JSON_MAP] {
        let mut o = Vec::new();
        encode::escape_bytes(&mut o, data, b'\\', map, size);
        if size == 0 {
            out.push('-');
        } else {
            out += &hex(&o);
        }
        out.push(' ');
    }
    let mut o = Vec::new();
    match encode::quote_string(&mut o, data, size) {
        Ok(()) => out += &hex(&o),
        Err(_) => out.push('-'),
    }
    for quote in [CsvQuote::Never, CsvQuote::IfNeeded, CsvQuote::Always] {
        for lines in [CsvLines::Keep, CsvLines::Join, CsvLines::JoinAndTrim] {
            out.push(' ');
            if size >= 4 {
                let mut o = Vec::new();
                encode::csv_encode(&mut o, data, quote, lines, size);
                out += &hex(cstr(&o));
            }
        }
    }
    let mut o = Vec::new();
    encode::html_encode(&mut o, data, size);
    out += &format!(" {}", hex(&o));
    o.clear();
    encode::ascii_encode(&mut o, data, b'"', size);
    out += &format!(" {}", hex(&o));
    out
}

fn cbor_case(a: &[Vec<u8>]) -> String {
    let room = int(&a[0]) as usize;
    let value = int(&a[1]);
    let data = &a[2];
    let mut out = String::new();
    let mut run = |form, write: &dyn Fn(&mut Cbor<'_>) -> bool| {
        let mut o = Vec::new();
        if write(&mut Cbor::new(&mut o, room, form)) {
            out += &hex(&o);
        } else {
            out.push('-');
        }
        out.push(' ');
    };
    for form in [CborForm::Binary, CborForm::Hex] {
        run(form, &|c| c.unsigned(value as u64).is_ok());
    }
    for form in [CborForm::Binary, CborForm::Hex] {
        run(form, &|c| c.signed(value).is_ok());
    }
    for form in [CborForm::Binary, CborForm::Hex] {
        run(form, &|c| c.text(data).is_ok());
    }
    for form in [CborForm::Binary, CborForm::Hex] {
        run(form, &|c| c.bytes(data).is_ok());
    }
    out
}

fn dump_case(a: &[Vec<u8>]) -> String {
    let size = int(&a[0]) as usize;
    let data = &a[1];
    let mut o = Vec::new();
    let n = dump::dump_text(&mut o, data, size);
    let mut out = format!("{n} {}", hex(&o));
    o.clear();
    let n = dump::dump_binary(&mut o, data, size);
    out += &format!(" {n} {} ", hex(&o));
    let (mut line, mut at) = (0, 0);
    while at < data.len() {
        o.clear();
        let next = dump::dump_text_line(&mut o, data, &mut line, at, size);
        out += &format!("{next}:{line}:{},", hex(&o));
        if next == at {
            break;
        }
        at = next;
    }
    let mut text = String::new();
    dump::dump_hex(&mut text, "> ", 0x1000 + int(&a[2]) as usize, data);
    out += &format!(" {}", hex(text.as_bytes()));
    out
}

fn tm_text(tm: &Tm) -> String {
    format!(
        "{} {} {} {} {} {} {} {}",
        tm.year,
        tm.month,
        tm.day,
        tm.hour,
        tm.minute,
        tm.second,
        tm.weekday,
        time::timegm(tm)
    )
}

fn ip_case(data: &[u8]) -> String {
    let v4 = ip::parse_ipv4(data);
    let v6 = ip::parse_ipv6(data);
    let mut out = format!("4={}", or_dash(v4));
    match v6 {
        Some(v6) => {
            out += &format!(
                " 6={} u={} e={}",
                ip::format_ip(IpAddr::V6(v6)),
                u8::from(ip::is_untrusted(IpAddr::V6(v6))),
                or_dash(ip::embedded_ipv4(v6))
            );
        }
        None => out += " 6=-",
    }
    if let Some(v4) = v4 {
        out += &format!(" u4={}", u8::from(ip::is_untrusted(IpAddr::V4(v4))));
    }
    out += &format!(" m={}", or_dash(ip::parse_mask4(data)));
    out += &format!(
        " m6={}",
        or_dash(ip::parse_mask6(data).map(|m| ip::format_ip(IpAddr::V6(m))))
    );
    match ip::parse_net4(data, |_| None) {
        Some((a, m)) => out += &format!(" n={a}/{m}"),
        None => out += " n=-",
    }
    match ip::parse_net6(data) {
        Some((a, m)) => out += &format!(" n6={}/{m}", ip::format_ip(IpAddr::V6(a))),
        None => out += " n6=-",
    }
    match ip::parse_ipv4_prefix(data) {
        Some((a, n)) if n > 0 => out += &format!(" p={a}:{n}"),
        _ => out += " p=-",
    }
    out += &format!(
        " h={}",
        if data.is_empty() {
            0
        } else {
            ip::parse_ipv4_unchecked(data)
        }
    );
    out
}

fn url_target_case(data: &[u8]) -> String {
    match ip::parse_url(data, |_| None) {
        None => "-".into(),
        Some(t) => {
            let address = match t.addr {
                IpAddr::V4(a) => Address::V4(a),
                IpAddr::V6(a) => Address::V6(a),
            };
            format!(
                "{} {} used={} host={}",
                address_text(&address, i32::from(t.port)),
                t.scheme as u8,
                t.used,
                hex(t.host)
            )
        }
    }
}

pub fn run(line: &str) -> String {
    let mut fields = line.split('\t');
    let op = fields.next().unwrap_or_default();
    let a: Vec<Vec<u8>> = fields.map(unhex).collect();
    match op {
        "sa" => address_case(&a),
        "time" => time_case(&a),
        "size" => size_case(&a[0]),
        "int" => int_case(&a[0]),
        "b64" => base64_case(&a[0]),
        "url" => match encode::url_decode(&a[1], int(&a[0]) != 0) {
            Ok(v) => format!("0 {}", hex(&v)),
            Err(v) => format!("-1 {}", hex(&v)),
        },
        "enc" => encoding_case(&a),
        "cbor" => cbor_case(&a),
        "dump" => dump_case(&a),
        "human" => format!(
            "{} {}",
            time::human_time(int(&a[0]) as i32, int(&a[1]) as i16),
            hex(time::short_time(int(&a[2]) as u64).as_bytes())
        ),
        "date" => or_dash(time::parse_http_date(&a[0]).map(|tm| tm_text(&tm))),
        "tm" => {
            let tm = time::gmtime(int(&a[0]));
            format!(
                "{} [{}] [{}]",
                tm_text(&tm),
                or_dash(time::log_date_millis(&tm, int(&a[1]) as u32)),
                or_dash(time::log_date_utc(&tm))
            )
        }
        "ip" => ip_case(&a[0]),
        "u2s" => url_target_case(&a[0]),
        "anon" => {
            let key = int(&a[0]) as u32;
            let address = anon::hash_address(key, &a[2], int(&a[1]) != 0, &Env);
            let word = anon::hash_word(key, &a[2], "ID(", ")");
            format!("{} {}", hex(&address), hex(&word))
        }
        "env" => hex(&env::env_expand(&a[0], |name| Env.var(name))),
        _ => "unknown operation".into(),
    }
}
