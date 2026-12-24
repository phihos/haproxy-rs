//! Answers one case of `tests/data/c_results.tsv` the way the C harness of
//! `tests/data/record.py` prints it.

use std::net::SocketAddr;

use hap_core::ip::format_ip;
use hap_net::{ProxyV2, SslTlv, make_proxy_v1, make_proxy_v2, parse_netscaler_cip, parse_proxy};

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .chars()
        .filter_map(|c| c.to_digit(16).map(|d| d as u8))
        .collect();
    digits.chunks_exact(2).map(|p| p[0] << 4 | p[1]).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// As C prints an address, which is not how `SocketAddr` does.
fn name(a: SocketAddr) -> String {
    match a {
        SocketAddr::V4(_) => a.to_string(),
        SocketAddr::V6(_) => format!("[{}]:{}", format_ip(a.ip()), a.port()),
    }
}

/// `=<hex>` for a value, `-` for none.
fn optional(field: &str) -> Option<Vec<u8>> {
    field.strip_prefix('=').map(unhex)
}

fn proxy(data: &[u8]) -> String {
    match parse_proxy(data) {
        Ok(header) => {
            let (source, destination) = header
                .addresses
                .map_or_else(|| ("-".into(), "-".into()), |(s, d)| (name(s), name(d)));
            let tlvs: String = header
                .tlvs
                .iter()
                .map(|t| format!(" {}:{}", t.kind, hex(&t.value)))
                .collect();
            format!("ok {} {source} {destination}{tlvs}", header.len)
        }
        Err(error) => format!("err {}", error.code().number()),
    }
}

fn cip(data: &[u8], magic: u32) -> String {
    match parse_netscaler_cip(data, magic) {
        Ok(h) => format!("ok {} {} {}", h.len, name(h.source), name(h.destination)),
        Err(code) => format!("err {}", code.number()),
    }
}

/// `version limit source destination back crc alpn authority ssl netns custom`.
fn line(f: &[&str]) -> String {
    let limit: usize = f[1].parse().expect("limit");
    let parse = |text: &str| text.parse::<SocketAddr>().ok();
    let addresses = parse(f[2]).zip(parse(f[3]));
    let out = if f[0] == "v1" {
        make_proxy_v1(addresses, limit)
    } else {
        let (alpn, authority, netns) = (optional(f[6]), optional(f[7]), optional(f[9]));
        let custom: Vec<(u8, Option<&[u8]>)> = f[10]
            .split(',')
            .filter_map(|t| t.parse().ok())
            .map(|t| (t, None))
            .collect();
        make_proxy_v2(
            &ProxyV2 {
                addresses: addresses.filter(|_| f[4] == "0"),
                custom: &custom,
                crc32c: f[5] == "1",
                alpn: alpn.as_deref(),
                authority: authority.as_deref(),
                unique_id: None,
                ssl: (f[8] == "1").then_some(SslTlv { session: None }),
                netns: netns.as_deref(),
            },
            limit,
        )
    };
    format!("line {}", out.map_or_else(|| "none".into(), |o| hex(&o)))
}

pub fn answer(case: &str) -> String {
    let f: Vec<&str> = case.split('\t').collect();
    match f[0] {
        "proxy" => proxy(&unhex(f[1])),
        "cip" => cip(&unhex(f[1]), f[2].parse().expect("magic")),
        _ => line(&f),
    }
}
