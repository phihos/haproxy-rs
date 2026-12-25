//! Replays what the reference said about stick tables (see data/record_tables.py).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use hap_sample::expr::{Expr, ParseEnv};
use hap_sample::{Addresses, Context, SmpType, opt};
use hap_stick::{DataType, EntryRef, Event, KeyType, Kind, Settings, Store, Table};

#[derive(Default)]
struct Ctx {
    tables: BTreeMap<Vec<u8>, Arc<Table>>,
    tracked: [Option<EntryRef>; 3],
    now: u32,
}

impl Context for Ctx {
    fn client(&self) -> Addresses {
        Addresses {
            source: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 40000))),
            destination: None,
        }
    }

    fn table(&self, name: &[u8]) -> Option<Arc<Table>> {
        self.tables.get(name).cloned()
    }

    fn tracked(&self, number: u32) -> Option<&EntryRef> {
        self.tracked.get(number as usize)?.as_ref()
    }

    fn ticks(&self) -> u32 {
        self.now
    }
}

/// The settings of a `stick-table` line of the recorder.
fn settings(name: &str, line: &str) -> Settings {
    let words: Vec<&str> = line.split(' ').collect();
    let after = |word| {
        let at = words.iter().position(|&w| w == word)?;
        words.get(at + 1).copied()
    };
    let key_type = match after("type").expect("type") {
        "string" => KeyType::Str,
        "ip" => KeyType::Ip,
        "ipv6" => KeyType::Ipv6,
        "integer" => KeyType::Integer,
        "binary" => KeyType::Binary,
        other => panic!("type {other}"),
    };
    let size = after("size").expect("size").parse().expect("number");
    let mut settings = Settings::new(name.into(), key_type, size);
    settings.bufsize = 65536;
    if let Some(length) = after("len") {
        let length: u64 = length.parse().expect("number");
        settings.key_size = length + u64::from(key_type == KeyType::Str);
    }
    if after("expire").is_some() {
        settings.expire = 3_600_000;
    }
    if let Some(factor) = after("brates-factor") {
        settings.bytes_rate_factor = factor.parse().expect("number");
    }
    settings.no_purge = words.contains(&"nopurge");
    let mut list = after("store").unwrap_or_default();
    while !list.is_empty() {
        let end = list.find(['(', ',']).unwrap_or(list.len());
        let (name, mut rest) = list.split_at(end);
        let data = DataType::ALL.into_iter().find(|d| d.name() == name);
        let mut store = Store::one(data.expect("data type"));
        if let Some(inside) = rest.strip_prefix('(') {
            let (arguments, after) = inside.split_once(')').expect("closed");
            let mut arguments = arguments.split(',');
            if store.data.is_array() {
                store.elements = arguments.next().expect("count").parse().expect("number");
            }
            if store.data.kind() == Kind::Rate {
                assert_eq!(arguments.next(), Some("1d"));
                store.period = 86_400_000;
            }
            rest = after;
        }
        settings.stores.push(store);
        list = rest.strip_prefix(',').unwrap_or(rest);
    }
    settings
}

fn parse(text: &str, env: &mut ParseEnv) -> Expr {
    Expr::parse(&[text.as_bytes()], &mut 0, env).unwrap_or_else(|e| panic!("{text}: {e:?}"))
}

fn evaluate(expr: &Expr, ctx: &mut Ctx) -> String {
    match expr.fetch_as(opt::FINAL, SmpType::Str, ctx) {
        // A header built by log-format has other control bytes encoded.
        Some(sample) => sample
            .data
            .bytes()
            .iter()
            .map(|&b| match b {
                0..0x20 | 0x7f => format!("%{b:02X}"),
                _ => char::from(b).to_string(),
            })
            .collect(),
        None => String::new(),
    }
}

fn dumped(dump: fn(&mut Vec<u8>, &[u8], usize) -> usize, key: &[u8]) -> String {
    let mut text = b"key=".to_vec();
    dump(&mut text, key, 1 << 16);
    String::from_utf8_lossy(&text).into_owned()
}

/// An entry as `show table` has it, without its address and expiry.
fn shown(entry: &EntryRef, now: u32) -> String {
    let table = entry.table();
    let key = entry.key();
    let mut line = match table.settings().key_type {
        KeyType::Str => dumped(hap_core::dump::dump_text, key),
        KeyType::Ip => {
            let bytes: [u8; 4] = key.try_into().expect("4 bytes");
            format!("key={}", Ipv4Addr::from(bytes))
        }
        KeyType::Ipv6 => {
            let bytes: [u8; 16] = key.try_into().expect("16 bytes");
            format!("key={}", std::net::Ipv6Addr::from(bytes))
        }
        KeyType::Integer => {
            let bytes: [u8; 4] = key.try_into().expect("4 bytes");
            format!("key={}", u32::from_ne_bytes(bytes))
        }
        KeyType::Binary => dumped(hap_core::dump::dump_binary, key),
    };
    write!(line, " use={} shard=0", entry.holders() - 1).expect("string");
    let values = entry.values();
    for data in DataType::ALL {
        let elements = table.elements(data);
        for index in 0..elements {
            let name = data.name();
            let name = match (data.is_array(), name.split_once('_')) {
                (false, _) => name.to_string(),
                (true, None) => format!("{name}{index}"),
                (true, Some((head, tail))) => format!("{head}{index}_{tail}"),
            };
            let value = match data.kind() {
                Kind::Sint => values
                    .sint(data, index)
                    .map(i64::from)
                    .map(|v| v.to_string()),
                Kind::Uint => values.uint(data, index).map(|v| v.to_string()),
                Kind::Ull => values.ull(data).map(|v| v.to_string()),
                Kind::Rate => values.rate(data, index, now).map(|v| v.to_string()),
                Kind::Dictionary => Some("-".to_string()),
            };
            let period = match data.kind() {
                Kind::Rate => format!("({})", table.period(data)),
                _ => String::new(),
            };
            write!(line, " {name}{period}={}", value.expect("stored")).expect("string");
        }
    }
    line
}

#[test]
fn as_the_reference() {
    let recorded = match std::env::var("HAP_TABLE_RECORDS") {
        Ok(path) => std::fs::read(path).expect("records"),
        Err(_) => include_bytes!("data/tables.txt").to_vec(),
    };
    let recorded: String = recorded.iter().map(|&b| char::from(b)).collect();
    let resolve = |_: &[u8]| None;
    let read = |_: &[u8]| Err(std::io::ErrorKind::NotFound.into());
    let mut env = ParseEnv::new(&resolve, &read);
    env.bufsize = 65536;
    let mut ctx = Ctx {
        now: u32::MAX - 100,
        ..Ctx::default()
    };
    let mut dumps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let (mut requests, mut differences) = (0, Vec::new());
    for line in recorded.lines() {
        let (kind, rest) = line.split_at(2);
        match kind {
            "T " => {
                let (name, line) = rest.split_once(' ').expect("table");
                ctx.tables
                    .insert(name.into(), Table::new(settings(name, line)));
            }
            "R " => {
                requests += 1;
                ctx.now = ctx.now.wrapping_add(1);
                let fields: Vec<&str> = rest.split('\x1f').collect();
                let (expressions, values) = fields[1..].split_at(fields.len() / 2);
                for track in fields[0].split(';').filter(|t| !t.is_empty()) {
                    let (number, what) = track.split_once('=').expect("counter");
                    let (key, table) = what.rsplit_once('@').expect("table");
                    let table = ctx.tables[table.as_bytes()].clone();
                    let expr = parse(key, &mut env);
                    let mut sample = hap_sample::Sample::new(opt::FINAL);
                    if !expr.process(&mut sample, &mut ctx) {
                        continue;
                    }
                    let now = ctx.now;
                    let entry = hap_sample::table::key_of(&table, &mut sample.data)
                        .and_then(|key| table.entry(&key, now));
                    if let Some(entry) = entry {
                        entry.count(Event::Connection, now);
                        entry.count(Event::HttpReq, now);
                        ctx.tracked[number.parse::<usize>().expect("number")] = Some(entry);
                    }
                }
                for (text, expected) in expressions.iter().zip(values) {
                    let got = evaluate(&parse(text, &mut env), &mut ctx);
                    let timed = text.contains("table_expire") || text.contains("table_idle");
                    let near = timed
                        && got
                            .parse::<i64>()
                            .ok()
                            .zip(expected.parse::<i64>().ok())
                            .is_some_and(|(a, b)| (a - b).abs() < 60_000);
                    if got != *expected && !near {
                        differences.push(format!(
                            "request {requests}: {text} [{}]: {got:?}, the reference {expected:?}",
                            fields[0]
                        ));
                    }
                }
                for held in &mut ctx.tracked {
                    if let Some(entry) = held.take() {
                        entry.count(Event::ConnectionEnd, ctx.now);
                        entry.release(ctx.now);
                    }
                }
            }
            "S " => {
                let (name, line) = rest.split_once(' ').expect("table");
                dumps.entry(name.into()).or_default().push(line.into());
            }
            _ => panic!("line {line}"),
        }
    }
    assert!(requests > 0);
    for (name, expected) in dumps {
        let table = &ctx.tables[name.as_bytes()];
        let settings = table.settings();
        let mut got = vec![format!(
            "# table: {name}, type: {}, size:{}, used:{}",
            settings.key_type.name(),
            settings.size,
            table.used()
        )];
        let mut at = table.walk(None);
        while let Some(entry) = at {
            got.push(shown(&entry, ctx.now));
            at = table.walk(Some(&entry));
        }
        if got != expected {
            differences.push(format!(
                "table {name}:\n{got:#?}\nthe reference:\n{expected:#?}"
            ));
        }
    }
    assert!(
        differences.is_empty(),
        "{} differences:\n{}",
        differences.len(),
        differences
            .iter()
            .take(30)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
