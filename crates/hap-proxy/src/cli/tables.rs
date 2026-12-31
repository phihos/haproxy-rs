//! `show table`, `set table` and `clear table`.
//! C: stick_table.c: cli_parse_table_req(), cli_io_handler_table()

use std::io::Write as _;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hap_config::bind::AccessLevel;
use hap_core::ip::format_ip;
use hap_core::number::parse_i64;
use hap_sample::{Data, SmpType};
use hap_stick::{Cursor, DataType, EntryRef, KeyType, Kind, Table, Values, Walked};
use parking_lot::RwLockReadGuard;

use super::command::{Answer, Args, Client, Command, Dump, Reply, decimal, error, signed};
use crate::peers::Sharding;
use crate::runtime::Shared;
use crate::runtime::counters::Clock;
use crate::stick;

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["clear", "table"],
        "clear table <table> [<filter>]*         : remove an entry from a table (filter: data/key)",
        clear,
    ),
    Command::new(
        &["set", "table"],
        "set table <table> key <k> [data.* <v>]* : update or create a table entry's data",
        set,
    ),
    Command::new(
        &["show", "table"],
        "show table [<table> [<filter>]*]        : report table usage stats or dump this table's \
         contents (filter: data/key)",
        show,
    ),
];

/// `STKTABLE_FILTER_LEN`
const FILTERS: usize = 4;
/// `STKTABLE_MAX_DT_ARRAY_SIZE`
const MAX_ELEMENTS: u64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Show,
    Set,
    Clear,
}

fn clear(client: &mut Client, args: &Args<'_>) -> Answer {
    table_command(client, args, Action::Clear)
}

fn set(client: &mut Client, args: &Args<'_>) -> Answer {
    table_command(client, args, Action::Set)
}

fn show(client: &mut Client, args: &Args<'_>) -> Answer {
    table_command(client, args, Action::Show)
}

/// A table of the configuration.
#[derive(Clone)]
struct Found {
    table: Arc<Table>,
    /// Its proxy is disabled, so it has no entries and takes none.
    disabled: bool,
}

/// All tables in the order of `stktables_list`, for who walks them besides the CLI.
pub(crate) fn all(shared: &Shared) -> Vec<Arc<Table>> {
    every(shared).map(|found| found.table).collect()
}

/// `stktable_find_by_name`
fn find(client: &Client, name: &[u8]) -> Option<Found> {
    if let Some(table) = client.shared.tables.named(name) {
        return Some(Found {
            table: table.clone(),
            disabled: false,
        });
    }
    every(&client.shared).find(|found| found.table.settings().name == name)
}

/// All tables, the last declared first (`stktables_list`).
fn every(shared: &Shared) -> impl Iterator<Item = Found> + '_ {
    let bufsize = shared.global.tune.bufsize;
    let tables = &shared.tables;
    let of_peers = move |place| {
        tables.of_peers_after(place).map(|table| Found {
            table: table.clone(),
            disabled: false,
        })
    };
    shared
        .proxies
        .live()
        .rev()
        .flat_map(move |(_, proxy)| {
            let own = proxy.table.as_ref().map(|table| {
                let running = tables.named(&table.name);
                match running.filter(|_| !proxy.disabled) {
                    Some(table) => Found {
                        table: table.clone(),
                        disabled: false,
                    },
                    None => Found {
                        table: Table::new(table.settings(bufsize)),
                        disabled: true,
                    },
                }
            });
            of_peers(Some((&proxy.file[..], proxy.line))).chain(own)
        })
        .chain(of_peers(None))
}

/// The answer to arguments which make no command.
fn refused(action: Action) -> Reply {
    error(match action {
        Action::Show => {
            "Optional argument only supports \"data.<store_data_type>\" <operator> <value> or key \
             <key> or ptr <ptr>\n"
        }
        Action::Clear => {
            "Required arguments: <table> \"data.<store_data_type>\" <operator> <value> or <table> \
             key <key> or <table> ptr <ptr>\n"
        }
        Action::Set => {
            "Required arguments: <table> key <key> [data.<store_data_type> <value>]* or <table> \
             ptr <ptr> [data.<store_data_type> <value>]*\n"
        }
    })
}

fn table_command(client: &mut Client, args: &Args<'_>, action: Action) -> Answer {
    if args.get(2).is_empty() {
        if action != Action::Show {
            return Err(refused(action));
        }
        let tables = every(&client.shared).collect();
        return Ok(dump(client, tables, false, action, Vec::new()));
    }
    let Some(found) = find(client, args.get(2)) else {
        return Err(error("No such table\n"));
    };
    if action != Action::Show {
        client.require(AccessLevel::Operator)?;
    }
    let word = args.get(3);
    let filters = match word {
        b"key" => return by_key(client, &found, args, action),
        b"ptr" => return by_address(client, &found.table, args, action),
        _ if word.starts_with(b"data.") => {
            if action == Action::Set {
                return Err(error(
                    "content-based lookup is only supported with the \"show\" and \"clear\" \
                     actions\n",
                ));
            }
            filters(&found.table, args)?
        }
        _ if !word.is_empty() || action == Action::Set => return Err(refused(action)),
        _ => Vec::new(),
    };
    Ok(dump(client, vec![found], true, action, filters))
}

/// Only these keys can be named on the command line, and entries of other
/// tables not be acted on.
fn check_type(table: &Table, action: Action) -> Result<(), Reply> {
    if table.settings().key_type != KeyType::Binary {
        return Ok(());
    }
    Err(error(match action {
        Action::Show => {
            "Showing keys from tables of type other than ip, ipv6, string and integer is not \
             supported\n"
        }
        Action::Clear => {
            "Removing keys from tables of type other than ip, ipv6, string and integer is not \
             supported\n"
        }
        Action::Set => {
            "Inserting keys into tables of type other than ip, ipv6, string and integer is not \
             supported\n"
        }
    }))
}

/// `table_process_entry_per_key`
fn by_key(client: &mut Client, found: &Found, args: &Args<'_>, action: Action) -> Answer {
    let text = args.get(4);
    if text.is_empty() {
        return Err(error("Key value expected\n"));
    }
    let table = &found.table;
    let invalid = || error("Invalid key\n");
    let mut data = Data::Str(text.to_vec());
    // The address is read as what it looks like, then made the table's kind.
    if matches!(table.settings().key_type, KeyType::Ip | KeyType::Ipv6)
        && !data.convert(SmpType::Addr)
    {
        return Err(invalid());
    }
    let key = hap_sample::table::key_of(table, &mut data).ok_or_else(invalid)?;
    let now = stick::now(client.shared.clock);
    let entry = if action == Action::Set {
        // The reference crashes where the proxy of the table is disabled.
        let made = (!found.disabled).then(|| table.entry(&key, now));
        let Some(entry) = made.flatten() else {
            return Err(error("Unable to allocate a new entry\n"));
        };
        Some(entry)
    } else {
        table.lookup(&key)
    };
    process(client, table, entry, args, action)
}

/// `table_process_entry_per_ptr`
fn by_address(client: &mut Client, table: &Arc<Table>, args: &Args<'_>, action: Action) -> Answer {
    let Some(digits) = args.get(4).strip_prefix(b"0x") else {
        return Err(error("Pointer expected (0xffff notation)\n"));
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(error("Malformed ptr.\n"));
    }
    let address = digits.iter().fold(0usize, |sum, &digit| {
        let digit = (digit as char).to_digit(16).unwrap_or(0) as usize;
        sum.saturating_mul(16).saturating_add(digit)
    });
    let Some(entry) = table.entry_at(address) else {
        return Err(error("No entry can be found matching ptr.\n"));
    };
    process(client, table, Some(entry), args, action)
}

/// Does `action` to the one entry asked for (`table_process_entry`).
fn process(
    client: &mut Client,
    table: &Arc<Table>,
    entry: Option<EntryRef>,
    args: &Args<'_>,
    action: Action,
) -> Answer {
    check_type(table, action)?;
    client.require(AccessLevel::Operator)?;
    let Some(entry) = entry else {
        return Ok(Reply::Silent);
    };
    let now = stick::now(client.shared.clock);
    match action {
        Action::Show => {
            let size = client.shared.global.tune.bufsize as usize;
            let mut out = head(table, size, false);
            let sharding = client.shared.peers.sharding(table);
            let line = line(&entry, sharding, size, now);
            if out.len() + line.len() <= size {
                out.extend(line);
                return Ok(Reply::Output(out));
            }
            // C: stick_table.c: table_process_entry(): where the entry has no
            // room behind the head, the whole table is dumped after it.
            drop(entry);
            let found = Found {
                table: table.clone(),
                disabled: false,
            };
            let Reply::Dump(mut rest) = dump(client, vec![found], true, action, Vec::new()) else {
                return Ok(Reply::Output(out));
            };
            let mut head = Some(out);
            Ok(Reply::Dump(Dump::new(move |out| {
                out.extend(head.take().unwrap_or_default());
                rest.next(out)
            })))
        }
        Action::Clear => {
            if entry.kill() {
                Ok(Reply::Silent)
            } else {
                Err(error("Entry currently in use, cannot remove\n"))
            }
        }
        Action::Set => {
            // What was stored before a mistake stays.
            let stored = store(&entry, args, now);
            entry.touch(now);
            stored.map(|()| Reply::Silent)
        }
    }
}

/// The `data.<type> <value>` pairs of `set table`.
fn store(entry: &EntryRef, args: &Args<'_>, now: u32) -> Result<(), Reply> {
    let table = entry.table();
    for at in (5..).step_by(2) {
        let word = args.get(at);
        if word.is_empty() {
            break;
        }
        let Some(name) = word.strip_prefix(b"data.") else {
            return Err(error("\"data.<type>\" followed by a value expected\n"));
        };
        let (data, index) = data_type(name).ok_or_else(|| error("Unknown data type\n"))?;
        if !table.stores(data) {
            return Err(error("Data type not stored in this table\n"));
        }
        let value = parse_i64(args.get(at + 1))
            .ok_or_else(|| error("Require a valid integer value to store\n"))?;
        if data.is_array() && index >= table.elements(data) {
            return Err(error("index out of range in this data array\n"));
        }
        let mut values = entry.values_mut();
        match data.kind() {
            Kind::Sint => values.set_sint(data, index, value as i32),
            Kind::Uint => values.set_uint(data, index, value as u32),
            Kind::Ull => values.set_ull(data, value as u64),
            // Both the current period and the one before, as it were.
            Kind::Rate => values.set_freq(
                data,
                index,
                hap_core::freq::FreqCtr {
                    tick: now & !1,
                    curr: value as u32,
                    prev: 0,
                },
            ),
            Kind::Dictionary => true,
        };
    }
    Ok(())
}

/// A data type and the element of it which `name`, as in `gpc[1]`, asks for
/// (`stktable_get_data_type_idx`).
fn data_type(name: &[u8]) -> Option<(DataType, u32)> {
    let Some(open) = name.iter().position(|&c| c == b'[') else {
        if name == b"server_name" {
            return Some((DataType::ServerKey, 0));
        }
        let named = DataType::ALL
            .into_iter()
            .find(|d| d.name().as_bytes() == name);
        return named.map(|d| (d, 0));
    };
    let (start, rest) = (&name[..open], &name[open + 1..]);
    // C: the first array whose name begins with what is written.
    let mut arrays = DataType::ALL.into_iter().filter(|d| d.is_array());
    let data = arrays.find(|d| d.name().as_bytes().starts_with(start))?;
    let digits = rest.iter().take_while(|c| c.is_ascii_digit()).count();
    let index = rest[..digits].iter().fold(0u64, |sum, c| {
        sum.saturating_mul(10).saturating_add(u64::from(c - b'0'))
    });
    let closed = digits > 0 && rest[digits..] == *b"]";
    (closed && index < MAX_ELEMENTS).then_some((data, index as u32))
}

#[derive(Debug, Clone, Copy)]
enum Operator {
    Eq,
    Ne,
    Le,
    Ge,
    Lt,
    Gt,
}

/// A condition of `show table` or `clear table` on what an entry holds.
#[derive(Debug, Clone, Copy)]
struct Filter {
    data: DataType,
    index: u32,
    operator: Operator,
    value: i64,
}

impl Filter {
    fn matches(&self, table: &Table, values: &EntryValues<'_>, now: u32) -> bool {
        let data = number_of(table, values, self.data, self.index, now);
        match self.operator {
            Operator::Eq => data == self.value,
            Operator::Ne => data != self.value,
            Operator::Le => data <= self.value,
            Operator::Ge => data >= self.value,
            Operator::Lt => data < self.value,
            Operator::Gt => data > self.value,
        }
    }
}

/// An element of an entry's data as a number, 0 for what is none.
fn number(entry: &EntryRef, data: DataType, index: u32, now: u32) -> i64 {
    number_of(entry.table(), &entry.values(), data, index, now)
}

/// What the values of an entry are read through.
type EntryValues<'a> = Values<'a, RwLockReadGuard<'a, hap_stick::Data>>;

fn number_of(table: &Table, values: &EntryValues<'_>, data: DataType, index: u32, now: u32) -> i64 {
    let factor = match data {
        DataType::BytesInRate | DataType::BytesOutRate => {
            i64::from(table.settings().bytes_rate_factor)
        }
        _ => 1,
    };
    match data.kind() {
        Kind::Sint => values.sint(data, index).map(i64::from),
        Kind::Uint => values.uint(data, index).map(i64::from),
        Kind::Ull => values.ull(data).map(|v| v as i64),
        Kind::Rate => values.rate(data, index, now).map(|v| i64::from(v) * factor),
        Kind::Dictionary => None,
    }
    .unwrap_or(0)
}

/// The type the word of a later filter names. C skips the first 5 bytes of it
/// without looking, and past its end into the words after it.
fn later_name(args: &Args<'_>, at: usize) -> Vec<u8> {
    let mut line = Vec::new();
    for word in (at..).map(|at| args.get(at)).take_while(|w| !w.is_empty()) {
        line.extend_from_slice(word);
        line.push(0);
    }
    let rest = line.get(5..).unwrap_or_default();
    rest.split(|&c| c == 0).next().unwrap_or_default().to_vec()
}

/// `table_prepare_data_request`
fn filters(table: &Table, args: &Args<'_>) -> Result<Vec<Filter>, Reply> {
    let mut list = Vec::new();
    let mut at = 3;
    for number in 1..=FILTERS {
        if number > 1 && args.get(at).is_empty() {
            break;
        }
        let refuse = |what: &str| error(format!("Filter entry #{number}: {what}\n"));
        let later;
        let name = if number == 1 {
            args.get(at).get(5..).unwrap_or_default()
        } else {
            later = later_name(args, at);
            &later
        };
        let (data, index) = data_type(name).ok_or_else(|| refuse("Unknown data type"))?;
        if !table.stores(data) {
            return Err(refuse("Data type not stored in this table"));
        }
        if data.is_array() && index >= table.elements(data) {
            return Err(refuse("index out of range in this data array"));
        }
        let operator = match args.get(at + 1) {
            b"eq" => Operator::Eq,
            b"ne" => Operator::Ne,
            b"le" => Operator::Le,
            b"ge" => Operator::Ge,
            b"lt" => Operator::Lt,
            b"gt" => Operator::Gt,
            _ => {
                return Err(refuse(
                    "Require and operator among \"eq\", \"ne\", \"le\", \"ge\", \"lt\", \"gt\"",
                ));
            }
        };
        let value = parse_i64(args.get(at + 2))
            .ok_or_else(|| refuse("Require a valid integer value to compare against"))?;
        list.push(Filter {
            data,
            index,
            operator,
            value,
        });
        at += 3;
    }
    if !args.get(at).is_empty() {
        let mut text = format!(
            "Detected extra data in filter, {}th word of input, after '",
            at + 1
        )
        .into_bytes();
        text.extend_from_slice(args.get(at - 1));
        text.extend_from_slice(b"'\n");
        return Err(error(text));
    }
    Ok(list)
}

/// A buffer of `tune.bufsize` to which pieces are added whole or not at all
/// (`chunk_appendf`).
struct Chunk {
    text: Vec<u8>,
    size: usize,
}

impl Chunk {
    fn new(size: usize) -> Chunk {
        Chunk {
            // What a line commonly takes.
            text: Vec::with_capacity(size.min(160)),
            size,
        }
    }

    fn append(&mut self, piece: &[u8]) {
        self.add(|text| text.extend_from_slice(piece));
    }

    /// Adds what `write` puts at the end, or nothing.
    fn add(&mut self, write: impl FnOnce(&mut Vec<u8>)) {
        let start = self.text.len();
        write(&mut self.text);
        if self.text.len() >= self.size {
            self.text.truncate(start);
        }
    }

    /// `dump_text`: a string key up to a NUL, escaped, cut where the buffer
    /// is full.
    fn dump_text(&mut self, key: &[u8]) {
        for &c in key.iter().take_while(|&&c| c != 0) {
            let escaped: &[u8] = match c {
                b'\t' => b"\\t",
                b'\n' => b"\\n",
                b'\r' => b"\\r",
                0x1b => b"\\e",
                b' ' => b"\\ ",
                b'=' => b"\\=",
                b'\\' => b"\\\\",
                0x21..=0x7e => &[c],
                _ => &[
                    b'\\',
                    b'x',
                    HEX[usize::from(c >> 4)],
                    HEX[usize::from(c & 15)],
                ],
            };
            if self.text.len() + escaped.len() > self.size {
                break;
            }
            self.text.extend_from_slice(escaped);
        }
    }

    /// `dump_binary`
    fn dump_binary(&mut self, key: &[u8]) {
        for &c in key {
            if self.text.len() + 2 > self.size {
                break;
            }
            self.text.push(HEX[usize::from(c >> 4)]);
            self.text.push(HEX[usize::from(c & 15)]);
        }
    }
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

/// `table_dump_head_to_buffer`
fn head(table: &Table, size: usize, not_dumped: bool) -> Vec<u8> {
    let settings = table.settings();
    let mut chunk = Chunk::new(size);
    let mut first = b"# table: ".to_vec();
    first.extend_from_slice(&settings.name);
    first.extend_from_slice(
        format!(
            ", type: {}, size:{}, used:{}\n",
            settings.key_type.name(),
            settings.size as i32,
            table.used() as i32
        )
        .as_bytes(),
    );
    chunk.append(&first);
    if not_dumped {
        chunk.append(b"# contents not dumped due to insufficient privileges\n");
    }
    chunk.text
}

/// The line of one entry (`table_dump_entry_to_buffer`). The holder which is
/// passed is not counted in `use`.
fn line(entry: &EntryRef, sharding: Sharding, size: usize, now: u32) -> Vec<u8> {
    let table = entry.table();
    let key = entry.key();
    let mut chunk = Chunk::new(size);
    // Writing to a `Vec` does not fail.
    chunk.add(|text| {
        let _ = write!(text, "{:#x}:", entry.address());
    });
    let key_type = table.settings().key_type;
    let shown = match key_type {
        KeyType::Ip => <[u8; 4]>::try_from(key)
            .ok()
            .map(IpAddr::from)
            .map(format_ip),
        KeyType::Ipv6 => <[u8; 16]>::try_from(key)
            .ok()
            .map(IpAddr::from)
            .map(format_ip),
        KeyType::Integer => <[u8; 4]>::try_from(key)
            .ok()
            .map(|k| u32::from_ne_bytes(k).to_string()),
        KeyType::Str | KeyType::Binary => None,
    };
    match shown {
        Some(shown) => chunk.append(format!(" key={shown}").as_bytes()),
        None => {
            chunk.append(b" key=");
            if key_type == KeyType::Str {
                chunk.dump_text(key);
            } else {
                chunk.dump_binary(key);
            }
        }
    }
    chunk.add(|text| {
        let _ = write!(
            text,
            " use={} exp={} shard={}",
            entry.holders() as i32 - 1,
            entry.remaining(now),
            sharding.of(key)
        );
    });
    for data in DataType::ALL {
        if !table.stores(data) {
            continue;
        }
        let name = data.name();
        let rate = data.kind() == Kind::Rate;
        let elements = if data.is_array() {
            table.elements(data)
        } else {
            1
        };
        for index in 0..elements {
            chunk.add(|text| {
                text.push(b' ');
                if data.is_array() {
                    // `gpc3_rate`: the number goes before the first `_`.
                    let (start, end) = name.split_at(name.find('_').unwrap_or(name.len()));
                    text.extend_from_slice(start.as_bytes());
                    decimal(text, index as u64);
                    text.extend_from_slice(end.as_bytes());
                } else {
                    text.extend_from_slice(name.as_bytes());
                }
                if rate {
                    let _ = write!(text, "({})", table.period(data));
                }
                text.push(b'=');
            });
            match data.kind() {
                Kind::Dictionary => {
                    let values = entry.values();
                    let server = values.server_key().unwrap_or(b"-");
                    chunk.append(server.split(|&c| c == 0).next().unwrap_or_default());
                }
                Kind::Sint => {
                    let value = number(entry, data, index, now);
                    chunk.add(|text| signed(text, value));
                }
                _ => {
                    let value = number(entry, data, index, now) as u64;
                    chunk.add(|text| decimal(text, value));
                }
            }
        }
    }
    chunk.append(b"\n");
    chunk.text
}

/// A walk over the entries of tables, which holds nothing but the one entry it
/// has come to, however long the client takes.
struct Walk {
    tables: Vec<Found>,
    /// The table it is at.
    at: usize,
    entry: Option<EntryRef>,
    /// The entries of the one table asked for, if they may be seen.
    entries: bool,
    /// The head says that they may not.
    not_dumped: bool,
    /// How far the keys of the table at `at` have been put in order.
    ordering: usize,
    /// How far `clear table` has come in the table at `at`.
    clearing: Option<Cursor>,
    /// Where the next entry which the filters let through is looked for.
    seeking: Option<Cursor>,
    /// What of the part being made waits for it to be full.
    made: Vec<u8>,
    action: Action,
    filters: Vec<Filter>,
    size: usize,
    clock: Clock,
    /// How the keys of each of `tables` are spread over shards.
    sharding: Vec<Sharding>,
}

/// How long a part goes on before others get their turn.
const SLICE: Duration = Duration::from_millis(1);

impl Walk {
    /// Appends the next part, which may be nothing; false once the walk is
    /// over. C gives others their turn only when a buffer is full, and goes
    /// through a whole table at once for `clear table` and for a filter which
    /// lets nothing through. Ours also gives way after [`SLICE`] of work, as
    /// requests would wait all that time. What the command answers and leaves
    /// is the same: a part is still handed out only when it is full, with the
    /// entry behind it held, however often others had their turn before.
    fn part(&mut self, out: &mut Vec<u8>) -> bool {
        let now = stick::now(self.clock);
        let begun = Instant::now();
        out.append(&mut self.made);
        while out.len() < self.size || self.seeking.is_some() {
            // The walk is slower here than in C: it is warned of as there,
            // and does not end the process where C's would be through.
            crate::watchdog::excuse();
            let Some(entry) = self.entry.take() else {
                if !self.advance(out, now) {
                    return false;
                }
                // Never with an entry at hand, which others would find
                // held.
                if self.entry.is_none() && begun.elapsed() >= SLICE {
                    self.made = std::mem::take(out);
                    return true;
                }
                continue;
            };
            let table = entry.table().clone();
            let wanted = {
                let values = entry.values();
                self.filters.iter().all(|f| f.matches(&table, &values, now))
            };
            if wanted {
                let sharding = self.sharding.get(self.at).copied().unwrap_or_default();
                out.extend(line(&entry, sharding, self.size, now));
            }
            // The next one is held before this one is let go, as long as no
            // filter has it looked for.
            if self.filters.is_empty() {
                let next = table.walk(Some(&entry));
                entry.release(now);
                if next.is_none() {
                    self.at += 1;
                }
                self.entry = next;
            } else {
                self.seeking = Some(Cursor::after(&entry));
                entry.release(now);
            }
        }
        true
    }

    /// Does the next step while no entry is at hand; false once there is
    /// none left.
    fn advance(&mut self, out: &mut Vec<u8>, now: u32) -> bool {
        let Some(found) = self.tables.get(self.at) else {
            return false;
        };
        let table = &found.table;
        let filters = &self.filters;
        if let Some(cursor) = &mut self.seeking {
            match table.walk_some(cursor, now, |values| {
                filters.iter().all(|f| f.matches(table, values, now))
            }) {
                Walked::Found(entry) => {
                    self.entry = Some(entry);
                    self.seeking = None;
                }
                Walked::NotYet => {}
                Walked::End => {
                    self.seeking = None;
                    self.at += 1;
                }
            }
        } else if let Some(cursor) = &mut self.clearing {
            if table.clear_some(cursor, |values| {
                filters.iter().all(|f| f.matches(table, values, now))
            }) {
                self.clearing = None;
                self.at += 1;
            }
        } else if table.settings().size == 0 {
            self.at += 1;
        } else {
            // C keeps them in order; ours does it now.
            if self.entries && !table.order_some(&mut self.ordering) {
                return true;
            }
            self.ordering = 0;
            if self.action == Action::Show {
                out.extend(head(table, self.size, self.not_dumped));
            }
            if !self.entries {
                self.at += 1;
            } else if self.action == Action::Clear {
                self.clearing = Some(Cursor::default());
            } else if filters.is_empty() {
                self.entry = table.walk(None);
                if self.entry.is_none() {
                    self.at += 1;
                }
            } else {
                self.seeking = Some(Cursor::default());
            }
        }
        true
    }
}

impl Drop for Walk {
    fn drop(&mut self) {
        let now = stick::now(self.clock);
        // The client has gone.
        if let Some(entry) = self.entry.take() {
            entry.release(now);
        }
        // C has cleared everything before it can learn that.
        while self.action == Action::Clear && self.at < self.tables.len() {
            crate::watchdog::excuse();
            if !self.advance(&mut Vec::new(), now) {
                break;
            }
        }
    }
}

fn dump(
    client: &Client,
    tables: Vec<Found>,
    named: bool,
    action: Action,
    filters: Vec<Filter>,
) -> Reply {
    let may = matches!(
        client.line_level,
        AccessLevel::Operator | AccessLevel::Admin
    );
    let sharding = tables
        .iter()
        .map(|found| client.shared.peers.sharding(&found.table))
        .collect();
    let mut walk = Walk {
        sharding,
        ordering: 0,
        clearing: None,
        seeking: None,
        made: Vec::new(),
        tables,
        at: 0,
        entry: None,
        entries: named && may,
        not_dumped: named && !may,
        action,
        filters,
        size: client.shared.global.tune.bufsize as usize,
        clock: client.shared.clock,
    };
    Reply::Dump(Dump::new(move |out| walk.part(out)))
}

#[cfg(test)]
mod tests {
    use hap_stick::{KeyValue, Settings, Store};

    use super::*;

    fn entry(key: &[u8], bufsize: u32) -> EntryRef {
        let mut settings = Settings::new(b"t".to_vec(), KeyType::Str, 10);
        settings.key_size = 100;
        settings.bufsize = bufsize;
        settings.stores = vec![Store {
            data: DataType::GpcRate,
            elements: 2,
            period: 10_000,
        }];
        let table = Table::new(settings);
        let key = table.key(KeyValue::Str(key)).expect("a string");
        table.entry(&key, 1000).expect("room")
    }

    #[test]
    fn an_array_is_named_by_how_its_name_begins() {
        assert_eq!(data_type(b"gpc"), Some((DataType::Gpc, 0)));
        assert_eq!(data_type(b"gpc_rate[3]"), Some((DataType::GpcRate, 3)));
        assert_eq!(data_type(b"g[1]"), Some((DataType::Gpt, 1)));
        assert_eq!(data_type(b"server_name"), Some((DataType::ServerKey, 0)));
        for bad in [
            &b"gpc[]"[..],
            b"gpc[100]",
            b"gpc[-1]",
            b"gpc[1]x",
            b"conn_cnt[0]",
        ] {
            assert_eq!(data_type(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_line_escapes_the_key_and_numbers_the_elements() {
        let entry = entry(b"a b=\x01", 16384);
        let line = String::from_utf8(line(&entry, Sharding::default(), 16384, 1000)).expect("text");
        let (_, rest) = line.split_once(':').expect("an address");
        assert_eq!(
            rest,
            " key=a\\ b\\=\\x01 use=0 exp=0 shard=0 gpc0_rate(10000)=0 gpc1_rate(10000)=0\n"
        );
    }

    #[test]
    fn what_does_not_fit_a_buffer_is_left_out() {
        let entry = entry(&[b'k'; 90], 16384);
        let line = line(&entry, Sharding::default(), 64, 1000);
        assert_eq!(line.len(), 64);
        assert!(line.ends_with(b"kkk"));
    }
}
