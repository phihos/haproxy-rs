//! `show quic`.
//! C: quic_cli.c: cli_parse_show_quic()

use hap_config::bind::AccessLevel;

use super::command::{Answer, Args, Client, Command, Reply, error};
use crate::quic::show::{Format, List, Which, field};

pub(super) const COMMANDS: &[Command] = &[Command::new(
    &["show", "quic"],
    "show quic [help|<format>] [<filter>]    : display quic connections status",
    show_quic,
)];

const HELP: &str = "\
Usage: show quic [help|<format>] [<filter>]
Dumps information about QUIC connections. Available output formats:
  oneline    dump a single, netstat-like line per connection (default)
  stream     dump a list of streams, one per line, sorted by connection
  full       dump all known information about each connection
  <levels>*  only dump certain information, defined by a comma-delimited list
             of levels among 'tp', 'sock', 'pktns', 'cc', or 'mux'
  help       display this help
Available output filters:
  all        dump all connections
  clo        dump frontend closing connections
  be         dump backend connections
  <id>       dump only the connection matching this identifier (0x...)
Without any argument, active frontend connections are dumped using the oneline format.
";

const BAD_FIELD: &str = "Invalid field, use 'help' for more options.\n";

/// The fields a list such as `tp,cc` asks for, 0 for what is no list.
fn fields(arg: &[u8]) -> Result<u8, Reply> {
    let mut parts = arg.split(|&c| c == b',');
    let mut part = parts.next().unwrap_or_default();
    let mut rest = parts.clone().collect::<Vec<_>>().join(&b',');
    let mut fields = 0;
    loop {
        fields |= match part {
            b"tp" => field::TP,
            b"sock" => field::SOCK,
            b"pktns" => field::PKTNS,
            b"cc" => field::CC,
            b"mux" => field::MUX,
            _ if !rest.is_empty() || fields != 0 => return Err(error(BAD_FIELD)),
            _ => break,
        };
        part = parts.next().unwrap_or_default();
        rest = parts.clone().collect::<Vec<_>>().join(&b',');
        if part.is_empty() {
            break;
        }
    }
    Ok(fields)
}

/// `strtol()` of an argument which begins with `0x`, all of which it must take.
fn number(arg: &[u8]) -> Option<u64> {
    let digits = arg.get(2..).filter(|d| !d.is_empty())?;
    digits.iter().try_fold(0u64, |number, &digit| {
        let digit = char::from(digit).to_digit(16)?;
        let number = number.saturating_mul(16).saturating_add(digit.into());
        Some(number.min(i64::MAX as u64))
    })
}

fn show_quic(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    let mut at = 2;
    let mut format = None;
    let mut wanted = 0;
    match args.get(at) {
        b"oneline" => format = Some(Format::Oneline),
        b"stream" => format = Some(Format::Stream),
        b"full" => format = Some(Format::Full(field::ALL)),
        b"help" => return Err(error(HELP)),
        b"" => {}
        arg => {
            wanted = fields(arg)?;
            if wanted != 0 {
                format = Some(Format::Full(wanted));
            }
        }
    }
    if format.is_some() {
        at += 1;
    }
    let mut which = Which::One(List::Frontend);
    let filter = args.get(at);
    let starts = |word: &str| filter.starts_with(word.as_bytes());
    if !filter.is_empty() {
        if filter.len() >= 2 && filter[..2].eq_ignore_ascii_case(b"0x") {
            let number = number(filter).ok_or_else(|| error("Invalid quic_conn pointer.\n"))?;
            if wanted == 0 {
                wanted = field::ALL;
            }
            // 0 is no connection, so nothing is filtered then.
            if number != 0 {
                which = Which::Number(number);
                format.get_or_insert(Format::Full(wanted));
            }
        } else if starts("all") {
            which = Which::All;
        } else if starts("clo") {
            which = Which::One(List::Closing);
        } else if starts("be") {
            which = Which::One(List::Backend);
        } else {
            return Err(error("Invalid argument, use 'help' for more options.\n"));
        }
    }
    Ok(Reply::Quic(which, format.unwrap_or(Format::Oneline)))
}
