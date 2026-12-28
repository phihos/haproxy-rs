//! Runs a case of `tests/data/values.txt` and prints what the C harness that
//! recorded it printed. A case is `bufsize op;op;...`, an operation a letter and
//! its arguments in hex, separated by commas (`-` for an empty one).

use hap_http::h1::parse_raw_response;
use hap_http::message::{
    BUFFER_HEADER_SIZE, Block, HeaderPos, LineFlags, Message, NameMatch, RequestLine, StatusLine,
};
use hap_http::method::Method;
use hap_http::{cookie, header, line, params, status};
use std::fmt::Write;

fn hex(out: &mut String, bytes: &[u8]) {
    if bytes.is_empty() {
        out.push('-');
    }
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
}

fn unhex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn method_name(method: Method) -> &'static str {
    method.name().unwrap_or("OTHER")
}

fn dump(out: &mut String, msg: &Message) {
    let _ = write!(
        out,
        "used={} free={} fd={} [",
        msg.used(),
        msg.free(),
        msg.free_data()
    );
    for block in msg.blocks() {
        let parts: Vec<&[u8]> = match block {
            Block::Request(l) => {
                let _ = write!(out, " Q {:x} {} ", l.flags.0, method_name(l.method));
                vec![&l.name, &l.uri, &l.version]
            }
            Block::Response(l) => {
                let _ = write!(out, " R {:x} {} ", l.flags.0, l.status);
                vec![&l.version, &l.code, &l.reason]
            }
            Block::Header(f) => {
                out.push_str(" H ");
                vec![&f.name, &f.value]
            }
            Block::EndOfHeaders => {
                out.push_str(" E");
                vec![]
            }
            Block::Data(d) => {
                out.push_str(" D ");
                vec![d]
            }
            _ => {
                out.push_str(" ?");
                vec![]
            }
        };
        for (i, part) in parts.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            hex(out, part);
        }
        out.push(';');
    }
    out.push_str("]\n");
}

fn flag(arg: &[u8]) -> bool {
    arg.first() == Some(&b'1')
}

/// The operations on values alone, without a message.
fn function(out: &mut String, op: u8, a: &[Vec<u8>]) {
    match op {
        b'C' => {
            let mut rest = &a[0][..];
            for _ in 0..20 {
                let Some((value, more)) = cookie::find_value(rest, &a[1], flag(&a[2])) else {
                    break;
                };
                hex(out, value);
                out.push(' ');
                rest = more;
            }
        }
        b'K' => {
            let mut rest = &a[0][..];
            for _ in 0..20 {
                let Some((name, more)) = cookie::next_name(rest, flag(&a[1])) else {
                    break;
                };
                hex(out, name);
                out.push(' ');
                if more.is_empty() {
                    break;
                }
                rest = more;
            }
        }
        b'U' => {
            let mut rest = &a[0][..];
            for _ in 0..20 {
                let delim = a[2].first().copied().unwrap_or(b'?');
                let Some((value, more)) = params::next_value(rest, &a[1], delim, flag(&a[3]))
                else {
                    break;
                };
                hex(out, value);
                out.push(' ');
                rest = more;
                if rest.is_empty() {
                    break;
                }
            }
        }
        b'L' => {
            let (name, value) = line::parse_header(&a[0]);
            hex(out, name);
            out.push(' ');
            hex(out, value);
            out.push_str(" | ");
            let [p1, p2, p3] = line::parse_start_line(&a[0]);
            hex(out, p1);
            out.push(' ');
            hex(out, p2);
            out.push(' ');
            hex(out, p3);
            let status = line::parse_status(&a[0]);
            let _ = write!(out, " | {} ", status.code);
            hex(out, status.text);
            out.push(' ');
            hex(out, status.reason);
        }
        b'G' => {
            let matches = header::language_range_matches(&a[0], &a[1]);
            let _ = write!(out, "{}", u8::from(matches));
        }
        b'I' => {
            let status = std::str::from_utf8(&a[0]).expect("digits");
            let _ = write!(out, "{}", status::error_index(status.parse().expect("u16")));
        }
        _ => panic!("unknown operation"),
    }
    out.push('\n');
}

fn find(msg: &Message, a: &[Vec<u8>], after: Option<&HeaderPos>) -> Option<HeaderPos> {
    let name = match a[0].first() {
        Some(b'e') => NameMatch::Exact(&a[1]),
        Some(b'p') => NameMatch::Prefix(&a[1]),
        Some(b's') => NameMatch::Suffix(&a[1]),
        _ => NameMatch::Substring(&a[1]),
    };
    msg.find_header_matching(name, after, flag(&a[2]))
}

pub fn run(case: &str) -> String {
    let (bufsize, ops) = case.split_once(' ').expect("buffer size");
    let bufsize: usize = bufsize.parse().expect("number");
    let mut msg = Message::new(bufsize - BUFFER_HEADER_SIZE);
    let mut pos: Option<HeaderPos> = None;
    let mut usable = false;
    let mut out = String::new();
    for op in ops.split(';').filter(|o| !o.is_empty()) {
        let mut fields = op.split(',');
        let op = fields.next().expect("operation").as_bytes()[0];
        let a: Vec<Vec<u8>> = fields.map(unhex).collect();
        let mut reset = false;
        let ok = match op {
            b'C' | b'K' | b'U' | b'L' | b'G' | b'I' => {
                function(&mut out, op, &a);
                continue;
            }
            b'X' => {
                match parse_raw_response(&a[0], bufsize, 101) {
                    Err(e) => {
                        let _ = writeln!(out, "err {e}");
                    }
                    Ok(m) if a[0].is_empty() && m.is_empty() => out.push_str("empty\n"),
                    Ok(m) => {
                        let _ = write!(out, "{} ", u8::from(m.eom()));
                        dump(&mut out, &m);
                    }
                }
                continue;
            }
            b'Q' => {
                reset = true;
                msg.push(Block::Request(RequestLine {
                    flags: LineFlags(u32::from_str_radix(text(&a[0]), 16).expect("flags")),
                    method: Method::from_bytes(&a[1]),
                    name: a[1].clone().into(),
                    uri: a[2].clone().into(),
                    version: a[3].clone().into(),
                }))
                .is_ok()
            }
            b'R' => {
                reset = true;
                msg.push(Block::Response(StatusLine {
                    flags: LineFlags(u32::from_str_radix(text(&a[0]), 16).expect("flags")),
                    status: text(&a[2]).parse().unwrap_or(0),
                    version: a[1].clone().into(),
                    code: a[2].clone().into(),
                    reason: a[3].clone().into(),
                }))
                .is_ok()
            }
            b'H' => {
                reset = true;
                msg.add_header(&a[0], &a[1], false).is_ok()
            }
            b'E' => {
                reset = true;
                msg.push(Block::EndOfHeaders).is_ok()
            }
            b'D' => {
                reset = true;
                !msg.eom() && msg.push_data(&a[0], false) > 0
            }
            b'M' => {
                // only these can carry the end of a message
                if matches!(
                    msg.blocks().next_back(),
                    Some(Block::EndOfHeaders | Block::Data(_))
                ) {
                    msg.set_eom();
                }
                true
            }
            b'o' => {
                reset = true;
                msg.pop_front();
                true
            }
            b'a' => {
                reset = true;
                msg.add_header(&a[0], &a[1], flag(&a[2])).is_ok()
            }
            b'f' => {
                let after = if flag(&a[3]) { pos.as_ref() } else { None };
                pos = find(&msg, &a, after);
                usable = pos.is_some();
                usable
            }
            b'v' | b'r' | b'd' | b'A' | b'P' => {
                let Some(p) = pos.as_mut().filter(|_| usable) else {
                    out.push_str("skip\n");
                    continue;
                };
                let ok = match op {
                    b'v' => msg.replace_header_value(p, &a[0], flag(&a[1])).is_ok(),
                    b'r' => {
                        usable = false;
                        msg.replace_header(p, &a[0], &a[1], flag(&a[2])).is_ok()
                    }
                    b'd' => {
                        usable = false;
                        msg.remove_header_value(p)
                    }
                    b'A' => msg.append_header_value(p, &a[0]).is_ok(),
                    _ => msg.prepend_header_value(p, &a[0]).is_ok(),
                };
                reset = !ok;
                ok
            }
            _ => {
                reset = true;
                match op {
                    b'm' => msg.replace_request_method(&a[0]).is_ok(),
                    b'u' => msg.replace_request_uri(&a[0]).is_ok(),
                    b'p' => msg.replace_request_path(&a[0], flag(&a[1])).is_ok(),
                    b'q' => msg.replace_request_query(&a[0]).is_ok(),
                    b's' => msg
                        .replace_response_status(&a[0], flag(&a[2]).then_some(&a[1][..]))
                        .is_ok(),
                    b'n' => msg.replace_response_reason(&a[0]).is_ok(),
                    b'N' => msg.normalize_scheme_based().is_ok(),
                    _ => panic!("unknown operation"),
                }
            }
        };
        // with several `host` fields C leaves its context out of bounds after
        // rewriting the authority, so nothing is compared then
        let stale = op == b'v'
            && ok
            && flag(&a[1])
            && msg
                .blocks()
                .filter(|b| matches!(b, Block::Header(f) if f.name == b"host"))
                .count()
                > 1;
        if reset || stale {
            pos = None;
            usable = false;
        }
        let _ = write!(out, "{} {} ", char::from(op), u8::from(ok));
        if ok && !stale && matches!(op, b'f' | b'v' | b'A' | b'P') {
            hex(&mut out, msg.header_value(pos.as_ref().expect("found")));
        }
        out.push(' ');
        dump(&mut out, &msg);
    }
    out
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("text")
}
