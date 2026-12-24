//! The `bind` keyword of a proxy.
//! C: cfgparse-listen.c: proxy_parse_bind(), listener.c: bind_parse_args_list()

use super::Caps;
use super::keywords::{Failure, Line, Outcome, Table, alert};
use hap_core::addr::{Address, SockType};

use crate::bind::{BindLine, Listen, Options, find_option, parse_listeners};

/// The keywords of this module.
pub(super) const KEYWORDS: Table = &[("bind", bind)];

/// `bind <address> [option ...]`
pub(super) fn bind(line: &mut Line) -> Outcome {
    if line.proxy.caps.contains(Caps::DEF) {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' not allowed in 'defaults' section.",
        ]));
    }
    line.warn_without(Caps::FE, "");
    let statement = line.statement;
    let (keyword, argument) = (statement.arg(0), statement.arg(1));
    if argument.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects {<path>|[addr1]:port1[-end1]}{,[addr]:port[-end]}... as arguments.",
        ]));
    }
    let unix = line.context.global.unix_bind.clone();
    let listen = parse_listeners(line.context, argument, unix.prefix.as_deref())
        .map_err(|error| alert(&[b"'", keyword, b"' : ", &error]))?;
    // QUIC and reverse HTTP parse as addresses, but nothing can serve them.
    let unserved =
        |l: &Listen| l.address.sock_type == SockType::Dgram || l.address.address == Address::Rhttp;
    if listen.iter().any(unserved) {
        return Err(alert(&[
            b"'",
            keyword,
            b"' : QUIC and reverse HTTP listeners are not implemented yet: '",
            argument,
            b"'",
        ]));
    }
    let mut bind = BindLine {
        file: line.context.file.to_vec(),
        line: line.context.line,
        argument: argument.to_vec(),
        listen,
        mode: unix.mode,
        uid: unix.uid,
        gid: unix.gid,
        ..BindLine::default()
    };

    let words = [b"'", keyword, b" ", argument, b"' in section '"].concat();
    let section = line.section.as_bytes();
    let mut at = 2;
    let mut failed = false;
    while !statement.arg(at).is_empty() {
        let word = statement.arg(at);
        match find_option(word) {
            Ok(option) => {
                let options = Options {
                    system: line.context.system,
                    others: &line.proxy.binds,
                    time_warning: Default::default(),
                };
                let value = statement.arg(at + 1);
                let applied = option.apply(&options, &mut bind, word, value);
                if let Some(warning) = options.time_warning.take() {
                    let warning = warning.strip_suffix(b"\n").unwrap_or(&warning);
                    line.context.diag.warning(warning);
                }
                if let Err(error) = applied {
                    line.context
                        .alert(&[b" : ", &words, section, b"' : ", &error]);
                    failed = true;
                    break;
                }
                at += 1 + option.values;
            }
            Err(best) => {
                let mut message = [b"': unknown keyword '", word, b"'"].concat();
                match best {
                    Some(best) => {
                        message.extend([b"; did you mean '", best, b"' maybe ?"].concat());
                    }
                    None => message.push(b'.'),
                }
                line.context.alert(&[b" : ", &words, section, &message]);
                failed = true;
                break;
            }
        }
    }
    if bind.accept_proxy {
        line.context.not_served(b"bind accept-proxy");
    }
    if bind.netscaler_cip.is_some() {
        line.context.not_served(b"bind accept-netscaler-cip");
    }
    // The line stays even so: later messages depend on its listeners.
    line.proxy.binds.push(bind);
    if failed {
        Err(Failure::Reported)
    } else {
        Ok(())
    }
}
