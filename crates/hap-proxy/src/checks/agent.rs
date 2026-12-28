//! `agent-check`: a second check of a server, whose answer of one line says
//! what the server is to be: its health, its administrative state, its weight
//! and its `maxconn`.
//! C: check.c: init_srv_agent_check(), tcpcheck.c:
//! tcpcheck_agent_expect_reply()

use hap_config::proxy::Server;
use hap_config::proxy::checks::ServerCheck;
use hap_config::proxy::checks::{CheckTarget, PresetValue, PresetVar};
use hap_config::proxy::server::{Observe, OnError};
use hap_core::addr::Address;
use hap_core::number::strtol;

use super::context::CheckContext;
use super::expect::Eval;
use super::health::CheckState;
use super::status::Status;
use crate::server::state::Change;

/// Where an agent check goes; the server's address and port where this says
/// nothing.
#[derive(Debug, Clone)]
pub struct Target {
    pub address: Option<Address>,
    pub port: u16,
    /// The configuration has something to send, so the handshake may wait for
    /// it. C looks here at nothing else, neither the rules nor the CLI.
    pub has_data: bool,
}

/// The agent check of `server` as one run of the checks takes it, and where it
/// goes. `state` holds what the CLI may have changed.
pub(super) fn check(server: &Server, state: &CheckState) -> Option<(ServerCheck, Target)> {
    let agent = server.agent.as_ref()?;
    let send = state.send.iter().map(|text| PresetVar {
        name: "check.agent_string",
        value: PresetValue::Str(text.clone()),
    });
    let check = ServerCheck {
        target: CheckTarget::Rules(agent.rules.clone()),
        vars: send.collect(),
        address: None,
        port: state.port,
        tls: false,
        send_proxy: false,
        via_socks4: server.settings.check.via_socks4,
        mux: None,
        sni: None,
        alpn: None,
        reuse_pool: false,
        pool_conn_name: None,
        inter: state.inter,
        fast_inter: 0,
        down_inter: 0,
        rise: state.rise,
        fall: state.fall,
        observe: Observe::None,
        on_error: OnError::FailCheck,
        error_limit: 0,
    };
    let address = state.address.map(|ip| match ip {
        std::net::IpAddr::V4(ip) => Address::V4(ip),
        std::net::IpAddr::V6(ip) => Address::V6(ip),
    });
    let target = Target {
        address,
        port: state.port,
        has_data: !agent.vars.is_empty(),
    };
    Some((check, target))
}

/// The words of one answer.
#[derive(Debug, Default, PartialEq, Eq)]
struct Words<'a> {
    /// Whether it says up, and the word which does.
    health: Option<(bool, &'a [u8])>,
    /// The `ready`, `drain` or `maint` which counts.
    admin: Option<Admin>,
    /// What stands for a weight.
    weight: Option<&'a [u8]>,
    /// What stands behind `maxconn:`.
    max_conn: Option<&'a [u8]>,
    /// The first word which is none of these.
    unknown: Option<&'a [u8]>,
    /// What follows `#`.
    description: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Admin {
    Ready,
    Drain,
    Maint,
}

/// The line `answer` starts with, `None` while it has no end. A `NUL` before
/// the end hides it for good.
fn line(answer: &[u8]) -> Option<&[u8]> {
    let end = answer
        .iter()
        .position(|&c| matches!(c, 0 | b'\r' | b'\n'))?;
    (answer[end] != 0).then_some(&answer[..end])
}

fn words(line: &[u8]) -> Words<'_> {
    let blank = |c: &u8| matches!(c, b' ' | b'\t' | b',');
    let mut found = Words::default();
    let mut rest = line;
    while let Some(&first) = rest.first() {
        if blank(&first) {
            rest = &rest[1..];
            continue;
        }
        if first == b'#' {
            let text = &rest[1..];
            let start = text.iter().position(|&c| !matches!(c, b' ' | b'\t'));
            found.description = start.map_or(&[][..], |start| &text[start..]);
            break;
        }
        let end = rest.iter().position(blank).unwrap_or(rest.len());
        let (word, after) = rest.split_at(end);
        rest = after;
        let is = |name: &[u8]| word.eq_ignore_ascii_case(name);
        let behind = |name: &[u8]| {
            let head = word.get(..name.len())?;
            head.eq_ignore_ascii_case(name).then(|| &word[name.len()..])
        };
        if is(b"up") {
            found.health = Some((true, word));
        } else if is(b"down") || is(b"stopped") || is(b"fail") {
            found.health = Some((false, word));
        } else if is(b"ready") {
            found.admin = Some(Admin::Ready);
        } else if is(b"drain") {
            found.admin = Some(Admin::Drain);
        } else if is(b"maint") {
            found.admin = Some(Admin::Maint);
        } else if first.is_ascii_digit() && word.contains(&b'%') {
            found.weight = Some(word);
        } else if let Some(value) = behind(b"maxconn:") {
            found.max_conn = Some(value);
        } else if let Some(value) = behind(b"weight:") {
            found.weight = Some(value);
        } else if found.unknown.is_none() {
            found.unknown = Some(word);
        }
    }
    found
}

/// The value of a `maxconn:`, or what is wrong with it.
/// `server_parse_maxconn_change_request`
fn max_conn(text: &[u8]) -> Result<u32, &'static str> {
    if text.is_empty() {
        return Err("Require <maxconn>.\n");
    }
    let (value, used) = strtol(text, 10);
    if used == 0 {
        Err("maxconn string empty or preceded by garbage\n")
    } else if used != text.len() {
        Err("Trailing garbage in maxconn string\n")
    } else {
        Ok(value as u32)
    }
}

impl Words<'_> {
    /// The status the answer gives and what is said with it; `warning` is what
    /// could not be done of what it asked for.
    fn verdict(&self, warning: Option<&str>) -> (Status, Vec<u8>) {
        let warning = warning.map(str::as_bytes);
        if let Some((up, word)) = self.health {
            let mut said = self.description;
            if up || said.is_empty() {
                said = self.unknown.or(warning).unwrap_or(said);
            }
            let mut text = [b"via agent : ", word].concat();
            if !said.is_empty() {
                text.extend_from_slice(b" (");
                text.extend_from_slice(said);
                text.push(b')');
            }
            let status = if up { Status::L7Ok } else { Status::L7Status };
            (status, text)
        } else if let Some(word) = self.unknown {
            let text = [b"agent reports an error : ", word].concat();
            (Status::Checked, text)
        } else if let Some(warning) = warning {
            let text = [b"agent warns : ", warning].concat();
            (Status::Checked, text)
        } else {
            (Status::Checked, Vec::new())
        }
    }
}

/// Does what the answer of the agent in `ctx.received` asks of the server and
/// says what status that gives. `last`: no more will come.
/// The run ends without a status if the answer is not to be taken.
pub(super) fn reply(ctx: &mut CheckContext<'_>, last: bool) -> Eval {
    let shared = ctx.shared;
    let server = (ctx.backend, ctx.server);
    let proxy = &shared.proxies[ctx.backend];
    let state = &shared.states[ctx.backend];
    let run = &state.servers[ctx.server];
    // It may have been disabled while the answer was on its way.
    if !run.agent.lock().enabled {
        return Eval::stop();
    }
    let Some(line) = line(&ctx.received) else {
        if !last {
            return Eval::wait();
        }
        let status = run.agent.lock().status;
        // Where there is no status yet, nothing is recorded as a result.
        return Eval::fail(status, b"Ignoring incomplete line from agent".to_vec());
    };
    let words = words(line);
    if let Some((up, _)) = words.health {
        let mut agent = run.agent.lock();
        agent.health = if up { agent.rise + agent.fall - 1 } else { 0 };
    }

    // The administrative state first, so that what follows meets it.
    if let Some(admin) = words.admin {
        ctx.agent_steps.push(match admin {
            Admin::Drain => ("src/tcpcheck.c:1503", "set server into DRAIN mode"),
            Admin::Maint => ("src/tcpcheck.c:1507", "set server into MAINT mode"),
            Admin::Ready => ("src/tcpcheck.c:1511", "set server into READY mode"),
        });
        let changes = match admin {
            Admin::Ready => [Change::Drain(false), Change::Maint(false)],
            Admin::Drain => [Change::Drain(true), Change::Maint(false)],
            Admin::Maint => [Change::Maint(true), Change::Drain(false)],
        };
        crate::server::dynamic::cancel_purge(shared, server);
        super::command(shared, server, &changes);
    }
    let mut warning = None;
    if let Some(text) = words.weight {
        let said = ("src/tcpcheck.c:1520", "change server weight");
        ctx.agent_steps.push(said);
        let initial = proxy.servers[ctx.server].settings.weight;
        match crate::cli::weight(text, initial) {
            Ok(weight)
                if weight != 0 && weight != initial && !state.balancer.takes_any_weight() =>
            {
                warning = Some(
                    "Backend is using a static LB algorithm and only accepts weights '0%' and \
                     '100%'.\n",
                );
            }
            Ok(weight) => super::command(shared, server, &[Change::Weight(weight)]),
            Err(why) => warning = Some(why),
        }
    }
    if let Some(text) = words.max_conn {
        let said = ("src/tcpcheck.c:1531", "change server maxconn");
        ctx.agent_steps.push(said);
        match max_conn(text) {
            Ok(value) => {
                let load = state.balancer.load();
                run.change(|settings| settings.max_conn = value);
                load.set_max_conn(ctx.server, value);
                // More may be waiting than the server could take.
                crate::stream::queue::dequeue(state, &mut state.queues.lock(), ctx.server, 0);
            }
            Err(why) => warning = warning.or(Some(why)),
        }
    }
    let (status, text) = words.verdict(warning);
    ctx.agent_steps.push(match () {
        _ if words.health.is_some() => ("src/tcpcheck.c:1561", "update server health status"),
        _ if words.unknown.is_some() => ("src/tcpcheck.c:1568", "agent reports an error"),
        _ if warning.is_some() => ("src/tcpcheck.c:1576", "agent reports a warning"),
        _ => ("src/tcpcheck.c:1581", "update server health status"),
    });
    Eval::fail(status, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(answer: &[u8]) -> (Status, String) {
        let (status, text) = words(line(answer).expect("a line")).verdict(None);
        (status, String::from_utf8_lossy(&text).into_owned())
    }

    #[test]
    fn a_line_ends_at_the_first_end() {
        assert_eq!(line(b"up\r\ndown\n"), Some(&b"up"[..]));
        assert_eq!(line(b"down"), None);
        assert_eq!(line(b"do\0wn\n"), None);
        assert_eq!(line(b"\n\0"), Some(&b""[..]));
    }

    #[test]
    fn the_last_word_of_a_kind_wins() {
        let found = words(b"up,DOWN\t10% weight:20 maint ready maxconn:3 MaxConn:4");
        assert_eq!(found.health, Some((false, &b"DOWN"[..])));
        assert_eq!(found.weight, Some(&b"20"[..]));
        assert_eq!(found.admin, Some(Admin::Ready));
        assert_eq!(found.max_conn, Some(&b"4"[..]));
        assert_eq!(found.unknown, None);
        assert_eq!(words(b"x% y up#z").unknown, Some(&b"x%"[..]));
    }

    #[test]
    fn what_is_said() {
        assert_eq!(said(b"up\n"), (Status::L7Ok, "via agent : up".into()));
        assert_eq!(
            said(b"down # \t disk full\n"),
            (Status::L7Status, "via agent : down (disk full)".into())
        );
        assert_eq!(said(b"up bogus #ok\n").1, "via agent : up (bogus)");
        assert_eq!(said(b"up #ok\n").1, "via agent : up (ok)");
        assert_eq!(said(b"down bogus\n").1, "via agent : down (bogus)");
        assert_eq!(said(b"down bogus #why\n").1, "via agent : down (why)");
        assert_eq!(said(b"bogus #why\n").1, "agent reports an error : bogus");
        assert_eq!(said(b"# why\n"), (Status::Checked, String::new()));
    }

    #[test]
    fn maxconn_as_the_server_takes_it() {
        assert_eq!(max_conn(b"30"), Ok(30));
        assert_eq!(max_conn(b"-1"), Ok(u32::MAX));
        assert!(max_conn(b"").is_err());
        assert!(max_conn(b"3x").is_err());
    }
}
