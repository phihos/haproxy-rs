//! The options of health and agent checks.
//! C: check.c: srv_kws, tcpcheck.c: srv_parse_healthcheck()

use hap_core::addr::{AddrOpts, AddrRequest, parse_address, parse_ip};
use hap_core::msg;
use hap_core::number::atol;
use hap_core::units::TimeError;

use super::network::{address_env, lookup};
use super::options::{bad_character, time};
use super::settings::MUXES;
use super::target::{Problem, Target, fatal};

pub(super) fn healthcheck(t: &mut Target) -> Result<(), Problem> {
    if t.value().is_empty() {
        // Reported as an error that is not fatal.
        let message = msg!("'{}' expects a healthcheck name as argument.", t.keyword());
        return Err(Problem::Alert(message));
    }
    let name = [&b"*healthcheck-"[..], t.value()].concat();
    t.settings.check.healthcheck = Some(name);
    Ok(())
}

pub(super) fn addr(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!("'{}' expects <ipv4|ipv6> as argument.", keyword));
    }
    let request = AddrRequest {
        opts: AddrOpts::RESOLVE | AddrOpts::PORT_OK | AddrOpts::STREAM | AddrOpts::CONNECT,
        experimental: t.context.global.experimental_allowed,
        ..AddrRequest::default()
    };
    let value = t.value().to_vec();
    let parsed = parse_address(&value, &request, &address_env(t));
    let parsed = match parsed {
        Ok(parsed) => parsed,
        Err(message) => {
            let head = msg!("'{}' : ", keyword);
            return Err(Problem::Fatal([head.as_slice(), &message].concat()));
        }
    };
    if !t.settings.agent.explicit_address {
        t.settings.agent.address = parsed.address.ip();
    }
    t.settings.check.address = Some(parsed);
    Ok(())
}

pub(super) fn agent_addr(t: &mut Target) -> Result<(), Problem> {
    if t.value().is_empty() {
        return fatal(msg!("'{}' expects an address as argument.", t.keyword()));
    }
    let value = t.value().to_vec();
    let Some(ip) = parse_ip(&value, None, Some(&lookup(t))) else {
        return fatal(msg!(
            "parsing agent-addr failed. Check if '{}' is correct address.",
            &value
        ));
    };
    t.settings.agent.address = Some(ip);
    t.settings.agent.explicit_address = true;
    Ok(())
}

pub(super) fn agent_check(t: &mut Target) -> Result<(), Problem> {
    t.settings.agent.enabled = true;
    Ok(())
}

pub(super) fn no_agent_check(t: &mut Target) -> Result<(), Problem> {
    t.settings.agent.enabled = false;
    Ok(())
}

pub(super) fn agent_send(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!("'{}' expects a string as argument.", keyword));
    }
    t.settings.agent.send = Some(t.value().to_vec());
    Ok(())
}

/// The checks against which `global.maxsock` counts a socket per line.
fn count_socket(t: &mut Target) {
    t.context.proxies.check_sockets += 1;
}

pub(super) fn agent_port(t: &mut Target) -> Result<(), Problem> {
    if t.value().is_empty() {
        return fatal(msg!("'{}' expects a port number as argument.", t.keyword()));
    }
    count_socket(t);
    t.settings.agent.port = atol(t.value()) as i32;
    t.settings.agent.explicit_port = true;
    Ok(())
}

pub(super) fn port(t: &mut Target) -> Result<(), Problem> {
    if t.value().is_empty() {
        return fatal(msg!("'{}' expects a port number as argument.", t.keyword()));
    }
    count_socket(t);
    t.settings.check.port = atol(t.value()) as i32;
    if !t.settings.agent.explicit_port {
        t.settings.agent.port = t.settings.check.port;
    }
    Ok(())
}

pub(super) fn check(t: &mut Target) -> Result<(), Problem> {
    t.settings.check.enabled = true;
    Ok(())
}

pub(super) fn no_check(t: &mut Target) -> Result<(), Problem> {
    t.settings.check.enabled = false;
    Ok(())
}

pub(super) fn send_proxy(t: &mut Target) -> Result<(), Problem> {
    t.settings.check.send_proxy = true;
    Ok(())
}

pub(super) fn no_send_proxy(t: &mut Target) -> Result<(), Problem> {
    t.settings.check.send_proxy = false;
    Ok(())
}

pub(super) fn via_socks4(t: &mut Target) -> Result<(), Problem> {
    t.settings.check.via_socks4 = true;
    Ok(())
}

pub(super) fn reuse_pool(t: &mut Target) -> Result<(), Problem> {
    t.settings.check.reuse_pool = true;
    Ok(())
}

pub(super) fn no_reuse_pool(t: &mut Target) -> Result<(), Problem> {
    t.settings.check.reuse_pool = false;
    Ok(())
}

pub(super) fn pool_conn_name(t: &mut Target) -> Result<(), Problem> {
    if t.value().is_empty() {
        return fatal(msg!("'{}' : missing value", t.keyword()));
    }
    t.settings.check.pool_conn_name = Some(t.value().to_vec());
    Ok(())
}

pub(super) fn proto(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!("'{}' : missing value", keyword));
    }
    let Some(mux) = MUXES.iter().find(|m| m.name.as_bytes() == t.value()) else {
        return fatal(msg!(
            "'{}' :  unknown MUX protocol '{}'",
            keyword,
            t.value()
        ));
    };
    t.settings.check.mux = Some(mux);
    Ok(())
}

fn positive(t: &mut Target) -> Result<i32, Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!("'{}' expects an integer argument.", keyword));
    }
    let number = atol(t.value()) as i32;
    if number <= 0 {
        return fatal(msg!("'{}' has to be > 0.", keyword));
    }
    Ok(number)
}

pub(super) fn rise(t: &mut Target) -> Result<(), Problem> {
    t.settings.check.rise = positive(t)?;
    if t.settings.added_health != 0 {
        t.settings.added_health = t.settings.check.rise;
    }
    Ok(())
}

pub(super) fn fall(t: &mut Target) -> Result<(), Problem> {
    t.settings.check.fall = positive(t)?;
    Ok(())
}

/// The delay of `inter` and its relatives.
fn delay(t: &mut Target) -> Result<u32, Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!("'{}' expects a delay as argument.", keyword));
    }
    let (value, server) = (t.shown(), t.server_id());
    let delay = match time(t) {
        Ok(delay) => delay,
        Err(TimeError::Overflow) => {
            return fatal(msg!(
                "timer overflow in argument <{}> to <{}> of server {}, \
                 maximum value is 2147483647 ms (~24.8 days).",
                value,
                keyword,
                server
            ));
        }
        Err(TimeError::Underflow) => {
            return fatal(msg!(
                "timer underflow in argument <{}> to <{}> of server {}, \
                 minimum non-null value is 1 ms.",
                value,
                keyword,
                server
            ));
        }
        Err(TimeError::Invalid(at)) => {
            return Err(bad_character(
                t,
                at,
                "unexpected character '",
                msg!("' in 'agent-inter' argument of server {}.", server),
            ));
        }
    };
    if delay == 0 {
        return fatal(msg!(
            "invalid value {} for argument '{}' of server {}.",
            delay,
            keyword,
            server
        ));
    }
    Ok(delay)
}

/// `warn_if_lower()`, after the value has been stored.
fn warn_if_small(t: &mut Target, delay: u32) -> Result<(), Problem> {
    let text = t.value();
    let small = text.iter().all(u8::is_ascii_digit) && (1..100).contains(&atol(text));
    if !small {
        return Ok(());
    }
    let keyword = t.keyword();
    let server = t.server_id();
    Err(Problem::Warning(msg!(
        "'{} {}' in server '{}' is suspiciously small for a value in \
             milliseconds. Please use an explicit unit ('{}ms') if that was the intent",
        keyword,
        delay,
        server,
        delay
    )))
}

pub(super) fn inter(t: &mut Target) -> Result<(), Problem> {
    let value = delay(t)?;
    t.settings.check.inter = value;
    warn_if_small(t, value)
}

pub(super) fn fast_inter(t: &mut Target) -> Result<(), Problem> {
    let value = delay(t)?;
    t.settings.check.fast_inter = value;
    warn_if_small(t, value)
}

pub(super) fn down_inter(t: &mut Target) -> Result<(), Problem> {
    let value = delay(t)?;
    t.settings.check.down_inter = value;
    warn_if_small(t, value)
}

pub(super) fn agent_inter(t: &mut Target) -> Result<(), Problem> {
    let value = delay(t)?;
    t.settings.agent.inter = value;
    warn_if_small(t, value)
}
