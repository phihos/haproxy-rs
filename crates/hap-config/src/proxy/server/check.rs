//! The options of health and agent checks.
//! C: check.c: srv_kws, tcpcheck.c: srv_parse_healthcheck()

use hap_core::addr::{AddrOpts, AddrRequest, parse_address, parse_ip};
use hap_core::number::atol;
use hap_core::units::TimeError;

use super::network::{address_env, lookup};
use super::options::{bad_character, time};
use super::settings::MUXES;
use super::target::{Problem, Target, fatal, lossy};

pub(super) fn healthcheck(t: &mut Target) -> Result<(), Problem> {
    if t.value().is_empty() {
        // Reported as an error that is not fatal.
        let message = format!("'{}' expects a healthcheck name as argument.", t.keyword());
        return Err(Problem::Alert(message.into_bytes()));
    }
    let name = [&b"*healthcheck-"[..], t.value()].concat();
    t.settings.check.healthcheck = Some(name);
    Ok(())
}

pub(super) fn addr(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(format!("'{keyword}' expects <ipv4|ipv6> as argument."));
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
            let head = format!("'{keyword}' : ");
            return Err(Problem::Fatal([head.as_bytes(), &message].concat()));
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
        return fatal(format!("'{}' expects an address as argument.", t.keyword()));
    }
    let value = t.value().to_vec();
    let Some(ip) = parse_ip(&value, None, Some(&lookup(t))) else {
        return fatal(format!(
            "parsing agent-addr failed. Check if '{}' is correct address.",
            lossy(&value)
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
        return fatal(format!("'{keyword}' expects a string as argument."));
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
        return fatal(format!(
            "'{}' expects a port number as argument.",
            t.keyword()
        ));
    }
    count_socket(t);
    t.settings.agent.port = atol(t.value()) as i32;
    t.settings.agent.explicit_port = true;
    Ok(())
}

pub(super) fn port(t: &mut Target) -> Result<(), Problem> {
    if t.value().is_empty() {
        return fatal(format!(
            "'{}' expects a port number as argument.",
            t.keyword()
        ));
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
        return fatal(format!("'{}' : missing value", t.keyword()));
    }
    t.settings.check.pool_conn_name = Some(t.value().to_vec());
    Ok(())
}

pub(super) fn proto(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(format!("'{keyword}' : missing value"));
    }
    let Some(mux) = MUXES.iter().find(|m| m.name.as_bytes() == t.value()) else {
        return fatal(format!(
            "'{keyword}' :  unknown MUX protocol '{}'",
            lossy(t.value())
        ));
    };
    t.settings.check.mux = Some(mux);
    Ok(())
}

fn positive(t: &mut Target) -> Result<i32, Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(format!("'{keyword}' expects an integer argument."));
    }
    let number = atol(t.value()) as i32;
    if number <= 0 {
        return fatal(format!("'{keyword}' has to be > 0."));
    }
    Ok(number)
}

pub(super) fn rise(t: &mut Target) -> Result<(), Problem> {
    t.settings.check.rise = positive(t)?;
    if t.settings.added_health != 0 {
        t.settings.added_health = i32::try_from(t.settings.check.rise).unwrap_or(i32::MAX);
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
        return fatal(format!("'{keyword}' expects a delay as argument."));
    }
    let (value, server) = (t.shown(), t.server_id());
    let delay = match time(t) {
        Ok(delay) => delay,
        Err(TimeError::Overflow) => {
            return fatal(format!(
                "timer overflow in argument <{value}> to <{keyword}> of server {server}, \
                 maximum value is 2147483647 ms (~24.8 days)."
            ));
        }
        Err(TimeError::Underflow) => {
            return fatal(format!(
                "timer underflow in argument <{value}> to <{keyword}> of server {server}, \
                 minimum non-null value is 1 ms."
            ));
        }
        Err(TimeError::Invalid(at)) => {
            return Err(bad_character(
                t,
                at,
                "unexpected character '",
                format!("' in 'agent-inter' argument of server {server}."),
            ));
        }
    };
    if delay == 0 {
        return fatal(format!(
            "invalid value {delay} for argument '{keyword}' of server {server}."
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
    Err(Problem::Warning(
        format!(
            "'{keyword} {delay}' in server '{server}' is suspiciously small for a value in \
             milliseconds. Please use an explicit unit ('{delay}ms') if that was the intent"
        )
        .into_bytes(),
    ))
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
