//! What `set server` and the setters of scripts read: the new weight, `maxconn` and address of a server.

use std::net::IpAddr;

use hap_core::addr::{Address, parse_ip};
use hap_core::ip::format_ip;
use hap_core::number::strtol;

/// Where a server is: its address, its port and whether that is added to the client's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewAddress {
    /// `None` for an address which is not known.
    pub ip: Option<IpAddr>,
    pub port: u16,
    pub mapped: bool,
}

/// What `address` and `port` ask of a server which is at `current` (`srv_update_addr_port`). The error is the
/// answer.
pub fn address_request(
    (current, old_port, old_mapped): (&Address, u16, bool),
    address: &[u8],
    port: Option<&[u8]>,
) -> Result<NewAddress, Vec<u8>> {
    if !matches!(current, Address::V4(_) | Address::V6(_)) {
        return Err(
            b"Update for the current server address family is only supported through configuration \
              file."
                .to_vec(),
        );
    }
    let Some(ip) = parse_ip(address, None, None) else {
        return Err([b"Invalid addr '", address, b"'"].concat());
    };
    let (mut new_port, mut mapped) = (old_port, old_mapped);
    if let Some(text) = port {
        let (value, used) = strtol(text, 10);
        if used == 0 {
            return Err([b"problem converting port '", text, b"' to an int"].concat());
        }
        mapped = matches!(text.first(), Some(b'-' | b'+'));
        new_port = value as u16;
    }
    Ok(NewAddress {
        ip: Some(ip),
        port: new_port,
        mapped,
    })
}

/// What a new address and port change, as messages say it; `None` if the server has both already.
pub fn address_changes(
    (current, old_port, old_mapped): (&Address, u16, bool),
    new: NewAddress,
) -> Option<String> {
    let text = |address: &Address| match address {
        Address::V4(ip) => ip.to_string(),
        Address::V6(ip) => format_ip(IpAddr::V6(*ip)),
        _ => "(none)".to_owned(),
    };
    let address = match new.ip {
        Some(IpAddr::V4(ip)) => Address::V4(ip),
        Some(IpAddr::V6(ip)) => Address::V6(ip),
        None => Address::Unresolved(None),
    };
    let same = address == *current
        || matches!(address, Address::Unresolved(_)) && matches!(current, Address::Unresolved(_));
    let mut changes = Vec::new();
    if !same {
        changes.push(format!(
            "IP changed from '{}' to '{}'",
            text(current),
            text(&address)
        ));
    }
    // Ports are not told of when the address is unset.
    if (new.mapped != old_mapped || new.port != old_port) && (same || new.ip.is_some()) {
        let sign = |mapped: bool| if mapped { "+" } else { "" };
        changes.push(format!(
            "port changed from '{}{old_port}' to '{}{}'",
            sign(old_mapped),
            sign(new.mapped),
            new.port
        ));
    }
    (!changes.is_empty()).then(|| changes.join(", "))
}

/// The new weight `text` asks for (`server_parse_weight_change_request`).
pub fn weight_request(text: &[u8], initial: u16) -> Result<u16, &'static str> {
    if text.is_empty() {
        return Err("Require <weight> or <weight%>.\n");
    }
    let (value, used) = strtol(text, 10);
    let rest = &text[used..];
    let value = if used == 0 {
        return Err("Empty weight string empty or preceded by garbage\n");
    } else if rest == b"%" {
        if value < 0 {
            return Err("Relative weight must be positive.\n");
        }
        (i64::from(initial) * value.min(25600) / 100).min(256)
    } else if !(0..=256).contains(&value) {
        return Err("Absolute weight can only be between 0 and 256 inclusive.\n");
    } else if !rest.is_empty() {
        return Err("Trailing garbage in weight string\n");
    } else {
        value
    };
    Ok(value as u16)
}

/// What the balancing method without dynamic weights answers.
pub const STATIC_WEIGHTS: &str =
    "Backend is using a static LB algorithm and only accepts weights '0%' and '100%'.\n";

/// The new `maxconn` `text` asks for (`server_parse_maxconn_change_request`), cut to C's `unsigned`.
pub fn max_conn_request(text: &[u8]) -> Result<u32, &'static str> {
    if text.is_empty() {
        return Err("Require <maxconn>.\n");
    }
    let (value, used) = strtol(text, 10);
    if used == 0 {
        return Err("maxconn string empty or preceded by garbage\n");
    }
    if used != text.len() {
        return Err("Trailing garbage in maxconn string\n");
    }
    Ok(value as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_address_is_told_as_what_it_changes() {
        let now = Address::V4([127, 0, 0, 1].into());
        let current = (&now, 9, false);
        let told = |address: &str, port: Option<&str>| {
            let port = port.map(str::as_bytes);
            address_request(current, address.as_bytes(), port)
                .map(|new| address_changes(current, new))
        };
        assert_eq!(told("127.0.0.1", Some("9")), Ok(None));
        assert_eq!(
            told("127.0.0.5", Some("88")),
            Ok(Some(
                "IP changed from '127.0.0.1' to '127.0.0.5', port changed from '9' to '88'".into()
            ))
        );
        assert_eq!(
            told("127.0.0.1", Some("+9")),
            Ok(Some("port changed from '9' to '+9'".into()))
        );
        assert_eq!(
            told("127.0.0.1", Some("x")),
            Err(b"problem converting port 'x' to an int".to_vec())
        );
    }
}
