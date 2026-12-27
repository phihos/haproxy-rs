//! What `set server` and the setters of scripts read: the new weight and the new `maxconn` of a server.

use hap_core::number::strtol;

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
