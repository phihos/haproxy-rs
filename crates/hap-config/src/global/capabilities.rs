//! `setcap`: the Linux capabilities the process keeps when it changes its user.
//! C: linuxcap.c: cfg_parse_global_setcap()

use super::{KeywordResult, alert};
use crate::parse::{Context, Statement};

/// `known_caps`: the name and the number of `linux/capability.h`.
const KNOWN: &[(&str, u32)] = &[
    ("cap_net_raw", 13),
    ("cap_net_admin", 12),
    ("cap_net_bind_service", 10),
    ("cap_sys_admin", 21),
];

pub(super) fn set_capabilities(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    let list = statement.arg(1);
    let refuse = |about: &[u8]| {
        // "a, b, c and d."
        let mut supported = Vec::new();
        for (at, (name, _)) in KNOWN.iter().enumerate() {
            if at > 0 {
                let last = at + 1 == KNOWN.len();
                supported.extend_from_slice(if last { b" and " } else { b", " });
            }
            supported.extend_from_slice(name.as_bytes());
        }
        alert(&[
            b"'",
            keyword,
            b"' : ",
            about,
            b" Supported ones are: ",
            &supported,
            b".",
        ])
    };
    if list.is_empty() {
        return Err(refuse(b"missing capability name(s). "));
    }
    let mut capabilities = 0;
    // C goes on while something is left, so that only a comma at the very
    // end is overlooked.
    let mut rest = list;
    while !rest.is_empty() {
        let mut parts = rest.splitn(2, |&c| c == b',');
        let name = parts.next().unwrap_or_default();
        rest = parts.next().unwrap_or_default();
        let Some((_, number)) = KNOWN.iter().find(|k| k.0.as_bytes() == name) else {
            // C has cut the argument at its first comma by now.
            let first = list.split(|&c| c == b',').next().unwrap_or_default();
            return Err(refuse(
                &[b"unsupported capability '", first, b"'. "].concat(),
            ));
        };
        capabilities |= 1 << number;
    }
    context.global.capabilities |= capabilities;
    Ok(())
}
