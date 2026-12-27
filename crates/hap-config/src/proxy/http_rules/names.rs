//! The action names of each rule set, in the registration order of the
//! reference, which decides the list in messages and the suggestions.
//! C: action.c: action_lookup(), action_build_list(), action_suggest()

use hap_core::fingerprint::Fingerprint;
use hap_core::msg;

/// Action names; a `*` marks those followed by arguments in the same word.
pub(crate) type Names = &'static [&'static str];

/// The name without its mark, and whether it had one.
fn split(entry: &'static str) -> (&'static str, bool) {
    entry
        .strip_suffix('*')
        .map_or((entry, false), |name| (name, true))
}

pub(crate) const REQUEST: Names = &[
    "send-spoe-group",
    "wait-for-handshake",
    "do-ocsp-request",
    "set-retries",
    "set-log-level",
    "set-nice",
    "use-service",
    "sc-add-gpc*",
    "sc-inc-gpc*",
    "sc-inc-gpc0*",
    "sc-inc-gpc1*",
    "sc-set-gpt*",
    "sc-set-gpt0*",
    "do-resolve*",
    "cache-use",
    "add-acl*",
    "add-header",
    "add-headers-bin",
    "allow",
    "auth",
    "capture",
    "del-acl*",
    "del-header",
    "del-headers-bin",
    "del-map*",
    "deny",
    "disable-l7-retry",
    "do-log",
    "early-hint",
    "normalize-uri",
    "pause",
    "redirect",
    "reject",
    "replace-header",
    "replace-path",
    "replace-pathq",
    "replace-uri",
    "replace-value",
    "return",
    "set-header",
    "set-headers-bin",
    "set-map*",
    "set-method",
    "set-path",
    "set-pathq",
    "set-query",
    "set-uri",
    "strict-mode",
    "tarpit",
    "track-sc*",
    "set-timeout",
    "wait-for-body",
    "set-var-fmt*",
    "set-var*",
    "unset-var*",
    "set-vars-from-map*",
    "set-bc-mark",
    "set-bc-tos",
    "set-dst",
    "set-dst-port",
    "set-fc-mark",
    "set-fc-tos",
    "set-mark",
    "set-src",
    "set-src-port",
    "set-tos",
    "silent-drop",
    "set-bandwidth-limit",
    "set-priority-class",
    "set-priority-offset",
];

pub(crate) const RESPONSE: Names = &[
    "send-spoe-group",
    "set-log-level",
    "set-nice",
    "sc-add-gpc*",
    "sc-inc-gpc*",
    "sc-inc-gpc0*",
    "sc-inc-gpc1*",
    "sc-set-gpt*",
    "sc-set-gpt0*",
    "cache-store",
    "add-acl*",
    "add-header",
    "add-headers-bin",
    "allow",
    "capture",
    "del-acl*",
    "del-header",
    "del-headers-bin",
    "del-map*",
    "deny",
    "do-log",
    "pause",
    "redirect",
    "replace-header",
    "replace-value",
    "return",
    "set-header",
    "set-headers-bin",
    "set-map*",
    "set-status",
    "strict-mode",
    "track-sc*",
    "set-timeout",
    "wait-for-body",
    "set-var-fmt*",
    "set-var*",
    "unset-var*",
    "set-vars-from-map*",
    "set-fc-mark",
    "set-fc-tos",
    "set-mark",
    "set-tos",
    "silent-drop",
    "set-bandwidth-limit",
];

pub(crate) const AFTER_RESPONSE: Names = &[
    "set-log-level",
    "sc-add-gpc*",
    "sc-inc-gpc*",
    "sc-inc-gpc0*",
    "sc-inc-gpc1*",
    "sc-set-gpt*",
    "sc-set-gpt0*",
    "add-header",
    "add-headers-bin",
    "allow",
    "capture",
    "del-acl*",
    "del-header",
    "del-headers-bin",
    "del-map*",
    "do-log",
    "replace-header",
    "replace-value",
    "set-header",
    "set-headers-bin",
    "set-map*",
    "set-status",
    "strict-mode",
    "set-var-fmt*",
    "set-var*",
    "unset-var*",
    "set-vars-from-map*",
];

/// The registered name a word stands for.
pub(crate) fn lookup(table: Names, word: &[u8]) -> Option<&'static str> {
    let names = table.iter().map(|&entry| split(entry));
    let exact = names.clone().find(|(name, _)| name.as_bytes() == word);
    let found = exact.or_else(|| {
        names
            .filter(|(name, prefix)| *prefix && word.starts_with(name.as_bytes()))
            .max_by_key(|(name, _)| name.len())
    });
    found.map(|(name, _)| name)
}

/// `'a', 'b(*)', 'c'`
pub(crate) fn list(table: Names) -> Vec<u8> {
    let names: Vec<Vec<u8>> = table
        .iter()
        .map(|&entry| match split(entry) {
            (name, true) => msg!("'{}(*)'", name),
            (name, false) => msg!("'{}'", name),
        })
        .collect();
    names.join(&b", "[..])
}

/// ` Did you mean 'x' maybe ?`, or nothing. `extra` are words without a
/// registered action.
pub(crate) fn suggestion(table: Names, extra: &[&[u8]], word: &[u8]) -> Vec<u8> {
    if word.is_empty() {
        return Vec::new();
    }
    let wanted = Fingerprint::new(word);
    let others = extra.iter().map(|&name| (name, false));
    let best = table
        .iter()
        .map(|&entry| {
            let (name, prefix) = split(entry);
            (name.as_bytes(), prefix)
        })
        .chain(others)
        .filter(|&(name, _)| name != word)
        .map(|(name, prefix)| {
            let distance = wanted.distance(&Fingerprint::new(name));
            (distance, name, prefix)
        })
        .min_by_key(|&(distance, ..)| distance);
    match best {
        Some((distance, name, prefix))
            if distance <= (2 + usize::from(prefix)) * word.len().min(name.len()) =>
        {
            msg!(" Did you mean '{}' maybe ?", name)
        }
        _ => Vec::new(),
    }
}
