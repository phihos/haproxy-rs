//! What this build can do: the one table behind `-vv`, `feature()` and
//! `enabled()`. A feature is turned on by the work that implements it.

use std::sync::OnceLock;

/// What tells whether the running program has its symbols, which is what
/// `MINIDEBUG` promises. Whoever may read files sets it, and it is asked only
/// when the features are.
static SYMBOLS: OnceLock<fn() -> bool> = OnceLock::new();

/// Makes `probe` answer for `MINIDEBUG`. Only the first call counts.
pub fn probe_symbols(probe: fn() -> bool) {
    let _ = SYMBOLS.set(probe);
}

fn has_symbols() -> bool {
    static FOUND: OnceLock<bool> = OnceLock::new();
    *FOUND.get_or_init(|| SYMBOLS.get().is_some_and(|probe| probe()))
}

/// Upstream's feature names in the order `-vv` lists them.
pub const FEATURES: &[(&str, bool)] = &[
    ("51DEGREES", false),
    ("ACCEPT4", true),
    ("ACME", true),
    ("BACKTRACE", true),
    ("CLOSEFROM", false),
    ("CPU_AFFINITY", true),
    ("CRYPT_H", true),
    ("DEVICEATLAS", false),
    ("DL", true),
    ("ECH", false),
    ("ENGINE", false),
    ("EPOLL", true),
    ("EVPORTS", false),
    ("FCGI", true),
    ("GETADDRINFO", true),
    ("H2", true),
    ("HAVE_TCP_MD5SIG", true),
    ("KQUEUE", false),
    ("KTLS", true),
    ("LIBATOMIC", false),
    ("LIBCRYPT", true),
    ("LINUX_CAP", true),
    ("LINUX_SPLICE", true),
    ("LINUX_TPROXY", true),
    ("LUA", true),
    ("MATH", true),
    ("MEMORY_PROFILING", false),
    ("MINIDEBUG", false),
    ("NETFILTER", true),
    ("NS", true),
    ("OBSOLETE_LINKER", false),
    ("OPENSSL", true),
    ("OPENSSL_AWSLC", false),
    ("OPENSSL_WOLFSSL", false),
    ("PCRE", false),
    ("PCRE2", true),
    ("PCRE2_JIT", false),
    ("PCRE_JIT", false),
    ("POLL", true),
    ("PRCTL", true),
    ("PROCCTL", false),
    ("PROMEX", true),
    ("PTHREAD_EMULATION", false),
    ("QUIC", true),
    ("QUIC_OPENSSL_COMPAT", false),
    ("RT", true),
    ("SHM_OPEN", true),
    ("SLZ", true),
    ("SPOE", true),
    ("SSL", true),
    ("STATIC_PCRE", false),
    ("STATIC_PCRE2", false),
    ("TFO", true),
    ("THREAD", true),
    ("THREAD_DUMP", true),
    ("TPROXY", true),
    ("TRACE", false),
    ("WURFL", false),
    ("ZLIB", false),
];

/// The names `enabled()` knows, and whether that mechanism exists here. The
/// command line can switch each of them off.
pub const RUNTIME_OPTIONS: &[(&str, bool)] = &[
    ("POLL", true),
    ("EPOLL", true),
    ("KQUEUE", false),
    ("EVPORTS", false),
    ("SPLICE", true),
    ("GETADDRINFO", true),
    ("REUSEPORT", true),
    ("FAST-FORWARD", true),
];

/// Version of the OpenSSL whose behaviour is offered.
pub const OPENSSL_VERSION_NUMBER: u32 = 0x3050_00a0;
/// Its version text, which `ssllib_name_startswith()` looks at.
pub const OPENSSL_VERSION_TEXT: &str = "OpenSSL 3.5.10 1 Dec 2026";

fn is_on(name: &str, on: bool) -> bool {
    match name {
        "MINIDEBUG" => has_symbols(),
        _ => on,
    }
}

pub fn has(name: &str) -> bool {
    FEATURES.iter().any(|&(n, on)| n == name && is_on(n, on))
}

/// The `+NAME -NAME ...` list, as one string.
pub fn list() -> String {
    let items: Vec<String> = FEATURES
        .iter()
        .map(|&(name, on)| format!("{}{name}", if is_on(name, on) { '+' } else { '-' }))
        .collect();
    items.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorted_like_c() {
        assert!(FEATURES.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(has("THREAD"));
        assert!(has("OPENSSL") && has("SSL"));
        assert!(list().starts_with("-51DEGREES +ACCEPT4"));
    }
}
