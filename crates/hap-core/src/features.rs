//! What this build can do: the one table behind `-vv`, `feature()` and
//! `enabled()`. A feature is turned on by the work that implements it.

/// Upstream's feature names in the order `-vv` lists them.
pub const FEATURES: &[(&str, bool)] = &[
    ("51DEGREES", false),
    ("ACCEPT4", false),
    ("ACME", false),
    ("BACKTRACE", false),
    ("CLOSEFROM", false),
    ("CPU_AFFINITY", false),
    ("CRYPT_H", false),
    ("DEVICEATLAS", false),
    ("DL", false),
    ("ECH", false),
    ("ENGINE", false),
    ("EPOLL", false),
    ("EVPORTS", false),
    ("FCGI", false),
    ("GETADDRINFO", false),
    ("H2", false),
    ("HAVE_TCP_MD5SIG", false),
    ("KQUEUE", false),
    ("KTLS", false),
    ("LIBATOMIC", false),
    ("LIBCRYPT", false),
    ("LINUX_CAP", false),
    ("LINUX_SPLICE", false),
    ("LINUX_TPROXY", false),
    ("LUA", false),
    ("MATH", false),
    ("MEMORY_PROFILING", false),
    ("MINIDEBUG", false),
    ("NETFILTER", false),
    ("NS", false),
    ("OBSOLETE_LINKER", false),
    ("OPENSSL", false),
    ("OPENSSL_AWSLC", false),
    ("OPENSSL_WOLFSSL", false),
    ("PCRE", false),
    ("PCRE2", false),
    ("PCRE2_JIT", false),
    ("PCRE_JIT", false),
    ("POLL", false),
    ("PRCTL", false),
    ("PROCCTL", false),
    ("PROMEX", false),
    ("PTHREAD_EMULATION", false),
    ("QUIC", false),
    ("QUIC_OPENSSL_COMPAT", false),
    ("RT", false),
    ("SHM_OPEN", false),
    ("SLZ", false),
    ("SPOE", false),
    ("SSL", false),
    ("STATIC_PCRE", false),
    ("STATIC_PCRE2", false),
    ("TFO", false),
    ("THREAD", true),
    ("THREAD_DUMP", false),
    ("TPROXY", false),
    ("TRACE", false),
    ("WURFL", false),
    ("ZLIB", false),
];

/// The names `enabled()` knows, and whether that mechanism exists here. The
/// command line can switch each of them off.
pub const RUNTIME_OPTIONS: &[(&str, bool)] = &[
    ("POLL", false),
    ("EPOLL", false),
    ("KQUEUE", false),
    ("EVPORTS", false),
    ("SPLICE", false),
    ("GETADDRINFO", false),
    ("REUSEPORT", false),
    ("FAST-FORWARD", false),
];

/// Version of the OpenSSL whose behaviour is offered once `OPENSSL` is on.
pub const OPENSSL_VERSION_NUMBER: u32 = 0x3050_00a0;
/// Its version text, which `ssllib_name_startswith()` looks at.
pub const OPENSSL_VERSION_TEXT: &str = "OpenSSL 3.0.13 30 Jan 2024";

pub fn has(name: &str) -> bool {
    FEATURES.iter().any(|&(n, on)| on && n == name)
}

/// The `+NAME -NAME ...` list, as one string.
pub fn list() -> String {
    let items: Vec<String> = FEATURES
        .iter()
        .map(|&(name, on)| format!("{}{name}", if on { '+' } else { '-' }))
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
        assert!(!has("OPENSSL"));
        assert!(list().starts_with("-51DEGREES -ACCEPT4"));
    }
}
