# Deviations from C HAProxy

Only differences that Rust-only dependencies force. The coordinator adds them, with the work item.

- `-vv` names rustls as the TLS library, while `ssllib_name_startswith()` and `openssl_version_atleast()` answer like
  OpenSSL 3.5, so existing configurations take the same branches.
- rustls sets what TLS can do. SSLv3, TLS 1.0 and 1.1 and engines are not available. Of TLS 1.2 there are ECDHE with AES-GCM and ChaCha20 only (no DHE, static RSA,
  CBC, CCM, ARIA, Camellia, PSK, SRP or NULL suites), of TLS 1.3 no CCM suites. Groups are X25519MLKEM768, x25519, secp256r1 and secp384r1; signatures ECDSA with P-256
  and P-384, Ed25519 and RSA with SHA-256 and longer. `ssl-dh-param-file` and `tune.ssl.default-dh-param` have no effect. All of it is accepted in a configuration as
  in C; a start refuses a selection of which nothing is left, and keys it cannot sign with (RSA below 2048 or above 8192 bits, RSA-PSS, DSA, Ed448, P-224, P-521,
  secp256k1, brainpool, ML-DSA).
- Private keys encrypted with PBES1, PKCS#12 PBE, DES, Camellia or ARIA cannot be opened.
- OpenSSL error strings in logs and samples cannot be reproduced in full.
- PCRE2 recursion and backtracking verbs are not supported in regular expressions.
- 51Degrees, DeviceAtlas and WURFL are proprietary C libraries and are left out.
- `-vv` names the Rust compiler and has no C build options; only the epoll poller exists, through tokio.
- `-dM` is checked and accepted but changes nothing: there are no memory pools to debug.
- Start-up output to a closed pipe is dropped, where C is killed by SIGPIPE: Rust programs start with SIGPIPE ignored.
- Lua runs in an interpreter of our own. Precompiled chunks are refused, garbage collection happens at other moments, and `collectgarbage("count")`, the exact
  point where `tune.lua.maxmem` strikes, the instructions between forced yields and the addresses in `tostring` differ. Lua modules written in C cannot be loaded. `string.dump` refuses every function, and the locale of
  scripts is always C.
