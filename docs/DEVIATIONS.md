# Deviations from C HAProxy

Only differences that Rust-only dependencies force. The coordinator adds them, with the work item.

- `-vv` names rustls as the TLS library, while `ssllib_name_startswith()` and `openssl_version_atleast()` answer like
  OpenSSL 3.5, so existing configurations take the same branches.
- TLS 1.0 and 1.1, DHE and static RSA key exchange, and engines are not available: rustls does not implement them.
- OpenSSL error strings in logs and samples cannot be reproduced in full.
- PCRE2 recursion and backtracking verbs are not supported in regular expressions.
- 51Degrees, DeviceAtlas and WURFL are proprietary C libraries and are left out.
- `-vv` names the Rust compiler and has no C build options; only the epoll poller exists, through tokio.
- `-dM` is checked and accepted but changes nothing: there are no memory pools to debug.
- Start-up output to a closed pipe is dropped, where C is killed by SIGPIPE: Rust programs start with SIGPIPE ignored.
- Errors in regular expressions are worded differently from PCRE2 and give `erroffset=0`. PCRE syntax differs at the edges, for example `$` does not match
  before a final newline.
- Lua runs in an interpreter of our own. Precompiled chunks are refused, garbage collection happens at other moments, and `collectgarbage("count")`, the exact
  point where `tune.lua.maxmem` strikes, the instructions between forced yields and the addresses in `tostring` differ. Lua modules written in C cannot be loaded.
