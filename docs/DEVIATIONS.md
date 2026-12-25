# Deviations from C HAProxy

Only differences that Rust-only dependencies force, and at the end those still to be removed. The coordinator adds them, with the work item.

- `-vv` names rustls as the TLS library, while `ssllib_name_startswith()` and `openssl_version_atleast()` answer like
  OpenSSL 3.5, so existing configurations take the same branches.
- rustls sets what TLS can do. SSLv3, TLS 1.0 and 1.1 and engines are not available, and of TLS 1.2 no suites with static RSA, CBC, PSK, SRP or NULL. All of it is accepted
  in a configuration as in C; a start refuses a selection of which nothing is left.
- rustls has no renegotiation, no heartbeats and no compression in TLS. Session tickets have our own format: they are resumed by our instances with the same key file, not by a C instance.
- OpenSSL error strings in logs and samples cannot be reproduced in full.
- 51Degrees, DeviceAtlas and WURFL are proprietary C libraries and are left out.
- `-vv` names the Rust compiler and has no C build options; only the epoll poller exists, through tokio.
- `-dM` is checked and accepted but changes nothing: there are no memory pools to debug.
- Start-up output to a closed pipe is dropped, where C is killed by SIGPIPE: Rust programs start with SIGPIPE ignored.
- Lua runs in an interpreter of our own. Precompiled chunks are refused, garbage collection happens at other moments, and `collectgarbage("count")`, the exact
  point where `tune.lua.maxmem` strikes, the instructions between forced yields and the addresses in `tostring` differ. Lua modules written in C cannot be loaded. `string.dump` refuses every function, and the locale of
  scripts is always C.
- Addresses of memory in answers (`#0x...` of map and ACL entries, `unknown(0x...)`) are numbers of our own in the same form. Commands take them as in C.

## Open work

Differences of today which are not forced. Each has a work item, and a start refuses and names what it cannot do. An entry moves up only with the reason why it is impossible.

- TLS algorithms (`tls-algorithms`): DHE, so that `ssl-dh-param-file` and `tune.ssl.default-dh-param` have no effect, CCM, ARIA and Camellia suites; groups other than X25519MLKEM768, x25519, secp256r1 and secp384r1;
  signatures with SHA-1 and SHA-224, RSA-PSS keys, P-224, P-521, secp256k1, brainpool, Ed448, DSA, ML-DSA, and RSA below 2048 or above 8192 bits.
- TLS details (`tls-details`): certificates are not compressed, `ssl-mode-async` and `tune.ssl.keyupdate-rate-limit` have no effect, `.sctl` files are not sent, `tune.ssl.maxrecord` limits every record, a missing client
  certificate in TLS 1.2 gets the alert certificate_required, and with several groups in one tuple a client may be asked for another key share.
- TLS samples (`samples-tls`): `ssl_fc_session_key` is refused at a start, as rustls gives the master secret of TLS 1.2 only, and `ssl_fc_unique_id`, as it does not give
  the Finished messages. A client's certificate with an RSA key of 1024 bits fails the handshake although `crt-ignore-err` ignores its size.
- Chains with RFC 3779 extensions, mail constraints with xn-- labels and revocation lists with an unreadable extension are refused (`tls-key-files`).
- TLS to servers (`tls-details`): a name that is no DNS name, such as an address, is verified against but not sent, a trailing dot is not sent, `allow-0rtt` never sends early data, one session per server is shared by
  all threads. `npn` and `pha` refuse the start.
- TLS samples (`tls-details`): `ssl_fc_unique_id` and `ssl_fc_session_key` refuse the start; both can be had from the handshake and the key log with some work. A client certificate with an RSA key of 1024 bits fails the
  handshake although `crt-ignore-err` ignores its size (`tls-algorithms`), and lists signed with SHA-1 count as badly signed (`tls-algorithms`).
- Private keys encrypted with PBES1, PKCS#12 PBE, DES, Camellia or ARIA (`tls-key-files`).
- PCRE2 recursion and backtracking verbs in regular expressions (`regex-backtracking`).
