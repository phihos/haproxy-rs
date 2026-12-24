---
name: compare-tls-handshakes
description: Run the same TLS handshakes (SNI, versions, suites, groups, sigalgs, ALPN, client certificates, resumption) against the reference haproxy and ours and diff what openssl s_client sees and what gets logged; load test a TLS bind line. Use for any work on TLS termination, crates/hap-tls/src/server, hap-net's tls.rs or hap-proxy/src/tls.
---
# Compare TLS with the reference

```sh
cargo build
python3 -B .claude/skills/compare-tls-handshakes/scripts/handshakes.py            # all cases, under 10 minutes: run in parts
python3 -B .claude/skills/compare-tls-handshakes/scripts/handshakes.py sni alpn   # by name parts: sni, alpn, neg, cert, resume
python3 -B .claude/skills/compare-tls-handshakes/scripts/handshakes.py -v cert-crl
python3 -B .claude/skills/compare-tls-handshakes/scripts/stress.py target/debug/haproxy 500 1   # load; binary, clients, seed

# Which client certificates are accepted, and with which alert the others are refused (needs `cryptography`)
c=.claude/skills/compare-tls-handshakes/scripts/certificates.py
python3 -I $c ../upstream/ref/haproxy target/debug/haproxy                                  # the fixed cases
python3 -I $c ../upstream/ref/haproxy target/debug/haproxy --only-random --random 1 400     # random chains and lists
python3 -I $c ../upstream/ref/haproxy $PWD/target/debug/haproxy --save $PWD/crates/hap-tls/src/server/testdata/certificates
```

`pki.sh DIR` makes the certificates (CA, intermediate, expired, revoked, CRLs, a crt-list); frontends and cases are
two tables at the top of `handshakes.py`. A new setting is one line in each.

Differences that are expected (rustls, not yet served): `h2` is not offered before HTTP/2 is served; P-521 and other groups
rustls-graviola lacks; `certificate_required` instead of `handshake_failure` without a certificate in TLS 1.2; the list
of signature algorithms in a CertificateRequest.

## What is worth knowing

- The reference says nothing about a failed handshake unless the proxy has a log format (`option httplog`): without
  one only `Connect from` lines exist. `log stdout format raw local0` is enough to see them, but start the proxy
  without `-D`, which closes stdout.
- The string in `SSL handshake failure (error:0A...)` is OpenSSL's; `openssl s_client` against the reference and its log
  give it for any case. `hap-proxy/src/tls/handshake.rs` maps rustls errors to them.
- rustls chooses a key exchange group by its own ranking and prioritises nothing like OpenSSL: `server::group()` hands it
  the one group OpenSSL would take. Suite order, ChaCha priority, sigalg order and ALPN are set per connection too.
- Verification errors have numbers and depths that `crt-ignore-err` and `ca-ignore-err` go by; `server/chain.rs` reports
  them in OpenSSL's order. The specification is OpenSSL's source next to the reference (`../upstream/openssl-*-src`,
  `crypto/x509/x509_vfy.c`, `v3_purp.c`, `v3_ncons.c`, `x_crl.c`), not memory: what reads as a detail there
  (which of two lists counts, `keyUsage` without `basicConstraints`, a critical extension on a list) decides who gets in.
  A new branch is a case in `certificates.py`, then `--save`, which records the reference's answers for the unit test.
- `ss` is not installed here; `/proc/<pid>/net/tcp` with the inodes of `/proc/<pid>/fd` shows what a proxy still holds.
  Idle server connections stay for a while: stress with `pool-max-conn 0` when counting descriptors.
