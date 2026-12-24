---
name: compare-certificates
description: Compare how the reference haproxy (OpenSSL) and ours take PEM, key, CA and certificate files, over thousands of damaged files, and ask OpenSSL itself what it does with one. Use for any work on crates/hap-tls, ssl options that load files, and TLS error messages that -c prints.
---
# Certificates against the reference

## What OpenSSL does

The reference links a private OpenSSL: sources in `../upstream/openssl-<version>-src`, static libraries in
`../upstream/openssl-<version>`. Read the source instead of guessing (`crypto/pem/pem_lib.c`, `pem_pkey.c`,
`pem_info.c`, `crypto/asn1/`, `ssl/t1_lib.c`). To see the error of one call, write a few lines of C in `/tmp` and link
them with `-I .../include .../lib/libssl.a .../lib/libcrypto.a -ldl -lpthread`; for HAProxy's own functions
(`ssl_utils.c`) use `compare-with-c-internals`, whose link script already takes this library.

`crates/hap-tls/src/x509/testdata/record.py` builds certificates with random names, dates and serials for such a harness.

## Damaged files, end to end

```sh
cargo build
python3 -I .claude/skills/compare-certificates/scripts/fuzz_pem.py "$PWD" <reference dir> 0 3000
```

Each case is a mutated PEM file given to `server ... ssl crt` or `ca-file` and checked with `-c` by both binaries, a few
hundred a second. It prints the kinds of differences with case numbers; `--keep N` leaves case N in `/tmp/fuzz-pem/N`.
About 0.2% differ, deep inside damaged DER. OpenSSL reports the first thing its templates meet, and the last field of a
SEQUENCE is not treated as optional.

## bind lines and crt-lists

```sh
python3 -I .claude/skills/compare-certificates/scripts/fuzz_bind.py "$PWD" <reference dir> 0 1500
```

Random `bind` lines (`crt`, `default-crt`, `crt-list`, CA files, bundles, directories) and random `crt-list` files. It takes
about two minutes because the reference loops on some lines (below) and each costs the 2 s timeout: run larger counts in the
background. C collects the complaints of one list in a single string that grows while loading goes on, so compare whole
messages, not first lines.

## Traps

- `PEM_read_bio_X509_AUX` takes what follows the certificate inside a block as trust settings; `PEM_read_bio_X509`
  ignores it.
- Some failures queue no error: the message then says `(null)`, or `PEM lib` for a CA file, and loading may go on.
- The output of `ssl-passphrase-cmd` is the pass phrase as it is, newline included: scripts need `printf`, not `echo`.
- The reference never returns from `-c` for `crt /dev/zero`, nor for a second key that the cached pass phrase does not
  open, nor for an unknown `crt-list` word after a warning. Always run it under `timeout`.
- Run `run.sh`-style loops with `${PIPESTATUS[0]}`: a filter after haproxy hides the exit code.
