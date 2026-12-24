---
name: compare-tls-lists
description: Ask the reference's private OpenSSL what a cipher, ciphersuite, group or signature algorithm list selects and compare thousands of random ones with hap-tls; regenerate its tables; run -c comparisons of TLS keywords. Use for work on crates/hap-tls/src/algorithms, ssl-default-*, bind/server list options or a new OpenSSL version.
---
# TLS lists against OpenSSL

The reference links a static OpenSSL without an `openssl` binary. `oracle.py` writes small C programs that include its
internal headers (`ssl_local.h`: supported groups, tuples, key shares, sigalgs of an `SSL_CTX`) and links them.

```sh
W=/tmp/tls-lists
python3 -I .claude/skills/compare-tls-lists/scripts/oracle.py "$PWD" <reference dir> $W   # about a minute
python3 -I .claude/skills/compare-tls-lists/scripts/fuzz_lists.py $W 1 10000              # seconds
```

After a change to the Rust code rebuild with `cargo build --release --offline` in `$W/rust`.

- Test data of `cargo test`: `fuzz_lists.py $W 7 150 crates/hap-tls/src/algorithms/testdata/openssl.txt`.
- Tables (`algorithms/tables.rs`), after an OpenSSL update:
  `$W/dump > $W/dump.txt; cd $W && python3 -I <skill>/scripts/gen_tables.py <repo>/crates/hap-tls/src/algorithms/tables.rs`.
  The aliases in `ciphers.rs` and the disabled algorithms there are copied from `ssl_ciph.c` by hand.

## Through -c

`specs/global.py` (global keywords) and `specs/lines.py` (bind and server lines with lists, versions, defaults) are
specs of `compare-with-reference/scripts/fuzz_config.py`. They read files from `/tmp/tls-spec`:

```sh
mkdir -p /tmp/tls-spec/issuers/sub; cd /tmp/tls-spec; D=<repo>/crates/hap-tls/src/store/testdata
cat $D/leaf.crt $D/leaf.key > leaf.pem; cp $D/ca.crt .; cp $D/ca.crt issuers/; cp $D/ca.crt issuers/dup.crt
echo junk > issuers/junk; echo junk > bad.pem
printf 'leaf.pem\nleaf.pem [ciphers HIGH curves bogus] a.test\nleaf.pem [sigalgs x ssl-max-ver TLSv1.1] b.test\n' > l1
# dh.pem: any "DH PARAMETERS" file, e.g. openssl genpkey -genparam -algorithm DH -pkeyopt group:ffdhe2048 -out dh.pem
```

## Traps

- The reference never returns from `-c` for `ssl-dh-param-file <directory>`.
- `ssl-default-server-*` mistakes are reported for the HTTP clients C makes for itself (`<CLT-OCSP-CHK>` and two more),
  even without any server; `-c` of a global section alone shows them.
- Version limits of a `crt-list` entry are overwritten with what the first `bind` line came to.
