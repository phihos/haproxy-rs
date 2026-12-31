---
name: compare-certificates
description: Compare how the reference haproxy (OpenSSL) and ours take PEM, key, CA, certificate and OCSP response files and what OCSP responders send, over thousands of damaged ones, and ask OpenSSL itself what it does with one. Use for any work on crates/hap-tls, ssl options that load files, and TLS error messages that -c prints.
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
`--as` chooses where the file goes: `server`, `server-ca`, `bind`, `bind-ca`, `crl`, `sign` (`ca-sign-file`), `dh`
(`ssl-dh-param-file`) or `crt-dh`. `--work DIR` keeps the directories of the cases that differ, `--only N,N` runs
those again after a change. The differences are listed worst first: one hangs, only one takes the file, the exit
status, the text. About 1 in 20,000 seeds per position differs, all inside a SEQUENCE of indefinite length that is
not the outermost one, which `x509/der.rs` does not read.

- OpenSSL reports the first thing its templates meet, and the last field of a SEQUENCE is not treated as optional.
- A value of type ANY is checked by the type its tag says, constructed ones included.
- `PEM_read_bio_PrivateKey` reads twice: the decoders first, which skip a block they cannot read and look at a header
  only when it is longer than ten characters, then the legacy reader, which takes the first block whose name ends in
  `PRIVATE KEY`. Only the second one may ask for a pass phrase.

To see which of these applies, link a harness which prints, for each PEM block, the error queue after `d2i_X509` and
`d2i_AutoPrivateKey`, then what the file-wide readers say.

`--as key` damages the `.key` file beside a good certificate.

## Client chains, mail constraints, revocation lists

`scripts/chains.py <reference dir> <ours> <seed> <cases>` makes chains with random RFC 3779
delegations, `xn--` mail constraints and odd list extensions, presents them to both and diffs
`ssl_c_verify` and what a failed handshake logs.

- C's `crt-ignore-err`/`ca-ignore-err` work only for codes whose number modulo 64 is below 32,
  `all` included: a handshake which should pass and does not is that, not the check.
- To see which error C's verify callback got and what it returned: `gdb` is here and the
  reference has symbols (`break ssl_sock_bind_verifycbk`, then `finish`).
- `openssl s_server -Verify 5` accepts every error, so it tells OpenSSL's verification from
  haproxy's decision.

## Encrypted and broken private keys

- The reference's OpenSSL has the default provider only: DES, RC2, RC4, Blowfish, CAST, SEED and
  PBES1 open in neither. Do not look for code for them.
- `openssl list -cipher-algorithms`, `openssl pkcs8 -topk8 -v2 <cipher> -v2prf <digest>` (or
  `-scrypt`, `-v1 PBE-SHA1-3DES`) and `openssl rsa -traditional -<cipher>` write them.
- A damaged key answers with one message per structure and kind of key (RSA, EC, Ed25519 inside
  PKCS#8 each differ): craft DER variants of one structure and diff `-c`, do not guess.
- At runtime (`set ssl cert x.key`) C runs `ssl-passphrase-cmd` again, inside the chroot: as
  root the default one hides the command, so nothing but its `external tool error` shows.
- Killing the `strace` or `setpriv` around haproxy leaves haproxy listening: kill haproxy's pid,
  and look for your port in the next run's `Address already in use`.

## OCSP responses

```sh
cargo build
python3 -I .claude/skills/compare-certificates/scripts/fuzz_ocsp.py "$PWD" <reference dir> <dir of your own> <seed> 5000
```

Each case is a `-c` run over several `bind` lines, crt-lists and crt-stores whose certificates have `.ocsp` and `.issuer`
files: responses well formed or not, in BER forms (indefinite and long lengths, strings in pieces), damaged node by node,
and later lines that fail. About 5000 cases a minute and a half per seed, two seeds side by side. A differing case is
copied to `<dir>/diff-SEED-CASE`: run the two binaries there, one certificate per `bind` line to find the file, then
`openssl ocsp -respin F.ocsp -noverify -resp_text` names the field and type OpenSSL stopped at (3.0 and 3.5 have agreed
so far). A failure inside an embedded certificate shows in the same way, so the fuzzer also tests the certificate parser.

- While the configuration is read `.ocsp` files are cut at 16384 bytes (`trash`), whatever `tune.bufsize` says.
- `asn1_d2i_ex_primitive` takes BOOLEAN, INTEGER, OID, NULL and ENUMERATED in one piece only; `SEQUENCE OF` and
  `SET OF` need not be constructed, a plain `SEQUENCE` must be.

## Responses from a responder

```sh
python3 -I .claude/skills/compare-certificates/scripts/fuzz_ocsp_update.py "$PWD" <reference dir> <dir of your own> 1 60
python3 .claude/skills/compare-certificates/scripts/ocsp_responder.py 18080 <dir with SERIAL.der> <mode file>
```

The first compares the signature checks: responses of every kind of signer, damaged or not, fetched by the update task of
both (`update ssl ocsp-response`, `ocsp-update.httpproxy` to the script). About 200 cases a second; seeds side by side. The
few differences left are which of two failures a damaged embedded certificate gives. The second is a hostile responder for
the update task and `do-ocsp-request`: its modes are in its head.

- `ocsp-update.mode on` gives every certificate with a responder an entry at start; `update ssl ocsp-response` needs one.
- Failed updates log the `<OCSP-UPDATE>` line at once; `ocsp-update.maxdelay` bounds only the next try.

## bind lines and crt-lists

```sh
python3 -I .claude/skills/compare-certificates/scripts/fuzz_bind.py "$PWD" <reference dir> 0 1500
```

Random `bind` lines (`crt`, `default-crt`, `crt-list`, CA files, bundles, directories) and random `crt-list` files. It takes
about two minutes because the reference loops on some lines (below) and each costs the 2 s timeout: run larger counts in the
background. C collects the complaints of one list in a single string that grows while loading goes on, so compare whole
messages, not first lines.

## `@system-ca`

    python3 -B scripts/system_ca.py <reference haproxy> <ours> [preload]

Every line that takes a CA file under the environment keywords. `-c` shows which directory was asked only where it
does not exist; whether the certificates of one are trusted takes a server check or a request (`ssl verify required`
with `sni`, the directory in `SSL_CERT_DIR` holding the CA as `*.pem`).

## Which messages a batch reached

`messages.py` of catch-up has `reached()`/`unreached()`. Run the instrumented `../upstream/ref-cov` with `GCOV_PREFIX` in a
directory of your own; `-c` writes its counts at exit. At run time the reference leaves its directory by chroot and cannot
write them: put `chroot /` into the configuration and end it with SIGUSR1.

- A post check (`REGISTER_POST_CHECK`) does not run with `-c`: compare at start, or in a unit test.
- Errors while servers are prepared can end the run before those of bind lines are printed: give each a file of its own.
- A path too long for a buffer but not for `open()` is made with repeated `./`.

## Traps

- `PEM_read_bio_X509_AUX` takes what follows the certificate inside a block as trust settings; `PEM_read_bio_X509`
  ignores it.
- Some failures queue no error: the message then says `(null)`, or `PEM lib` for a CA file, and loading may go on.
- The output of `ssl-passphrase-cmd` is the pass phrase as it is, newline included: scripts need `printf`, not `echo`.
- The reference never returns from `-c` for `crt /dev/zero`, nor for a second key that the cached pass phrase does not
  open, nor for an unknown `crt-list` word after a warning. Always run it under `timeout`.
- Run `run.sh`-style loops with `${PIPESTATUS[0]}`: a filter after haproxy hides the exit code.

## ML-DSA keys and certificates

`/usr/bin/openssl` (3.0) knows no ML-DSA, and no 3.5 command is built. Keys and certificates come from a throwaway C
program outside the tree, linked with `../upstream/openssl-3.5.10/lib*/libssl.a` and `libcrypto.a`:
`EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65")`, then `X509_sign(x, key, NULL)`. The same program as `s_server` or
`s_client` is the peer. OpenSSL writes the private key as `both` (seed and expanded key); the other forms of its
`ml_dsa_codecs.c` table are made by rewriting the `privateKey` OCTET STRING. Damage them with
`fuzz_pem.py ... --as bind --seed a.pem --seed b.pem`.

## What a CA file's store holds, and in which order

`scripts/cadups.py <ref> <ours> [seed [files]]` makes CA files of repeated certificates and lists, of subjects which
count as one and of `TRUSTED` copies, and diffs `-c`, `show ssl ca-file` and what the CLI adds to such files (seconds).
The order is not that of the file: `PEM_X509_INFO_read_bio()` groups a certificate, a list and a key until one of a
kind it has comes, and the certificate of a group is added first. `X509_STORE_add_cert()` then drops an object only if
it is among those which follow the first of its subject (`server/context.rs: Held`).
