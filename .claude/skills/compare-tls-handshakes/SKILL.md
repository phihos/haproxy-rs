---
name: compare-tls-handshakes
description: Run the same TLS handshakes (SNI, versions, suites, groups, sigalgs, ALPN, client certificates, resumption) against the reference haproxy and ours and diff what openssl s_client sees and what gets logged; load test a TLS bind line or TLS to servers. Use for any work on TLS termination or TLS to servers: crates/hap-tls/src/server and client, hap-net's tls.rs, hap-proxy/src/tls and server/tls.rs.
---
# Compare TLS with the reference

```sh
cargo build
python3 -B .claude/skills/compare-tls-handshakes/scripts/handshakes.py            # all cases, under 10 minutes: run in parts
python3 -B .claude/skills/compare-tls-handshakes/scripts/handshakes.py sni alpn   # by name parts: sni, alpn, neg, cert, resume
python3 -B .claude/skills/compare-tls-handshakes/scripts/handshakes.py -v cert-crl
python3 -B .claude/skills/compare-tls-handshakes/scripts/stress.py target/debug/haproxy 500 1   # load; binary, clients, seed

# Keys, groups, signatures and suites beyond the common ones (P-521, rsassaPss, DHE, ffdhe), both directions
python3 -B .claude/skills/compare-tls-handshakes/scripts/algorithms.py [-v] [name-part ...]

# Which client certificates are accepted, and with which alert the others are refused (needs `cryptography`)
c=.claude/skills/compare-tls-handshakes/scripts/certificates.py
python3 -I $c ../upstream/ref/haproxy target/debug/haproxy                                  # the fixed cases
python3 -I $c ../upstream/ref/haproxy target/debug/haproxy --only-random --random 1 400     # random chains and lists
python3 -I $c ../upstream/ref/haproxy target/debug/haproxy --only-signatures               # SHA-1, MD5, odd encodings, levels
python3 -I $c ../upstream/ref/haproxy target/debug/haproxy --signatures --global-level 3   # every case at one level, 0 to 5
python3 -I $c ../upstream/ref/haproxy $PWD/target/debug/haproxy --signatures --save $PWD/crates/hap-tls/src/server/testdata/certificates
```

The recorded cases for the unit tests are saved with `--signatures` (for servers: `--server --signatures --save`). What
`KNOWN` in the script names is taken by the reference and refused by us, and not saved. Both directions of the matrix
matter: `!!` (only ours accepts) must be empty at every level.

```sh
# Keys and signatures against each security level on a `bind` line, and `signature_algorithms_cert` (4 minutes)
python3 -B .claude/skills/compare-tls-handshakes/scripts/levels.py ../upstream/ref/haproxy target/debug/haproxy [name-part]
```

A context's level (`@SECLEVEL`) acts during the handshake too, not only when files are loaded: on what is signed and
offered, on the key shares of a client (at level 5 the reference cannot say hello with the default curves), on the keys
of the certificates as they are sent (`internal_error`) and on TLS 1.2 tickets. A level applied only at load looks right
until a line has `@SECLEVEL`. `s_client` has no option for `signature_algorithms_cert`: the script appends it to a
captured ClientHello and reads the first answer alone, which is enough for what the server refuses. `algorithms.py`
takes its ports from the system one at a time and may give two frontends the same one; differences whose log names
another frontend are that, run it again.

## Groups, ML-KEM, and an `openssl` which has them

```sh
s=.claude/skills/compare-tls-handshakes/scripts
$s/openssl35.sh /tmp/x/openssl35                                  # once, a minute: the system's 3.0 has no ML-KEM
python3 -I $s/groups.py /tmp/x/openssl35 BINARY server            # also client, bad, random SEED COUNT
PEER=BINARY2 python3 -I $s/groups.py /tmp/x/openssl35 BINARY quic # and peer (TCP); cost N (release, quiet.sh)
```

Run each mode for the reference and ours with `catch-up/side.py` and diff the files. `client` reads the bytes of our
ClientHello (groups and key shares), `bad` cuts and changes the key shares of real handshakes in both directions.
Expected: we offer no X448; to a server with a wrong share of a KEM C says `internal_error` where rustls says
`illegal_parameter`; the alert of a client after a ServerHello which only fails to decrypt is encrypted with rustls.
Python's `ssl` is the system's OpenSSL, so `hscost.py` cannot speak the new groups: use `cost`.

- To run a reference VTC that the gates leave out for its `feature cmd` line, copy its directory, drop the line, and
  link `certs` (a relative symlink) to the reference's `reg-tests/ssl/certs`: `testdir` is the copy's.
- Two listeners of a comparison on one port share its connections and it looks like a random difference: keep the
  ports a script has given out.

## Is a slow start the signature?

A full RSA-2048 handshake costs 2.3 times as much signing here (no AVX-512 IFMA in graviola). Before looking for anything
else behind a slow storm of handshakes, give the reference the same signing speed: `OPENSSL_ia32cap=:~0x200000` in its
environment hides IFMA from its OpenSSL (about 300 us more per handshake, as `hscost.py` shows).

```sh
s=.claude/skills/compare-tls-handshakes/scripts
q=.claude/skills/catch-up/quiet.sh
$q python3 -I $s/firstsecond.py C=REF new=BINARY --control --bins   # h2load's first second; --cert with an ECDSA key
$q python3 -I $s/together.py C=REF new=BINARY [--resumed] [--cert FILE]   # 400 at once, requests beside
python3 -I $s/hsmem.py C=REF new=BINARY                              # memory of a connection stopped in its handshake
```

- Seen with item tls-first-second: with RSA the requests of the first 50 ms wait for the handshakes of the other
  connections (their client's Finished stands behind every ClientHello in the line, in both programs), and the slowed
  reference is slower there than ours; with ECDSA or resumed sessions there is no gap. A handshake takes three turns in
  both: C's first finds nothing at accept, ours one behind the flight.
- Under other people's builds the p999 of one run of the first second goes from 8 to 90 ms for either program: take six
  runs or more and read all of them.

## What is resumed

```sh
s=.claude/skills/compare-tls-handshakes/scripts
python3 -B $s/resume.py ../upstream/ref/haproxy target/debug/haproxy            # 1900 cases, 5 minutes
python3 -B $s/resume.py ../upstream/ref/haproxy target/debug/haproxy random 7 1500
$s/openssl35.sh /tmp/x/openssl35    # once
python3 -B $s/resume.py ../upstream/ref/haproxy target/debug/haproxy --quic /tmp/x/openssl35 random 31 150
```

- A session of one bind line and name is offered to another; `!!` (only ours resumes) must not appear. Run it for
  any change of `server/resume.rs`, of the context of an instance or of the ticket keys, and add a line to
  `VARIANTS` for a new setting of a `bind` line.
- OpenSSL resumes under any server name: the context of the certificate (`ssl_set_session_id_context()`) and the
  ticket keys, those of the bind line's `SSL_CTX` or of `tls-ticket-keys`, decide. TLS 1.2 then reports the name of
  the first handshake (`ssl_fc_sni`).
- `resume.py REF OURS rotate [0]` offers sessions again after each `set ssl tls-key`.
- What still differs, ours being the one which makes a full handshake: a line which would choose another suite for
  the hello than the session's, such as one with other `ciphers` (TLS 1.2; rustls chooses first and asks then).
- rustls takes early data only with sessions kept in the cache: a line with `allow-0rtt` keeps them there sealed with
  its ticket keys, so that they stand for C's tickets (`server/resume.rs`).
- rustls does not acknowledge a server name which is an address, so a client keeps none with its session and
  `s_client` sends early data under another name, which it refuses to do with C: not a fault of the second handshake.
- HAProxy as a client offers no session under another server name than its own: to try that, use `s_client` (also
  `-quic` of 3.5). Over QUIC, `s_client` waits for the server's idle timeout, so keep `timeout client` short, and take
  UDP ports by UDP: a port free for TCP may be in use.

## Handshakes beside requests

```sh
.claude/skills/catch-up/quiet.sh python3 -B .claude/skills/compare-tls-handshakes/scripts/beside.py \
  C=../upstream/ref/haproxy old=BINARY new=BINARY --est h1-clear,h2-tls --hs 0,500,1000 [--quic --hs 100,400]
```

- How long requests of established connections take while new connections arrive; the two kinds of load are two h2loads.
- `h2load -r N` makes N connections at the start of each second, which measures a burst: the script spreads them with
  `--rate-period=20ms`, so rates are multiples of 50.
- C runs one handshake step of a thread between two polls (`TASK_HEAVY`); ours waits for its turn in
  `hap-net/src/tls/turn.rs`: a task calls one waiter after the other, a poll apart. Whatever new computes for a
  handshake, TCP or QUIC, waits for a turn, then computes before it waits for anything else. Do not make the line wait
  for the one who has the turn: a handshake future which is not polled (a branch of a `select!`) would stop them all.
- Deferred wakers of tokio run last in, first out: a task which yields in a loop does not count polls.
- `tokio::task::yield_now()` runs the caller again after the driver has been polled, behind what that woke:
  `h1::back_of_queue()` does not wait for the poll.

## Clients which leave, and refused key shares

```sh
s=.claude/skills/compare-tls-handshakes/scripts
python3 -I $s/halfclose.py BINARY 50            # half-closes, resets and closes beside queued handshakes
python3 -I $s/groups.py /tmp/x/openssl35 BINARY bad      # also bad12: the ClientKeyExchange of TLS 1.2
```

- With `option abortonclose`, the default of a frontend for this, C peeks behind every read of a handshake
  (`CO_RFL_TRY_HARDER`, `raw_sock_to_buf`) and drops what it read if the peer's end follows. A comparison with a
  client which closes right after what it sends is a race in C too: run the reference twice.
- A key share or point which the exchange refuses is named in the log by OpenSSL's error, which depends on the
  group, the version and what is wrong: `hap-tls/src/server/keyshare.rs`.

## What the fetches say

```sh
s=.claude/skills/compare-tls-handshakes/scripts
python3 -I $s/samples.py ../upstream/ref target/debug/haproxy          # matrix (verify, ignore-err, CRL, resumption) and split hellos
python3 -I $s/certfuzz.py ../upstream/ref $PWD/target/debug/haproxy 3  # odd names, alternative names, policies, dates
```

A new `ssl_*` fetch is a name in `samples.py`. Differences that are expected there: an RSA client key of 1024 bits with
`crt-ignore-err` (rustls cannot check its signature), and `ssl_fc_extlist_bin` of a client which resumes after an ignored
verification error (C gives it a ticket it will not take, we give none, so only C sees `pre_shared_key`).

- What rustls does not say is in the plaintext of the handshake (`hap_tls::hello`, fed by `hap_net::Transcript`) or in
  its `KeyLog` (`server/keys.rs`). The resumed group of TLS 1.2 is kept with the session (`server/resume.rs`).
- `hap-tls/src/x509/objects.rs` (OpenSSL's object and cipher names) comes from `scripts/objects.sh
  ../upstream/openssl-3.5.10 <file>`: rerun for a new OpenSSL version.
- OpenSSL's reading of a certificate is stricter than a lax decoder in odd places: an alternative name that does not
  decode (a `VisibleString` inside a `directoryName`, an empty INTEGER in an `otherName`) makes the whole certificate
  invalid for verification, and strings may come in constructed pieces.

`pki.sh DIR` makes the certificates (CA, intermediate, expired, revoked, CRLs, a crt-list); frontends and cases are
two tables at the top of `handshakes.py`. A new setting is one line in each.

Differences that are expected (rustls, not yet served): groups and suites which
neither rustls-graviola nor `hap-tls/src/crypto` has (static RSA, CBC); a CertificateRequest of ours names neither
`rsa_pss_pss_*` nor SHA-224; `certificate_required` instead of `handshake_failure` without a certificate in TLS 1.2; the
list of signature algorithms in a CertificateRequest. Before reading a difference as one of ours:

- A TLS 1.2 client whose `-curves` the line has none of still succeeds with the reference, with static RSA (no
  `Server Temp Key`): leave those out of a random comparison of groups.
- A client which cannot go on after its own check sends an alert and closes; the reference logs `unexpected message` or
  `Connection closed during SSL handshake` by chance. Count the two as one.
- At level 4 or higher with no shared key share, the reference says `no suitable key share` and ours names the
  signature algorithms: the order of the two checks differs.
- `s_client -curves` without the curve of an ECDSA certificate fails in TLS 1.2 with both: add the curve to `-curves`,
  also for `s_server` and on `server` lines.

`traces.py <ref> <ours> names [<openssl 3.5>]` compares how the lines name the server for odd names, with and without
`strict-sni`. Refused handshakes differ from the reference against itself in the flag `0x40000` of the last two lines;
names which rustls cannot parse (`a..`, `.a.test`, a label over 63 bytes) are its own refusal.

`stress.py BINARY 400 SEED` with `EARLY=1 ROUNDS=4` puts `allow-0rtt` on its lines and replays recorded first flights
with early data between its other clients; run the reference beside it (`side.py`) and compare the growth of VmRSS.

OpenSSL takes early data with a ticket only if the age the client gives fits, so on a loaded machine the reference's
`earlydata.py` says `rejected` where it says `accepted` alone: compare the two binaries one after the other.

For what a `server` line signs with, run `s_server -Verify 3 -client_sigalgs LIST -www` and read `Peer signing digest`:
the reference takes the first of the server's list that it has, not its own first.

## TLS to servers

```sh
s=.claude/skills/compare-tls-handshakes/scripts
python3 -I $s/servers.py ../upstream/ref/haproxy target/debug/haproxy [name-part]   # answers, stats, logs
python3 -I $s/serversresume.py ../upstream/ref/haproxy target/debug/haproxy        # resumption by thread, name, restart
python3 -I $s/serversload.py target/debug/haproxy 1 30   # 4 threads: does a request cross to another name?
python3 -I $s/serversretry.py ../upstream/ref/haproxy target/debug/haproxy          # retries, redispatch, replays, queues
python3 -I $s/serversamples.py ../upstream/ref/haproxy target/debug/haproxy [name-part]  # ssl_bc_*, ssl_s_*, bc_err
python3 -I $s/certificates.py ../upstream/ref/haproxy $PWD/target/debug/haproxy --server [--only-random --random 1 250]
python3 -I $s/certificates.py ... --server --save $PWD/crates/hap-tls/src/client/testdata/certificates
```

- The default `balance` of the reference is `random`: give a backend `roundrobin` before comparing which server is asked.
- Two differences `serversretry.py` shows are there without TLS too: `cli_abrt` after a client leaves while connecting,
  and `connect`/`reuse` after a request is replayed for a reused connection.
- `--server` presents each case's chain by a Python server and adds the names: `sni`, `sni-auto`, `verifyhost`, wildcards,
  addresses, CN and SAN. Expected: no `!!`; under "server name differs" only addresses, which rustls does not send as SNI.
- The reference keeps a session per server *and thread*, and hands client connections to its threads in turn: compare
  resumption and reuse with `nbthread 1` (`servers.py` does).
- `verify none` still refuses what cannot be read and a bad handshake signature, and in TLS 1.2 an ECDSA certificate
  whose `keyUsage` lacks `digitalSignature`; `verifyhost` does nothing with it; `sni` wins over `verifyhost`.
- A missing client certificate in TLS 1.3 shows after the handshake: the reference's retries then vary from run to run.
- `openssl s_server` without `-quiet` sends a KeyUpdate on the line `k` of its stdin, which shows whether an idle
  connection survives one. Python's `ssl` with `suppress_ragged_eofs=False` tells `close_notify` from a bare close.

## kTLS, and a kernel to have it in

The container's kernel has no `tls` module (and no IPv6), and the reference's OpenSSL is built `no-ktls`, so it
never hands anything over although `-vv` says `+KTLS`. Both are got round:

```sh
s=.claude/skills/compare-tls-handshakes/scripts
$s/ktls-reference.sh                                   # once: /var/tmp/haproxy-rs-ktls-ref/haproxy-ktls
$s/vm.sh [-t SECONDS] COMMAND...                       # as root in the same directory, in a VM with tls and IPv6
$s/vm.sh python3 -I $PWD/$s/ktls.py BINARY [--off] [case-part ...]   # data, closes, control records, splice, logs
$s/vm.sh python3 -I $PWD/$s/ktls.py BINARY load        # good, stalled, reset and half-closed connections; VmRSS, fds
python3 -I $s/bulk.py OURS_RELEASE REFERENCE           # CPU per GB of bulk TLS (under quiet.sh)
```

- `vm.sh` (QEMU without KVM, an Ubuntu kernel, the root file system over 9p): what the guest writes is thrown away,
  so results go to stdout; one VM at a time; `VMKERNEL=linux-image-7.0.0-56-generic` for another kernel. A script
  file instead of `sh -c`. It is many times slower than the host: watchdog warnings of long copies are that, on both.
- `/proc/net/tls_stat` (`TlsTxSw`, `TlsRxSw`, `TlsDecryptError`) says whether the kernel had the records.
  Ours counts one more the first time it meets a cipher: it tries the cipher on a socket pair of its own first.
- A kernel older than 6.14 cannot change keys: a KeyUpdate from the peer ends the connection, with both.
- C sends the KeyUpdate it owes with its next `SSL_write`, so not while it splices.

## Speed, and keys made by hand

```sh
s=.claude/skills/compare-tls-handshakes/scripts
python3 -I $s/hscost.py REF OURS --count ir --out DIR ec-X25519   # instructions per handshake, full and resumed
.claude/skills/catch-up/quiet.sh python3 -I $s/hscost.py REF OURS -n 1000   # CPU time per handshake, release builds
python3 -I $s/idlemem.py REF OURS                                 # memory of an idle connection, clear and TLS
CLIENT=tls python3 .claude/skills/compare-http-exchanges/scripts/icount.py BIN keep ir 2000   # and CLIENT=plain
```

- Under valgrind graviola refuses to start (valgrind hides ADX): build with `VALGRIND_BUG_494162=1 cargo build
  --profile quick`. haproxy under callgrind needs `chroot /` in `global`, or `callgrind_control` never returns.
- callgrind hides AVX-512 from both, so RSA and AES-GCM count the same there and differ in CPU time: OpenSSL signs RSA
  with AVX-512 IFMA, graviola does not.
- To build two versions that way, give each its own `CARGO_TARGET_DIR`: with one for two worktrees, cargo takes the
  second for built already (same package paths relative to the workspace, older files) and you measure one binary twice.
  `cmp` them first.
- What was large and ours in a handshake or a read, all found by `icount.py sum DUMP N calls`: a cipher list parsed per
  ClientHello, secrets formatted that nobody asked for, and a caller's buffer of 16 kB zeroed by every read
  (`ReadBuf::initialize_unfilled`; rustls' `fill_buf` needs none), which was 100k instructions of every TLS request.

- A handshake of a release build costs less CPU than the reference's here; bulk transfer more (records and the AES-GCM of
  the two libraries). `rsa` takes 2.4 ms for an RSA-2048 decryption and 0.25 ms to build the key, OpenSSL 0.6 ms for
  both: microbenchmarks in a temporary `#[test]` with `cargo test --release -p hap-tls` tell them apart in seconds.
- Where bulk CPU goes: `scripts/bulkwhere.py perf BINARY [--h2] [--clear] [--upload]` (us per MB by cipher, record
  layer, copies, kernel), `calls` (system calls and record sizes) and `copies` (who calls memcpy, by gdb). `valgrind`
  runs no AVX-512, which both AES-GCMs use; `perf` does work after `apt-get install linux-tools-generic`, with
  `-e cpu-clock` (no PMU). The kernel's share moves by 100 us a MB between runs: compare the user-space parts.
- `scripts/records.py BINARY` lists the record lengths a client gets; `scripts/late.py BINARY` when the pieces of a
  message which pauses arrive. The second is where a `MSG_MORE` which is lost shows (`CO_SFL_MSG_MORE` goes through the
  reference's TLS layer to `send()`), and with it a segment and a wake-up for every record of a download; under kTLS the
  record sizes show it too.
- What the ciphers cost alone, seal of 16 kB, MB/s on this machine (Sapphire Rapids), OpenSSL 3.5 and graviola 0.4.6:
  AES-128-GCM 13.0k and 10.8k, AES-256-GCM 11.1k and 9.1k; without VAES/AVX-512 5.1k/4.6k and 4.4k/3.8k;
  ChaCha20-Poly1305 2.9k and 1.0k (without AVX-512 1.6k). RustCrypto's `chacha20poly1305` 0.11 does 1.0k too.
  Hide the features from OpenSSL with `OPENSSL_ia32cap=':~0x600c0230000'`; `openssl35.sh` builds the program which
  has `speed`. Graviola reads a variable only in builds with debug assertions, which halve its speed: to take its
  other path, patch `HaveAvx512ForAesGcm::check()` in a copy used by a bench of your own.
- Crafted RSA JSON web keys: send the key in a request header (`req.fhdr`), as `str()` cannot take its commas. Which
  keys OpenSSL still decrypts with follows from `rsa_ossl_mod_exp()`: its result by the theorem, else with `d`.
- `valgrind` cannot write its file under haproxy's lowered descriptor limit.

## What is worth knowing

- OpenSSL's `s_client -cipher DHE` names no elliptic curve group, only ffdhe ones, and rustls picks a DHE group for
  TLS 1.2 without asking whether it is usable for that version: a server's provider must hold the DHE suites only
  with parameters of the context (`server::choose_for`).
- DH parameters of a test: `openssl genpkey -genparam -algorithm DH -pkeyopt group:ffdhe2048`, at once;
  `dhparam -dsaparam` writes `X9.42 DH PARAMETERS`, which the reference does not read.
- A release build of an older commit and one of the worktree in the same `CARGO_TARGET_DIR` do not rebuild each other:
  `touch` the sources before the second, or both binaries are the first one.
- `@SECLEVEL=n` in the ciphers of a bind or server line (also from `ssl-default-*-ciphers`, or a crt-list entry) sets the
  level its certificates are verified at, over `ssl-security-level`. It is the way to have many levels in one process.
- A certificate with a signature Python's `cryptography` will not make (SHA-1, MD5, wrong padding, extra parameters):
  build it with SHA-256, then replace the `AlgorithmIdentifier` in `tbsCertificate` and sign the new bytes (`Signed` in
  `certificates.py`). Python's `ssl` presents it with `set_ciphers('DEFAULT:@SECLEVEL=0')`.
- OpenSSL ignores the parameters of a certificate's signature algorithm, takes no signature whose BIT STRING has unused
  bits, checks the digest of certificates against the level (not of the anchor's own, and never of a list: a list
  signed with MD5 counts at every level).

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
- `serversamples.py`: expected `!!` are `midhello` (rustls verifies a TLS 1.3 certificate only at the `CertificateVerify`,
  so `ssl_s_*` is empty), `short` (a made-up message whose OpenSSL reason is not mapped), `plain-tcp` (`bc_err` of errors
  after the connect in `mode tcp`) and now and then `send-proxy` (C says `ERESET` or `SSL_HANDSHAKE` as the reset comes). A new fetch about the
  server connection is a name in `NAMES` or `SIZES`.
- A peer which refuses the first record of a flight closes before a second `send`: OpenSSL writes a flight at once, so
  do the same (`Recorded::write_vectored` in `hap-net/src/tls.rs`), or the peer's alert is lost to a write error now and
  then. Gathering data writes too fills the socket buffer and leaves no room for `close_notify`.
- A value logged about a connection outlives it: C logs with the connection still attached, also after the request has
  put it back in the pool or the handshake failed. A test must read the log line, not only the response headers.
- A fetch which stops being refused at the start has to be answered by every `Context` that may evaluate it, or it gives
  nothing where C gives a value: the stream, the checks (`checks/context.rs`) and the failed session of the logs. In a
  check rule the server connection fetches read the check's own connection; to see that in the reference, the rules need
  `http-check connect ssl` (an explicit `connect` without `ssl` speaks plain text to an `ssl` server).
- Early data: `scripts/earlydata.py <binary> <port> <reference dir>` on each binary, then diff. A replayed first flight
  is the cheap load too (no TLS of the client's own), as both serve it. To go over the server's limit, raise
  `max_early_data` in the saved session (`02 02 3c 00` in its DER), or `s_client` refuses to send that much. Run the
  reference twice before believing a difference in `Early-Data` or in the log of a handshake that was not finished.
- Early data to servers: `scripts/earlyservers.py <binary> <port> <reference dir> seq fail fresh client big load`.
  What C does depends on the session: with one which takes no early data, or none, the request still counts as sent, so
  HTTP/1 does not hear of a failed handshake before `timeout server`. Compare `fresh` as well as `fail`.
  `scripts/earlydown.py <binary> <port> <reference dir>` takes the server away instead: the HTTP/2 multiplexer has
  the request before there is a connection, so a refused or slow connect is a failed response there (502 `SH`, 504
  `sH`) and not one of `retry-on conn-failure`.
- A haproxy left over from a killed script goes on listening beside the next one (`SO_REUSEPORT`) and takes part of its
  connections and log lines; missing or odd lines mean this first. Start haproxy from the script itself, not under a
  `timeout` wrapper, and kill it in `atexit`.
- `generate-certificates` without `tune.ssl.default-dh-param`: the handshake which makes a certificate fails in the
  reference ("dh key too small"), but not every time, so a comparison needs `default-dh-param 2048` or it chases ghosts.
- Finished messages (`ssl_fc_unique_id`): `s_client -msg` and `s_server -msg` print them, in both versions.

- RSA-2048 signatures: graviola takes 705 us, OpenSSL 3.5 397 us with AVX-512 IFMA and 673 us without
  (`openssl speed rsa2048`, the latter with `OPENSSL_ia32cap=:~0x200000`): the gap of a full handshake is that one.

## Differences of `handshakes.py random` which rustls leaves (see `docs/DEVIATIONS.md`)

About one case in ten: `alert 116` where C has `alert 40` (a client certificate missing before TLS 1.3), and no
handshake where C picks a CBC or static RSA suite (`-cipher AES128-SHA`, `ECDHE-RSA-AES128-SHA256`, or a client which
offers nothing else). Sort these out first. What the server says to a first record which is no ClientHello is easiest
to see with raw bytes from a socket; a `-curves` list without a group of TLS 1.3 makes `s_client` send only an alert.

`traces.py <ref> <ours> <lo> <hi>` (or `show <seed>`) compares the lines of `trace ssl` over random connections, on a
bind line and to a TLS server: handshake, reads, writes, `close_notify`, errors, close. It leaves out what follows the
pattern of reads (reads which found nothing, turns of the I/O callback, repeated waits of a handshake); `STRICT=1` keeps
them. A large body is read and written in other pieces than C's. `LEVELS=012345` of `handshakes.py` includes data and
developer. Not written by ours: the first turn of a handshake which finds no ClientHello yet (and its `Read early data
error`), and anything of a connection accepted before `trace ssl` was first started. A version refused by the bind line
shows the flag `0x40000` in about one run of three of the reference itself (the client closes before C has drained).
A certificate and an OCSP response for the stapling lines:
`openssl ocsp -reqin .. -ndays 2` on a one-line `index.txt`, next to the PEM as `<pem>.ocsp` and `<pem>.issuer`; a
response without `-ndays` or `-nmin` of at least 5 is dropped at load.

## Which error OpenSSL names when several apply

A `bind` line decides in this order, and a random case that hits two shows only the first. TLS 1.3: version
(`supported_versions`, not the suites offered), suite (`no shared cipher`), group (`no suitable key share`), shared
signature algorithms, a signature for the key. TLS 1.2: version, shared signature algorithms, then suite, group and key
together as `no shared cipher`. A security level which removes every suite of a version keeps the version: test `bind`
and `server` lines with `ciphersuites TLS_AES_128_CCM_8_SHA256` and `ciphers ECDHE-ECDSA-AES128-CCM8` alone.

- `openssl s_server` refuses its own `-dhparam` below the level unless its `-cipher` ends in `:@SECLEVEL=0`.
- rustls takes only the DHE groups it is given (RFC 7919 ones) from a server: random parameters differ by design.
- The hash an ECDSA client key signs with shows only against `s_server -trace -client_sigalgs ...` without SHA-1 and
  PKCS#1 entries; test it with TLS 1.2 alone, both versions, and TLS 1.3 alone.
