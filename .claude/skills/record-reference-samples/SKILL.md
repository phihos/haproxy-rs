---
name: record-reference-samples
description: Ask the reference haproxy what a sample expression, converter, fetch, ACL or log-format evaluates to (header values and whole log lines), or what it says when refusing one, and compare thousands of cases with the Rust code. Use when adding or changing a fetch, converter, matching method or rule keyword.
---
# Compare expressions with the reference

```sh
python3 -I crates/hap-sample/tests/data/record.py --out /tmp/rec --seed 7 --random 3000 --fuzz 2500
HAP_SAMPLE_RECORDS=/tmp/rec cargo test -p hap-sample --test reference -- --nocapture
```

Without options `record.py` rewrites the committed records next to it. For a new keyword add fixed cases
(`LOG_CASES`, `ACL_CASES`, `value_cases`) and teach `random_cases`/`match_cases` to produce it.

## How the reference is asked

- Messages: `haproxy -c` with the case on one line. `%[...]` in `http-request return hdr a '...'` parses it.
- Values: `http-request return status 200 hdr r0 "%[e0]" hdr r1 "%[e1]" ...`, then one request. A line holds
  64 words, so about 20 per rule. An empty value may leave the header out. End chains with `,hex`.
- ACL results: declare `acl x0 ...` and return `"%[acl(x0)]"`.
- Bodies, response fetches and TCP payloads are `exchange.py`, below.
- Fetches that depend on the request target get one request each (`TARGETS`); the proxy normalizes
  absolute targets first (default or empty port, missing path), so replay through the H1 parser.
- Regexes work on bytes: include non-ASCII values and patterns.
- Binary input for parsers (protocol messages, packets): send it as base64 in a header,
  `set-var(txn.b) req.hdr(x),b64dec`, and return each `var(txn.b),conv` with and without `,hex` (the second shows
  the type). The argument-checked expressions can be drawn anew per process; a minute gives 100,000 messages.
- "Not there yet" (`MAY_CHANGE`) shows over TCP only: `acl x req.payload(0,0),conv -m found`,
  `tcp-request content accept if x`, `tcp-request content reject`, a server that sends a byte, and the message
  in chunks 0.1 s apart. Compare at which chunk the connection passes or closes, or that the inspect delay ran out.

## Whole log lines (`lines.tsv`, `--lines N`)

For aliases, encodings (`+json`, `+cbor`), `+M`, merged spaces and truncation; a header value cannot show them,
because `http-request return hdr` forces the HTTP encoding, which silently disables `%{+json}o`.

- `log stdout format raw local0`, one `log-format` per frontend, 40 frontends a process, one request each.
- The sender strips trailing NUL and newline bytes, and a CBOR line may hold any byte: compare hex.
- After each case, a request to a frontend whose format is `END` marks where its line stops, also when it
  logged nothing. `-q` silences the log on stdout too, so do not pass it.
- Lines are 1023 bytes at most: long literals near that length probe the truncation rules.
- At log time of a returned response: `%ts` is `LR`, `%OG` `txn_close`, `%rt` counts all requests from 0,
  timers are 0 or -1. Leave out what varies (client port, pid, dates, non-negative timers).
- A renderer test needs no stream: implement `LogContext` on a struct (tests/reference.rs).
- After a change to how a stream's line is made, compare running proxies too:
  `python3 -I .claude/skills/record-reference-samples/scripts/lines_live.py <ref>/haproxy target/debug/haproxy 1 3000`.
  `--lines` of `record.py` takes more than two minutes above a few hundred: run it in the background.

## Bodies, responses and TCP payloads (`data/exchange.py`, `tests/exchange.rs`)

```sh
python3 -I crates/hap-sample/tests/data/exchange.py && cargo test -p hap-sample --test exchange
```

`record.py` sends one request without a body and has no server. `exchange.py` adds a request body, a server whose
response it chooses, and TCP frontends that are sent raw bytes (a real ClientHello comes from `ssl.MemoryBIO`).
Add a message or a case to its lists; a new `Context` method needs its stand-in in `tests/exchange.rs`.

- Request values: `set-var-fmt(txn.rN)` while the request is there, shown by `http-response set-header`.
- `res.hdrs` shows what earlier `set-header` rules added: make it the first case.
- The proxy removes `Connection: close` from both messages before rules see them.
- TCP values: `tcp-request content set-var-fmt(sess.rN) ... if WAIT_END`, then `log-format` with `,hex`, on a
  `log stdout len 65535` line; the default length cuts silently.
- Default ACLs (`WAIT_END`, `RDP_COOKIE`, ...) are not words of an `acl` line: ask `%[acl(WAIT_END)]`.
- `url32` hashes the query, `base32` does not. `worker_id` is random in every process.

## Stick tables (`data/record_tables.py`, `tests/tables.rs`)

```sh
python3 -I crates/hap-sample/tests/data/record_tables.py && cargo test -p hap-sample --test tables
```

Values with state: one running proxy, a sequence of requests which track keys and evaluate `table_*`, `sc*_` and
`src_*`, and `show table` of every table at the end. Larger runs: `--seed N --requests 1500 --out FILE`, then
`HAP_TABLE_RECORDS=FILE`. Rates over `1d` and `expire 1h` make the values independent of when they are read. The
replay emulates what tracking counts; a runtime which tracks itself can be held to the same file over HTTP.

- A header built by `http-request return hdr` has control bytes as `%XX`, other bytes as they are.
- `-c` refuses `track-sc` whose key type cannot be the table's: generate only convertible pairs.

## Signatures, tokens and other converters that take keys

One proxy, one rule that returns every expression, and the inputs in headers copied to variables
(`set-var(txn.k) req.hdr(k)`, binary ones with `,b64dec`; a JWK with `req.fhdr`, which keeps commas), so that
thousands of tokens need no reload. Send the same request to both and compare the headers: return codes, not only
success.

- `jwt.decrypt_alg_list` takes one argument, its names separated by colons (`ALL` is simplest). With spaces only
  the first counts, and nearly every token fails on both sides, which looks like agreement.
- A run that was broken off leaves its haproxy on the port, and the next one shares it (`SO_REUSEPORT`): the answers
  of the reference become random. `pgrep -af` for your own before believing a flaky difference.
- Damaged keys show more when OpenSSL itself is asked than through haproxy, at thousands per second: a throwaway C
  program (not in the tree) linked against the reference's `libcrypto.a` that reads hex lines and prints whether
  `PEM_read_bio_PUBKEY` gives a key, against a throwaway test in `jose/verify.rs` over the same file. Flip bytes in
  the first 40 bytes, where the framing is.
- A broken JWK of an RSA key is not the same as a broken PEM file: spoil each of `p`, `q`, `dp`, `dq`, `qi`, `d` in
  turn with zero, even, random and over-long numbers.
- Python's `cryptography` is installed and signs, encrypts and derives; `openssl genpkey` makes the key types it
  cannot (RSA-PSS with `-pkeyopt rsa_pss_keygen_md:` and the like, brainpool). Count what succeeded on the
  reference, or a generator that makes only broken input passes.
- Keys named by a variable must be loaded: `crt-store` with `load crt "x.crt" key "x.key" jwt on`, and a public key
  file by naming it literally in a rule that never matches. A literal path loaded before the `crt-store` line makes
  the store refuse the name.
- A JSON key written into a configuration needs `"%[...,jwt_decrypt_jwk('{\"kty\":...}')]"`: `\"` inside double
  quotes, or the quotes are gone before the converter sees them. `$` in a JSON path is `\$`.
- What a certificate gives changes over the CLI (`commit ssl cert`, `add`/`del ssl jwt`, `new`/`del ssl cert`):
  run the same command list against both with a `stats socket` and ask the same tokens after each step.

## Keyword tables

`crates/hap-sample/tests/keywords.rs` holds the registry and the ACL keywords to C's tables: names, argument types and
minimum, input and output types, use bits, and whether there is an argument check. After an upstream change:

```sh
python3 -I .claude/skills/record-reference-samples/scripts/keyword_tables.py <reference dir> > crates/hap-sample/tests/data/keywords.tsv
```

A keyword that only needs declaring is `later_fetch`; its argument check is
written at once, so that `-c` is exact. `strict.py <ref> target/debug/haproxy fetch:` (and `conv:`) takes seconds but
tries no plausible arguments: for a check, compare thousands of random argument lists in all three places (request,
response, `log-format`; log formats are compiled after reading, so late name resolution shows there). The index check
of `sc*_gpc` in a `log-format` makes C print a second alert from freed memory: not a difference to chase.

## Before believing a difference

Run the case alone. Results that change with the neighbours are C reusing memory:

- `has_ctl` without parentheses writes its mask into the shared empty argument list, after which every
  keyword used without arguments sees it (hashes turn on avalanche).
- `utime`, `http_date` and the other date converters give the zeroed year 1900 for 0 until four other instants
  fill the thread's cache (`get_gmtime`, one for local time too), then 1970. The port does the same
  (`conv/time.rs` `converted`); the recorder drops the answers that change once the cache is warm. Whoever adds a
  place which makes a date calls `hap_sample::date_converted` there.
- `iif` leaves its string's size unset; `json` and `be2hex` after it then succeed or fail at random.
- Real quirks that look like this and are reproduced: `le2dec` shifts an `int`, `-m len` compares unsigned.

## Keywords the runtime does not answer

A `Context` method that `hap-proxy` does not implement gives nothing in silence, and nothing refuses the keyword at
start any more: implement the method before you call a fetch done (`later_fetch` declares one which gives nothing).
Internal state which ours does not have (`debug_str`, `show fd`) is printed in C's layout with what is known and
zeros or `(nil)` for the rest (`fetch/debug.rs`). Another agent's branch is read with `git diff main...<branch>`
from your own worktree (git in theirs is refused).
