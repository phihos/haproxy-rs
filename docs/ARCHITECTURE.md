# Architecture

Binding for every change. Behaviour comes from C HAProxy at the commit pinned in
`port/upstream.json`; structure comes from here.

## Rules

1. **Observable behaviour is identical**: configuration language, messages, exit codes, wire bytes, logs,
   CLI and stats output, defaults, limits, timeouts. Where Rust-only dependencies leave no alternative,
   the difference goes into `docs/DEVIATIONS.md`.
   **Mistakes of C are copied too.** This is the owner's standing decision, so nobody asks again: what looks like a bug, an
   oversight or a setting without its effect behaves here as it does there, also where that is less safe. What C does decides,
   not what its code or documentation seems to mean. When upstream repairs it, the repair arrives as a commit to port.
   The only limit is rule 4: where the reference crashes, never returns, uses memory that is freed or not initialised, or grows
   without limit, there is no result to copy. Ours then does the nearest sound thing, and `docs/DEVIATIONS.md` says so.
   The repository is public: a mistake a remote peer could use, or one that leaves a protection without effect, is copied
   without a word about it in code, tests, commit messages, items, skills or `docs/`. It goes into the report, marked private,
   and the coordinator writes it into `.git/private-findings.md`.
2. **Rust-only dependencies.** No crate that compiles or links C, directly or transitively. `libc`, `nix`
   and `socket2` are bindings to the system's libc and are fine. Checked against the crates that
   can be built on any platform (`cargo tree --target all`); names that are only in `Cargo.lock` are never built.
3. **Unknown is an error.** An unimplemented keyword is rejected exactly as C HAProxy rejects an unknown one.
   `-vv` and `feature()` list a feature only once it works.
   **The parser is exactly as strict as C's.** The same configuration gives the same warnings and errors: same texts, order,
   file and line, exit code, and the same decision to start or not. Being more lenient is as wrong as being stricter. This has
   priority over convenience and structure. Where a setting is understood by C but cannot take effect here, it still parses
   and complains as in C, and the missing effect is listed in `docs/DEVIATIONS.md`; a difference in messages is not acceptable
   as a deviation.
   Configuration may be parsed before the part it controls exists. Then `-c` answers as C does, but a start refuses: the typed
   configuration keeps a list of the settings nobody serves yet (keyword, file, line), and starting with an entry on it is an
   alert that names it, with exit code 1. The item that builds the part removes the entry. At the end the list is gone.
4. **Untrusted input never panics** and never grows memory beyond the configured limits (`tune.*`).
5. **Performance is a requirement**, not a later refinement. A load balancer adds its latency to every request and holds its memory
   for every connection. The aim is what C needs: latency (median and tail), CPU per request, throughput, memory per connection,
   idle ones included. `performance.py` of compare-http-exchanges measures them against C; a change that makes one worse
   says why, and a gap to C is open work with an item, never something that "does not matter in practice". Behaviour comes first where the two conflict.
   Rule 1 is about what can be seen from outside: clients, servers, logs, messages, the CLI, statistics. How ours gets there is
   free. Do not copy C's order of work, structures or wake-ups for their own sake, and take a shorter way where nobody can see it.

## Version lines

Branches mirror HAProxy's: `main` follows the development version, and each stable version that upstream still maintains has a
branch named after it (`3.5`), which follows that version's own upstream repository and carries its release tags. The versions
come from the table on haproxy.org (`port/lines.json`). Unmaintained versions are not implemented, and a branch gets no more work
once its version reaches its end of life.

Each branch has exactly the features of its version, no more and no less. Upstream bug fixes are transferred to the branches that
got them upstream. A bug that cannot occur in this implementation is recorded with reason and evidence in
`docs/NOT-AFFECTED.md` of the branch.

A stable branch is cut from the next newer one and then behaves as *its* version does: newer keywords are unknown, older defaults
and messages apply. Differences are made in the code of that branch, never by runtime version checks. So keep version-dependent
facts (defaults, keyword tables, messages) in one place each, where a branch can change them with a small diff.

## What is not ported

Memory pools, buffer wait queues, intrusive lists, ebtrees, hand-written refcounts, tasklets, the poller
abstraction, initcalls, `THREAD_LOCAL` scratch buffers, the applet/conn-stream/mux callback tables. They exist
because of C. Use ownership, `BTreeMap`, `Arc`, async tasks and channels. Their *visible* effects are ported:
ordering, limits, and the counters in `show info` and `show activity`.

## Workspace

Dependencies point downwards only.

| Crate | Responsibility | I/O |
|---|---|---|
| `haproxy` (bin) | command line, startup order, process model, exit codes | yes |
| `hap-proxy` | runtime: listeners, streams, rules, load balancing, servers, checks, queues, stick tables, stats, CLI, logs, peers, resolvers, cache, compression, SPOE | yes |
| `hap-lua` | Lua 5.4 interpreter and the HAProxy Lua API | no |
| `hap-net` | sockets, `fd@`/`sockpair@`/abstract addresses, PROXY protocol, the `Transport` type | yes |
| `hap-tls` | certificate stores (used by `hap-config`, which loads them while parsing as C does), rustls configuration, TLS sample data | no |
| hap-cache | the HTTP cache: what may be stored and served, keys, the store and its eviction | no |
| hap-stick | stick tables: keys, entries and their counters, expiry and eviction; time is passed in | no |
| hap-quic | QUIC: packets, frames, transport parameters, connection ids, tokens, recovery and connections; time is passed in | no |
| `hap-config` | tokenizer, `.if` conditions, environment, sections to typed configuration, diagnostics | files |
| `hap-sample` | sample types, fetch and converter registry, expressions, ACLs, patterns and maps, variables, log-format | no |
| `hap-http` | message model, H1 parser and serializer, HPACK, H2, QPACK, H3, FCGI framing | no |
| `hap-core` | addresses, time and size parsing, hashes, encodings, versions | no |

Protocol crates are sans-I/O: bytes in, events and bytes out. That makes them testable and fuzzable.

## Runtime

- One OS thread per HAProxy thread, each with a tokio `LocalRuntime`. Threads and
  thread groups are numbered as in C, because `thread`, `shards`, `process`, the CLI and logs expose them.
  Never use the multi-threaded tokio runtime.
  tokio may be replaced beneath the same async code where measurements show a gain (owner, 31 December 2026). They did not for an
  epoll loop of our own (3 to 5% of a prototype) nor for io_uring (nothing in the product): docs/analysis/runtime-cost.md. State machines
  by hand are not planned.
- A connection is a `spawn_local` task and stays on its thread. Its futures need not be `Send`. State shared by
  threads (servers, tables, counters) uses atomics or short `parking_lot` locks, never held across `.await`.
- Mostly-static state (proxies, rules) is immutable after startup behind `Arc`. What the CLI can change is in
  explicit mutable fields with interior mutability.
- Timeouts are `tokio::time` deadlines computed as C does (millisecond ticks). Termination states
  (`cD`, `sH--`, ...) are values of an enum decided at the place where the stream ends.
- Fork (master-worker, daemon) happens before any thread or runtime exists. Reload re-executes the binary and
  passes listeners as C does.

## HTTP

- Header names and values are bytes, never `String`. Order, duplicates and original case are kept as C keeps
  them (HTX lowercases names; H1 output does so too, except for `h1-case-adjust`).
- All versions convert to one internal message: start line, headers, then a stream of data, trailers and end
  events. This has HTX's role and carries its semantics (flags such as "content-length known", "chunked",
  "upgrade"). Rules and filters see only this.
- Parsers are our own. `httparse`, `hyper` and `h2` accept and reject different input than HAProxy and hide the
  error position, so they cannot reproduce its behaviour.

## Configuration

Three stages: lines to words with positions (`hap-config::lexer`), words to typed structures (one module per
section), then cross-reference checks after everything is read, in C's order, because messages appear in that
order. All messages go through one `Diagnostics` value that produces C's format and remembers the error code
(`ERR_WARN`, `ERR_ALERT`, `ERR_FATAL`, `ERR_ABORT`). Nothing prints directly.

Keywords, fetches, converters, actions and CLI commands are declared as `const` tables in the module that
implements them, and collected in one explicit function per registry. No linker tricks, no global mutation.

## Libraries

| Need | Crate | Why |
|---|---|---|
| event loop | `tokio` (`rt`, `net`, `time`, `io-util`, `sync`, `macros`) | current-thread mode suits the thread model |
| sockets, syscalls | `socket2`, `nix`, `libc` | options std lacks: fd passing, fork, namespaces, splice |
| TLS | `rustls` with `rustls-graviola` | the only maintained TLS stack here without C; `ring` and `aws-lc-rs` build C |
| ML-KEM of 512 and 1024 bits | `ml-kem` (RustCrypto) | graviola has only the one of 768; no independent audit of it is published |
| X.509 | `x509-parser` without `verify`, `rustls-pki-types` | certificate samples, SNI from CN and SAN |
| stripped binaries | `lzma-rust2` | decompresses `.gnu_debugdata` when a trace is written; pure Rust, maintained. `scripts/minidebug.sh` adds the section to a release binary, as C's `scripts/minidbg.sh` does |
| hashes, MACs, ciphers in converters | RustCrypto (`sha1`, `sha2`, `md-5`, `hmac`, `aes-gcm`, ...) | pure Rust |
| signed and encrypted tokens (JWT) | RustCrypto (`rsa`, `p256`, `p384`, `p521`, `k256`, `bp256`, `bp384`, `ghash`, `subtle`) | pure Rust; graviola has neither RSA decryption nor these curves in its public interface |
| XXH32, XXH64, XXH3 | `xxhash-rust` | pure Rust, and the values must be exactly those of C |
| regular expressions | `regex::bytes`, and a backtracking matcher of our own (`hap-sample/src/regex/backtrack`) for what it does not do as PCRE2 | leftmost-first like PCRE; the limits of PCRE2 decide whether a pattern matches |
| data structures | `bytes`, `memchr`, `smallvec`, `bitflags`, `parking_lot` | |
| QUIC header protection | `aes`, `chacha20` (RustCrypto) | graviola has no single AES or ChaCha20 block in its public interface |
| errors | `thiserror` in libraries | messages are part of the behaviour, so no `anyhow` |

Our own, because the output must be byte-identical or nothing suitable exists: hashes used for balancing, the SLZ
deflate encoder, HPACK/QPACK, H1/H2/H3/FCGI framing, DNS messages, protobuf and JSON samples, strftime log dates.
Adding a crate that is not listed needs a reason in the item's report.

Cryptography, by decision of the owner: private keys and other secrets are computed with only by published, maintained crates; arithmetic of our own
may check signatures, where every value is public. rustls is used as it is released, without patches. What that rules out is a line in `docs/DEVIATIONS.md`.

**Lua**: `mlua` binds C and `piccolo` lacks most of the standard library, so `hap-lua` contains our own
interpreter, designed so a script can be suspended (HAProxy's API yields everywhere).

**TLS library identity**: configurations and tests branch on `ssllib_name_startswith()`, `openssl_version_atleast()` and
`feature(OPENSSL)`. They get the answers of the C reference (OpenSSL 3.5), because the feature set is meant to be the same.
`-vv` names rustls as the library. This is a deviation, listed as such.

**QUIC**: our own transport on `rustls::quic`, like C does. `quinn` hides the parameters and counters HAProxy exposes. rustls gives the handshake and the key schedule; graviola has no
QUIC keys, so packet and header protection are in `hap-tls::quic`, with the Retry tag and the switching of key phases, which rustls leaves to the transport.

## Code

Errors are values; `unwrap`/`expect` only where an invariant next to it proves it. `unsafe` only in `hap-net` and
the binary's process module, with a `SAFETY:` comment. Modules are named for what they do, not after C files. Cite
the C function in a comment only where behaviour looks odd: `// C: http_msg_analyzer: ...`. Files above about 800
lines should be split. A future that is rare where it is called is boxed there; a large one is made in place with `watched_in_place`.

## Phases

Order in which the coordinator plans. A phase may start before the previous one is complete when files do not overlap.

Names in brackets are subsystem ids from `docs/analysis/subsystems.json`.

1. **Starts and answers.** Command line, `-c`, `-cc`, `-vv`, config lexer and conditions, diagnostics, `global`/
   `defaults`/`frontend`/`backend`/`listen`, `fd@` binds, H1 parser, streams, round-robin, http-request/response
   basics, samples needed by the first VTCs. [foundation-util, errors-diagnostics, config-parser, process-lifecycle,
   sockets-protocols, listeners, http-core, http1, stream-engine, http-analysis, load-balancing, proxy-config,
   servers, samples]
2. **Everyday proxying.** ACLs and maps, variables, log-format and logs, tcp rules, all balance algorithms, cookies,
   queues, retries and redispatch, stats page, CLI, threads. [acl-patterns, variables, logging, tcp-rules, stats,
   cli, threads-topology, auth, filters, sinks-rings]
3. **Operations and TLS.** Health checks, stick tables, master-worker and seamless reload, HTTP/2, TLS termination and
   to servers, certificate management over the CLI. [health-checks, stick-tables, master-worker, http2, tls-core,
   certificates, tls-samples]
4. **Services.** Cache, compression, resolvers, peers, FastCGI, SPOE, JWT, http client, traces, Prometheus, mailers,
   bandwidth limits, reverse HTTP, ACME. [cache, compression, decompression, resolvers, peers, fastcgi, spoe, jose,
   payload-protocols, http-client, trace, prometheus, mailers, bwlim, reverse-http, event-hdl, acme, debug-diagnosis]
5. **Lua, QUIC and HTTP/3.** [lua, quic-tls, quic-congestion, quic-transport, http3]

buffers-memory, connection-layer, containers, event-loop and time-counters are mostly replaced by Rust and tokio; their
visible parts (limits, counters, timeouts) belong to whichever phase needs them first.

Not planned: bench-tools; device-detection (51Degrees, DeviceAtlas and WURFL are proprietary C libraries, and optional in C too).
