# HAProxy 3.6-dev2 (322d49792): behaviour to reproduce

Contracts, not C mechanics. Citations are `file:line` in the C tree. Items marked **obs** were observed by
running the C build at `/home/user/upstream/ref/haproxy`. Keyword tables live in `keywords.json`, file
ownership in `subsystems.json`, test mechanics in `testing.md`.

**Do not port:** ebtree/cebtree, intrusive and MT lists, pools and magazines, plock and lock debugging, manual
refcounts, initcalls, tagged object pointers, tasklet lists, the HTX byte layout, sym/xz/calltrace, the
OpenSSL QUIC compat shim. Order of iteration and size accounting that they imply *is* observable; see section 12.

## 1. Process model

### 1.1 Modes
| Options | Mode |
|---|---|
| none, `-db`, `-d` | one foreground process. `-d` also prints traffic to stdout and stays in foreground |
| `-D` | fork to background. The launcher waits for the child's `READY` before exiting 0 (haproxy.c:2036) |
| `-W` | master forks one worker; the master holds no traffic and runs one thread |
| `-Ws` | `-W` plus sd_notify on `$NOTIFY_SOCKET` (`READY=1`, `RELOADING=1`, `STATUS=...`) |
| `-c` | parse and validate, then exit |
| `-cc <cond>` | evaluate one condition, exit 0 true, 1 false, 2 error (haproxy.c:1386-1444) |
| `-v -vv -vq -vqs -vqb` | version output, exit 0 |

### 1.2 Startup order
1. Parse arguments (haproxy.c:1529). Unknown option: version and usage on **stderr**, exit 1 (haproxy.c:741).
2. Load all files in memory. Discovery pass: only the `global` section, and only keywords flagged for
   discovery (haproxy.c:2794, cfgparse.c:2212; `program` is still named there but is no longer a registered section). This finds daemon/master-worker/verbosity settings before forking.
3. Set verbosity (haproxy.c:2706), daemonise, fork the worker. **All forks precede thread creation.**
4. Full parse, then `check_config_validity()` (cfgparse.c:2286), then post-check hooks (haproxy.c:2232 onwards).
5. Register signals (haproxy.c:2631), raise the fd limit, compute maxconn/maxsock.
6. Fetch listening sockets from the old process when `-x` is given (`_getsocks`, cli.c:2983).
7. Bind (haproxy.c:2103). On failure, ask the old pids to pause (SIGTTOU), retry every 10 ms up to 100 times; if it
   still fails send SIGTTIN so they resume, and exit 1.
8. Pidfile, chroot, `-sf` (SIGUSR1) / `-st` (SIGTERM) to old pids, setgid/setuid, capabilities.
9. Start threads. Report readiness: to the master through an internal `_send_status READY <pid>` CLI command, or
   to the daemon launcher through a pipe. Enter the loop.

Exporting `HAPROXY_*` variables: LOCALPEER, CFGFILES (joined with `;`), MWORKER, CLI, MASTER_CLI, PROCESSES,
STARTUP_VERSION, and while parsing only the `*_LOG_FMT` ones and BRANCH.

### 1.3 Exit codes
| Situation | Code |
|---|---|
| normal stop, `-c` valid (with or without warnings) | 0 |
| any fatal error, `-c` invalid, no enabled listener at start (haproxy.c:3790) | 1 |
| `-c` valid but no listener and no peers: `Configuration file has no error but will not start (no listener) => exit(2).` on stdout (haproxy.c:2448) | 2 |
| `-dW`/`zero-warning` and any warning (haproxy.c:2382) | 1 |
| master: worker's status, or 128+signal (mworker.c:588). 0 and 143 are normal; 130 is reported (mworker.c:661) | as stated |

`-c` prints `Configuration file is valid` only with `-V`; `Warnings were found.` whenever there were some. **obs**

### 1.4 Signals
| Signal | Worker / standalone | Master |
|---|---|---|
| SIGUSR1 | soft stop: close listeners, finish streams | forward, then exit when workers are gone |
| SIGTERM, SIGINT | default action, immediate death by signal | forward to workers, exit |
| SIGUSR2 | ignored | reload |
| SIGHUP | log server states (text in `sig_dump_state`, haproxy.c) | reload |
| SIGTTOU / SIGTTIN | pause / resume listeners | - |
| SIGQUIT | releases cached memory; no output (`dump`, haproxy.c) | - |
| SIGPIPE | ignored | ignored |

Exit status **obs**: foreground process: SIGINT and SIGTERM kill it *by signal*, SIGUSR1 exits 0. Idle `-W` master: SIGINT exits
130, SIGTERM and SIGUSR1 exit 0. VTest checks the SIGINT results.

### 1.5 Master-worker and reload
* Reload re-executes the binary: `argv[0] <original args> -sf <old pids> -x sockpair@<fd>` (mworker.c:328). The
  original environment and rlimits are restored first. Child list is serialised in `HAPROXY_PROCESSES`.
* The new worker takes listener fds from the old one, reports READY, then the old one gets SIGUSR1. If the new
  configuration fails, the old worker keeps running and the master stays up in recovery mode (haproxy.c:2728).
* A worker that dies unexpectedly makes the master kill everything and exit with its status, unless
  `no-exit-on-failure`. Messages at mworker.c:645, 647, 657 and 686.
* Master CLI (`-S`): `show proc`, `reload` (prints `Success=0|1`, `--`, then startup logs), `hard-reload`,
  and prefixes `@<n>`, `@!<pid>`, `@@`, `@master`. The master reaches workers over a socketpair, as `sockpair@`.
* First start failing in the worker makes the master exit with the same status.

### 1.6 Threads and groups
* `nbthread` defaults to the usable CPUs as selected by `cpu-policy`, with at most 64 threads per group. Build
  limits: 32 groups, 1024 threads. `-vv` prints `Built with multi-threading support (MAX_TGROUPS=.., ...)`.
* A frontend connection stays on the thread that accepted it. Streams live with their frontend connection. Idle
  backend connections may be taken over by other threads (`tune.idle-pool.shared`).
* `shards` creates one listening socket per thread/group. `bind ... thread` restricts who accepts.
* Counters are per group and summed when read, so totals are eventually consistent.
* Thread isolation (stop-the-world) is internal. Commands relying on it (`del server`, `del backend`) must stay atomic.

## 2. Event loop

`run_poll_loop` (haproxy.c:3057): expire timers, process signals (thread 0 only), run tasks, check stop conditions,
poll until next timer (0 timeout if work is pending).

Guarantees worth keeping:
* A task runs at most once per loop iteration; several wake-ups coalesce and their reasons are OR-ed.
* Up to `tune.runqueue-depth` (280) entries per iteration, fewer if niced tasks are present. Classes: realtime, urgent,
  normal, bulk, heavy. Bulk and heavy (TLS handshakes) cannot starve the rest (task.c:128-145).
* `nice` and `set-nice` shift priority. Timers are in milliseconds and never fire early.
* A listener accepts at most `tune.maxaccept` connections per wake-up.
* HTTP rules yield after 50 evaluated rules (`tune.max-rules-at-once`).
* Stop when no jobs other than unstoppable ones remain, on all threads. `hard-stop-after` kills remaining sessions;
  `grace` and `close-spread-time` smooth the exit.
* Watchdog (wdt.c): warns when a thread is stuck past `warn-blocked-traffic-after`, later panics. Low priority.

Rust shape: one reactor per thread, `!Send` streams, cross-thread work via channels. A work-stealing runtime breaks
the "connection stays on its thread" contract that shows up in `show sess`, `show fd` and per-thread limits.

## 3. Layering

```
listener -> session (one per frontend connection)
  connection [ctrl: tcp/udp/unix/sockpair/quic] [xprt: raw | ssl | handshake | qmux] 
    -> mux (PASS, H1, H2, FCGI, SPOP, QUIC, QMUX) -> 1..n streams
       stream: stconn front <-> request/response channels <-> stconn back
         back = applet (stats, cache, lua, cli, ...) or connection + mux to a server
```
* **ctrl** knows addresses and sockets. **xprt** transforms bytes. Transient handshake xprts handle PROXY,
  NetScaler CIP and SOCKS4 before TLS.
* **mux** turns bytes into streams. It is chosen by mode, side, `proto`, or ALPN. The `-vv` table lists each mux with
  its mode, side and flags; `mode=TCP` uses PASS.
* **session** holds the frontend, listener, stick counters and `sess.` variables; it can own idle server
  connections when they are private (NTLM, `http-reuse never`).
* **stream** is one transaction (HTTP) or the whole connection (TCP). HTTP keep-alive creates a new stream per
  request. H2 has one stream per H2 stream.
* A TCP-mode stream seeing an HTTP preface may be upgraded to H1/H2 (`switch-mode http`).
* **applet**: a server living inside the process, using the same buffers and flow control as a connection.

### 3.1 Analysers (stream.c:2264-2282 request, 2347-2357 response)
Order is a contract because rules can observe each other's effects.

Request: filters start (FE), `tcp-request content` FE, wait for HTTP headers, wait for body
(`option http-buffer-request`), HTTP FE processing, `use_backend`, filters start (BE), `tcp-request content` BE, HTTP BE
processing, tarpit wait, `use-server`, inner HTTP processing (cookie, forwardfor, balance on body), RDP cookie,
sticking rules, filters headers, body forwarding, wait-cli, filters data, filters end.

Response: filters start, `tcp-response content`, wait for headers, `stick store-response`, HTTP processing
(`http-response` BE then FE, cookies, then `http-after-response`), filters headers, body, filters data, end.

### 3.2 Inside HTTP request processing (`http_process_req_common`, http_ana.c)
1. `http-request` rules: rules of the defaults section first, then the proxy's own.
2. `option http-restrict-req-hdr-names`.
3. `Early-Data: 1` header if the request came in 0-RTT data.
4. Stats URI interception, only if no target yet, with its own `http-request` rules, then the stats applet.
5. `redirect` rules. Then the next analyser; the back side is asked to send without delay so `Expect: 100-continue` works.

A rule verdict is one of continue, stop (allow), deny, tarpit, abort (response already sent), done, bad request,
internal error, or yield (re-evaluated from the same rule later).

### 3.3 Backend connection state (stconn-t.h:242-252)
INI, REQ, QUE (queued), TAR (turn-around, waits min(1 s, connect timeout) before retrying the same server),
ASS, CON, CER, RDY, EST, DIS, CLO. Names appear in `show sess`.
* `retries` (default 3) counts connection attempts after the first. `option redispatch` allows changing server on
  the last retry (or every N). `retry-on` extends to L7 failures (http_ana.c:1212): the request must be entirely buffered.
* Queueing: per server (`maxconn`) then per backend. Order follows `set-priority-class` then `set-priority-offset`
  then arrival. `timeout queue` gives 503 with `sQ`.
* `http-reuse`: never, safe (default; first request of a session uses a new connection), aggressive, always.

### 3.4 Closing and half-close
* Read-side close is forwarded after buffered data. `timeout client-fin`/`server-fin` replace the normal timeout
  once one side is closed. `option nolinger` sends RST. `option abortonclose` cancels queued or connecting requests.
* The first error seen fixes the termination code. 1st char: who/why, `-LcCsSPRIDKUIIII`; 2nd: phase, `-RCHDLQT`
  (log.c:180-181). HTTP adds two cookie characters. Tests assert these.

### 3.5 Filters
Per-stream chain attached at start. Hooks: stream start/stop, backend set, channel start/end, pre/post analyse,
http headers, http payload, http end, http reset/reply, tcp payload. A filter can hold back data by forwarding
less than what is available. Order defaults to declaration order and may be changed per direction with
`filter-sequence`. Built-in list from `-vv`: trace, cache-store, decomp-req, decomp-res, spoe, lua, http-comp-req,
http-comp-res, bwlim-in, bwlim-out, fcgi.

## 4. HTX: the internal HTTP message

All muxes convert to and from one version-independent form; everything above the mux sees only it.
* Ordered blocks (htx-t.h:205-214): request or response start line, headers, end of headers, data, trailers, end of
  trailers. An end-of-message flag tells complete from truncated.
* Several messages can be queued in one buffer: interim 1xx responses precede the final one.
* H1 header names are lowercased on output unless `h1-case-adjust`; H2/H3 are lowercase by definition.
* Start line flags remember framing facts: version 1.1, chunked, content-length known, body-less, no scheme,
  authority form, normalised URI. H1 output framing derives from them.
* **Observable cost model:** every block costs 8 bytes of metadata plus its payload, and headers must fit in
  `bufsize - maxrewrite`. This decides when a request is refused as too large and when a rewrite fails (500 with
  `PR`/internal error). Emulate the accounting even if the storage is a `Vec`.
* Default error bodies are in http.c:191-361, with historic reason phrases such as `400 Bad request`,
  `408 Request Time-out`, `407 Unauthorized`. Copy them verbatim.

## 5. HTTP/1 rules most likely to break parity
* Request line and header parser decides the 400 cases. mux_h1.c:4279 can send 501, but nothing sets `H1S_F_NOT_IMPL_ERROR`, so it never happens; HAProxy never emits 505; position is kept for `show errors`.
* Conflicting or repeated Content-Length, `Transfer-Encoding` combined with Content-Length, unknown codings, CR/LF/NUL in
  values, empty names: each has a specific outcome in h1.c. TE+CL on requests forces the connection to close.
* Host vs authority: absolute URI and CONNECT must match Host, otherwise 400 (h1.c:116, 167).
* `accept-unsafe-violations-in-http-request|response` relaxes specific checks only.
* Keep-alive on both sides by default. `http-server-close`, `httpclose`, `http-pretend-keepalive` alter it.
  HTTP/1.0 clients get an explicit `Connection: keep-alive` when kept alive.
* Upgrade and CONNECT switch both sides to tunnel, then `timeout tunnel` applies.
* First-request parse failure on an idle keep-alive connection closes silently; `timeout http-request` gives 408;
  `option http-ignore-probes` silences empty connections.
* `maxhdr` 101 entries, `tune.http.logurilen` 1024, cookie capture 63.

## 6. Configuration pipeline

1. **Files.** `-f` repeats, directories load `*.cfg` in lexical order, and every file is read in memory first
   (max 10 MB when the size is unknown, cfgparse.c:1338). `-f /dev/fd/N` works; `-f -` does not. **obs**
2. **Lines** (parse_cfg, cfgparse.c:1386). Growing buffer from 2048 bytes, 64 words max. Quoting: `"` (with `$VAR`,
   `${VAR}`, `${VAR-default}`, `${VAR[*]}` word expansion), `'`, backslash escapes, `\xHH`, `#` comments.
   A missing LF on the last line is fatal (cfgparse.c:2228). NUL bytes are fatal. Empty arguments are fatal.
3. **Directives.** `.if/.elif/.else/.endif` with predicates (keywords.json `condition_predicates`), `.diag`,
   `.notice`, `.warning`, `.alert`. Conditions: `!`, `()`, `&&`, `||`.
4. **Prefixes.** `no` and `default` are accepted only for a short list of keywords; others are errors.
5. **Sections.** 25 kinds (keywords.json `sections`). A section parser receives every line. Built-in keywords are
   compared first, then registered ones, else `unknown keyword 'X' in 'Y' section; did you mean 'Z' maybe ?`
   (cfgparse-listen.c:563). Port the fuzzy matcher to get the same suggestions.
6. **Recovery.** Parsing continues after errors to report many at once, and stops at 50 fatal (cfgparse.c:1443).
7. **Defaults.** A proxy copies settings from the last `defaults` or from `from <name>`. TCP/HTTP rules in defaults are
   allowed only in *named* defaults sections, and are referenced, not copied. Duplicate-name and ambiguity messages:
   cfgparse-listen.c. `defaults` can chain.
8. **Validation** (cfgparse.c:2286). Resolves names (backends, servers, tables, userlists), computes defaults
   (tarpit and queue timeouts fall back to connect, proxy.c:2632), warns on missing timeouts, assigns proxy ids starting
   at 2 (cfgparse.c:2295) and server ids from 1, builds LB structures. Its order is the order of messages.
9. **Gating.** Experimental keywords need `expose-experimental-directives`; deprecated ones need
   `expose-deprecated-directives`.
10. **Units.** Times: `us ms s m h d`, default unit depends on keyword (usually ms). A suspiciously small timeout
    without a unit is reported (proxy.c:881). Sizes: `k m g`, some also `%`.

### 6.1 Messages
All on stderr, one format (errors.c:244):
```
[NOTICE]   (pid) : haproxy version is 3.6-dev2
[NOTICE]   (pid) : path to executable is /path/haproxy
[ALERT]    (pid) : config : parsing [f.cfg:2] : unknown keyword 'maxcon' in 'global' section; did you mean 'maxconn' maybe ?
[ALERT]    (pid) : config : parsing [f.cfg:2]: unmatched quote at position 7:
  node "a
       ^
[ALERT]    (pid) : config : Error(s) found in configuration file : f.cfg
[ALERT]    (pid) : config : Fatal errors found in configuration.
[WARNING]  (pid) : missing timeouts for proxy 'a'.
   | While not properly invalid, you will certainly encounter various problems
```
**obs** Label field is padded so that `(` is in column 12. The two NOTICE lines precede the first message during
startup only. Prefixes: `config : ` while parsing, none during validation. Note the irregular ` : ` vs `: ` after `]`: it
varies per message, so copy each string. Messages are also stored in the startup-logs ring (`show startup-logs`).
`-dD` adds `[DIAG]` messages. `-q` silences, `-V` forces.

## 7. Logging
* Sources: stream end (or earlier with `logasap`), embryonic session errors, health-check transitions, proxy
  start/stop, admin actions, `do-log`, log-forward, log-profile steps.
* Default formats: log.c:330-333. HTTPS adds `%[fc_err]/%[ssl_fc_err,hex]/...`. `option httplog clf` switches to CLF.
* `strm_log`: level info; error level `err` if `log-separate-errors` and the stream had an error (redispatch, error
  flag, retries, status >= 500). `dontlognull`, `dontlog-normal`, `http-request set-log-level` filter.
* Targets: UDP, unix dgram, `fd@N`, `stdout`, `stderr`, `ring@name`, `tcp@` through an implicit ring, log backends.
  Options: `len` (1024 default, truncation is silent), `format`, `sample <ranges>:<size>`, `profile`, facility, max level,
  min level.
* Header formats: rfc3164 (default for syslog), rfc5424, local, priority, short, timed, iso, raw. Tag defaults to
  `haproxy[pid]:` form.
* Rendering: `-` for empty values, `+Q` quotes, `+E` escapes, `+X` hex, `+json`/`+cbor` encoders; non-printables as `#XX`.
  Timers are `-1` when the phase was not reached, and sizes/times get a `+` prefix with logasap.
* `unique-id-format` uses the same engine.

## 8. Statistics and runtime API
* CLI sockets from `stats socket`, levels user/operator/admin, `expose-fd listeners`. Commands on one line are split
  on `;`; multi-line arguments use a trailing `<<` (or `<<PAT`) payload ending on an empty line or the pattern.
* Without `prompt`, the connection closes after the first line. Each reply ends with an empty line. Unknown command:
  `Unknown command: '...', but maybe one of the following ones is a better match:` plus matching usage lines.
* Denied: `Permission denied`. `expert-mode on` and `experimental-mode on` gate dangerous commands.
* `show stat`: CSV with a `# pxname,svname,...` header, `typed`, `json`; filters `<proxy> <type> <server>`; `up`, `no-maint`.
  **Append-only column order** (keywords.json `stats_columns`). `show info` uses `Name: value` in table order.
* HTML page: `stats enable|uri|realm|auth|admin|refresh|scope|hide-version|show-*`. Default URI `/haproxy?stats`.
  Admin actions are POST forms that reply 303.
* Counters survive reload only through `stats-file` or `shm-stats-file`.

## 9. Timeouts
| Keyword | Applies to | Expiry |
|---|---|---|
| client / server | inactivity on that side | client: 408 or close, `cD`/`cR`; server: 504 before headers, `sH`, else `sD` |
| connect | TCP connect plus handshake to server | retry, then 503 `sC` |
| queue | waiting for a slot; default connect | 503 `sQ` |
| http-request | complete request headers | 408 `cR` |
| http-keep-alive | waiting for next request; default http-request | silent close |
| tunnel | both sides after upgrade or in TCP once established both ways | close |
| client-fin / server-fin | after half close | close |
| client-hs | client handshake; default client | close |
| tarpit | tarpit delay; default connect | 500 `PT` |
| check | health check response; default min(connect, inter) for connect | check failure |

`http-request set-timeout` changes client, server, tunnel, connect, queue, tarpit per stream. A missing timeout is
infinite and gives a startup warning, which `-dW` turns into a failure.

## 10. Buffers and limits
`tune.bufsize` 16384, `tune.maxrewrite` 1024 (capped to half of bufsize, haproxy.c:2512), `tune.bufsize.small` 1024, `tune.http.maxhdr` 101,
`tune.stick-counters` 3, `tune.runqueue-depth` 280, `tune.maxpollevents` 200, `tune.idle-pool`, `tune.pipesize`,
`tune.h2.initial-window-size`, `tune.h2.max-concurrent-streams`, `tune.ssl.cachesize` 20000. About 150 `tune.*`
keywords exist: see `config_keywords`. Accept all of them; those about C internals (pools, NUMA) may be no-ops with a note.

* `bufsize` bounds: header size, `wait-for-body`, `retry-on` replay, TCP inspection, small-object responses, `req.body`.
* `maxconn`: from config, `-n`, or computed from `ulimit -n` or `-m`; the result appears in `show info`. Each proxied
  connection costs 2 fds. When a limit is reached, listeners stop accepting; nothing is rejected.
* `maxconn` per frontend, `rate-limit sessions`, `maxconnrate`, `maxsessrate`, `maxsslconn`, `maxsslrate`: same pause.

## 11. Rust-only constraints: forced or likely deviations
| Area | C dependency | Consequence under Rust-only |
|---|---|---|
| TLS | OpenSSL 3 | rustls: no TLS < 1.2, no DHE/RSA kx, no engines/providers/security level, no NPN. Cipher strings need a mapping table. Library error strings and codes in logs/fetches differ. `openssl_version_*`, `ssllib_name_startswith` need a policy (testing.md). `ring` and `aws-lc-rs` contain C/asm; only a RustCrypto provider is pure Rust, and it is young |
| TLS features | OpenSSL | 0-RTT, tickets, stapling, SNI, client auth, ALPN: available in rustls. ECH server side, async, kTLS, FIPS, RSA+ECDSA dual selection by client algorithms: partial or missing |
| QUIC | OpenSSL + own code | needs rustls keys; quinn-proto covers transport but not HAProxy's tuning, stats and errors |
| Lua | PUC Lua 5.4 | pure Rust interpreters lack parts of stdlib and coroutine semantics; `mlua` builds C. Decide explicitly |
| Regex | PCRE2 | `regex` lacks lookaround and backreferences; `fancy-regex` adds them, not recursion/verbs. Leftmost-first semantics match |
| Compression | libslz | miniz_oxide output differs byte for byte and in size counters; an slz port is feasible |
| Password hashes | crypt(3) | sha256/sha512/bcrypt/md5 crates exist; DES and yescrypt to be verified |
| Device detection | 3 proprietary C libs | drop; same as a default C build |
| Diagnostics | glibc, ELF | `show libs`, `-dL`, `show profiling memory`, core symbol dumps cannot be identical |
| Version output | build system | TARGET/CC/CFLAGS lines need substitutes; keep the line prefixes, scripts grep them |
| Kernel features | libc | splice, TFO, transparent, namespaces, TCP_INFO, netfilter marks: fine with rustix/libc bindings (Rust crates, linking the system libc) |

## 12. Easy-to-miss parity points
1. `show table`, `show map`, `show servers state` iterate in key or declaration order, never hash order.
2. Server choice for `balance uri|source|hdr` and `hash-type consistent` needs the exact hash, avalanche and
   ring placement. Users share caches across mixed versions.
3. Round robin starts at the same server and interleaves by weight in a specific sequence (balance tests check it).
4. Cookie values, stick-table keys and peers messages must interoperate with C nodes during a migration.
5. State file, stats-file and ring backing files are read by other versions.
6. Sample casts: string to int stops at the first non-digit; booleans print `1`/`0`; IPv4 maps into IPv6.
7. ACLs without a match method use the fetch's default; several values are OR-ed, several ACLs of one name too.
8. `http-request` rules in the frontend and backend both run; `allow` ends only the current rule set.
9. Misplaced rules warn (`a '...' rule placed after a '...' rule will still be processed before.`, cfgparse-listen.c:64-116).
   `-dW` in the test-suite makes any spurious warning fatal.
10. Wall-clock jumps are corrected; date fetches use corrected time.
11. A unix path must start with `/` (or use `unix@`); `./s.sock` is read as host:port and fails with
    `missing port specification in './s.sock'` **obs**. Unix sockets are bound under a temporary name and renamed over the final one (sock_unix.c:137).
12. `src`-based fetches see the address from PROXY protocol or `set-src`, `fc_src` the real one.
13. H1 responses to HEAD, 204, 304 never carry a body but keep announced lengths.
