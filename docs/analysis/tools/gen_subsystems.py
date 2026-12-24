#!/usr/bin/env python3
"""Build + verify subsystems.json. Usage: gen_subsystems.py <haproxy-src> <outdir>
Edit SUBS below to move files. Headers foo.h/foo-t.h follow src/foo.c unless listed in `h`.
Exits 1 if any src/*.c or include/*/*.h file is unassigned, duplicated or unknown."""
import sys, os, json, glob, collections
SRC, OUT = sys.argv[1], sys.argv[2]
SUBS = []
def S(id, title, c, h='', *, purpose, deps='', surface='', tests='', notes, size, prio, extra=''):
    SUBS.append(dict(id=id, title=title, c=c.split(), h=h.split(), purpose=purpose, deps=deps.split(), surface=surface, tests=tests.split(), notes=notes, size=size, prio=prio, extra=extra.split()))

# ---- foundation -----------------------------------------------------------
S('containers', 'Trees, lists, locks, atomics (do not port)',
  'eb32sctree eb32tree eb64tree ebimtree ebistree ebmbtree ebsttree ebtree _ceb_addr _ceb_blk _ceb_int _ceb_str ceb32_tree ceb64_tree ceba_tree cebb_tree cebib_tree cebis_tree cebl_tree cebs_tree cebtree-dbg lru dict',
  'import/ebpttree import/ebtree-t import/cebtree import/cebtree-prv import/mt_list import/plock import/atomic-ops import/lru import/ist haproxy/list haproxy/list-t haproxy/atomic haproxy/xref haproxy/xref-t haproxy/vecpair haproxy/window_filter haproxy/xxhash import/xxhash haproxy/obj_type haproxy/obj_type-t haproxy/port_range haproxy/port_range-t',
  purpose='Intrusive ebtree/cebtree, doubly-linked and MT lists, progressive locks, atomics, LRU, string dictionary, typed object pointers, XXH.',
  notes='DO NOT PORT. Use BTreeMap/HashMap/VecDeque/slab, Arc, std atomics, parking_lot. Observable leftovers: (1) iteration order. ebtrees keep duplicate keys in insertion order and iterate by key; anything dumped from a tree (show table, show map, chash ring, wait queues) must reproduce that order. (2) XXH32/XXH64/XXH3 outputs are visible through converters, stick-table peers shards, consistent hash and cookies: use a crate such as xxhash-rust and test vectors. (3) longest-prefix match semantics of ebmb for IP ACLs/maps. (4) lru.c backs the pattern cache (tune.pattern.cache-size), not externally visible except in speed.', size='S', prio=0)
S('foundation-util', 'Strings, integers, encoding, parsing helpers',
  'tools chunk intops base64 hash sha1 uri_auth',
  'haproxy/api haproxy/api-t haproxy/compat haproxy/compiler haproxy/defaults haproxy/istbuf haproxy/intops-t haproxy/show_flags-t haproxy/stress haproxy/hash haproxy/uri_auth haproxy/uri_auth-t',
  purpose='Config/line tokenizer (parse_line), address parsing (str2sa_range), time/size suffix parsing, number formatting (U2H, ultoa), escaping and dump helpers, hashes, base64, compile-time defaults.',
  surface='parse_line quoting/env expansion rules and caret-position errors; address syntax and prefixes; duration/size error texts; escaping used by logs and CLI dumps; hash functions behind balance/hash-type (sdbm, djb2, wt6, crc32) and converters.',
  notes='Highest leverage for parity: port parse_line, str2sa_range, parse_time_err, parse_size_err, sanitize_for_printing, dump_text/dump_binary exactly with unit tests before config work. Use memchr/std for searching; base64/sha1/crc crates are fine where the output is standard, but hash_wt6/hash_djb2/hash_sdbm/full_hash need hand ports. defaults.h constants belong in one Rust module. uri_auth holds the stats page auth/scope config.', size='L', prio=0)
S('buffers-memory', 'Buffers, pools, pipes (mostly do not port)',
  'buf dynbuf ncbuf ncbmbuf hbuf pipe pool',
  'haproxy/ncbuf_common-t haproxy/pool-os',
  purpose='Ring buffers, on-demand buffer allocation with wait queues, non-contiguous buffers (QUIC reassembly), splice pipes, object pools.', deps='foundation-util containers',
  surface='tune.buffers.*, tune.bufsize[.small|.large], tune.memory.*, tune.pipesize, tune.pool-*, `show pools`, `-dM`/`-m` options, behaviour under memory pressure.',
  notes='Pools, magazines and manual refcounts: do not port; use the allocator plus bounded buffer slabs. Must preserve: fixed buffer size (bufsize) and maxrewrite reserve, because they decide 400/500/414-style limits, chunk/frame segmentation and log truncation; priority-ordered buffer wait queue; -dM must be accepted (the test runner passes it). `show pools` needs plausible output with the same format. ncbuf semantics: reject gaps < 8 bytes; any interval set works.', size='M', prio=0)
S('time-counters', 'Clock, ticks, frequency counters', 'clock time freq_ctr counters', 'haproxy/ticks haproxy/timeshift',
  purpose='Monotonic/wall clocks corrected for jumps, 32-bit millisecond ticks, sliding-window rate counters, per-thread-group shared counters.', deps='foundation-util',
  surface='All *_rate values in stats/fetches/CLI, date strings in logs, uptime.',
  notes='Port the freq_ctr maths literally (current + previous period weighting, including the "less than" rounding) since rates are compared in stats, stick tables and rate limits. Ticks: internal, use u64 ms or Instant; keep 24.8-day limit in the parser. Counters tables are described in keywords.json stats_columns.', size='M', prio=0)
S('errors-diagnostics', 'Alerts, warnings, startup logs, diag mode', 'errors cfgdiag', '',
  purpose='ha_alert/ha_warning/ha_notice/ha_diag_warning, message context prefixing, startup-logs ring.', deps='foundation-util logging',
  surface='stderr format `[ALERT]    (pid) : msg`, `config : ` prefix, `show startup-logs`, `-dD`, `-dW`/zero-warning, `-q`/`-V`.',
  tests='startup', notes='See architecture.md section "Messages". Model config errors as a diagnostics collector that carries severity bits (WARN, ALERT, FATAL, ABORT); render in one place.', size='S', prio=0)
S('event-loop', 'Pollers, scheduler, signals', 'fd ev_epoll ev_poll ev_select ev_kqueue ev_evports task signal', '',
  purpose='fd table and pollers, priority run queues, timer queue, tasklets, signal queue.', deps='time-counters containers',
  surface='tune.maxpollevents, tune.runqueue-depth, tune.sched.low-latency, tune.epoll.mask-events, noepoll/nopoll, -de/-dp, busy-polling, `show fd`, `show tasks`, `show activity`, poller lines in -vv.',
  notes='Do not port the tree/list machinery. Choose a thread-per-core reactor (own epoll via rustix/mio, or a current_thread tokio per worker thread); see architecture.md for ordering guarantees. kqueue/evports/select files matter only for portability: rely on the reactor crate. -vv must list pollers; -de/-dp must be accepted.', size='L', prio=0)
S('threads-topology', 'Threads, groups, CPU binding, cross-thread work', 'thread cpu_topo cpuset twork', 'haproxy/tinfo haproxy/tinfo-t',
  purpose='Thread and thread-group creation, CPU topology detection, cpu-map/cpu-policy, thread isolation, deferred cross-thread calls.', deps='event-loop config-parser',
  surface='nbthread, thread-groups, thread-group, thread-hard-limit, cpu-map, cpu-policy, cpu-set, numa-cpu-mapping, bind `thread`, shards, -dc, HAPROXY thread count in `show info`.',
  notes='Isolation, rwlock variants, lock debugging: do not port (use Arc-swap/locks/messages). Keep nbthread auto-detection rules, group limits (32 groups, 64 threads per group) and their messages. twork is just "send closure to thread N".', size='L', prio=1)
S('process-lifecycle', 'Main, command line, limits, privileges', 'haproxy init version limits linuxcap namespace', 'haproxy/global haproxy/global-t haproxy/initcall',
  purpose='main(), option parsing, startup sequence, daemonisation, chroot/setuid, capabilities, network namespaces, rlimits and maxconn computation, version and build-option output.', deps='foundation-util errors-diagnostics config-parser event-loop',
  surface='Every command-line option, -v/-vv/-vq*/-cc output, exit codes 0/1/2, pidfile, HAPROXY_* environment, -sf/-st/-x, maxconn auto-setting.',
  tests='startup seamless-reload', notes='Do not port initcalls: use explicit registration tables. The feature list in -vv drives test gating (testing.md) so it must be a deliberate decision. rustix/nix cover rlimit, setuid, capabilities (caps crate), setns. fork before threads: keep daemon/worker fork before any runtime starts.', size='L', prio=0)
S('master-worker', 'Master process, reload, sd_notify', 'mworker systemd proto_sockpair', '',
  purpose='-W/-Ws master mode: fork worker, supervise, reload by re-exec, pass listener fds, master CLI plumbing.', deps='process-lifecycle cli sockets-protocols',
  surface='-W -Ws -S, SIGUSR2/HUP/USR1/TERM/INT, HAPROXY_PROCESSES/HAPROXY_MWORKER*, `show proc`, `reload`, `hard-reload`, `@<pid>` routing, sd_notify strings, sockpair@ addresses.',
  tests='mcli seamless-reload', notes='Re-exec with -sf/-x sockpair@fd is externally visible (ps, upgrades). State handover through HAPROXY_PROCESSES must stay compatible if a C master is to be upgraded to the Rust one in place; decide explicitly.', size='L', prio=2)
S('debug-diagnosis', 'Crash handling, watchdog, profiling, symbols', 'debug wdt activity sym calltrace xz_crc32 xz_crc64 xz_dec_lzma2 xz_dec_stream', 'haproxy/bug import/xz import/xz_config import/xz_lzma2 import/xz_private import/xz_stream',
  purpose='BUG_ON, thread dumps, watchdog, post-mortem, task/memory profiling, ELF symbol resolution (xz is only used by sym.c to read .gnu_debugdata).', deps='event-loop cli',
  surface='`show threads`, `show dev`, `show libs`, `show activity`, `show profiling`, `debug dev *` (expert), `debug counters`, taint flags, warn-blocked-traffic-after, profiling.*',
  notes='Do not port sym.c, calltrace.c or xz_*: use the backtrace crate. Keep CLI commands and stable header lines; inner content is developer-only and may deviate. Watchdog: keep warning then panic behaviour. Tainted value is exposed in `show info`.', size='L', prio=4)
S('trace', 'Runtime traces', 'trace', '',
  purpose='Trace sources with levels, events, verbosity, sinks and lock-on.', deps='sinks-rings',
  surface='`trace` / `show trace` CLI, `traces` section, -dt option, per-source event names (keywords.json trace_sources).',
  notes='Provide the control surface over the tracing crate. Trace text is not a compatibility target; source and event names are, since configs name them.', size='M', prio=3)
S('event-hdl', 'Internal event publication', 'event_hdl', '', purpose='Publish/subscribe for server and pattern-ref events, consumed by Lua and internals.', deps='event-loop',
  surface='tune.events.max-events-at-once; Lua core.event_sub.', notes='Replace with channels/callback lists. Only semantics visible to Lua matter.', size='S', prio=4)
# ---- config ---------------------------------------------------------------
S('config-parser', 'Configuration files, sections, conditionals, global section', 'cfgparse cfgparse-global cfgcond', '',
  purpose='File loading, line loop, env variables, .if/.elif/.else, section dispatch, post-parsing validation (check_config_validity), global keywords.', deps='foundation-util errors-diagnostics',
  surface='All sections; error text and positions; -c, -f file/dir, -C, -dC dump; default-path; experimental/deprecated gating; `Hint`/"did you mean" suggestions.',
  tests='startup', notes='See architecture.md "Configuration pipeline". Parse to typed config structs plus source location, then a separate resolve/validate phase in the same order as check_config_validity because message order is visible. Keyword tables are in keywords.json. Two passes in master mode (discovery).', size='XL', prio=0)
S('proxy-config', 'Proxies: defaults, frontend, backend, listen', 'cfgparse-listen proxy guid', '',
  purpose='Proxy object, defaults inheritance, option tables, per-proxy keywords, start/stop/pause, soft stop, GUIDs, dynamic backends.', deps='config-parser samples acl-patterns',
  surface='All CFG_LISTEN keywords, `option *`, proxy ids, `add/del backend`, `disable/enable/shutdown frontend`, `set maxconn frontend`, `show servers conn`, `show backend`, stop log lines (`Proxy X stopped (cumulated conns: ...)`).',
  tests='proxy startup', notes='Defaults inheritance rules (named defaults, `from`, which keywords are not inherited, http rules only allowed in named defaults) are tested by startup/default_rules.vtc. Numeric proxy ids start at 2 for historical reasons (cfgparse.c next_pxid).', size='XL', prio=0)
S('samples', 'Sample types, casts, expressions, arguments', 'sample arg action', 'haproxy/sample_data-t',
  purpose='Typed samples, implicit casts, fetch+converter expression parser, capability masks per rule position, generic converters, action keyword infrastructure.', deps='foundation-util config-parser',
  surface='~100 generic converters, sample expression syntax and error texts, use-position errors ("fetch method X extracts information from Y, none of which is available here").',
  tests='converter sample_fetches', notes='Core abstraction. Model as enum Sample {Bool,Int,Ipv4,Ipv6,Str,Bin,Method} with const/volatile/may-change flags. The cast matrix (sample_casts) and may-change/final semantics (tcp-inspect wait) must be exact. Fetch validity masks are extracted in keywords.json `use`; -dKsmp prints the matrix.', size='XL', prio=0)
S('acl-patterns', 'ACLs, patterns, maps, regex', 'acl pattern map regex', '',
  purpose='ACL parsing, match methods, pattern references shared by file, runtime updates with generations, map_* converters.', deps='samples',
  surface='acl flags -i -f -m -M -n -u, opt@/virt@/file@ prefixes, map converters, `show/add/del/set/clear/commit/prepare acl|map`, set-map/add-acl actions, built-in ACLs (TRUE, HTTP_1.1, METH_GET...).',
  tests='http-rules', notes='Regex: PCRE2 syntax (lookaround, backrefs, possessive) is used in real configs and the regex crate does not support it. Prefer fancy-regex or a pure-Rust PCRE-compatible engine and list unsupported constructs as deviations. Match order: exact strings/IPs use trees, others are lists in insertion order; first match wins.', size='L', prio=1)
S('variables', 'Variables', 'vars', '',
  purpose='proc/sess/txn/req/res/check scoped variables, set-var with conditions and formats.', deps='samples',
  surface='set-var, set-var-fmt, unset-var, set-vars-from-map, var() fetch, set-var converter, `get/set var` CLI, tune.vars.*-max-size.', tests='sample_fetches http-rules',
  notes='Name hashing and trees: do not port, use HashMap. Keep size accounting limits and conditions (ifexists, ifset, ifgt...).', size='M', prio=1)
# ---- logging --------------------------------------------------------------
S('logging', 'Logs, log-format, log-forward', 'log', '',
  purpose='Log-format compiler and renderer, syslog headers, targets and sampling, log-forward, log-profile, loggers section, log backends.', deps='samples sinks-rings',
  surface='log, log-format*, error-log-format, log-tag, option httplog/tcplog/httpslog/logasap/dontlog*, all %aliases, +Q +E +X +json +cbor encodings, termination codes, log-steps, unique-id.',
  tests='log', notes='Byte-exact output. 65 aliases extracted (logformat_aliases). Port escaping, truncation at `len`, `-` for missing values and + prefix for logasap exactly. UDP/unix/fd/stdout/ring targets, one datagram per line.', size='XL', prio=1)
S('sinks-rings', 'Rings and event sinks', 'ring sink mpring', '',
  purpose='In-memory rings, ring sections with TCP/UDP forwarders, buf0/stdout/stderr sinks, mmap-backed rings.', deps='event-loop config-parser',
  surface='`ring` section, `show events`, backing-file format (read by dev/haring), log to ring@.', tests='log', notes='Lock-free ring layout: do not port, except the backing-file format if external haring compatibility is wanted. Drop accounting message must be kept.', size='M', prio=2)
# ---- transport ------------------------------------------------------------
S('sockets-protocols', 'Address families and socket protocols', 'protocol proto_tcp proto_udp proto_uxst proto_uxdg sock sock_inet sock_unix cfgparse-tcp cfgparse-unix', 'haproxy/receiver-t haproxy/sock-t',
  purpose='Binding, connecting, accepting for TCP, UDP, unix, abns; socket options; fd inheritance and transfer (_getsocks).', deps='event-loop config-parser',
  surface='bind/server address syntax, fd@, abns(z)@, cc, defer-accept, interface, mss, namespace, tcp-ut, tcp-md5sig, tfo, transparent, v4v6, v6only, source/usesrc, unix-bind.',
  tests='connection seamless-reload', notes='socket2 + rustix. Unsafe FromRawFd is needed for fd@ (VTest uses it on every bind). Unix sockets are bound to a temporary name then renamed; stale .bak handling is visible in the filesystem.', size='L', prio=0)
S('listeners', 'Listeners and accept', 'listener frontend', '',
  purpose='bind lines, accept queue and thread distribution, listener states, maxconn/rate limits, stick counters at accept.', deps='sockets-protocols proxy-config threads-topology',
  surface='generic bind keywords, maxconn/maxconnrate/maxsessrate, backlog, shards, `show cli listeners` output, fe_conn/so_* fetches.', tests='connection proxy',
  notes='States ASSIGNED/PAUSED/LISTEN/READY/FULL/LIMITED/PAUSED drive accept backpressure; when global or frontend maxconn is reached accept stops, connections stay in the kernel backlog.', size='L', prio=0)
S('connection-layer', 'Connections, handshakes, PROXY protocol, passthrough mux', 'connection raw_sock xprt_handshake mux_pt', '',
  purpose='Connection object, transport stacking, PROXY v1/v2 in/out, NetScaler CIP, SOCKS4, splice, mux registry and ALPN-based selection, idle connection reuse hash.', deps='sockets-protocols event-loop',
  surface='accept-proxy, expect-proxy, send-proxy*, set-proxy-v2-tlv-fmt, socks4, fc_*/bc_* fetches incl. fc_err codes and texts, mux list in -vv.', tests='connection',
  notes='Express transports as an async read/write trait with splice support; muxes as a trait or enum. fc_err numeric codes and strings (conn_err_code_str) are visible in logs. CRC32c and SSL TLVs in PPv2.', size='L', prio=0)
S('stream-engine', 'Sessions, streams, stream connectors, channels, applets', 'stream stconn channel session applet', 'haproxy/sc_strm',
  purpose='The L7-agnostic engine: analysers, switching/sticking rules, connection establishment, retries, timeouts, forwarding, counters, applet runtime.', deps='connection-layer samples logging servers load-balancing',
  surface='termination state codes, timers (Tq Tw Tc Tr Tt Ta), timeouts, retries/retry-on/redispatch, use_backend/use-server, `show sess`, `shutdown session`, set-timeout/set-log-level etc.',
  tests='stream connection http-messaging', notes='The hardest behavioural core. See architecture.md. Express process_stream as an async task per stream with explicit ordered phases, but keep the analyser order, the SC state machine names (used by show sess), half-close rules (abortonclose, nolinger) and who-closed attribution.', size='XL', prio=0)
S('filters', 'Filter framework and trace filter', 'filters flt_trace', '',
  purpose='Per-stream filter chain hooks on headers, payload and TCP data; ordering and defaults rules.', deps='stream-engine',
  surface='`filter` keyword, filter-sequence, legacy vs explicit modes, `trace` filter, filter list in -vv.', tests='filters', notes='Trait with default methods. Filter order is per direction and can be overridden; the trace filter with random-forwarding is used by tests to stress chunked delivery.', size='L', prio=2)
S('tcp-rules', 'tcp-request / tcp-response rules and TCP actions', 'tcp_rules tcp_act tcp_sample', '',
  purpose='L4/L5/L6-7 rule sets, inspect-delay, TCP actions and TCP_INFO/address fetches.', deps='samples stream-engine',
  surface='tcp-request connection|session|content, tcp-response content, set-src/dst, set-mark/tos (fc-/bc-), silent-drop, attach-srv; src, dst, fc_rtt...', tests='tcp-rules sample_fetches',
  notes='Evaluation is resumable: a rule whose sample may change waits until inspect-delay expires or buffer is full. silent-drop needs TCP_REPAIR or TTL tricks.', size='M', prio=1)
# ---- HTTP -----------------------------------------------------------------
S('http-core', 'HTTP semantics, HTX, HTTP utilities', 'http htx http_htx', 'haproxy/http-hdr haproxy/http-hdr-t',
  purpose='Methods, statuses, header token rules, internal message representation, error messages and http-errors sections, hardening profiles.', deps='foundation-util buffers-memory',
  surface='errorfile/errorloc/http-error/errorfiles, default error bodies, http-hardening section, status reason phrases.', tests='http-errorfiles http-messaging',
  notes='Do not port the HTX byte layout. Use a block list (start line, headers, EOH, data, trailers, EOT) but keep: order and duplicates of headers, lowercase names from H2, byte accounting against bufsize-maxrewrite (htx->data counts block metadata of 8 bytes) since it decides when 400/500 or 502 occur. Avoid the http crate types internally: they reject or normalise bytes HAProxy accepts.', size='L', prio=0)
S('http1', 'HTTP/1 parser and mux', 'h1 h1_htx mux_h1', '',
  purpose='H1 parsing, message framing, keep-alive, upgrades, header case adjustment, H1 to HTX conversion and back, zero-copy forwarding.', deps='http-core connection-layer',
  surface='tune.h1.*, h1-case-adjust, accept-unsafe-violations-in-http-*, option httpclose/http-server-close/keep-alive/http-pretend-keepalive, 400/408/501 decisions, `show errors`, h1 stats module.',
  tests='http-messaging connection', notes='Write a dedicated parser; httparse/hyper cannot reproduce the exact rejections, `show errors` positions, or request-target rules. http_hardening_h1.vtc, h1_host_normalization.vtc and h1_chunk_extensions.vtc are the conformance suites.', size='XL', prio=0)
S('http-analysis', 'HTTP analysers, rules, actions, fetches', 'http_ana http_rules http_act http_fetch http_conv http_acl http_ext uri_normalizer payload', 'haproxy/capture haproxy/capture-t',
  purpose='http-request/response/after-response evaluation, redirects, cookies persistence, forwardfor/forwarded, captures, body wait, stats/monitor interception, HTTP fetches and converters.', deps='http1 http-core samples stream-engine acl-patterns',
  surface='~70 http-request actions, ~44 http-response, 27 after-response, HTTP fetches/ACLs, cookie keyword, monitor-uri, tarpit, normalize-uri, forwarded header options.', tests='http-rules http-cookies http-capture http-messaging sample_fetches',
  notes='Order inside http_process_req_common (monitor, http-request rules, stats, Early-Hints, redirects...) must match. Strict vs relaxed rewrite failure (500) matters. Header addition placement is observable.', size='XL', prio=0)
S('http2', 'HTTP/2 mux and HPACK', 'mux_h2 h2 hpack-dec hpack-enc hpack-huff hpack-tbl', 'haproxy/hpack-tbl-t',
  purpose='H2 framing, HPACK, flow control, priorities ignored, extended CONNECT, WebSocket bridging, glitch counting.', deps='http-core connection-layer',
  surface='tune.h2.*, proto h2, alpn, `show fd` details, h2 stats, GOAWAY/RST codes, glitches.', tests='http-messaging connection',
  notes='The h2 crate hides frame-level control, so error codes, glitches, window update timing and padding differ from VTest expectations. Plan a hand-written mux; reuse a HPACK crate only if its encoder output (static/dynamic indexing choices) is acceptable; VTest decodes semantically.', size='XL', prio=2)
# ---- servers --------------------------------------------------------------
S('servers', 'Servers, server state, dynamic servers', 'server server_state', '',
  purpose='server/default-server/server-template lines, admin and operational states, weights, slowstart, connection pools, runtime add/del, state file.', deps='proxy-config connection-layer',
  surface='130 server keywords, `set server`, `add/del server`, `show servers state`, state-file format, log lines "Server b/s is UP/DOWN...".', tests='server', notes='State-change log/notice text is asserted by checks tests. State file is a versioned text format: keep. Idle connection takeover between threads is an optimisation; reuse policy (never/safe/aggressive/always) is behaviour.', size='XL', prio=0)
S('load-balancing', 'Backends, LB algorithms, queues', 'backend lb_chash lb_fas lb_fwlc lb_fwrr lb_map lb_ss queue', '',
  purpose='Server selection, hashing, connection establishment and reuse, queueing with priorities, retries on another server.', deps='servers stream-engine',
  surface='balance, hash-type, hash-key, hash-preserve-affinity, maxqueue/minconn/fullconn, set-priority-*, be_*/srv_* fetches.', tests='balance connection', notes='Port fwrr position maths, chash ring construction (hash of server id * index, full_hash) and map-based tables literally: request to server mapping is observable. leastconn tie-breaking changes with threads; exact only with one thread.', size='XL', prio=0)
S('health-checks', 'Health, agent and external checks', 'check tcpcheck extcheck', '',
  purpose='tcp-check/http-check rule engine, protocol presets, agent checks, observe, external command, state transitions.', deps='servers stream-engine samples',
  surface='check*, agent-*, inter/rise/fall, option *chk/*-check, healthcheck section, external-check, check status codes (L4OK L7STS ...), check log lines.', tests='checks', notes='External checks fork/exec with HAPROXY_* env. Presets (mysql, pgsql, redis, ldap, smtp, ssl-hello, spop) are generated rule lists: do the same.', size='XL', prio=2)
S('mailers', 'Email alerts', 'mailers', '', purpose='mailers section data; actual sending is done by examples/lua/mailers.lua.', deps='health-checks lua', surface='mailers section, email-alert keywords, timeout mail.', tests='mailers', notes='Small; the only test needs Lua.', size='S', prio=4)
S('stick-tables', 'Stick tables and counters', 'stick_table', '',
  purpose='Keyed expiring entries with counters, track-sc*, stick on/store, table fetches and CLI.', deps='samples time-counters',
  surface='stick-table, stick *, track-sc*, sc_*/src_*/table_* , `show/set/clear table`, data types list.', tests='stick-table stickiness', notes='27 data types (keywords.json). Expiry and purge at size limit; `show table` line format; refcount rules decide when entries can be purged.', size='L', prio=2)
S('peers', 'Peers protocol', 'peers cfgparse-peers', '', purpose='Stick-table replication between haproxy nodes and with the old process on reload.', deps='stick-tables stream-engine',
  surface='peers section, wire protocol HAProxyS 2.1, shards, `show peers`, -L, localpeer.', tests='peers', notes='Wire format must interoperate with C haproxy: varint encoding, table definitions, dictionary cache, heartbeats, resync state machine (doc/peers-v2.0.txt).', size='L', prio=3)
S('auth', 'Userlists', 'auth', '', purpose='userlist section, http_auth*, crypt(3) passwords.', deps='samples', surface='userlist/user/group, http_auth(), http_auth_group.', tests='http-rules',
  notes='crypt(3) without libc crypt: pure Rust crates (pwhash, sha-crypt, bcrypt, yescrypt) cover $1$ $2*$ $5$ $6$; DES and yescrypt need checking.', size='S', prio=2)
S('cli', 'Runtime API and master CLI proxy', 'cli', '', purpose='stats sockets, command lexer, levels, payloads, prompt modes, pipelining, master-to-worker proxying.', deps='stream-engine samples',
  surface='stats socket, `help`, permission messages, prompt, severity output, expert/experimental mode, `wait`, `show env/cli/version`, @-prefixes.', tests='cli mcli', notes='Needed at priority 0 only for `stats socket` parsing, fd@${cli} and basic commands since VTest injects them into every config. Each command ends with an empty line. Handlers yield on full output buffers.', size='L', prio=0)
S('stats', 'Statistics output', 'stats stats-html stats-json stats-proxy stats-file', '', purpose='show stat/info in CSV, typed, JSON; HTML page with admin actions; stats-file preload; shared memory stats.', deps='cli time-counters',
  surface='CSV column order, `show info` keys, HTML at stats uri, stats admin POST, `dump stats-file`, shm-stats-file, JSON schema.', tests='stats webstats contrib', notes='Column order equals the tables order and is a public contract. Extra module columns (h1, h2, quic, ssl, resolvers) are appended.', size='L', prio=1)
# ---- TLS ------------------------------------------------------------------
S('tls-core', 'TLS transport, bind/server ssl options', 'ssl_sock ssl_utils cfgparse-ssl ssl_clienthello ssl_gencert ssl_trace ech fips', 'haproxy/openssl-compat',
  purpose='TLS termination and origination, SNI selection, session cache/tickets, ALPN/NPN, 0-RTT, kTLS, async engines, generated certificates.', deps='connection-layer certificates',
  surface='~45 ssl bind keywords, server ssl keywords, ssl-default-*, tune.ssl.*, ssl log errors, ssl stats module, -vv SSL lines, ssllib/openssl_version predicates.', tests='ssl',
  notes='rustls + (RustCrypto provider, since ring/aws-lc-rs contain C/asm) is the candidate. Impossible or partial with rustls: SSLv3/TLS1.0/1.1, OpenSSL cipher strings beyond a mapping, engines/providers, security levels, NPN, DHE and RSA key exchange, OpenSSL error strings/codes in logs, ciphersuite capture, keylog format via callbacks (possible). ClientHello inspection via Acceptor. Advertised feature(OPENSSL) decides whether ~55 tests run.', size='XL', prio=2)
S('certificates', 'Certificate stores, crt-list, OCSP', 'ssl_ckch ssl_crtlist ssl_ocsp', '',
  purpose='crt-store/crt-list files, CA/CRL files, runtime certificate transactions, OCSP stapling and auto-update.', deps='config-parser cli',
  surface='`show/set/commit/abort/new/del/add/dump ssl cert|ca-file|crl-file|crt-list`, ocsp-update, crt-store section, issuers-chain-path, .ocsp/.issuer/.sctl/.key bundles.', tests='ssl', notes='x509-parser/rustls-pki-types/RustCrypto x509-cert. `show ssl cert` prints OpenSSL-style names, serials and dates. OCSP updates use the internal HTTP client.', size='XL', prio=3)
S('tls-samples', 'TLS fetches and crypto converters', 'ssl_sample', '', purpose='ssl_fc_*, ssl_c_*, ssl_bc_* fetches; digest/hmac/aes converters.', deps='tls-core samples', surface='~150 fetches, sha2, digest, hmac, aes_gcm/cbc, x509_v_err, ssl_*_ja3-style data.', tests='ssl converter',
  notes='Digest/hmac names accept anything OpenSSL knows: enumerate a fixed list. DN formatting (rfc2253) must be reproduced. ssl_fc_err_str values are OpenSSL strings.', size='L', prio=3)
S('jose', 'JWT, JWS, JWE', 'jwt jws jwe', '', purpose='jwt_* converters, JWK handling, JWE decryption, ACME signing.', deps='samples certificates', surface='jwt_header_query, jwt_payload_query, jwt_verify*, jwt_decrypt_*, jwk PEM conversion.', tests='jwt', notes='RustCrypto rsa/p256/p384/p521/ed25519-dalek; return values of jwt_verify (0, 1, -1..-7, include/haproxy/jwt-t.h:83-92) are part of the contract. rsa crate has a known timing advisory.', size='L', prio=3)
S('acme', 'ACME client', 'acme acme_resolvers', '', purpose='Certificate issuance/renewal over http-01/dns-01.', deps='http-client jose certificates resolvers', surface='acme section, `acme renew/ps/status/challenge_ready`, dns/dpapi events.', notes='State machine over the HTTP client; no reg-test in tree needs a real CA.', size='L', prio=4)
# ---- content --------------------------------------------------------------
S('cache', 'HTTP cache', 'cache shctx', '', purpose='Small-object shared cache with Vary, conditional requests, Early Hints generation.', deps='http-analysis filters', surface='cache section, cache-use/cache-store, `show cache`, res.cache_* fetches.', tests='cache', notes='shctx block allocator and shared memory: do not port; keep total-max-size accounting and eviction (LRU by block) approximately. Primary key: hash of host+uri; secondary key from Vary.', size='L', prio=3)
S('compression', 'HTTP compression', 'compression flt_http_comp slz slz_common', 'import/slz import/slz-prv import/slz-tables haproxy/compression-t', purpose='gzip/deflate response and request compression.', deps='filters http-analysis', surface='compression *, filter comp-req/comp-res, maxcomprate, maxcompcpuusage, tune.comp.*, ETag weakening, Vary.', tests='compression',
  notes='slz is stateless and low ratio. flate2 with miniz_oxide (pure Rust) is a valid replacement; compressed bytes and http_comp byte counters differ. feature(SLZ)/feature(ZLIB) gates tests. An slz port is small (static huffman) if byte parity is wanted.', size='M', prio=3)
S('decompression', 'HTTP decompression', 'flt_decomp uslz', 'haproxy/decompression-t', purpose='Filter decompressing gzip/deflate payloads.', deps='filters', surface='filter decomp-req/decomp-res, decompression *.', tests='decompression', notes='flate2/miniz_oxide streaming inflate. Tests require feature(SLZ).', size='M', prio=4)
S('bwlim', 'Bandwidth limitation', 'flt_bwlim', '', purpose='bwlim-in/out filters, per stream or shared via stick tables.', deps='filters stick-tables', surface='filter bwlim-in/out, set-bandwidth-limit.', tests='filters', notes='Port the token computation, min-size and wake-up expiry.', size='S', prio=4)
# ---- resolution, app protocols -------------------------------------------
S('resolvers', 'DNS resolution', 'resolvers dns dns_ring dgram', '', purpose='Runtime DNS over UDP/TCP, SRV and server-template population, do-resolve.', deps='sockets-protocols servers', surface='resolvers section, resolve-*, init-addr, do-resolve, `show resolvers`.', tests='resolvers',
  notes='Do not use hickory-resolver semantics directly: hold timers, record ordering, SRV weight mapping, EDNS size and query id randomisation are HAProxy-specific. hickory-proto may be used for the message codec. dns_ring: a channel.', size='L', prio=3)
S('fastcgi', 'FastCGI', 'mux_fcgi fcgi fcgi-app', '', purpose='fcgi-app section and backend mux.', deps='http-core connection-layer filters', surface='fcgi-app, use-fcgi-app, proto fcgi, FCGI params set.', tests='http-messaging http-rules', notes='Parameter list and order in fcgi_set_default_param; stderr logging.', size='L', prio=3)
S('spoe', 'Stream Processing Offload', 'flt_spoe mux_spop', 'haproxy/spoe haproxy/spoe-t', purpose='SPOE filter and SPOP mux.', deps='filters connection-layer variables', surface='spoe-agent/message/group files, mode spop, send-spoe-group, SPOP 2.0 wire format.', tests='spoe checks', notes='doc/SPOE.txt defines frames, varints and typed data. Config is a separate file with scopes [engine].', size='L', prio=3)
S('http-client', 'Internal HTTP client', 'http_client httpclient_cli', '', purpose='Client used by OCSP update, ACME, Lua and the CLI.', deps='stream-engine http-core resolvers', surface='httpclient.* globals, `httpclient` CLI command, internal proxy names in logs.', tests='cli ssl lua', notes='Runs through the normal stream engine over hidden proxies so timeouts, retries and logs behave the same.', size='M', prio=3)
S('payload-protocols', 'Binary protocol converters', 'fix mqtt net_helper mjson', 'haproxy/protobuf haproxy/protobuf-t', purpose='FIX, MQTT, Ethernet/IP/TCP header, protobuf/gRPC and JSON query converters.', deps='samples', surface='fix_*, mqtt_*, eth.*/ip.*/tcp.*, protobuf, ungrpc, json_query.', tests='converter protobuf', notes='json_query uses mjson path syntax and lenient parsing: port mjson_find rather than serde_json.', size='M', prio=3)
S('reverse-http', 'Reverse HTTP connections', 'proto_rhttp', '', purpose='Listeners fed by outgoing connections, attach-srv.', deps='http2 listeners', surface='rhttp@, attach-srv, nbconn, pool-conn-name (experimental).', tests='connection', notes='Connection reversal: a connection changes side; design the connection type so ownership can move.', size='M', prio=4)
# ---- QUIC -----------------------------------------------------------------
S('quic-transport', 'QUIC transport', 'quic_ack quic_cid quic_cli quic_conn quic_enc quic_fctl quic_frame quic_loss quic_pacing quic_retransmit quic_retry quic_rules quic_rx quic_sock quic_stats quic_stream quic_token quic_tp quic_trace quic_tx proto_quic cfgparse-quic xprt_quic', 'haproxy/quic_utils haproxy/quic_utils-t haproxy/quic_tune haproxy/quic_tune-t',
  purpose='Packet and frame handling, loss recovery, CIDs, retry and tokens, sockets, listener and backend sides.', deps='tls-core connection-layer', surface='quic4@/quic6@, tune.quic.*, quic-initial rules, `show quic`, quic stats module, limited-quic.', tests='quic',
  notes='quinn-proto (with rustls) is the realistic base; tune.quic.* knobs, `show quic` fields, retry policy and stats then map only partly. Tests need feature(QUIC) and an HTTP/3 client.', size='XL', prio=4)
S('quic-tls', 'QUIC TLS and crypto', 'quic_tls quic_ssl quic_openssl_compat', '', purpose='Key schedule, packet protection, TLS integration.', deps='tls-core', surface='feature(QUIC_OPENSSL_COMPAT), transport parameter dumps.', tests='quic', notes='Do not port openssl_compat. rustls quic module supplies keys.', size='L', prio=4)
S('quic-congestion', 'QUIC congestion control', 'quic_cc quic_cc_bbr quic_cc_cubic quic_cc_drs quic_cc_newreno quic_cc_nocc', 'haproxy/quic_cc_hystart', purpose='NewReno, CUBIC (HyStart++), BBRv3, nocc, pacing inputs.', deps='quic-transport', surface='quic-cc-algo, tune.quic.*.cc.*.', tests='quic', notes='quinn-proto has pluggable controllers; port CUBIC/BBR variants behind its trait.', size='L', prio=4)
S('http3', 'QUIC mux, HTTP/3, QPACK, QMux', 'mux_quic qcm_http qcm_qmux qcm_trace xprt_qmux h3 h3_stats hq_interop qpack-dec qpack-enc qpack-tbl', 'haproxy/qpack-t haproxy/mux_quic_priv', purpose='Stream multiplexing over QUIC and QMux (QUIC frames over TCP), HTTP/3 to HTX.', deps='quic-transport http-core', surface='alpn h3/hq-interop, proto quic/qmux, h3 stats, H3 error codes.', tests='quic qmux', notes='h3 crate is an option but, as with h2, exact error codes and header validation argue for an own implementation. QPACK encoder uses only static table entries.', size='XL', prio=4)
# ---- extras ---------------------------------------------------------------
S('lua', 'Lua', 'hlua hlua_fcn', '', purpose='Embedded Lua 5.3+/5.4 with coroutines bound to streams: actions, services, tasks, fetches, converters, filters, CLI, checks.', deps='stream-engine samples http-analysis cli', surface='lua-load*, tune.lua.*, core/TXN/HTTP/Channel/Applet*/Socket/Proxy/Server classes (doc/lua-api).', tests='lua compression mailers', notes='mlua vendors or links C Lua, which violates Rust-only. Pure Rust interpreters (piccolo and similar) are incomplete in stdlib and C API. Needs an explicit decision; ~20 tests gate on feature(LUA).', size='XL', prio=4)
S('bench-tools', 'haterm and haload', 'haterm haterm_init haload haload_init', 'haproxy/hldstream-t haproxy/hstream haproxy/hstream-t', purpose='Dummy HTTP server (also `mode haterm` in haproxy) and load generator binaries built from the same code.', deps='stream-engine http-analysis', surface='haterm/haload binaries and options, `mode haterm`, request parameters /?s=&t=...', tests='', notes='Separate binaries; optional. `mode haterm` is accepted by haproxy configs (cfgparse-listen.c proxy_parse_mode).', size='M', prio=4)
S('prometheus', 'Prometheus exporter (addon)', '', '', purpose='`prometheus-exporter` HTTP service.', deps='stats http-analysis', surface='http-request use-service prometheus-exporter; metric names and labels; scope/no-maint query parameters.', tests='contrib', notes='Lives in addons/promex, gated by feature(PROMEX). Names derive from stats alt_name plus tables in the C file.', size='M', prio=3, extra='addons/promex/service-prometheus.c addons/promex/include/promex/promex.h')
S('device-detection', 'Device detection addons', '', '', purpose='DeviceAtlas, 51Degrees and WURFL bindings.', deps='samples', surface='deviceatlas-*, 51degrees-*, wurfl-* globals, da-csv-*, 51d.*, wurfl-get-*.', notes='Proprietary C libraries: out of scope under Rust-only rule. Advertise -DEVICEATLAS -51DEGREES -WURFL as a default C build does; keywords are then unknown, matching C.', size='S', prio=4, extra='addons/deviceatlas/da.c addons/51degrees/51d.c addons/wurfl/wurfl.c')

# ---------------------------------------------------------------------------
allfiles = sorted(os.path.relpath(p, SRC) for p in glob.glob(SRC + '/src/*.c') + glob.glob(SRC + '/include/*/*.h'))
owner, errs = {}, []
def own(f, sid):
    if f not in allfiles: errs.append('unknown file %s (%s)' % (f, sid))
    elif f in owner: errs.append('duplicate %s: %s and %s' % (f, owner[f], sid))
    else: owner[f] = sid
for s in SUBS:
    for c in s['c']: own('src/%s.c' % c, s['id'])
    for h in s['h']:
        own('include/%s.h' % h, s['id'])
stem2id = {c: s['id'] for s in SUBS for c in s['c']}
norm = {k.replace('-', '_'): v for k, v in stem2id.items()}
for f in allfiles:
    if f in owner: continue
    b = os.path.basename(f)[:-2]
    if f.startswith('src/'): errs.append('unassigned ' + f); continue
    b = b[:-2] if b.endswith('-t') else b
    sid = stem2id.get(b) or norm.get(b.replace('-', '_'))
    if sid: owner[f] = sid
    else: errs.append('unassigned ' + f)
ids = [s['id'] for s in SUBS]
if len(set(ids)) != len(ids): errs.append('duplicate ids')
testdirs = {d for d in os.listdir(SRC + '/reg-tests') if glob.glob('%s/reg-tests/%s/*.vtc' % (SRC, d))}
kw = json.load(open(OUT + '/keywords.json'))
def names(kind, files, key='keyword'):
    return sorted({(r[key] if kind != 'config_keywords' else r['keyword']) for r in kw[kind] if r['file'] in files})
loc = lambda f: open(os.path.join(SRC, f), 'rb').read().count(b'\n')
res = []
for s in SUBS:
    for d in s['deps']:
        if d not in ids: errs.append('%s: bad dep %s' % (s['id'], d))
    for d in s['tests']:
        if d not in testdirs: errs.append('%s: bad test dir %s' % (s['id'], d))
    files = sorted(f for f, o in owner.items() if o == s['id'])
    ex = [f for f in s['extra']]
    fs = set(files) | set(ex)
    surf = collections.OrderedDict(summary=s['surface'])
    for lab, kind, key in (('config_sections','sections','section'),('config_keywords','config_keywords','keyword'),('proxy_options','proxy_options','keyword'),('bind_keywords','bind_keywords','keyword'),
                      ('server_keywords','server_keywords','keyword'),('actions','actions','keyword'),('filters','filters','keyword'),('sample_fetches','sample_fetches','keyword'),
                      ('converters','converters','keyword'),('acl_keywords','acl_keywords','keyword'),('cli_commands','cli_commands','command')):
        v = names(kind, fs, key)
        if v: surf[lab] = v
    res.append(collections.OrderedDict(id=s['id'], title=s['title'], c_files=files, loc=sum(map(loc, files)), purpose=s['purpose'], depends_on=s['deps'],
        observable_surface=surf, reg_test_dirs=['reg-tests/' + d for d in s['tests']], rust_port_notes=s['notes'], size=s['size'], priority=s['prio'],
        **({'extra_files': ex, 'extra_loc': sum(map(loc, ex))} if ex else {})))
used = {d for s in SUBS for d in s['tests']}
for d in sorted(testdirs - used): errs.append('test dir without owner: ' + d)
print('files: %d  assigned: %d  subsystems: %d  loc: %d' % (len(allfiles), len(owner), len(SUBS), sum(r['loc'] for r in res)))
for e in errs: print('ERROR', e)
if errs: sys.exit(1)
with open(OUT + '/subsystems.json', 'w') as o:
    o.write('[\n' + ',\n'.join(json.dumps(r, indent=1) for r in res) + '\n]\n')
print('OK: every src/*.c and include/*/*.h file is in exactly one subsystem')
if '-v' in sys.argv:
    for r in res: print('%d %-3s %7d %3d %s' % (r['priority'], r['size'], r['loc'], len(r['c_files']), r['id']))
