# Reg-tests: running them against the Rust binary

Tree: `reg-tests/<dir>/*.vtc`, 476 tests, driven by VTest2 (`/home/user/upstream/bin/vtest`). Contract taken from
`scripts/run-regtests.sh` and `VTest2/src/vtc_haproxy.c`. Items marked **obs** were observed by running them.

## 1. Running

`scripts/run-regtests.sh` finds tests, filters by headers, then runs `vtest -b 4MB -k -t 10 -j N <files>`.
Environment: `HAPROXY_PROGRAM`, `HAPROXY_ARGS` (default `-dM -dI -dW`), `VTEST_PROGRAM`, `TMPDIR`,
`HAPROXY_TEST_TIMEOUT` (used in configs, default 5 s). The script runs `make version` (or `$MAKE version`) and
`haproxy $HAPROXY_ARGS -vv` first. A harness can call vtest directly:

```sh
export TMPDIR=/tmp/hr HAPROXY_PROGRAM=/abs/haproxy HAPROXY_ARGS="-dM -dI -dW"
vtest -b 4194304 -k -t 10 -j 4 reg-tests/http-rules/*.vtc      # from the repo root
```

**Three traps:**
* **Keep `TMPDIR` short.** VTest puts unix sockets below it. With a 95-character path all the tests that ran (over 80) failed, even with the
  C binary, because the stats socket path exceeded the unix socket limit (108 bytes). **obs**
* **`-dW` makes every warning fatal.** A Rust build that emits one extra warning fails the test at start-up.
* **Keyword recognition matters more than behaviour at first.** One unknown keyword in the injected or shared
  boilerplate fails nearly everything. `.if feature(THREAD)` / `thread-groups 1` appears in 453 places.

### 1.1 Reference baseline (C binary, OpenSSL 3.0.13 + QUIC compat, Lua, PCRE2, SLZ) **obs**
462 tests selected (broken type and `REGTEST_EXTRA` removed). `-j 4`, about 45 s.

| Result | Count | Which |
|---|---|---|
| passed | 425 | |
| skipped | 36 | 31 in quic, 2 in qmux, 2 HTTP/3 in http-messaging (all need QUIC without the compat layer), contrib/prometheus (needs PROMEX) |
| failed | 1 | mailers/healthcheckmail (times out in this sandbox) |

A second run also failed `resolvers/tcp_fallback`, which had passed in the first: treat it as flaky and retry before
calling a regression. The harness should diff against this baseline, never against "all pass".

## 2. Test headers and gating

There are **no `REQUIRE_*` headers** in this version. What exists:

| Header | Meaning |
|---|---|
| `#REGTEST_TYPE=default\|slow\|bug\|devel\|broken` | `broken` is excluded by default (6 tests) |
| `#REGTEST_EXTRA=...` | needs external tools (8 tests) |
| `#EXCLUDE_TARGETS=...` | skip per OS target |

Everything else is `feature cmd "$HAPROXY_PROGRAM -cc '<condition>'"` inside the test (241 tests): exit 0 runs the test,
anything else **skips** it. `feature ignore_unknown_macro` (409 tests) only relaxes VTest's macro check. So `-cc` must exist from
day one, and what it answers decides what is tested:

| Condition | Occurrences | Suggested answer in the Rust build |
|---|---|---|
| `feature(THREAD)` | 453 | true always |
| `feature(OPENSSL)` | 94 | false until TLS lands, then true |
| `feature(QUIC)` and `!feature(QUIC_OPENSSL_COMPAT)` | 46 / 45 | false until QUIC lands |
| `feature(LUA)` | 33 | false until a Lua decision is made |
| `feature(SLZ)`, `feature(ZLIB)` | 20 / 14 | SLZ true once compression works |
| `ssllib_name_startswith(OpenSSL\|AWS-LC\|wolfSSL\|...)` | 109 | see below |
| `openssl_version_atleast(x)` | 46 | see below |
| `version_atleast(x)` | about 105 | version string must be `3.6-dev2` or later |
| `enabled(SPLICE)`, `enabled(FAST-FORWARD)` | 3 / 3 | true unless disabled by `-dS` etc. |

`-cc` with a wrong expression must exit 2. TLS decision: real configs use these predicates to choose keywords, so the
answer should describe the *behaviour* offered (for instance claim OpenSSL 3.x compatible) and the deviation be
documented. Many ssl tests drop to the skip list if the library name does not match.

**A skipped test must not be counted as passed.** The harness should record pass/skip/fail separately.

`run-regtests.sh` greps `-vv` for `HA-?Proxy version` (third word is the version) and `TARGET.*=`. Print both lines.

## 3. What the binary must do for VTest

### 3.1 Command line
```
exec "$HAPROXY_PROGRAM" -c|-D|-d [-W|-Ws] [-S "fd@N"] -dM -dI -dW [test -arg] -f "<wd>/cfg" [-p "<wd>/pid"]
```
run by `/bin/sh -c`, cwd = workdir, stdout and stderr on one pipe.

| Need | Detail |
|---|---|
| `-d` | default mode: foreground, single process |
| `-D` | must return only when ready; parent exits 0, child writes `-p` file |
| `-W`, `-Ws` | with `-p` holding the **master** pid; `-Ws` must send `READY=1` to `$NOTIFY_SOCKET` |
| `-S "fd@N"` | master CLI on an inherited listening TCP socket; only with `-W`/`-Ws` |
| `-c` | check mode for `-conf-OK` (exit 0) and `-conf-BAD` (exit 1) |
| `-f <path>` | always a regular file; `-f /dev/fd/N` also works in C |
| `-p <path>` | must exist within 3 s and hold the right pid |
| `-dM`, `-dI`, `-dW` | accept; `-dM` and `-dI` can be no-ops |

### 3.2 Configuration injected in every test
```
    global
        stats socket "<wd>/stats.sock" level admin mode 600
        stats socket "fd@${cli}" level admin
```
followed by the test's own text, indented. So `global`, quoted arguments, `${ENV}` expansion, `stats socket` with a unix
path, `level`, `mode`, and `fd@` binds are required for **every** test, including check-only ones.

### 3.3 Inherited sockets
VTest replaces each `fd@${name}` by a pre-bound, listening TCP socket whose number is in environment variable
`name`; the test connects to `${h1_name_sock}`. The binary must not bind or call `unlink`, must set `O_NONBLOCK`, and must get
address and port from `getsockname` for `dst_port`, logs and stats. `quic+fd@` gives UDP.

### 3.4 CLI
`haproxy h1 -cli { send "..."; expect ~ "..." }` opens TCP to the `cli` socket, sends the text plus LF, shuts down
its write side, reads until close. Requirements: answer despite the half-close, close at the end, end with LF, and never close
before all output is sent. 194 uses of `-cli`, 4 of `-mcli`.

### 3.5 Stopping
VTest sends SIGINT, then SIGTERM, then SIGKILL, 2 s apart. Wait status expected:
* foreground: **killed by SIGINT** (do not install a handler that calls `exit(0)`);
* `-W`: exit code 130.

Exit code and any other signal are failures; so are panics (abort) even if the traffic was right.

### 3.6 `-conf-OK` / `-conf-BAD`
113 uses in 11 files (filters 4, converter 2, cache, http-messaging, spoe, ssl, startup). The exit code and a **substring of the
output** are checked, so message text is tested directly.

## 4. Counts per directory

Passed = with the reference binary. "Core" = my scan found no TLS, QUIC, H2, Lua, compression, cache, stick-table, syslog,
CLI, checks, socat or python need. TLS and Lua columns count tests naming those features.

| Directory | Tests | Passed | Core | TLS/QUIC | Lua |
|---|---|---|---|---|---|
| balance | 5 | 4 | 4 | 0 | 0 |
| cache | 24 | 24 | 0 | 0 | 0 |
| checks | 27 | 27 | 1 | 5 | 0 |
| cli | 7 | 7 | 0 | 0 | 0 |
| compression | 13 | 13 | 0 | 1 | 8 |
| connection | 22 | 21 | 8 | 4 | 0 |
| contrib | 1 | 0 | 0 | 0 | 0 |
| converter | 32 | 32 | 23 | 6 | 0 |
| decompression | 6 | 6 | 5 | 0 | 0 |
| filters | 19 | 19 | 0 | 0 | 12 |
| http-capture | 1 | 1 | 0 | 0 | 0 |
| http-cookies | 2 | 2 | 0 | 0 | 0 |
| http-errorfiles | 6 | 6 | 6 | 0 | 0 |
| http-messaging | 56 | 54 | 20 | 3 | 0 |
| http-rules | 37 | 37 | 23 | 0 | 0 |
| jwt | 4 | 4 | 0 | 4 | 0 |
| log | 15 | 15 | 0 | 0 | 0 |
| lua | 12 | 12 | 0 | 2 | 12 |
| mailers | 1 | 0 | 0 | 0 | 1 |
| mcli | 3 | 3 | 0 | 0 | 0 |
| peers | 4 | 4 | 0 | 2 | 0 |
| protobuf | 3 | 3 | 3 | 0 | 0 |
| proxy | 8 | 8 | 4 | 0 | 0 |
| qmux | 2 | 0 | 0 | 2 | 0 |
| quic | 42 | 1 | 0 | 42 | 0 |
| resolvers | 2 | 1 | 0 | 0 | 0 |
| sample_fetches | 26 | 26 | 17 | 0 | 0 |
| seamless-reload | 1 | 1 | 0 | 0 | 0 |
| server | 14 | 14 | 0 | 4 | 0 |
| spoe | 4 | 4 | 0 | 0 | 0 |
| ssl | 54 | 53 | 0 | 54 | 0 |
| startup | 3 | 2 | 0 | 2 | 0 |
| stats | 3 | 3 | 0 | 0 | 0 |
| stick-table | 5 | 5 | 0 | 0 | 0 |
| stickiness | 2 | 2 | 0 | 0 | 0 |
| stream | 4 | 4 | 2 | 0 | 0 |
| tcp-rules | 4 | 4 | 2 | 0 | 0 |
| webstats | 2 | 2 | 0 | 0 | 0 |
| **total** | **476** | **424** | **118** | | |

(Second run, in which the flaky resolvers test failed.) 118 tests need only the minimum feature set: HTTP/1 proxy, rules,
fetches, converters, error files. Regenerate the needs per test with `tools/vtc_inventory.py <src>`; its "Core" class is
a text scan, so a few entries need more (the 5 decompression tests need gzip/inflate).

## 5. First 64 tests, cheapest first

Produced by `tools/order_tests.py <src> keywords.json <vtest log> 64`: at each step it takes the test, among those the
C binary passes, that adds the fewest configuration features not yet used by earlier tests. "New" is what must be implemented
for that step; `act:` action, `smp:` fetch, `conv:` converter, `srv:`/`bind:` line keyword, `cli:` command. The features
of section 3 are assumed throughout. "(nothing new)" tests exercise behaviour, usually strict HTTP/1 parsing. Tests using filters,
compression, H2, TLS, Lua, QUIC, FastCGI, SPOE, httpclient and external tools are left out.

| # | Test | New |
|---|---|---|
| 1 | http-messaging/h1_chunked_resp_to_http10 | defaults, listen, mode http, server, timeout client, timeout connect, timeout server |
| 2 | webstats/missing-stats-fields | CLI, cli:show stat |
| 3 | http-messaging/h1_set_method_head_resp | act:set-method, http-request |
| 4 | http-messaging/h1_connect_target_validation | act:return |
| 5 | http-messaging/h1_error_after_content_length | frontend |
| 6 | http-messaging/h1_absolute_uri_empty_host | (nothing new) |
| 7 | sample_fetches/http_auth_bearer | smp:http_auth_bearer |
| 8 | http-messaging/h1_absolute_uri_no_host | act:deny, smp:hdr, smp:req.hdr |
| 9 | http-messaging/h1_connect_no_host_no_body | (nothing new) |
| 10 | checks/http-monitor-uri | global, monitor-uri, thread-groups |
| 11 | balance/balance-rr | balance roundrobin |
| 12 | balance/balance-uri | balance uri |
| 13 | http-messaging/h1_request_target_validation | tune.idle-pool.shared |
| 14 | http-messaging/h1_to_h1 | (nothing new) |
| 15 | http-messaging/http_bodyless_spliced_response | option splice-response |
| 16 | http-messaging/h1_upgrade_early_data | http-reuse |
| 17 | http-messaging/http_transfer_encoding | option http-buffer-request |
| 18 | sample_fetches/so_name | bind:name, smp:so_name |
| 19 | cli/cmdline_full_buffer | cli:show info, tune.bufsize |
| 20 | http-rules/map_regm_in_acl | acl, conv:map_regm |
| 21 | sample_fetches/acl | smp:acl, smp:always_true |
| 22 | http-rules/http_return | smp:path, smp:url |
| 23 | http-errorfiles/http_return | errorfile , http-errors |
| 24 | http-rules/acl_str_embedded_nul | conv:json_query, conv:url_dec |
| 25 | connection/http_reuse_aggressive | act:set-header, http-after-response, smp:http_first_req |
| 26 | stream/unique-id-from-proxy | bind:accept-proxy, conv:hex, smp:fc_pp_unique_id |
| 27 | connection/http_reuse_safe | act:set-var, smp:var, srv:pool-max-conn |
| 28 | connection/http_reuse_never | (nothing new) |
| 29 | connection/http_reuse_dispatch | nbthread |
| 30 | sample_fetches/hdr_imbalanced_quotes | smp:req.hdr_cnt, smp:req.hdr_ip |
| 31 | converter/url_dec | backend, default_backend, http-response |
| 32 | converter/field | conv:field |
| 33 | converter/word | conv:word |
| 34 | converter/iif | conv:iif |
| 35 | http-messaging/http-ntlm | option http-keep-alive |
| 36 | converter/le2dec | conv:le2dec |
| 37 | converter/be2dec | conv:be2dec |
| 38 | http-messaging/http_wait_for_body_no_fail | act:wait-for-body |
| 39 | converter/param | conv:param |
| 40 | http-rules/del_header | act:del-header |
| 41 | http-rules/replace_header_host_authority | act:replace-header |
| 42 | converter/json | conv:json, smp:str |
| 43 | converter/url_enc | conv:url_enc |
| 44 | converter/add_item | conv:add_item |
| 45 | converter/reverse | conv:concat, conv:reverse |
| 46 | sample_fetches/srv_name | smp:srv_id, smp:srv_name |
| 47 | converter/be_sort | conv:be_sort, smp:bin |
| 48 | converter/digest | conv:digest, conv:lower |
| 49 | converter/be2hex | conv:be2hex |
| 50 | sample_fetches/ubase64 | conv:ub64dec, conv:ub64enc |
| 51 | converter/hmac | conv:base64, conv:hmac |
| 52 | converter/sha2 | chroot, conv:sha2 |
| 53 | stats/clear_counters_all_survives | cli:clear counters, cli:set server |
| 54 | http-rules/replace_header_limits | act:replace-value, conv:length |
| 55 | http-rules/replace_backref_injection | act:replace-uri, smp:path_beg |
| 56 | http-rules/replace_crlf_injection | act:replace-path |
| 57 | protobuf/ungrpc_realign | conv:ungrpc, smp:req.body |
| 58 | protobuf/nested_and_flat | conv:protobuf |
| 59 | protobuf/grpc | conv:bool |
| 60 | stats/clear_counters_server | cli:help, srv:backup |
| 61 | proxy/monitor | errorloc302, monitor |
| 62 | http-messaging/http_wait_for_body | smp:status, use_backend |
| 63 | proxy/rate_limit_sessions_tgroups | bind:thread, rate-limit, smp:fe_sess_rate |
| 64 | connection/proxy_protocol_send_generic_bin | act:set-var-fmt, smp:fc_pp_tlv, srv:send-proxy-v2 |

48, 51 and 52 call digest converters that C only registers with OpenSSL; each is gated by
`feature(OPENSSL)`, so they are skipped until that is advertised, although in Rust they need only hash crates. Next in line: the rest of the "Core" class, then log (needs syslog), cli, checks, stick-table, cache, then
compression, H2, TLS.

## 6. Tests that pin down the most behaviour

| Area | Tests |
|---|---|
| H1 parsing strictness | http-messaging/{http_hardening_h1,h1_host_normalization,h1_request_target_validation} |
| Error message text | the 11 files using `-conf-BAD`/`-conf-OK`, above all startup and filters |
| Log format | log/* |
| Runtime API | cli/*, server/cli_*, stats/* |
| Defaults inheritance | startup/default_rules, http-rules/default_rules, tcp-rules/default_rules |
| Reload | seamless-reload/abns_socket, mcli/* |

## 7. Beyond the reg-tests

The suite does not cover: signals other than SIGINT, `show info` content, most error texts, HTML stats, timeouts precision, limits
(`maxconn`), hash distribution, and most of the 471 configuration keywords. Suggested differential tests, C against Rust:
1. `-c` over a corpus of good and bad configs; compare exit code and stderr after replacing the pid and executable path.
2. `-dKall` output; `tools/check_keywords.py keywords.json <dump>` compares a dump with the C inventory.
3. Same raw bytes to both proxies; compare bytes sent to server and client, and the log line.
4. `balance uri` with 1000 URIs: identical server for each.
