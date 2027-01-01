# Deviations from C HAProxy

Only differences that Rust-only dependencies force, and at the end those still to be removed. The coordinator adds them, with the work item.

- `-vv` names rustls as the TLS library, while `ssllib_name_startswith()` and `openssl_version_atleast()` answer like
  OpenSSL 3.5, so existing configurations take the same branches.
- rustls sets what TLS can do. SSLv3, TLS 1.0 and 1.1 and engines are not available, and of TLS 1.2 no suites with static RSA, PSK or SRP (rustls has no such key exchange; `tls-static-rsa`), CBC or NULL. All of it is accepted
  in a configuration as in C; a start refuses a selection of which nothing is left.
- rustls has no renegotiation, no heartbeats and no compression in TLS. Session tickets have our own format: they are resumed by our instances with the same key file, not by a C instance.
- OpenSSL error strings in logs and samples cannot be reproduced in full.
- 51Degrees, DeviceAtlas and WURFL are proprietary C libraries and are left out.
- `-vv` names the Rust compiler and rustls, has no C build options, offers TLS 1.2 and 1.3 only and has no line about OpenSSL providers. The features MINIDEBUG (a compressed symbol table which keeps the names of calls in a stripped binary: a stripped one of ours prints `main+0x...`) and TRACE (the `trace-*` items) are off.
- On a busy thread a new connection, a CLI command or a health check can wait some milliseconds longer than in C (`thread-scaling`): there are no classes of tasks, and a listener takes its turn in the same queue as the connections. A connection reads about one buffer per turn over HTTP/2 and up to four over HTTP/1.
- Only epoll runs: `noepoll`, `nopoll`, `-de` and `-dp` change which poller is named and whether the start is refused, not how events are waited for. `tune.fail-alloc` and `no-memory-trimming` change nothing, as there are no memory pools.
- Without `prealloc-fd` the descriptor table of a serving process has room for 1023 descriptors from the start (`FDSize` 1024 in /proc, C: 64), so that no accept waits while the kernel enlarges it.
- `-dM` is checked and accepted but changes nothing: there are no memory pools to debug.
- A parent which hands down SIGPIPE ignored is not honoured at start-up: Rust's start-up code overwrites the disposition, and ours takes the default until the configuration has been read.
- Lua runs in an interpreter of our own. Precompiled chunks are refused, garbage collection happens at other moments, and `collectgarbage("count")`, the exact
  point where `tune.lua.maxmem` strikes, the instructions between `count` events of `debug.sethook`, and the addresses in `tostring` differ. Lua modules written in C cannot be loaded. `string.dump` refuses every function, and the locale of
  scripts is always C.
- Master CLI with `mcli-debug-mode on`: `show activity`, `threads`, `tasks`, `pools` and `fd` describe our own master, which is built differently.
- Addresses of memory in answers (`#0x...` of map and ACL entries, `unknown(0x...)`) are numbers of our own in the same form. Commands take them as in C.
- A cache takes its memory as it fills, up to `total-max-size`, where C maps all of it at the start and refuses to start with "Unable to allocate cache." if it cannot.

- QUIC bind lines: rustls sends no session ticket to a client whose ClientHello lacks `psk_key_exchange_modes`, OpenSSL does; the client can use it only if a later ClientHello has the extension. The client of `quic/qc_err_accept.vtc` does that, so this test, which upstream does not run by default, fails with ours.
- QUIC to servers: TLS_AES_128_GCM_SHA256 is always offered, last, because rustls takes the cipher of the Initial packets from the list it offers; no crypto provider can avoid that (rustls pull request 3554 separates the two). A connection which agrees on it although the `server` line leaves it out fails.
- QUIC to servers: a rustls connection cannot change its version, so `version_information` offers a server only the version in use, not V1, V2 and draft29.
- Tasks have no priority here: `set-nice` and `nice` are read and change nothing; `tune.max-rules-at-once` neither, rules run through without a pause.
- `tune.h2.fe.max-concurrent-streams rq-load`: the load is the number of our own tasks waiting on the thread. C starts with a peak of its own tasks which fades, so an idle C with a limit below about 9 offers fewer streams at first, ours all of them.

## Where the reference has no result to copy

Mistakes of C are copied (`docs/ARCHITECTURE.md`, rule 1). Listed here is only where C 3.6-dev2 crashes, never returns, uses memory that is freed or not initialised, or grows without limit.

- Crashes and aborts: an `http-check` or `tcp-check` line in a frontend that inherits a check from `defaults`, `http-check expect custom`, `set-bandwidth-limit` with `limit` twice, a `default-period` out of range, `option redispatch -N` where N and
  `retries` add up to a modulo by zero, `txn:done` with a reply inside a Lua filter's payload callback, `core.set_map` on a file of `Map.new` followed by a lookup, nested calls of Lua fetches, a Lua converter reached through `txn.f` inside a running script, and while a script loads or a filter line is parsed `Server:set_maint`, `get_stats`, `shut_sess`, `set_ready` after `set_drain`,
  a `check_force_up` which brings a server back, `set_weight` with the weight it has or 0, and in the parse function of a `lua-load-per-thread` filter `event_sub` and `core.register_*`: ours makes the change or does nothing (`set_maint` and `get_stats` are refused by name).
- Two more crashes at `-c`: an `httpclient.ssl.ca-file` which cannot be loaded (ours prints the same alerts and exits with 1), and a `userlist` without groups whose user names one (ours says that there is no such group and exits with 1).
- `-c` crashes on a line in an `fcgi-app` section whose header has no name; ours reports the missing name and goes on.
- `-c` crashes on a `peers` section with a `bind` line after one without an address, and where the local peer has such a `bind` line and no `server` line that can be used; ours goes on with the checks.
- `-c` never returns for `ssl-dh-param-file`, `ssl-f-use crt` or `load crt` in a `crt-store` with a directory.
- `-c` never returns and takes more and more memory for `log to` in a `loggers` section that names the section itself; ours copies each line once.
- `-c` crashes on a line of a `crt-list` file whose brackets end with a certificate keyword without its value, such as `[crt]`; ours takes an empty value and goes on.
- `-c` can crash while it gives up on a `filter spoe` whose file has a `spoe-agent` section; ours reports what was wrong and goes on.
- After an SPOE file has been read, `-c` prints freed memory in place of that file's name where an argument of a `spoe-message` is refused by the checks that follow; ours prints the name.
- After a `log-forward` header that is refused, with no such section before it, some lines read memory that is no proxy, and `-c` warns about it or crashes; ours reports the refusal and goes on.
- A `ring` above 128 TiB is refused with the message C has for what it cannot allocate, which may be less there.
- Ours differs in which server connections it uses again after rules have set or deleted `content-length` or `transfer-encoding`.
- A failed index check of `sc*_gpc*`, `src_*` or `table_*` in a log format sometimes prints a second alert from freed memory.
- A `log` line whose target is a disabled `mode log` backend crashes C with its first message; ours drops the message.
- The `log` lines that `do-log ... to` copies are never resolved in C: it takes the name of their backend, ring or profile for a pointer to it. Ours writes to the backend or ring and applies the profile.
- `del server` of a TCP log server between two of its connections leaves C with a pointer to the freed server; ours forgets it.
- Limits of ours in Lua: a `core.queue` holds 65536 items, then `push` returns false; one `receive` of a socket gathers at most 64 MiB and returns what it has; 65536 event subscriptions, further ones are left out with a warning.
  `Socket:send` with a start position in front of the string begins at its first byte.
- `id` on a `bind` line whose shards span several thread groups: the number is lost, as in C, whose index of numbers is broken after that and skips some for later listeners; ours numbers without gaps.
- An environment entry without `=` keeps a master's worker from starting in C, which goes on reporting `Unsupported env variable format`; ours leaves the entry alone and starts.
- `-cc` with a variable whose value makes the condition longer than the argument: C reads behind the argument and may say `Line too long` or `Unmatched quote`; ours reads nothing there.
- Ours differs in Lua's `req:data()` with nothing left, and in a TCP filter's `chn:set()` on a full buffer.
- The traces `quic`, `qcm` and `h3` have no lines for steps only C's code has (allocations, OpenSSL's callbacks, tasklets); `trace_settled.txt` of the skill compare-quic-interop lists each error line and why. `TX prep pkts` and `TX pkt build` show `flags=0x0`.
- `core.get_info` while the configuration is read: `PoolAlloc_bytes` and `PoolUsed_bytes` are 0, `Tasks` and `Run_queue` do not count tasks registered by the script that is running. How many Lua sockets can be open at a low `maxconn` differs by a few, as the process has other descriptors of its own.
- A `nameserver` line with `proto h1`, `h2` or `spop`, or with an `sni` or TLV format which needs a round trip time, whether an address is local, `http_first_req`, `capture.res.ver`, `dst_conn`, `so_id`, `so_name`, the figures of a named backend, or Lua, passes `-c` and is refused by name at the start.
- `profiling.tasks auto` never switches on under load, `show profiling tasks` lists no functions, and `set profiling tasks` applies to streams which start afterwards.
- `debug dev` commands which take addresses of C's memory: `hex`, `sym`, `stream` and `task` answer as C does for an address it cannot read. `abort`, `bug`, `check`, `warn` and the watchdog's warning and panic
  name our own functions in the call traces, which end before the scheduler of tokio, as does `show threads`; a thread's dump has no stream (`show-sess-full`), lock history or timers, the Lua traceback of a panic is missing for a script which does not reach its next instruction count, and `exec_ctx` is said only for commands of the command line. The watchdog is one thread more in every worker.
  With a `warn-blocked-traffic-after` of a few milliseconds the number of warnings differs. `clear table`, and `show table` with a filter, are warned of but never end the process, where C's ends once the walk takes more than a second; `commit map` and `clear map` free in pieces and are not warned of. `debug counters` lists only the conditions of `debug dev bug`, `warn` and `check`.
  `debug dev close` leaves the end of a pipe at the number, `debug dev sched` makes at most 65536 entries at a time.
- `-dt <source>::<name>` for a source without verbosity names, such as `session`, with a name other than `default` or `quiet`: C ends without a message, ours refuses it and names `quiet`.
- `trace ... lock session` tells sessions apart by the client's descriptor, where C uses the session's address.
- QUIC flow control (`quic-in-flight`): a released stream is counted for the connection up to its final size, as RFC 9000, 4.5 describes, so MAX_DATA frames may be sent at other moments than C's. What C does when packets do not fit into its receive buffer of 64 kB is not copied: ours takes them.

## Open work

Differences of today which are not forced. Each has a work item, and a start refuses and names what it cannot do. An entry moves up only with the reason why it is impossible.

- TLS algorithms: ARIA and Camellia suites; CCM suites over QUIC; groups other than X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512, MLKEM768, MLKEM1024, x25519, secp256r1, secp384r1, secp521r1, secp256k1, brainpoolP256r1, brainpoolP384r1 and ffdhe2048 to ffdhe8192 (so not X448, of which only pre-releases are maintained in Rust: C also offers it by default, a ClientHello of ours lacks its number; nor P-224 or brainpoolP512r1); a `server` line with `ssl-max-ver TLSv1.2` and only groups of TLS 1.3 sends an empty `supported_groups` where C sends none; keys on P-224 and brainpoolP512r1, of Ed448 and DSA. An ML-DSA private key written without its seed is taken although its `t0` does not fit the rest; C refuses it. SHA-224 in TLS 1.2: a client certificate cannot be signed with it towards a `bind` line, a `server` line with such signature algorithms alone refuses the start, and a server asking for it alone gets no certificate. A `server` line takes only the DHE groups of RFC 7919 from a server (C: any the level allows) and answers another with the alert `illegal_parameter`; an ECDSA client key takes its hash in the server's order only where that list names SHA-1 or PKCS#1, or the line has no TLS 1.3. The alerts sent to a server which breaks the protocol, and to one with the wrong name (`certificate unknown`, C `internal error`), are those of rustls, which also refuses or waits for some broken flights where OpenSSL does the other. `OPENSSL_CONF` is not read.
  Certificates and revocation lists signed with RSASSA-PSS with SHA-1 count as badly signed. An own certificate with an RSA key below 2048 or above 8192 bits cannot be used: nothing signs with it.
- Where a security level refuses the keys of a `bind` line's certificate, the alert comes before ServerHello; where it leaves a client to a server nothing to say hello with, or refuses its certificate's key, no alert is sent.
- rustls has no names for `rsa_pss_pss_*`: towards a server, a certificate with an RSA-PSS key works only in TLS 1.3, and so does such a client certificate in either direction. A CertificateRequest does not name them.
- A TLS 1.2 client takes DHE parameters from a server only if they are ffdhe2048 to ffdhe8192; rustls accepts no others.
- ACME: account keys of binary-field curves, secp160*, secp192*, secp224*, brainpoolP512r1 and SM2, and RSA ones above 16384 bits, are not made, and the start is refused (C makes them). Certificate keys which the TLS library cannot serve refuse the start too, also with `generate-dummy`: RSA below 2048 or above 8192 bits, curves other than P-256, P-384, P-521, secp256k1, brainpoolP256r1 and brainpoolP384r1.
- `ktls on`: the kernel gets the keys after the handshake, towards a server after the first data, so short connections stay in user space and later tickets of a server are not kept; AES-CCM stays in user space; the first use of a cipher shows one more socket in `/proc/net/tls_stat`.
- TLS details: a TLS 1.3 KeyUpdate counts no glitch, and `tune.ssl.keyupdate-rate-limit` acts only on connections whose records the kernel does (rustls does not report them); a `bind` line whose certificate has a `.sctl` file refuses the start; `tune.ssl.maxrecord` also
  limits the records of a stream for which C lifts it; with several groups in one tuple a client may be asked for another key share.
- TLS to servers: a name that is no DNS name, such as an address, is verified against but not sent, and a trailing dot is not sent. `pha` refuses the start. NPN is never negotiated in either direction:
  a client which speaks only NPN gets none, and `ssl_fc_npn` and `ssl_bc_npn` are empty. For a name which does not match, the server gets the alert `certificate_unknown`, C sends `internal_error`; a client
  certificate missing in TLS 1.2 gets `certificate_required`, C sends `handshake_failure`.
- TLS samples: `ssl_fc_session_key` and `ssl_bc_session_key` refuse the start where the lines they can be asked about allow TLS 1.3, as rustls does not give the master secret of its sessions out; `ssl_fc_unique_id` and `ssl_bc_unique_id` do over QUIC. An X448 key share is neither offered nor taken: no released crate has it.
- TLS to clients: rustls sends EncryptedExtensions and Finished in one record, OpenSSL in two, so a client cut off during the handshake can see one record fewer.
- Samples of connections to servers: `ssl_bc_session_id` is a random value in TLS 1.3, also when the server sends no ticket; a server which gives up a TLS 1.3 handshake half way leaves no `ssl_s_*`.
- Statistics page (`samples-connection`): the process part always says `bit rate = 0.000 kbps`, the run queue in `Running tasks` as 0 and `idle = 100 %`; counters of modules which `show stat` does not feed are 0;
  `Kill Sessions` does not move the streams waiting in the server's queue elsewhere; with `tune.bufsize` below the size of the page's parts C cuts them off, ours does not.
- Health checks (`checks-last`): `socks4` with a QUIC server, or `check-via-socks4` on a check over QUIC, refuses the start. An HTTP check over QUIC sends no request and fails.
  A failed TLS handshake of a check names no error number.
- With `nbthread` set together with `thread-group` or `cpu-map` lines which leave a listener without threads, C starts but answers neither traffic nor its command line; ours serves. Overlapping `thread-group` lines leave C one listener more (`quic-last`).
- JWT private keys are used only on P-256, P-384, P-521, secp256k1, brainpoolP256r1 and brainpoolP384r1: on another curve a `jwt on` certificate or a literal JSON web key refuses the start, and a key from a variable or added over the CLI decrypts nothing. Signatures are checked on every prime curve.
  Binary curves are not computed with at all: such a certificate or literal name refuses the start, one added over the CLI verifies nothing.
- RSA keys with a public exponent above 2^33 decrypt no RSA1_5 token, a JSON web key with `d` above n and a wrong `p` or `q` decrypts in C and not here, and for one with `d` one too high and a prime multiplied the answer of C depends on the message (limits of the `rsa` crate).
- `term_events` (`term-events-rest`): connection events of HTTP/2 and QUIC (GOAWAY, protocol errors, timeouts), `x1`, `x2`, `x4`, `h4` and `f9` are not recorded, servers over HTTP/2 or QUIC get no `M1` and `F1`, and a line logged in the middle of a stream has only the events of the sockets. A client which half-closes right behind its request can give other events of the server.
  `bs.debug_str` and `fs.debug_str` print C's layout, with `(nil)` and zeros for the buffers, tasks, subscriptions and flags of its multiplexers.
- `ip.df` and `hex` after `mqtt_field_value` can differ on some inputs, where the reference reads or writes its scratch buffer out of turn.
- Regular expressions: a match which the linear matcher finds is verified with the backtracking matcher wherever PCRE2's limits could end that search, by a bound on the frames it makes. `\X` and case folding follow a newer Unicode version.
- Certificates over the CLI: `commit ssl cert` fails with a key that rustls cannot sign with (P-224, Ed448, DSA): `unable to load SSL private key into SSL Context '<name>': a key rustls cannot sign with.`
- Stick tables over the CLI: `set table` on the table of a disabled proxy answers `Unable to allocate a new entry`. A second or later data filter whose word is shorter than `data.` is read on into the words after it, and past the end of the line it is an unknown data type. Whether the line of
  `show table <t> key|ptr` fits is decided without earlier answers of the same command line that still wait to be sent.
- `show sess` (`cli-dumps-rest`): the flags and analysers of the two channels, the times of their reads and writes and the call rate are zero or empty in the short form, and the full form leaves out pointers, buffers, part of the multiplexer and descriptor state and server addresses. `set anon` does not hash its names.
- `show profiling` prints empty tables of tasks, and `show info` gives 0 for what counts memory pools and C's tasks: neither exists here.
- `filter spoe` in `mode tcp`: where nothing has come from the client when an agent is first to be asked, ours waits up to a tick (1 ms) for it, as often as C happens to be later than the client. A connection
  closed by a bad frame is closed at once where `timeout server` is not set, which C never does.
- Splicing (`splicing`): the pipes are kept for the process, not for each thread, so `PipesFree` can differ. Where the system refuses to splice a socket (`EINVAL`), ours copies; C tries for ever.
- TLS handshakes of rustls (`tls-early-data`): the lifetime hint of a TLS 1.3 ticket is 86400 seconds, C says 7200; a TLS 1.2 session is not resumed on a line which would choose another cipher suite for the hello than the session's (rustls chooses first), which C does; a server name which is an IP address is not acknowledged to the client, which C does; a server name such as `*.x` gets an `illegal_parameter` alert, where C falls back to the default certificate; one which is no DNS name (`a..`, `.a.test`, a label over 63 bytes) ends the handshake, where C takes it; how much of refused early data is skipped goes by the configured size. A client which offers no way to exchange keys with a session (`psk_key_exchange_modes`) gets no ticket. Over QUIC a name which needs a generated certificate is refused with alert 120 at once; C sends its handshake without ALPN, at which the client gives up.
- TLS handshakes of rustls (`tls-handshake-last`): a TLS 1.2 client whose ClientKeyExchange is empty is closed without the alert 47 of C; a CertificateRequest does not name SHA-224 algorithms, so a client which has nothing else sends no certificate. Nor does a bind line sign with SHA-224: a TLS 1.2 client which offers nothing else gets `no suitable signature algorithm`.
- `generate-certificates` without `tune.ssl.default-dh-param`: the handshake that generates a certificate always fails, in C most of the time.
- QMux (`qmux`): a transport parameter the peer does not send has the default of the protocol. `option httpchk` to a `proto qmux` server in clear fails the check with `Socket error`; the reference ends there.
- In TLS towards servers rustls always sends `supported_versions`; OpenSSL leaves it out on a line that allows only TLS 1.2. A server that evaluates `ssl_fc_supported_versions_bin` sees `0303` instead of nothing there.
- Three tests of the reference fail for good because rustls is used as it is released, and the project counts as matched without them (`accepted_failures` in `port/config.toml`): `ssl/tls12_ssl_crt-list_filters.vtc` and `ssl/ssl_errors.vtc` (static RSA) and `ssl/ssl_conn_samples.vtc` (`supported_versions`).
- The internal HTTP client (`http-client`) sends no server name for a URL with an IP address, where C sends the address; it is verified all the same.
- `trace ssl` (`trace-ssl-rest`): the reads and writes of a connection are traced as ours makes them, so their number and sizes differ from C's. The turn of a handshake which finds no ClientHello yet is not written. Connections made before the
  source was first started have no lines for their data, and with `ktls on` only the line of the close is written.
- TLS 1.3 to servers (`early-data-servers`): rustls offers a ticket once and has no way to keep a copy, OpenSSL offers one session again and again. Where a server sends no new ticket when it resumes, some connections make a full handshake (`ssl_bc_is_resumed` 0, no early data). A thread whose ticket is spent takes that of another thread. If a server resumes with another
  cipher suite while early data is offered, rustls ends the connection, OpenSSL only counts the early data as refused.
- `-dH` with a comma in its list never returns in C; here each class is taken in turn. `-dL` and `-dA` list and pack the object files of this binary, which needs fewer libraries.
- OCSP (`ocsp-runtime`): for some damaged certificates in a response the other of `OCSP_response_get1_basic() failed` and `OCSP_basic_verify() failed` is named; an update whose answer is too large fails as an HTTP error. `httpclient --htx` is refused: it prints C's memory layout.
- `show errors` (`cli-errors`): after a bad chunk that follows a large one, C has forwarded chunk data without a look at it and its capture starts later; with `tune.disable-fast-forward` both are the same.
- `show fd`: there is no table of descriptors. It lists listeners, the connections of streams and connected sockets at a listener's address, not pipes; pointers and flags are 0, the state bits too except `st=` of the connections of streams and of idle server connections, which knows whether input had to be waited for and not that a read or write is blocked; C's handler is named, and `mux=` is there only for TCP and CLI connections.
- A listening socket has one descriptor for each thread which accepts on it, where C has one for all; `/proc/<pid>/fd` shows more of them.
- `shm-stats-file`: where the file is shorter than what is read or written, ours reads zeros and loses the writes, where the reference dies of SIGBUS. A count of objects beyond the limit is cut to it, an object of the wrong type is given up, and a lock another process never releases is waited for a limited time.
- `show threads`, `show tasks`, `show pools`, `show activity`: there are no task queues, pools or lock histories, so their values are 0 or their lists empty; `loops`, `accepted`, `accq_pushed`, `avg_cpu_pct` and the CPU time of threads are counted. The `id=` of a thread is the kernel's number.
- `show dev` has the build options of our `-vv` and no sections about CPU clusters and thread bindings (`cli-dumps-rest`).
- `show cache` (`compressed-chunks`): where the header of the next cache finds no room in the buffer, C lists the cache before it again each time, without end if nothing changes; ours lists it once more, then the header starts the next buffer.
- Ours differs in the value of a variable whose new content does not fit `tune.vars.*-max-size`: here it is the boolean false.
- The last-resort 500 answer: whether `http-after-response` rules and `req` variables apply to it was not compared (`stream-details-rest`).
- Counters (`counters-details`): `h1_bytes_in` and `h1_bytes_out` count each byte once, C counts what its zero-copy forwarding passes on twice; `BytesOutRate` is 0 and `TotalBytesOut` leaves out QUIC. Handshakes of rustls and OpenSSL differ in size, so `TotalBytesOut` differs with TLS.
- Namespaces (`connect-rest`): a server socket that fails for an internal reason is retried and answered with 503 instead of 500 at once.
- If a thread cannot return to its own network namespace after it made a socket in another one, the process ends. C carries on in the wrong namespace.
- The first `is DOWN` line of a check that could not make its socket may name an unrelated error in C, left over from its own printing (`Inappropriate ioctl for device`). Ours names the error of the socket.
- Name servers (`resolvers-details`): one whose TLS handshake does not finish gets fewer sessions. On a `tcp@` line the start refuses `proto h1`, `h2` and `qmux`, and `sni` or `set-proxy-v2-tlv-fmt` expressions with a fetch which needs a stream (`sections/resolvers.rs` lists those it takes). An `sni` which is no DNS name is checked against the certificate and not sent.
- `set maxconn server` which gives a backend its first limit while it serves: streams which choose a server at that moment may exceed it by their number, C stops all threads for the change.
- Memory of removed servers and backends (`servers-free`): about 6 kB of each server and 18 kB of each backend that was added and removed at run time stays until the process ends.
- Traces (`trace-h1`, `trace-h2`, `trace-quic`, `trace-services-rest`): lines are written for the sources `session`, `check`, `peers`, `ssl`, `acme`, `applet`, `h2`, `fcgi`, `spop` and those of QUIC. How often `h2`, `fcgi` and `spop` say that
  they look for input follows our own passes, and what their developer level says of C's I/O callbacks and tasks is missing: ours has none. Of `applet` only how an
  answer of the CLI, the statistics page, the exporter or the cache ends, of `ssl` the handshakes of bind lines over TCP, of `acme` no dumps of requests and answers. A `traces` section or `-dt`
  which starts another source refuses the start; the command line takes it and the source stays silent.
- `mode haterm` (`haterm-rest`): not served on QUIC bind lines, where the start refuses it. Bodies are copied, never spliced from a pipe, so the three warnings about that pipe do not exist.
- `tune.fd.tables per-thread-group` is accepted, but one table of descriptors is kept (`config-rest`).
- Peers (`peers-last`): a lesson asked for in the middle of a burst of more than 400 messages can hold more of the entries of that burst than C's, which places what it learns 100 at a time.
- `res.ver` in `tcp-response content` of an HTTP proxy is empty; C gives numbers which change from run to run, read from the inside of its message (`rhttp-details`).
- `res.ver`, `resp_ver`, `req.ver` and `capture.res.ver` in a line built before there is a message, such as that of `log-steps accept`, are `-`; in C they are not defined there.
- `tune.bufsize` below 40 bytes (rounded from what is written): C aborts at the start since 3.6-dev2-10; ours prints the errors about the default messages, as C did before, and exits with 1.
- A client which closes its side while a Lua filter passes its request on in small pieces (`filters-counts`): both end the request once the rest has been read, but after another number of bytes, as C reads in larger steps.
- A TLS server which sends a bad ML-KEM key share gets alert 47 (`illegal_parameter`), which rustls chooses; C sends 80 or 20 (`h2-server-requests`).
