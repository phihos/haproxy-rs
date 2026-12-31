---
name: compare-with-reference
description: Run many command lines through the C reference haproxy and ours and diff exit status, stdout and stderr. Use to check command-line handling, -c, -cc and diagnostics, or to find out how the reference behaves for a list of inputs.
---
# Compare command lines with the reference

```sh
cargo build
printf '%s\n' "-cc 'streq(a,b)'" 'X=1 -c -f a.cfg' > /tmp/cases
python3 -B .claude/skills/compare-with-reference/scripts/compare.py /tmp/cases --files /tmp/inputs
```

One case per line: arguments only, shell quoting, optional leading `NAME=VALUE`. `--files DIR` puts config files into each
case's working directory. For whole `port/configs/*.cfg` cases, call `compare()` of
`.claude/skills/catch-up/scripts/configs.py` as `port.py check` does.

## Words no one expects, everywhere

`words.py` puts control characters, bytes above 0x7e, broken UTF-8, quotes, backslashes, very long and empty words into
every argument position of every keyword the reference lists, and compares the output as bytes:

```sh
python3 -B .claude/skills/compare-with-reference/scripts/words.py <reference dir> target/debug/haproxy --seconds 60 --keep <dir>
python3 -B .claude/skills/compare-with-reference/scripts/words.py ... --start <where it stopped>   # --only REGEX for some keywords
```

Run it after a change to how words are read or quoted. It found what reading the source had not: what a half-compiled
format leaves behind, the 4 KiB buffer of the message context, a file that cannot be opened for another reason than
being missing.

It runs only what a configuration line can say. For the file of an SPOE engine, or any other second file, call
`words.observe()` on both binaries from a script of your own which puts `words.WORDS` into that file's lines. Cases the
reference crashes on are kept as `crash-<n>.cfg` with `--keep`: look at what ours does with them.

A message that quotes the configuration is bytes from where it arises to the output: build it with
`hap_core::msg!("... '{}'", word)` (a word as C's `%s`, ending at a NUL; `[c]` for `%c`), never with `format!` or
`from_utf8_lossy`.

## Random configuration lines

For the keywords of a section, `fuzz_config.py` finds what reading the C source missed (absent argument-count checks,
exit codes, order of checks):

```sh
cargo build
printf '{"head": "global\\n", "keywords": ["maxconn", "stats socket"], "values": ["/tmp/s", "level"]}' > /tmp/spec
python3 -B .claude/skills/compare-with-reference/scripts/fuzz_config.py /tmp/spec --count 3000 --seed 1
```

Proxy sections work in `head`. For section headers, inheritance, references between proxies and the checks
after reading, give whole lines instead of keywords and values:

```sh
printf '{"sections": ["defaults", "defaults d", "frontend a from d", "backend b", "listen a"], "lines": ["mode http",
"bind :8000", "default_backend b", "http-request deny", "id 2"], "ignore": "usable CPUs|Created .* threads"}' > /tmp/spec
```

Lines with arguments are patterns over pools of words, `<w>`, `<w?>` (one or none), `<w*4>` (up to four). Mix right
and wrong words, and take the keywords from the tables of the C source:

```sh
printf '{"head": "defaults\\n mode http\\n", "sections": ["backend b"], "lines": ["server s<n> 127.0.0.1:80 <opt*4>"],
"pools": {"n": ["1", "2"], "opt": ["check", "inter <v>", "weight <v>", "frobnicate"], "v": ["1", "x", "1s", "-1"]}}' > /tmp/spec
```

A reviewer runs it on the implementer's binary: `--exe <worktree>/target/debug/haproxy`, with a seed and words of their own. It
runs alone in a second process; do not write another script for this, and look at the counts: one cause that
hits most cases (a section we lack, a keyword of another item) hides everything behind it.

Two thousand such cases take a minute and found what hand-written ones had not (a second `id` line, a rule after
`use_backend`, errors in `defaults` sections only). Leave out of `lines` what needs fetches we do not have.

New files in `port/configs` may be added (existing ones are protected). `-c` stops after 50 lines with a fatal
error, so give a file of bad lines at most 45, or the rest is compared with nothing and still "passes". Messages of the
checks after reading only come from a file without a single parse error, and a check that ends everything (a missing
`healthcheck`, a check without a port) hides what follows: one file for each.

Settings that travel from line to line (`default-server`, `from`) only show their mistakes in the checks after reading.
Give `fuzz_config.py` a second spec whose `lines` hardly ever fail while parsing, so that most cases get that far. In
C, look at what the caller does with the code: the `server` keywords drop `ERR_ALERT`, `ERR_WARN` and even `ERR_ABORT`
without `ERR_FATAL`.

Do not put a difference on the ignore list because it looks like a bug of C. Two that did were wanted by review:

- A message with a strange `[file:line] : 'server x/y' :` in front of it, on a warning about something else: C left the
  context of the messages behind with a `goto out`, and the next message uses it up (`Diagnostics::set_context`).
- With `-dD`, `cfgdiag.c` adds diagnostics after all checks (shared cookies, `check-reuse-pool`), far from the code of
  the keyword concerned.

`err_code` accumulates over the proxies of `check_config_validity()`: a fatal error that does not stop the checks still
changes what every later proxy does. Put two proxies with servers behind the failing one into a case.

`ignore` in the spec is a regex of output lines that may differ (thread counts depend on parts not built yet:
`usable CPUs detected|Created .* threads`). Sections we do not have yet make every case differ: do not use them in `head`.
3000 cases take about 4 minutes; keep a run under the 10 minute limit of a command.

Do not put keywords with side effects in `keywords` (paths that are written, `force-cfg-parser-pause` with long times).

`-c` writes to the disk: `backing-file` of a `ring` renames the file it names to `<name>.bak` and creates a new one,
in the reference and in ours, so it names only a fresh file in a temporary directory of
the run: never `/dev/null` or another device, a file of the repository or of the system, and no mutation of that path. As
root this once replaced `/dev/null` of the whole machine with a plain file.

## Checks that run after parsing

Random lines rarely get that far: one bad line ends the run before the checks after parsing. Write a generator of
mostly valid configurations (a seed as argument, the configuration on stdout; pick from a list of good lines per
section kind, with cross references that sometimes dangle) and run

```sh
cargo build
python3 -B .claude/skills/compare-with-reference/scripts/fuzz_generated.py /tmp/gen.py 0 1500
```

It ends with the messages the reference gave and how often: a check that is missing there was not reached. Further
arguments go to the generator (`... 0 1500 0.12` for a share of broken words).

Files of the system that both binaries read, such as `/etc/resolv.conf` (`parse-resolv-conf`, the implicit `default`
resolvers section), take any content in a mount namespace of the run, without touching the machine's:
`unshare -m sh -c "mount --bind $dir/resolv.conf /etc/resolv.conf && python3 ... fuzz_generated.py ..."`. `-L` cannot
be given to that script: a `localpeer` line in `global` does the same.

A generator finds what C keeps of a line that failed: the listeners read before a bad address of a `bind a,b`, the
server made before its option is refused. Later lines and the checks see them, so follow a bad line with good ones.

`fd@3` and `sockpair@3` differ without a fault of ours: the reference has a file of its own open there.

To see where the reference crashes, run it under `gdb -batch -ex run -ex bt`: many random check configurations end
in a null ruleset (`http-check` or `tcp-check` lines in a frontend that inherits `option httpchk`).

- Write two generators: one that also makes broken lines, for the parse messages, and one whose lines all parse, for
  the checks after reading. In the first most cases stop at the first bad line.
- Where one line has fifty options, one generator can do both: let a share of the files draw only from words that can
  be right (and `verify none`), and print the reference's commonest first `[ALERT]` of those files. That took the
  accepted share of random server lines from 8% to 25%; most differences are in what comes after reading.
- `/tmp` is shared by all worktrees: keep generators and scripts in a directory of your own (`mktemp -d`), or another
  agent's file of the same name runs instead of yours.
- Do not rebuild while a comparison runs: the binary is gone for a moment and the run ends with `FileNotFoundError`.

- A `filter trace` line without `quiet` prints clock times when `-c` ends, so every case with one differs.

With `lines`, a fetch or converter we lack makes a case differ and, through inheritance, several more. Take such
names out of the generator instead of reading those cases.

## The strictness cases of an item

```sh
cargo build && python3 -B .claude/skills/compare-with-reference/scripts/item_groups.py <item> [more prefixes]
```

`strict.py` takes one prefix only; further ones are dropped without a word. A keyword's group is
`kw:<section>.<keyword>`: a prefix that names nothing, such as `kw:compression`, passes with `0 of 0 identical`.

What a `bind` or `server` option work ran into, and others will:

- A message C builds with a `\n` at its end looks like any other on a proxy line. `stats socket` quotes the whole text
  (`'stats socket' : '...'`), so give the same option there to see it: the closing quote lands on the next line.
- This sandbox has no IPv6 `SO_REUSEPORT`: `shards` on `[::1]` or `quic6@` warns here as `noreuseport` would.
- `strict.py`'s case directory collects files that runs of the reference left behind (`0`, `1`, `-1`, `bogus`), so
  `crt bogus` finds a file there. Reproduce such a case in an empty directory before believing it.
- Try `off` wherever a keyword has `on`, and look at `show ssl cert` too.
- What a keyword does at load time can depend on whether the store has its options yet: `crt-list` lines copy them
  after loading, `crt-store` lines before.
- C unions are behaviour: `thread 65 thread 2/all` is wrong because both forms share their words. Fuzz repeated options.
- Put the lines of one spec into proxies that mostly parse, and a second spec with every bad word: one refusal hides all
  checks after reading.

## Configurations which name other files

For `filter spoe` and other keywords that read a file of their own, generate `main.cfg` and the side files into one
directory per case and run both binaries with it as the working directory (`port/configs` cases do the same: put the
side file next to the `.cfg`).

- Count the share the reference accepts, and tally its first `[ALERT]` over a few hundred cases until it is above a
  fifth: names which have to match across files (scope and `engine`, agent, group and backend) must be drawn from what
  the case declared, or nearly every case stops at the first such mismatch.
- `${.SECTION}`, `${.FILE}` and `.notice` inside the side file show what the parser's state is while it is read, at
  parse time and at check time (`filter-config`).
- After an SPOE file the reference prints freed memory for its name in the argument checks, and can crash while it
  refuses one: normalise the first, count the second apart.
- A `%c` that is given a NUL cuts C's message and its line feed, so the next message follows on the same line:
  `Diagnostics::alert_unterminated`.

## Why strictness cases differ

- `ours exit=timeout` on every case made from `compression/lua_validation` is load: its script builds a large string,
  which takes ours over a second alone and more than the 10 s of a case at a load of 17. Look at `uptime`, time one case
  with `-c`, and hand in again when the machine is quieter.

```sh
cargo build && python3 -B .claude/skills/compare-with-reference/scripts/strict_causes.py mut:listen
```

Which area keeps cases from being identical, by the keyword ours refuses: `python3 -B .claude/skills/compare-with-reference/scripts/gap_areas.py target/debug/haproxy`, some minutes.

Run it after every family of keywords instead of reading `strict.py` output: it sets aside the cases that stop at
something not written yet and shows what is left, one case per cause.

A suggestion is chosen from everything C has, so from part of the names it comes out wrong, also with every section
name added. `global` therefore has C's full list (`crates/hap-config/src/global/suggestions.rs`); a new keyword or
section there needs the list renewed, which `scripts/registry.py <reference dir>` prints (with gdb, in C's order).
Another section with the same trouble wants the same: the second argument is the `CFG_*` number of `cfgparse.h`.

## Rule actions

- The actions a rule set accepts, in registration order: give it a bogus one (`http-after-response bogus`,
  `tcp-request session bogus`) and read the alert.
- Which proxies a rule's message comes from matters: parse errors name the section, checks after parsing say
  `Proxy 'x': ...` and only run when the whole file parsed, so put them in a case file of their own.
- `fuzz_config.py` with whole `lines` built from every action name and a pool of their argument words finds the
  rest in seconds (`-c` on 2500 files takes 25 s). Regex messages differ by design, and a fetch that hap-sample
  lacks shows as `unknown fetch method`: leave both out of the pool.
- `set-vars-from-map` alone keeps the name of a file it could not load (`PatternStore::load_keeping`); ACL `-f`
  and map converters delete it again. Check such state across lines: one file used twice, by different users.
- In strict case names, `_` joins keyword and action: the group `kw:listen.http-after-response.` is the keyword
  alone, `kw:listen.http-after-response_capture.` an action.

## "did you mean" ties

The first registered keyword wins, so a keyword table is in C's registration order: the link order of the objects,
`$(OPTIONS_OBJS)` (the `OPTIONS_OBJS +=` lines of the Makefile, top to bottom) then `$(OBJS)`, and the order within a file.
A suggestion naming a keyword we do not implement yet is an expected difference.

## Reference behaviour that looks like a bug and is not

- `-c` dies with SIGSEGV (and, piped, no output) when `httpclient.ssl.ca-file` cannot be loaded; `-dD` shows the
  alerts before it. `fuzz_config.py` reports it as `exit -11`.
- `-c` reads the configuration twice: a discovery pass (only `global` keywords flagged for it; errors end the process
  there) and then everything. So a keyword's message can come from either pass, and `setenv` from pass one is visible in
  pass two.
- `-cc` tokenizes its argument in place: a variable longer than its `$NAME` overwrites unread input ("Unmatched quote").
- A `${NAME-default}` on the first line that needs the word buffer is parsed twice and reports an unmatched brace.
- Test each new message on a line that is not the first of its file for that reason.
- `-c` ends before `post_check_list`: what C says there (error files leaving no room for headers, unknown `ring@` of a
  `log` line, `post_check_errors`, `REGISTER_POST_CHECK`) is only said on the way to a start. Put it in
  `Parser::post_check`, not in the validity checks.
- `REGISTER_POST_PROXY_CHECK` is different: `-c` runs it (`step_init_2` of haproxy.c, above the `MODE_CHECK` exit), after
  all of `check_config_validity()`, proxy by proxy in link order, and the first fatal one ends the process.
- The discovery pass already refuses a `no` or `default` in front of a keyword that cannot be negated, and ends there. One
  such line in a case file of bad lines hides every other message of the file, and both binaries agree: count the lines of
  output of a new `port/configs` case. Keep these lines in a file of their own.
- A `defaults` section without a name is destroyed unless a proxy refers to it for its rules or health check, so its
  checks after reading never run; a named one is checked even when nothing uses it.
- `-c` also runs a good part of start-up: a `global stats socket` makes it exit 0 (the listener counts), some keywords
  load files then, `tune.bufsize 1` fails on the default error files, `cpu-map` warns about unmapped threads.
- `-c` of the reference dies with a signal (status -11) on a disabled backend that has `use-server` rules: a
  generator of whole configurations finds it; there is nothing to match.
- One fatal error anywhere (an unknown `errorfiles` section of a `defaults`) makes every later proxy give up at its
  first server, and the message context of that server prefixes a later, unrelated warning.
- Arguments of `balance hash` that are resolved late are reported at whatever `conf.args` holds by then: the last line
  of the section, a `use_backend` rule's line, or `(null):0` once a log format has been compiled.
- `guid` given twice renames without looking for another owner.
- `-c` never returns for a directory as the `crt` of a `crt-store` `load` line.
- `-c` never returns for `ssl-f-use crt <directory>`. Put `timeout 10` in front of every run of the reference, in
  one-off shell loops too: without it such a case blocks the call for minutes.
- After a fatal error, "already specified" may come from a value C left uninitialised (`parse_size_err()`).

For parsers, also generate a few thousand random cases from the syntax's special characters and compare those: a script of
thirty lines around `subprocess.run` of both binaries finds what hand-written cases miss. Run both with the same small `env`.

## Start-up: processors, signals, daemon mode

- `python3 -B .claude/skills/compare-with-reference/scripts/topology.py 0 1500` compares thread and group counts and the
  CPU warnings over fake `/sys/devices/system` trees (`unshare -m`, needs root), with random thread keywords,
  `cpu-policy` and `cpu-set`. The reference crashes (status -11) when `cpu-set` leaves no processor. It found mistakes that reading C did
  not. Trees from any other source can be bound the same way. The reference's `-dc` prints the topology it understood.
- `scripts/signals.py CONFIG` records the signals sent to `-sf` processes and compares them.
- `scripts/takeover.py OLD NEW [--fail]` lets a new process take the port of a running one (`noreuseport`, `-sf`) with
  idle and busy clients. Run it with the reference twice, ours twice and mixed; the outputs must be the same.
- Signals to a running process: the listeners answer `SIGTTOU`/`SIGTTIN` (hold a port with another socket to see a
  failed resume), `SIGHUP` dumps, `SIGUSR1` with `grace`, `close-spread-time` and `hard-stop-after` changes what
  connections see and when the process ends. Connections without a stream (nothing sent yet, partial head, idle
  keep-alive) resist a hard stop for one second more. Print from client threads under a lock, and compare standard
  output and error each on its own: their interleaving is not fixed.
- A VTC that sends a request and at once a CLI command races the proxy (`server/cli_purge_server.vtc` fails a few
  times in a hundred with the reference too). Alternate the binaries run by run to compare rates, since load decides;
  `strace -D -f -tt -T -o FILE` in a wrapper script (without `-D` vtest hangs) shows which came first and which call
  took long. Such a rate can change with nothing but the number of descriptors the process holds: Linux stalls a call
  of a threaded process for 10 ms or more when its descriptor table grows (at 64, 128, ...). A wrapper which opens a
  high descriptor before the proxy (`exec 200</dev/null`) takes that away and tells the two apart.
- To find the commit which changed a rate, build each into the same scratch directory:
  `git archive SHA | tar -xm -C DIR` and `CARGO_TARGET_DIR=OTHER cargo build` (without `-m` cargo sees old files).
- `-V` or `-d` with `-m N` prints the computed `maxconn` on stderr; `ulimit -n` with even and odd values shows by one how
  many descriptors the reference counted.
- A start which succeeds keeps the reference running: give it `timeout`. Its failures (chroot, uid, gid, bind) are
  quickest to provoke with `setpriv --reuid=1000 --regid=1000 --clear-groups`.

## Suggestions and temporary sections

Words that only exist for a while are not suggested: `spoe-agent`, `spoe-group` and `spoe-message` are registered while
an SPOE file is read (`flt_spoe.c`). Check where a `cfg_register_section()` call sits before adding a name to a list.

## What a start still refuses

`scripts/starts.py <reference binary> <our binary>` starts ours with one small configuration for each of some 150 settings that are valid in the reference and prints
those it refuses. Use it when planning: each line needs a work item. `option forwardfor` and cookies had none until this was asked.

`strict.py` compares complete output, the program's path included: give it a binary named `haproxy` (a copy of an
older build goes into a directory of its own), or nearly every case differs.

## Messages of pausing, resuming and stopping

`scripts/proxy_states.py <reference> <ours>` starts both in the foreground, disables and enables frontends, takes their
addresses away in between and stops them softly, and compares standard error and the CLI's answers. Add a scenario there
for a message which only a running process says.

## Messages that depend on how it was started

`scripts/launch.py <reference binary> <our binary>` compares what a case file cannot provoke: environment entries without
a name (given to `execve()` itself; `std::env::vars_os` drops them, so `resetenv` once passed them by), a user without
privileges, a start without `-W`.

A case with `resetenv` keeps `GCOV_PREFIX` (`resetenv PATH GCOV_PREFIX`): without it the instrumented reference writes
its counts into its own tree and the case counts as reaching nothing.

`scripts/injected.py <reference> <ours>` has what needs a system call to fail or a process to be gone:
`strace -f -e inject=CALL:error=E[:when=N]` in front of both (ours need not go through the C library, so `LD_PRELOAD`
would not do). `timeout -s INT`, not the default signal, or the reference's buffered output is lost with `strace`.
Messages that need it are often reachable without tracing too, so try these first:

- `ulimit -n 4` as `nobody` with `no strict-limits`: no socket can be made; `/dev/full`: a write fails.
- Descriptors: take every number below 200 before `exec` (the sockets are then above `maxsock`; leave the `k` lowest
  free to move the failure to the server's side).
- A process id of six digits: `unshare -pf` and `echo 200000 > /proc/sys/kernel/ns_last_pid`.
- A timer: values such as `18014398509481984d` overflow the multiplication of `parse_time_err` and give "underflow".
- Without `/proc`, or with a `/run/netns` of its own: `unshare -m` and `mount -t tmpfs`.

## Messages no comparison provokes

For a portion of `port/parity/uncompared-messages.json`: write the cases for all messages of a C file at once, then
`scripts/reached.py <reference dir> <our binary> <work dir> -m acl.c,sample.c port/configs/rules-*.cfg` runs both, shows the
differences and lists what of those files the cases given in this one call did not reach (the work directory is emptied).
What only a start, the CLI or traffic says goes into `scripts/runtime_messages.py <reference haproxy> <our haproxy>`, one
entry of `CASES` each. What helps to get there:
- A timer "underflow" needs a value which wraps: `18446744073709551000us`.
- "Missing value" tests of the form `!args[n]` never fire: the words past the last one are empty strings.
- A directory where a file is wanted gives the read errors (`file /srv`, `acl x src -f /tmp`).
- "Message handler error" of Lua (`LUA_ERRERR`): an error is left while a `__close` of the unwound frames recurses
  without end (`port/configs/lua-handler-error-test-only.lua`).
- A message said at several places stays listed until every place is reached: run `reached.py` for its C file and read
  which line numbers are left before writing cases or an excuse.
- `bind sockpair@N` with `N` above `maxsock` says "not enough free sockets" at the start.
- While the configuration is read, `tune.bufsize` does not yet size C's trash buffers: limits taken from `trash.size` are the
  built-in 16384 there.
- `-c` runs no post check: filter initialization, `errorfile` overruns and fcgi-app checks need a start.
- `log` lines are resolved by a post check too, and most of what it says is a `-dD` diagnostic besides an alert which does
  not stop the start: `runtime_messages.py` takes `# args: -dD` as the first line of a case.
- A failing start, limits, privileges and socket errors go into the `STARTS` list of `launch.py`. Give it the instrumented
  binary for both sides to see what a case reaches: a process which `timeout` ends writes no counts, and `nobody` needs a
  `GCOV_PREFIX` under `/tmp` which it may write.

## What the command line does not show

- Closed output: give both a pipe whose read end is closed as stdout and stderr and compare the exit status (-13 where
  the reference dies by `SIGPIPE`; it ignores the signal only after the configuration has been read).
- Files the process makes: run it under several `umask`s and compare `st_mode`, not only the content.

## A test that fails now and then

`scripts/flaky.py TEST SECONDS WORKERS ref=... main=... new=...` runs it in turn on copies of the binaries under one load. Two faults of ours passed for noise
until at least 100 runs each were counted. Only a rate like the reference's is a race of the test.

A test which starts a request and at once sends a CLI command (`client -start`, then `shell` with `socat`) races the
two: its failure rate follows how fast the request is routed, so a debug build fails it more often than the
reference. Count a release build before looking for a fault. Under several workers, tens of thousands of runs tell
rates of a few percent apart; give `flaky.py` its time as a background command.

A script with many timed cases varies with the load in the same way: run it in turn, three times ours against the reference and three
times the reference against itself. One clean batch of the reference proves nothing (0 of 1,000 differed once, then 44 to 94).

## Settings which are taken and never used

`scripts/unused_settings.py` (a minute) lists the fields of the parser's and the option structures which nothing outside
the parser reads, or nothing sets; `unused_settings.py NAME` shows the places. Most are the parser's own state. For the
rest read what C does with the keyword, and show the difference with a run before calling it a finding: several have
their effect while parsing (`tune.renice.startup`), and several have none in C either.

## The dump options

`scripts/dumps.py <reference binary> <our binary> [files...]` lists the `-dK` lines we lack, says whether the rest is in
the reference's order, and compares `-dC` with several keys over the files. A keyword that becomes served must appear in
`-dK` with it: the lists are read from the parsers' tables, and `crates/hap-config/src/registry/tests.rs` fails where one
says otherwise than the parser.

## The runtime sample: what running proxies do, as a number

```sh
cargo build -p haproxy && cargo build -p hap-lua --example lua-run
python3 -B .claude/skills/compare-with-reference/scripts/sample_runtime.py runtime.jsonl          # about 12 minutes; ten areas at --cases 24 need --budget 1500
cargo build --release -p haproxy
python3 -B .claude/skills/compare-with-reference/scripts/sample_runtime.py runtime.jsonl --cpu target/release/haproxy
```

It runs the random comparisons of the other skills, each on a new seed, C against C and ours against C, and prints by
area: cases, those which reached the point, equal ones of ours and of C, the figure, and up to three cases where only
ours differs. `--seed` repeats a run, `--areas a,b --keep DIR` shows one area's whole output. One case can be repeated
with its script alone: the printed name and seed are its arguments (`sample_runtime.py` shows the command of each area).
A case which differs is run again on both sides by itself: `ours 5/5, C 0/5` is a difference, `ours 3/5, C 3/5` the reference's own
timing (the turn which found it counts for ours). The random cases of HTTP/3 with broken or refused bodies are of the second kind.
Two runs at once share the HTTP/3 ports (`backend.py`: `Address already in use`, and a figure near 50%): run `--areas http3`
of each seed by itself, the other areas may run side by side.

A new random comparison joins by ending with one line
`SAMPLE {"cases": [...], "reached": [...], "differ": [...], "crashed": [...]}` and an entry in `areas()`. It takes a seed
and a number of cases, lets `OURS` (or an argument) name the binary, and can be given the reference in that place.
`reached` says that the case got to what it is about, judged on the reference's side; without it two proxies which both
refuse a configuration would count as equal. `crashed` are cases where the reference ended by a signal: they are not
counted.

A generator is only of use when C agrees with itself, so run it that way first. What made cases go by timing: writes
split into several steps without a reason, health checks queried while one is under way, more than one stream of a
connection compared in order, and the order in which a test server's threads note the end of connections.

## Settings that are taken and then do nothing

`-c` cannot see a value that is stored and never read, so the strictness figures say nothing about it.

```sh
python3 -B .claude/skills/compare-with-reference/scripts/unread_settings.py            # about a minute
python3 -B .claude/skills/compare-with-reference/scripts/unread_settings.py --all --crate hap-config
python3 -B .claude/skills/compare-with-reference/scripts/settings_act.py <reference haproxy> <our haproxy>
python3 -B .claude/skills/compare-with-reference/scripts/settings_read.py <reference haproxy> <our haproxy>
```

`unread_settings.py` marks every field `#[deprecated]` for one `cargo check`, so the compiler names each use; it puts the
sources back (commit first). Read `read: NONE` first. A field read only inside hap-config may still act, through a method
the runtime calls, and one whose only reader compares it for a warning does not. It does not see a value that the parser
never stores (look at `NoEffect`), nor one that only one protocol reads: take `--all` and look at which modules read a
setting whose name does not say which protocol it is for. Ask C before fixing: many settings are only stored there too
(`label`, `ca-sign-pass`, `option httplog clf`'s flag, `tune.rcvbuf.backend`).

A setting that acts gets a case in `settings_act.py` (socket options show under `strace -e setsockopt`).
`settings_read.py` sets one keyword each in `defaults` and says when a case would look the same without it. Without
`balance first` or `balance source` the first server of a round robin is chosen at random in the reference: run it several
times before calling a difference.

`scripts/old_process.py <reference haproxy> <ours>` stands in for the old process of `-x` and answers `_getsocks`
wrongly in every way C has a message for, `scripts/getsocks.py` for a new one; `launch.py` covers the ways of starting. Ask either before writing that a
message of the start cannot be provoked: an append-only directory (`chattr +a`), a `/dev` without `null` in a mount
namespace and `setpriv --securebits` reach failures which look like they need a broken machine.

## Build features, switches and `-vv`

- A feature name is proven only together with what it switches: diff `-vv` in full, then a `-c` file with one
  `.if feature(X)` / `.notice` block per name of the reference's list (also `""` and prefixes), and one per name of
  `cfg_eval_cond_enabled()`, under each of `-dG -dR -dp -de -dS -dF -dV`.
- `enabled()` shows that a switch is known, not that it acts. Show the effect too: `-dG` refuses `server s 0x7f000001:80`,
  `-dR` makes a second process fail to bind and warns about `shards`, `nopoll`/`-de` change what `-V` lists.
- `-V` with `-db` prints pollers and filter classes to standard error; run it into a file under `timeout -s INT 2` inside a
  script file (on the command line of the tool, SIGINT ends the shell too), with names of its own for two sides at once.
- A `stats socket` in the scratchpad exceeds the 107 bytes of a UNIX socket path: use a short `mktemp -d /tmp/x.XXXXXX`.
- No IPv6 in the sandbox (`::1` does not bind) and no kernel TLS (`CONFIG_TLS` is not set: `TCP_ULP "tls"` gives `ENOENT`).

## An upstream fix which the reference does not have yet

Others compare against `../upstream/ref`, so it stays as it is. Copy it with `cp -a` into a directory of your own,
apply the commit's C part there (`git -C ../upstream/haproxy show <commit> -- src/x.c | patch -p1`) and run `make -j2`
with the options of `haproxy -vv`, plus `SSL_INC=` and `SSL_LIB=` of `../upstream/openssl-*`. With the copied objects
only what changed is compiled, in seconds. Scripts which take a reference directory or binary take the copy
(`sample_runtime.py --ref`). Keep a build of ours from before the change: it shows that a comparison reaches the fix.
