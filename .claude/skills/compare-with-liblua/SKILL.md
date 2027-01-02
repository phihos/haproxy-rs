---
name: compare-with-liblua
description: Run Lua scripts with the reference's liblua5.4 (through ctypes, no C) and with hap-lua, record expected output as test data, and fuzz for differences. Use for any work on crates/hap-lua, such as the standard library or the HAProxy Lua API's use of the interpreter.
---
# Compare hap-lua with liblua

The reference links `/usr/lib/.../liblua5.4`; that library is the specification of the interpreter.

```sh
S=.claude/skills/compare-with-liblua/scripts
python3 -B $S/liblua.py run /tmp/x.lua                  # what liblua does
cargo run -q -p hap-lua --example lua-run -- /tmp/x.lua # what we do
python3 -B $S/liblua.py run /tmp/x.lua 16777216          # with a memory limit; lua-run takes the same argument
python3 -B $S/liblua.py record crates/hap-lua/tests/data/*.lua   # after adding cases
cargo build --release -p hap-lua --example lua-run && python3 -B $S/fuzz.py mutate 5000 1   # also: expr, program,
                                                        # pattern, format, pack, table, hook (generated)
```

`tests/data/<group>.lua` holds cases introduced by `--- name`; `tests/corpus.rs` runs them against the recorded `.out`.
`LUA_CORPUS_TRACE=1` with `--nocapture` prints each case name before it runs (to find one that hangs).

A new library: register it with `hap_lua::register` (see `src/stdlib/`), add it to `LIBS` in `liblua.py`, open it in
`examples/lua-run.rs` and `tests/corpus.rs`. Both take their files, clock and processes from `tests/common/host.rs`, and
both sides run with `TZ=UTC`. A library function that calls Lua returns `Action::Call` and continues in a closure; if it
does so in a loop (comparators, metamethods, replacement functions) write it as a `stdlib::task::Task`, so that nothing
recurses with the length of the data. Keep Lua values on the stack, never in the closure or the task (the collector
does not see them). `yieldable: false` gives C's `attempt to yield across a C-call boundary`.

All modes at once, two at a time: `printf '%s\n' mutate expr program pattern format pack table hook | xargs -P 2 -I{}
python3 -B $S/fuzz.py {} 2000 SEED` takes about five minutes on a `--profile quick` `lua-run` (`LUA_RUN=`); 500 cases a
mode are enough for the build which collects at every instruction.

## Hooks

C tells a script's hook of the instructions it fetches, and its compiler and interpreter fetch other ones than
ours. The compiler loads a constant by an instruction of its own where C's has no room for it (`Holds` in
`compiler/code.rs`); `vm/hooks.rs` follows the rest for a script's hook (`untraced`, the second instruction of
arithmetic which calls a metamethod, `oldpc` after any return) and `uncount` and `count_second` in `vm/exec.rs` for
the host's. What an instruction is to the hooks and is known when the code is made is a flag in it (`finish_code`).
Work added to `execute` costs on every script, also where it never runs: put rare parts in `#[cold]` functions,
compare the `Collected` instructions of small loops under `valgrind --tool=callgrind` before and after, and do not
chase CPU time below what code layout moves it (a float loop 0.82 to 0.97 of liblua with the same instructions). The host's count can be asked of liblua with `lua_sethook(s, hook, 8, 1)` (the test
`the_host_hook_counts_as_liblua_does`), a script's by logging `debug.getinfo(2,"l").currentline` with a count of 1.
Where a forced yield falls is asked of liblua with `scripts/slices.py`, which installs haproxy's own hook by
ctypes (`lua_yieldk` works from a Python hook); in the running reference, the order of the tasks hides it.
Every coroutine has a count of its own, and library functions count nothing: a script which spends seconds in them
is not preempted, and the watchdog of a debug build may end it where an optimised one and C go on (use small data).
Which function runs after a forced yield shows in the running programs: let each one append its name to one global
list when the last entry is not its own, and log the list at the end (`tune.lua.forced-yield 20`); tasks started
at load are reproducible, requests only as far as they arrive together. `tokio::task::yield_now` wakes in reverse
order: what waits for a turn uses `lua::turn()`. After any change of turns or of what wakes a stream, run
`scripts/yield_latency.py ref=.. before=.. ours=..`: a right order says nothing about how long the sockets wait
(a task which wakes itself runs `tune.runqueue-depth` times before tokio looks at them; C runs it once a pass).

A measurement under `quiet.sh` may wait half an hour for another one: start it in the background.

## Lua functions which a library function calls

A function which cannot yield there runs inside `call_direct` (`vm/direct.rs`), from the task itself: anything but
its plain return (error, hook, a yield, a library function which calls Lua) goes to the run loop with the frames of
an ordinary call. Both ways must be tried by a test: `debug.sethook` and more than `MAX_DIRECT` nested calls take
the ordinary one (`tests/data/direct.lua`).

## Cases that reach the outside

Recorded scripts run against the real file system, in every gate. A case removes only what it created itself (under an
`os.tmpname()` name), never by `rm -r` and never a shared path such as `/tmp`. `fuzz.py mutate` damages scripts at
random: it leaves out cases that use `os`, `io` (but for `io.write`), `package` or load files, and must go on doing so.

## Memory limit

Sizes counted are only roughly C's, so compare what a script sees (which error, whether it can go on), not the point
where it fails. `load` returns `nil, not enough memory` instead of raising: a loop that stores its result spins in both.
Test with limits of some hundred KB and an instruction hook, so a failure cannot hang the unit tests.

## Where C itself is not reproducible: keep these out of recorded cases

- Order of `pairs` over string keys, and `#t` or rehashing once string keys share a table with integers: liblua seeds
  its string hash at random. Addresses in `tostring`.
- When a finalizer or a weak entry goes, unless the script calls `collectgarbage()` and no other live register holds
  the object (hold objects in a local table, then drop the table).
- `upvalue_table[a < b]` reads a stale register in liblua 5.4.6 (its code generator loads the table inside the jump).
  We generate the same code, so the error matches when the stale value does; do not record other variants.
- `load(function() return 1 end)` never ends.

## Reading the source

`curl https://www.lua.org/ftp/lua-5.4.6.tar.gz` into an empty directory under /tmp. `lcode.c`, `ldebug.c` (names in
messages) and `lvm.c` answer most questions. Ubuntu builds with `LUA_COMPAT_5_3` (`__le` falls back to `__lt`).

To shake out rooting bugs, set `threshold` to 0 in `set_threshold` (gc.rs) for one test run and skip the deep
recursion cases; only timing of finalizers and weak entries may then differ. That collects between instructions only.
For library functions also make `make_room` collect on every call and `intern_collecting` always go through it (remove
the fast paths, for one run): a value held only in Rust then disappears at the next allocation. Use `new_string`, which
pins, for a value that must survive another allocation; `intern_collecting` does not. Run the cases one by one with
`lua-run` (the whole corpus in one test takes over ten minutes like that).

## The collector in steps

A heap under 4 MiB, or half of a memory limit, is collected whole, so small scripts never see the steps, and `lua-run`
sets a limit of 256 MiB. `scripts/gc_fuzz.py target/debug/examples/lua-run SEED CASES` builds heaps which are large
enough. To shake out a missing write barrier (`Heap::written`), for one run only set `MIN_THRESHOLD` and `STEPS_FROM` of
gc.rs to 0, `STEP` to 16, `WORK` to 96, the first `threshold` of vm/mod.rs to 0, add `+ (1 << 20)` behind `cycle.start`
in `collect_some`, and run `cargo test -p hap-lua` and a script which keeps storing new tables, strings, upvalues and
metatables into old ones and checks them all; the tests of memory limits fail then, nothing else may. A barrier taken out
on purpose shows at once (`invalid key to 'next'`, or a failed check).

Pauses: in a proxy with `nbthread 1`, one client keeps calling an action which makes garbage beside a kept set of a
million small tables, another times `/ping` every 2 ms; compare p50, p99 and the longest wait with C's.

## The HAProxy API, against the reference binary

`core`, `TXN` and the actions need haproxy itself. Put one `core.register_action` per case into one script, route to
them with `http-request lua.<name> if { path /<case> }`, and send each path once; run both binaries and diff the
answers and standard output.

- `log stdout format raw local0` and a `log-format "%ST %ts %{+Q}r"` show status and termination state next to
  each script message. Sed away pids and the `[info] DDD/HHMMSS (pid)` stamps; lines of different proxies and
  `Lua function` errors may swap places.
- `scripts/apidiff.sh <ref> <ours> x.cfg <port> /a /b` does both runs with both load keywords.
- `nbthread 1` gives stable `[state-id N]`; ours has no `bind ... thread N` yet. The classes of a state hold the
  `lua.*` keywords registered before it was made: only the states of threads 2 and up have `txn.f.lua_x`.
- `-c` stops after parsing: `register_init`, the per-thread states of threads 2 and up and the "not referenced in
  all thread" checks only run at a start (`-db`, with a `timeout`).
- Client states matter. C ends a stream whose action waits when the client half-closes, after one more call with
  yielding refused; try half-close, reset and close for every wait.
- A function which returns nothing gets the value an earlier function of the same stream returned (C leaves it on
  the coroutine's stack). Probe such leftovers with `act.YIELD` and `act.wake_time`.
- Load: `nbthread 4`, the script both with `lua-load` and `lua-load-per-thread` (pass a suffix as argument for the
  names), a small `tune.lua.maxmem`, and loops, allocations, errors and yields at once, then plain requests again.
  A state which broke only shows in the requests that follow.
- What wakes a suspended action: log a call counter and the time from `act.YIELD` and after each `core.wait()`,
  then, one event per connection, send body bytes, half-close, reset, pipeline, do nothing, and make a scripted
  server drip, close, reset and stall. In C only the side of the rules wakes them (client data in request rules,
  server data in response rules), plus timeouts, ends and the wake time.
- `capture.req.uri` is empty in C unless a `log` line and a `log-format` with `%r` make the proxy keep the request
  line: a response rule conditioned on it silently never runs.

## The classes: proxies, servers, stick tables, sockets

One script which logs `pcall` results for every method and argument kind (`math.type` tells integers from floats),
run from a task a moment after the start, so that the CLI can fill tables and add or delete servers first. A second
copy at the top level of the script asks what a load sees: the sections above the `lua-load` line, without numbers.
There `get_stats` and `set_maint` crash C, so probe one expression per `-c` run.

- `-c` prints what `core.log` says at load: a case in `port/configs` can `error()` on a wrong answer.
- A method may give way (`hlua_yield_asap`, as `get_stats` does). It shows when the client half-closes: C then ends
  the stream. To have the FIN arrive with the request use `send(request, socket.MSG_MORE)` before `shutdown`;
  without it the answer depends on which of the two is quicker, and differs from run to run.
- A Lua socket needs a scripted server with a time line (accept and stay silent, never read, close early); count
  `/proc/<pid>/fd` and `CurrStreams` afterwards. `tostring((core.tcp()))` tells sockets apart.

## Arguments of fetches and converters

`scripts/keyword_args.py <ref> <ours> SEED` calls all of them with missing, too many and wrong arguments, forty times
each, and diffs what the reference answers alike twice. Run it after any change of how `txn.f` and `txn.c` make or
check their arguments; the configuration's side of the same checks is `strict.py ... fetch` and `conv`.

## What is missing, and commands of the CLI

- One script which walks `core`, the classes and one object of each (through `getmetatable(obj).__index` too)
  and logs name and type of every entry, run on both binaries and diffed, lists what a script cannot call.
- A function of `core.register_cli` is driven through the stats socket: compare `help`, the answer for too few
  words, words after the command, a half-close, a reset and `receive`/`getline` with input in pieces. The check
  of the words is `cli_find_kw()`: the first command whose words all match wins, the proxy's own before a
  script's.
  `scripts/cli_commands.py` does this with silent and slow clients: a command which waits for input has the end of
  it `stats timeout` after the client last sent or was sent something, and one which sleeps is not cut.
- `scripts/patref_random.py` runs random Patref calls on both and diffs every answer; run a dozen seeds.
- Lines a script logs while the file is read reach no `log` server; those of `register_init` and later do. A UDP
  socket as `log` target shows which.

## Commands, and the setters while a script loads

- A function of `core.register_cli` runs on the CLI connection's stream: `applet.f`, `sf`, `c`, `sc` and the
  variables work, proxies are `GLOBAL`, variables stay over the commands of an interactive connection, `req.` cannot
  be set. Ours answers from `lua/cli_stream.rs`: probe a fetch there before adding it, on a UNIX and a TCP socket.
- A setter called at the top level of a script acts on the sections above the `lua-load` line. `set_weight` with the
  server's own weight or 0 ends the reference, so leave those two out of a probe.
- Redirect a probe to a file: piped through `grep` while `timeout` ends the process, `core.Alert` lines can be lost.
- `timeout N haproxy & p=$!` gives the pid of `timeout`: for `/proc/$p/status` start haproxy alone.

## What a script sees before the threads run

The same method does different things in the body of a `lua-load` file (nothing resolved or counted yet), in the
parse function of `register_filter` (configuration checked, limits not yet computed) and in `register_init`. Probe
all three, and `lua-load-per-thread`, whose parse function runs again as each thread starts:

- Print each call with `io.stdout:write` and `flush` under `pcall`, so that the order against C's messages shows,
  and end with `show servers state` after the start: several changes show only there.
- `lua-load` must come after the proxies (a second `global` section), or `core.backends` is empty.
- A method which ends C by a signal ends the run: take it out of the probe by name and go on.
- Nothing reaches a `log` target while the configuration is checked, so compare a UDP logger too, and
  `show startup-logs` for what was said.
- A state file is applied after the scripts and before a filter's parse function: run the probe with one.
- `core.get_info()` at load: `Tasks` and `Run_queue` count C's tasks, and are 0 until `nbthread` has been read.
  Put `nbthread` first, and add one section at a time to see what each makes.

- How many Lua sockets get through at a low `maxconn` is the descriptor limit: both refuse a descriptor numbered
  from `maxsock` up, and ours raises that number by an allowance for its own descriptors (`extra` in
  `startup.rs`), not all of which are open when the first sockets are, so more get through than in C.

## Start-up, CLI streams and CPU

- What `register_init` sees differs from what a load sees: give the configuration a listener or a stats socket, run
  with `-db` (never `-c`, which does not run it), and compare messages in order. Setters at load time need `lua-load`
  in a second `global` section below the proxies.
- Fetches of a CLI stream: one `core.register_cli` command which prints `txn.f[name](txn.f)` for every name, over a
  `unix@` and a TCP stats socket, run twice on the reference first to drop what varies.
- `dhat` cannot open its output file on a `haproxy` with a small `maxconn`: the lowered descriptor limit is
  valgrind's too. Set `maxconn 2000` and `chroot /`, and take the difference of 1000 and 2000 requests.
- `callgrind` fails with "can not open cache simulation output file" on haproxy started as root, which chroots by
  itself: put `chroot /` into `global`.
- Before profiling a CPU factor, watch VmRSS and the fault count (`/proc/<pid>/stat`) under the same load: a factor
  of 2 was a heap which was never collected.

## Memory of waiting services, and functions with a short way

- `scripts/service_memory.py BINARY PORT reset|slow|close|half CLIENTS HOLD SECONDS [same|distinct|socket]` says what
  services which wait to send hold. Compare VmRSS with the reference at equal CLIENTS and HOLD, and `lua MB` against
  it: a gap between VmRSS and the count is memory the collector does not know of (a Rust copy of a script's string
  held in a continuation; use `check_bytes`, which shares it).
- What a host function gathers must count against `tune.lua.maxmem` while it grows: `stdlib::buffer::Buffer`
  with a slot, as `luaL_Buffer` does in C.
- A library function whose one result comes of its arguments without calling, allocating or failing may have a
  `Leaf` (`set_leaves`): it is then run from `OP_CALL` without a frame, and `None` must hand every other case
  (errors, coercions) to the full function. Add the arguments to
  `tests/data/leaf.lua`.
  One which makes a string of at most `SHORT_RESULT` bytes may have a `MakeLeaf` (`set_make_leaves`): it interns
  without collecting, and leaves to the full function whatever does not fit under `tune.lua.maxmem`.

## Memory

`scripts/memory.py kinds|rest|dump` sets the reference beside a build: bytes per object, states at rest with `nbthread 8`,
and `stktable:dump()` of a large table. C's heap holds every state of every thread from the start, so its cost of Lua
does not show as a difference between "with" and "without" a script; ours does. What our own heap holds, by place:
`valgrind --tool=dhat --num-callers=40` on the debug binary (stop it with `timeout -s INT`), then add up `gb` of the
program points by their first `hap_` frames. What counts towards `tune.lua.maxmem` is C's sizes, not ours: a
change of layout does not move it. A library function which makes many objects must collect as it goes
(`Lua::collect_if_due`) and drop its pins: C's collector steps at each allocation of the API, and ours only between
instructions. A new field or a key kind of a table costs millions of times: `table.rs` asserts the sizes.

What stays after a peak: an arena keeps its slots, which with a million tables dropped is 89 MB where liblua keeps 106.
Cutting arenas back to their last object at the end of a full collection was tried (lua-call-cost): 35 MB, but 36 ms for
that collection instead of 16 to 20 (liblua 17 to 20), in which nothing else runs. Not taken.

`table.get_int` and `set` are inlined into their callers as long as they stay short: what was added to the hash
part's side cost `table.sort` 2% until it was moved out of line.

## Speed

- Instructions are steadier than time: scripts of about 20 M instructions under `valgrind --tool=callgrind`,
  `Collected` of the build before and after. A helper which grows may stop being inlined into `execute` and costs
  loops which never use it 3%: compare every script, not only the one the change is for.
- `speed.py` differences of 5% can be a lost inlining: build the old tree (`git archive <commit> | tar x -C DIR`,
  its own `CARGO_TARGET_DIR`, symbols, 5 minutes, in the background) and compare instructions per function.
- Strings over 40 bytes are not interned: handles of equal ones differ (`StrRef::is_long`). Compare with
  `Heap::same_string`, look keys up through `Heap::key`, store them through `Heap::stored_key`. Never hash them
  on creation: a loop of `s = s .. x` then takes 15 times liblua's time.
- C runs every script with a count hook, which makes its interpreter trap each instruction: compare against
  `scripts/hooked.py`, not against a plain `lua_pcall`, with `cargo build --profile quick -p hap-lua --example
  lua-run` on our side.
- `scripts/speed.py BEFORE,AFTER a.lua b.lua` does this: whole scripts, in turns, the least of `N` runs less an
  empty script's. Other people's load moves single figures by a tenth: compare builds in one call, never with a
  figure from before.
- Callgrind of `lua-run` needs symbols: `CARGO_PROFILE_QUICK_STRIP=false CARGO_PROFILE_QUICK_DEBUG=line-tables-only`.
  In `hooked.py` under callgrind python itself is some 59 M instructions; subtract them.
- A `Frame` (vm/thread.rs) beyond 128 bytes is written with `memcpy` at every call; a const assert holds it there.
- Allocations of a request to a Lua service: ours is the difference of the blocks `valgrind --tool=dhat` counts
  for 1000 and 2000 requests; liblua's that of the calls of `hlua_alloc` which callgrind of the reference counts
  (`callgrind_annotate --tree=both`), where calls which free are among them.
- Instructions do not show the whole cost: loops of arithmetic had 1.06 times liblua's and 2.3 times its CPU
  time. A `Value` written as tag and payload and read back as 16 bytes waits for the store buffer; copy a fresh one
  through `value::copy_slot` or a `match`, and write a result straight into its slot. Measure CPU time of a long
  run (seconds) as well, in turns with liblua.
- Before building an idea, bound it in a throwaway copy of the tree with its own target directory: add the cost once
  more (padding in a frame, an extra allocation) or take it out crudely (`Rc` for `Arc` with an `unsafe impl Send`),
  and time the two binaries in turns. Callgrind shows instructions only, and atomics look cheap there.
- To tell whether a change slowed scripts down, compare with a build of the commit before (`git archive <commit>`
  into its own directory), not with a binary left from another item: builds of different trees differ by a tenth.
- For runs which collect at every instruction and yield whenever allowed: in a throwaway copy set `threshold` to 0 in
  gc.rs, give `lua-run` `set_hook(1, ..)` returning `Hook::Yield` and resume until it is done, then `LUA_RUN=it`.
- The order of the headers a Lua service sends is table iteration in C and differs from process to process.

## Calls into the running proxy

`scripts/host_calls.py C=.. ours=..` gives the cost of one `txn.sf:path()`, `t:set_var()`, `core.log()`, map lookup and
so on, and of the start of an action: CPU time, or with `--instructions` callgrind's count (`--keep DIR` leaves a
file a case; take the self costs of a case less those of `base`, which is the empty loop). It needs no load tool and
says which cases fail: a call which raises measures nothing. First figures, instructions a call, release builds,
31 December, C and ours: `sf:path` 1744 and 2811, `f:src_port` 1193 and 2297, `c:add` 213 and 3991, `get_var` 1589 and
2964, `set_var` 1797 and 3362, `req_set_header` 4658 and 5301, `core.log` 2143 and 4024, `map:lookup` 1581 and 2957,
`core.now` 3057 and 2818; an action which returns at once 27300 and 22800.
CPU in us a call then, C and ours, and after `lua-host-calls`: `sf:path` 0.17, 0.32, 0.26; `f:src_port` 0.13,
0.28, 0.22; `get_var` 0.17, 0.33, 0.31; an action's start 4.2, 4.8, 4.7. What is left of a fetch is the call
through the interpreter (as for `speed.py`, more time than the instructions show); of the rest, copies and
allocations in hap-sample (arguments, `VarDesc`, a variable's value) and message edits in hap-http.

A function which needs the host returns `Action::Hosted(fn)` and reads its arguments from the stack again there
(`check_text` first, `text` then): a boxed `Action::Host` is only for what has to carry something over.

`scripts/fetch_calls.py REF NAME=BINARY.. --seed N --batches 250` calls every fetch, converter and method with
odd arguments and compares each result and error. A batch which ours answers with nothing has failed as a whole: run
its config (`FC_DIR=` keeps them) with `log stderr`. A batch which the reference does not finish restarts every
process, so that what they keep (proc variables, converted dates, `txn_id32`) stays comparable; what is left is a
handful of calls which depend on the process (`dst_conn`, the order of `dump_all_vars`).

`dst_conn` 2 against 1 and `txn_id32` one behind in the batch after one which the reference did not answer are the
probe connection of the restarted process: ours accepts the next connection before it has seen the end of the one
the client closed, C counts that one out first (with `nbthread 1`; with more, C shows it too).

To ask about single calls, write an action which appends `name .. ' ' .. tostring(value)` to a header for each of
a list of them, and `diff` the answers of both binaries: faster than reading a batch. Lua can give what a
configuration cannot, so ask with NUL bytes, huge numbers and names of proc variables. C's rules: a `str` argument
keeps the bytes after a NUL and who reads it as a C string stops there (but `chunk_strcmp` compares the whole
length).

For the parts of one call: build `haproxy` with `CARGO_PROFILE_QUICK_STRIP=false
CARGO_PROFILE_QUICK_DEBUG=line-tables-only cargo build --profile quick` (7 minutes), run `host_calls.py --instructions
--lines --keep DIR`, then `cg_parts.py DIR/NAME.c_add.callgrind DIR/NAME.base.callgrind 10000` (per function), with
`--fn execute` per source line. A function which leaves `execute` for the run loop (`Action::Hosted`) costs some 190
instructions more than one which is answered there (`call_host` in `vm/exec.rs`): keep what needs the host on that way.
liblua's parts are named by address only; an empty `lua-run` script is not enough for a figure of it, so take the
difference of two iteration counts under callgrind for both.

`host_calls.py --instructions ... --keep DIR` leaves callgrind files whose names `callgrind_annotate` cannot sort out
(it prints one line for `clone`): sum the self costs of the `fn=` blocks yourself, less those of `base`, and count
`calls=` under `cfn=` to see who allocates.

## Events and CertCache

- A script which subscribes with a named function per list (server, `PROXY`, `get_patref("virt@map")`) and logs name,
  argument types and fields, driven by CLI commands (`add map`, `add backend`, `set server addr`) and by actions
  which use `Patref`. Use `nbthread 1`: the order of handler lines and notices then differs only where two
  functions of one event interleave, so compare them sorted. A `virt@` map must be named by a rule.
- `CertCache.set` is best called from a `core.register_task` for every bad argument in turn, then from an
  action and a fetch, with `openssl s_client` after each. A successful call in `register_init` leaves the
  reference's certificate lock taken (the function unlocks twice), so keep that call out of a script which
  asks anything afterwards. `CertCache.set(5, {...})` crashes it.
- In the body of a `lua-load` file the same lock stays taken after the first success, and only a certificate
  which a `bind` line or `crt-store` above the line has loaded is found: put `lua-load` in a second `global`
  section and pass one change per run as arguments (`port/configs/certificates-lua-certcache.*`).
- The fields of the table are loaded in the order `lua_next` gives them, which is not fixed, and a PEM without a
  key drops the one loaded before it: give certificate and key together in `[""]`.
- A handler which `core.msleep`s while requests run `set-map` on the same `virt@` reference overflows the queue.
  The reference says "(N unconsumed events)" with N from 101 up, as large as the batch before its task ran; load
  both and compare how often it is said.

## Where the reference itself fails: do not reproduce, do not build a test on it

- `txn.f:lua_x()` from a function of the same state: "cannot resume non-suspended coroutine", and the calling
  function may die afterwards with "unknown runtime error".
- `txn.req:data()`, `:line()` with no input left return garbage (`return -1` in C); `select('#', ...)` of it raises.
- `txn.req:forward()` (and output left on `req`) before a server is connected ends the stream (`SC`).
- `core.set_map` on a file which only `Map.new` loaded, then a lookup: segfault.
- `txn.res:send()` in a `tcp-request` rule is not woken by the client taking bytes: one buffer goes at once, the
  next when the inspect delay ends. This one is behaviour to keep.

## Services and tasks

A service is reached with `http-request use-service lua.x if { path /x }` or, in `mode tcp`, `tcp-request content
use-service lua.x`. Put one service per behaviour in a script and drive both binaries with raw sockets (not curl):
send, send in pieces with pauses, half-close, close, keep-alive with two requests, and read with a timeout which tells
`<EOF>` from `<open>`. Log `%TR/%Tw/%Tc/%Tr/%Tt %ST %B %U %ts`: a service shows `LR` in HTTP, `--` or `SD` (client
bytes left unread) in TCP. `timeout server` never applies to a service; `timeout client` only while the request is
read or the response written.

What C does that looks like a bug and is kept: `applet.length` is 0; `AppletTCP:receive(n, ms)` returns nil and
drops what it had gathered when the time runs out with nothing new; `txn.f:path()` and other fetches of the buffers
raise in a service; `use-service` ends the rules like `allow`, and a frontend's service gets no backend.

`scripts/response_verdicts.py` shows what the client gets when a response rule says `act.ABORT`, `act.DONE` or
waits while the server closes or resets, with and without a filter on the stream: run the reference twice and ours
side by side. A server which closes at once after sending races the rule in C: give it 50 ms. With any filter on
the stream C's verdicts differ (the filters' end analyser stops the plain forwarding).

Stream messages (`core.Info` in an action or a filter's `new`) reach stderr only in part: give the proxy a `log`
line. A filter of an HTTP proxy is attached only with `flags = filter.FLT_CFG_FL_HTX`, else nothing is called and
nothing is said.

`scripts/tcp_service_end.py` diffs the termination state of TCP services against what the client sends and when.
To see what C's applet holds at each call and why a stream ends, start the reference with
`-dt "applet:developer:clean,stream:developer:clean"`: `appctx_snd_buf` marks the data which reached the applet.
To try methods of `Server` while servers come and go (`add server`, `del server`, health changes), keep references
from earlier calls in a Lua table and count the errors: the kinds say more than single answers.

Kept out of tests: the order of different response header names (table order), a second `start_response`, and a
task which only ever calls `core.yield()`, with which C does not exit on a soft stop.
