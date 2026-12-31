# Plan work items

One file per item, `port/items/<id>.toml`:

```toml
title = "HTTP/1 request parser"
status = "ready"
priority = 10                       # lower first
depends_on = ["core-foundation"]
touches = ["crates/hap-http/src/h1/"]
subsystems = ["http1"]              # only those this item completes
upstream = ["src/h1.c: h1_headers_to_hdr_list()"]   # defining C code, or shas from triage
vtc = ["reg-tests/http-messaging/http_request_buffer.vtc"]
strict = ["kw:global.tune", "mut:userlist"]   # optional: strictness cases that must all be identical at the end
details = """
What to build, and the contracts that are easy to get wrong: messages, defaults, limits, ordering.
"""
```

Work from evidence: `port status`, `port/parity/test-blockers.json` (what the failing tests lack, by how many need it; look at `alone` first), `port/parity/failing.json` (first diagnostic of each failure),
`port/parity/missing-keywords.json`, reports of merged items, `docs/analysis/`. Look at the code that exists. Follow the phases in
`docs/ARCHITECTURE.md`, and prefer what unlocks most tests.
`port/parity/test-blockers.json` ranks what keeps tests from passing, with how many lack nothing else; set the priorities
by it. Tests skipped for a missing feature show further gaps once it exists. Of four slots, one stays on the longest chain
left (TLS, then QUIC), at least two on what the proxy does, at most two on configuration alone.

- Keep the critical path short: what others wait for goes first and is handed in as soon as it is sound, the rest becomes an item. An
  item of a late phase only fills a slot that nothing on the way to the next phase can use.
- One coherent piece, roughly 500-3000 lines of Rust. Split anything larger, and anything with several areas each of which needs its own reading of C: only the first gets done.
- Leftovers of a finished item go into the open item whose files they are in, and only without one into a new item. Of 66 items made in one day 31 were
  the rest of another one while 67 were finished, so the open count stood still. The second item of an area is told to finish it: it gets the
  time for that, and what it leaves must be blocked by something, not merely small.
- `touches` of items meant to run in parallel must not overlap. Name files where a directory is wanted by several open items; a file which they all need gets an item that cuts it up first.
- `subsystems` counts towards the goal once the item is done, so list a subsystem only on the item that finishes it, after
  checking its `observable_surface` in `subsystems.json`.
- In `upstream`, name the functions. For a whole C file, `grep` for what it registers and what others call from it, and put what
  the item leaves out into another item at once. Keywords of one section are registered by many C files.
- `vtc`: open each test and check that this item and its dependencies cover everything it uses. Groundwork may have none;
  then `details` says which unit tests or comparisons with the reference prove it.
- `strict`: every item that parses configuration names the groups it completes, as prefixes of case names. The groups are in
  `port/parity/strictness-gaps.json` with the number of cases that still differ. Together the items must cover all of them.
  A `mut:` group mixes a section with keywords from anywhere: `strict_causes.py` shows which words its cases stop at (only the first one of
  each: open the test they are mutated from), so give it to
  the last item that adds one of them. If an item cannot complete a group, move the group to one that can, never just drop it.
- `port/parity/uncompared-messages.json` lists messages of the C code that no comparison provokes yet. An item that implements
  the function named there also adds the cases, as new files in `port/configs/`. Only what `-c` can never print goes into
  `port/unreachable-messages.toml`, with the reason; read the C code before you claim that. An item never tells its implementer to
  write what `protected` in `port/config.toml` lists: three hand-ins in a row were refused for that.
- Behaviour that no upstream test covers (messages, limits, CLI output) gets a case in `port/configs/*.cfg`, or a precise check
  in `details`. Tests alone do not make it equal to HAProxy.

`port ready` validates the files.

Before a test goes into `vtc`, read its configuration for what it needs, and its `REGTEST_TYPE`: tests marked `broken` fail on the reference too.
If it needs something of a library (a key exchange, a frame, an option), find the hook in the library's source first: two tests waited for one that rustls does not have.

Start an implementer from the main checkout (`cd` there first): its worktree begins at the commit of the directory the shell is in, and one that begins
on another item's branch blocks that item's merge.

When an item only reads the configuration of something, plan the item that does it at the same time: health checks, stick tables, the cache, peers and
resolvers had one half of their items for days. Implementers cannot change `vtc`, so it is set before the start.
At each retrospective run `left_out_tests.py`: 14 tests of the reference are in no gate and in no figure, and two of them passed with it alone. Compare the failing tests with the `vtc` of all open items: a test without an item is missing from every priority (32 of 48 were, once).
Do the same with every line of `port status`: each uncompared message, missing keyword, feature and subsystem needs an open item that names it. 1,428 messages
and 21 features had none while the comparisons stood at 100%, and an unknown name in `subsystems` counts for nothing without a word.

Every few merges ask which settings refuse a start and are in no open item: `not_served` in `crates/hap-config/src`, tried by starting one small configuration
for each. Cookies, `use-server`, `monitor-uri` and logging to rings were missing from the plan until somebody looked.

`alone` in test-blockers.json counts single causes. An area whose tests name several of its own keywords looks like nothing there: the cache kept 25 tests
waiting behind an item on DNS. Group the failing tests by everything each lacks, and give priority by area.

`python3 -B .claude/skills/catch-up/assignments.py target/debug/haproxy [item...]` runs the tests in the `vtc` of the items not started yet and prints what each
still lacks. Run it before an item is started and after `vtc` lists change: a cause that neither the item nor its dependencies bring is a wrong assignment,
which otherwise shows only when the gate refuses the finished item. It happened seven times.

After every `port parity`, run `assignments.py --plan`: it lists failing tests that no open item names and items ranked behind those that need them. The first time it
found 99 such tests, and stick tables ranked last although ten tests waited for them. A test reported as LOST or flaky goes through `repeat_test.py` first: it
counts failures of both proxies under the same load. If the reference fails as often, nothing is lost and the test stays where it is.

Before `port start`, look at `df -h /home`: each worktree builds up to 7 GB. Below 15 GB free, remove build output first and nothing else: `target/debug/incremental` of a worktree whose agent is not building, or `cargo clean` in the main
checkout while no merge or parity run uses it. A full disk makes every build and gate fail at once.

Identical configurations are a measure of their own beside the tests: one place works on them until 98% are reached. `gap_areas.py` of compare-with-reference sorts what differs by the keyword ours refuses, which strictness-gaps.json hides.
The reading of a section is split from the large item that runs it.

Checks take turns: `.claude/skills/catch-up/quiet.sh python3 .claude/skills/catch-up/scripts/port.py check <item>` waits for a lock and runs with priority; merges and exact time measurements go through it as well. Implementers once waited an hour and a half for a
load average that never came. One case depends on the clock: `port/configs/auth-crypt-methods.cfg` warns only above ten milliseconds. If that is all that differs, repeat.

`merge_queue.sh` beside this file merges in turn with the checks and repeats a merge only when the two clock cases are all that was refused. Run it in the background and commit nothing to `main` until it ends.

Priorities go upwards: 1 is the most urgent. When one test, or one group of strictness cases, waits for a small part of a large item, cut that part out and start it first.

When you settle a question which a running implementer may meet as well (why a test fails, what a setting means), tell them at once: one spent half an hour on a test failure whose cause was already written down in another item.

When asked whether work is slow, measure before changing anything: the transcripts give the wall time by kind of command. On 27 December nine implementers waited for tools 80 to 90% of
their time while the machine was half idle: calls over two minutes, most of them comparisons run in turn, were half of it. `side.py` came from that. Builds after an edit (8 s) were no problem.
After side.py and the rule against long waits, the next four waited 73 to 77% of their time, and in calls over two minutes 0 to 29% instead of half; builds (20 to 35%, about 70 s each with four beside each other) are now the largest part.
The next five (28 December) lost least to waiting and most to builds: 55 of 112 minutes for trace-services with one build per small edit, and its new script ran two cases at a time, 150 s a round. A new script gets a pool of
twelve or so where its cases mostly wait, checked once against the reference with itself; say so in the prompt of an item that writes one.
The five after those (28 December: tls-details to tls-algorithms-last) spent 27 to 40% of 85 to 154 minutes on builds, 82 s each where the change was in hap-tls, on which nearly every crate depends. Name in the prompt the
crate to build or test alone while the work is inside it, and link the program only to compare. A second round of 30 to 75 minutes for the points left ("out of time" before the limit) closed most of them, cheaper than a new item with a new
implementer; ask for figures of CPU then, too: one system call at each wake-up had passed because callgrind does not count it. Look at the disk at every retrospective: traces and 400 MB transfers in /tmp took 6 GB.

Every ten merges, or after a refused merge whose test passes when repeated, run `race_sweep.py`: the gates repeat a failing test and so hide one which fails now and then. The first sweep (27 December, 8 rounds, 6 minutes) found four tests, all of which fail as often with C.
A gate which refuses finished work for its time limit is to be profiled at the second refusal, not repeated: five hand-ins, 5 to 15 minutes each, went to strictness cases which waited for our joining of Lua strings.
28 December, after stream-cpu, quic-last, regex-rest and socket-takeover: calls longer than two minutes are down from half of the time to a tenth, items take 1.5 to 2.5 hours. A cause
which a report names as not confirmed is worth sending back while the context is there: both of socket-takeover's were other ones than named, and small.
28 December, after early-answer-last, ktls, h2-servers-rest, runtime-cost and global-remaining: first rounds ended after a third to half of the time given, second rounds brought about as much again.
What a gate leaves behind between runs belongs to its input: shared counters files filled up after 64 runs and refused everything. Whoever repairs such a thing runs the whole comparison before a merge, not the cases repaired:
taking the files away broke 19 others. Half-hour waits have gone, but release builds of seven minutes are still waited for in loops: read, write the report or build the next step meanwhile.

28 December, after quic-cpu, slow-reader-memory, retry-details, rhttp-details and quic-cpu-rest: 45 to 85 minutes an item, one round each, nothing refused; exact cases with script and seed made the difference.
Slots stay empty at the end now, not for want of items but as eight of fourteen write to `h2/` or `stream/`: put the leftovers of such a directory into one item and run it whole, and start what is outside of it beside it.
An implementer who asks why ours costs more first writes down one request step by step beside C's: that showed within an hour that QUIC had no wake-up to save, after two items which had cut single functions.

Tests which are cut off leave haproxy processes behind: 42 of them after three days, one holding the port of log_backend.vtc. `leftovers.py` lists them,
the merge queue prints them. End those which are of this session's tests and older than any running agent, each by its number.

28 December, after trace-quic, request-cost, show-sess-full, request-cost-rest and tls-cost: every merge went through at the first attempt, reviews found little, the work on speed found more in causes than in
instructions. What paid was comparing two of our own cases which should cost alike (a request in the clear and over TLS: 60k and 162k), what waits and who sleeps, and what an idle thing holds; counting
functions of one case brought 5% a round. Give a performance item its suspects as such pairs. "Known to fail by chance" hid a cause twice (port 1514, the byte of an end in HTTP/3): a test or area on that
list which fails twice in a day is looked at.
28 December, after request-cost-last, h2-servers-tail, release-pgo and log-last: the largest gain in CPU came from how the binary is built, not from its code, and was found last. Ask of each cost first which layer it lies in.
Ask for the cost of a change in its first round: filters-last came back with a sleep of a millisecond in each filtered request and without one figure. An area which was compared a hundred times still hid tunnels
ended by the server, as no script had one: list the ways an exchange can end and tick off which of them a script has.
29 December, after filters-last, show-fd-rest, quic-download, tls-more-groups, body-cuts, log-steps-accept and trace-services-rest: 60 to 180 minutes an item, one merge refused (a conflict). Builds took 5 to 45 minutes of each, half of the
figures for copies were an artefact of callgrind (a figure which contradicts the clock is checked before it is planned with). The sample of the running proxy found in one run what no scripted case had: a client without an end after an
interim response. A case of it which differs is run three more times, then cut down to one server and one request before it is handed on: that took ten minutes and gave the line.

29 December, after trace-services-last, cold-code, h2-cost, stats-small-buffers, handshake-order and request-futures: 50 to 130 minutes an item, nothing refused, builds 20 to 30%; 38 items done for 26 new ones in a day. Two of three performance items
named a cause which was wrong (rare code in the cache, allocations): the implementer who counted it first lost an hour, the one who built first lost two. So the first point of a performance item is to show the cause with a figure, and one that is not shown
ends the item early. A gap is looked for with another shape of load before it is called closed: connections which send in step showed a latency 1.6 times C's which spread out ones had hidden.
A comparison script which tidies what it prints (joined chunks) had a sound answer look malformed: look at the raw bytes before planning, and let the script print what it cannot tidy as it came.

29 December, after tls-handshake-last, burst-latency, trace-ssl-rest, filters-tail and kept-request-cpu: 73 to 98 minutes a round, builds down to 5 to 25% of it, one second round of half an hour. Two performance items ended with a proof that the planned cause was not the cause, in 75 minutes
each instead of two hours, because the prompt asked for the proof first; what they measured became the plan of the next. Compare with the build we ship: there a kept request runs no more instructions than C's, which a plain build hides, so the next items go by misses, copies and user time.

31 December, after accept-inline and old-worker-end: both were planned with a figure of the development build (half of C's new connections, old workers ending later), and the optimised build had neither. No item about speed or about how long something takes is written without the figure of an optimised build beside C's, and the item names the build.
