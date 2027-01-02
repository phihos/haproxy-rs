# Review an item

The gates already passed; do not repeat them. Look for what they cannot see. In the implementer's worktree:

1. `git diff main...HEAD`, all of it. Compare it with the C code named in `upstream`, function by function.
2. For doubtful behaviour, run both binaries side by side on the same input. Try inputs the tests do not: malformed, oversized,
   split across packets, wrong argument counts.
   Where the item brought a random comparison, run it with a seed and values of your own; it takes a minute. Then read for what
   it cannot generate: bytes above 127, state kept between calls, the environment, limits, a function ported twice.
   For configuration code, check every alert, warning and error text of the C functions, including argument-count checks and
   the order of checks: is there one here that says the same under the same condition? Being too lenient counts as a finding.
3. Check the report against the diff: is everything the item asks for there?
   After a fix round, read the diff between the two reviewed commits the same way: find the line behind every claim, and see
   whether a fix removed something it was meant to replace. Rules about access need a test of who is refused.

Send back:
- behaviour that differs from C and belongs to this item;
- anything claimed done but missing, stubbed, or made to pass by recognising the test;
- panics or unbounded memory reachable from the network, blocking calls on an event loop, unsafe code without need;
- structure that breaks `docs/ARCHITECTURE.md`, C transliterated into Rust, or designs that force later rewrites.

Skills changed on the branch are part of the review: true, general, short, and no way around a gate.

Send back only faults of the item itself. What you notice beyond it (a neighbour's gap, a missing comparison, an idea) becomes an
item. An accepted item is merged before anything else that touches the same files: the later one adapts. If main moved under
it, ask for the rebase alone.

Each finding: file and line, what C does and where, what this does instead. Style preferences are not findings. If nothing is
left, merge exactly the commit you reviewed.

Code that decides about trust (certificates, access rules, sessions taken up again) is read line by line, with the question what it accepts that C refuses. Then
make those inputs yourself and try them on both proxies: random mutations of good input do not reach them.

Ask of every collection that a peer can add to who removes the entry when the request never comes about: reset, refused, timed out. HTTP/3 kept such streams for as long as the
connection lived, although all gates and the author's tests passed. For changes of the runtime run the same random cases on the build of `main`: it separates what the branch
brought (send it back) from what was there (an item). And before differences are called timing, run the reference against itself with the same seeds: 8% of the damaged TLS peers
cases differed there and 28% against ours, so most of what a report had put down to timing was real.

At every new `await` and `select!` ask what is lost if the future is dropped there: a slot, permit or grant already received but owned by nothing, bytes taken from one side and not
yet handed to the other. One diff had both, a load run of 14,000 requests saw neither; polling the future once and dropping it is the test.
At every new wait for a peer ask which time limit C has there, and try it with one that connects and stays silent: a script's command on the CLI waited for ever.

Reasons for `port/unreachable-messages.toml` come in a file with the report; you add them. Run the named cases on the reference and search its output for each text (two of 134 were not there: drop those). List with fnmatch what each pattern takes in, try to provoke the ones called dead branches, and run every script a reason names: a pattern for 13 messages had 4 that nothing compared.

"Connects to nothing when it cannot be made", "refuses" and other words of a comment about trust are followed through the caller: a TLS name server without its client was reached in plain text, two calls later.
Memory which grows over a few rounds is let run until it is level or clearly is not, on both, with the closing connections counted: twice it was level at C's height.

Every comparison of yours prints how many cases got to the point in question (accepted configurations, logins that succeed, cache hits, filters called, states seen).
Count per kind (each algorithm, method, keyword), not in all: one kind that is off by default never succeeded and hid behind the sum.
"0 differences" among cases which a rule, a typing error or an early refusal answered says nothing; it happened in six reviews.

Three implementers and you share the ports of one machine: a script binds port 0 or asks for free ones, and checks before the first request that both of its own proxies still run.
A proxy that could not bind leaves you talking to somebody else's. It ends its proxies in a `finally`, also after `timeout`.
Two runs side by side need names of their own for every file they write.
A test lost in `port parity`, or called flaky in a report, is first run a hundred times and more on both binaries and `main` (`flaky.py` of compare-with-reference): only one that fails on the reference as often is a race of the test. When both fail most of the time, the runs disturb each other: a fixed port, or a proxy left behind (`log_backend.vtc` was called a race of the test for that, and was a fault of ours).

Reproduce a failing reference test with `vtc.py`, which sets the time limits of the gates. A hand-written `vtest -t 20` hid that a connection was
closed only after five seconds. In comparisons of your own, print how long each step took on both sides.
A fix is proven by a reproduction that still fails on the build without it: one that passed on both was taken for proof and showed nothing.

A keyword which `-c` takes is no proof that it does anything. For each setting of a diff, and each one a report calls missing, run one case where only its value differs and see the difference:
`tune.h1.fe.glitches-threshold` had passed every gate and nothing read it. A random case ends well after every timer in it: three of 45 differed only because the wait ended on a timeout.

A refusal of the start needs the question who could tell that the setting does nothing. If nobody can, it is no refusal; if C ignores it in some modes, ours starts there too.

A deviation is accepted only if it is impossible to avoid with Rust-only dependencies. That C is wrong is no reason: its mistakes are copied, without asking the owner (`docs/ARCHITECTURE.md`, rule 1). "Our library does not have it" is no such reason: ask whether the
library takes it from outside, whether another crate has it, or whether we can write it. Until that is answered it is open work, with an item.

Review and merge before starting anything new, while the author still knows the code and `main` has not moved under it.
Test with the build the gates have made (`target/debug`, opt-level 1). A release build compiles every dependency again, up to ten minutes on a busy machine:
make one per item at most, and only where speed is the question. Never share a target directory between worktrees. A difference in time that
shows while others run load tests is measured again before it counts.

`port merge` runs the gates in the implementer's worktree and then deletes it with its branch. Merge only what is handed in and at rest, never while its author
goes on working there: the next part is an item of its own, with a new worktree.

Before a merge, read the branch's skills, tests, comments and commit messages for faults of the reference that a remote peer could use. The repository is
public: what is copied is copied without a word, what is not says no more than "ours differs there", and the details go into `.git/private-findings.md`. The same holds for items, lessons and `docs/`.

Reviews do not hold up the loop. What takes over a minute (merges, load, long comparisons) runs in the background while the next hand-in is read. A new script first runs
20 seconds with a few cases on both binaries; only when both give a result it runs long. After two failed attempts take the implementer's comparison with a new seed, or
have the implementer write the test you describe. A child process whose output nobody reads blocks once the pipe is full: send it to a file.

The file of an item that is being worked on is changed only once its branch is handed in, and its branch rebased then: both sides changing it refused a merge.
Right before a merge is queued, `git rebase main` in the worktree and a `cargo check`: small conflicts take you a minute, a refused merge and its round take twenty.
`port merge` fails at its end if `main` has moved meanwhile. Commits and `port start` go between two merges, never into one.
- For anything that writes to a peer: let the peer accept and never read, while clients come and go. Queues for writing without a limit show only then.

A branch which changes what is counted, how an end is told or how bodies are taken in is sampled on every protocol before its merge, not only on the one it is about:
`sample_runtime.py OUT --cases 16 --areas http1-exchange,http2,http3,fastcgi,spoe` (compare-with-reference, some three minutes). early-answer-last was compared over HTTP/1 and HTTP/2; its byte for a bare end
made 13 of 16 cases of HTTP/3 differ, by way of an older fault nobody could see, and only the sample five merges later showed it.

Every figure names the binary it was taken with, and the binary is checked first: a build which failed, or two worktrees with one `CARGO_TARGET_DIR`, left the old program in place three times in one morning, and its figures looked like a result. Chain
the build with `set -e`, delete the old copy before making the new one, and compare checksums (`cmp`) before comparing figures.
A wait which is added to the path of every request is paid by every request: run `idle_memory.py` (`active`) before and after; one watch for a rare case took 0.5 kB of each. Box what only some need when they need it.
After a change to filters, services or anything that holds a stream, look at rest: clients which leave at every point (half sent, reset, closed after the answer), then descriptors and `show sess` five seconds later. Runs of finished requests showed nothing.

No gate looks for `unsafe` outside `hap-net` and the binary's process module (docs/ARCHITECTURE.md, Code): `git diff main... | grep '^+.*unsafe'` before each merge. It came in once with a checksum, where the crate crc32fast did as well.
Retrospective of 29 December, afternoon (term-events-rest to filtered-cost): one refusal in six merges. Reviews found what gates cannot: `unsafe` in the wrong crate. A merge deletes the worktree, so never stand in one.
A race that fails 4 of 100 against 1 is not noise until 2000 runs a side say so (`repeat_test.py BINARY TEST 40 12`), and it is repeated with an optimised build as well: new_del_ssl_crlfile over QUIC was 2% against 1% in debug, 4.9% against 0.9% optimised, a real fault.

Retrospective of 29 December, evening (show-sess-streams to show-sess-muxes): no refusal by a test. What limits is that items share files: when
one item holds `stream/`, collect the open points which are in one other directory alone into an item of their own (h2-frames). A cost of 0.4% a
request got in because it was compared in debug builds: `icount.py keep` in release or quick builds of both, and again after the merge. A finding on
the side ("not introduced by this item") is timed at once: one of a wrong timer was fixed within the same merge.

Retrospective of 29 December, night (stream-memory to h2-bulk): five merges, two refusals, both for notes appended to the same skill file (now merged by git). Splitting items by directory kept four running. What our
figures did not cover hid the largest gap: large bodies cost twice C's CPU while every tracked figure was of small responses. When a figure reaches its aim, ask which size, direction, protocol and number of connections it stands for.
A suspicion from reading the code is run before it is planned: that ours holds back half a DATA frame was a minute's script, and wrong.

Retrospective of 30 December, night (spread-embryonic to bulk-rest): seven merges, no refusal. Two of four hand-ins had their comparisons from before their last commits: repeat the areas they touch on the final build while reading the diff
(two runs side by side, four minutes); nothing was found so far, so not more than that. A difference seen once under load and not in four reruns is chance; one seen in some runs of both builds gets an item, and was the reference's own.
Race sweep: three tests fail now and then, each as often with the reference (100 runs a side).

Retrospective of 30 December, early (code-data-placement to filtered-bodies-last): seven merges, no refusal; review to merge now about a quarter of an hour. Each large gain of these items came from a figure nobody had taken
(HTTP/3 downloads, ends of server connections), not from another round on a figure which was known: when an item gives a tenth of what the one before gave, the next one measures something new. Files are what keeps the fourth
implementer waiting: before a slot is free, look which directory no active item holds and plan for it.

Retrospective of 31 December, eighth (h2-download, accept-last, filters-last, thread-load, request-lines, h1-bulk): two refusals, both by the coordinator's doing: the reference was moved while thread-load was handed in, so all its cases differed and the hand-in took 15 minutes, and two items had changed the same script. Moving the reference lost 62 cases and a test in silence, as the machine was disturbed for a moment: `advance_checked.sh` repeats until nothing is lost. The gap of a small request had been put down to memory, then to locks, then to tokio; the split of CPU by part beside C (`split.py`) showed in one hour that no part carries it, and prototypes showed that a loop of our own is worth 5%. Before a change of the architecture: the split, then a prototype, then a trial in the product. What the owner is told as a cause has to be measured, or called a guess.

Retrospective of 30 December, morning (exchange-shape to large-config): six merges, no refusal. Two of the six gave less than their figure promised (exchange-shape nothing, h2-request-cost a third): both went once more over a cost
already looked at. large-config, a size nobody had measured, gave the most and found that many bind lines with a small maxconn were refused altogether. So one hand-in in three asks for shapes nobody tried, and lists what is worse than C.
A bound loosened in a test is sent back once: a sharper fact usually exists beside it. Random cases which differ are now repeated by the script on both sides (`ours 5/5, C 0/5`): in its first run it told two faults from three
cases of chance without a rerun by hand. Tails (p99) from three rounds are not a finding; ten rounds with the reference twice are.

Retrospective of 30 December, noon (quic-request-cost to side-protocols-cost): eight merges, no refusal. The items which measured something at a size nobody had tried (long command answers, many frontends, a million peers' entries, a hundred kinds
of rules) took away waits of 60 to 240 ms and a leak; the two which went for the known gap of a small HTTP/1 request gave nothing, because the cause named in the item was a guess: tasks were said to run too often, and run less often than in C.
An item for a known gap names a measured cause, with the figure, or its first point is to find one and it may end there. Two cheap trials by the coordinator (clock reads, a new code layout) settled two more guesses in an hour without an item.
Faults which were there before come out of the lists "left" and "the same on main" (a hanging check counted as passed, 69 differing privilege cases): read these lists before the diff.

Retrospective of 30 December, evening (samples-speed to log-then-release): eight merges, no refusal by a gate. A test lost in `port parity` which "is known to fail when its port is held" was a fault of ours after all, 5 of 450 runs: a name on the list of known
races is a reason to repeat it alone, not to wave it through; one strace of a single request then gave the cause. A test with a fixed port blocks its own copies, so 12 jobs say nothing.
Four of eight samples of my own showed one case which differed on every run and on `main` too: run the case against the binary of `main` first (`$S/par/haproxy`), then merge and note it. Figures of a build without a profile are not the shipped build's: the gap of a kept request
is 2.5 us there and 6 without, so say which build a figure is of. Memory after clients which leave was found by a leak run beside a speed item: keep asking for one.

Retrospective of 30 December, night (external-checks-fork to lua-service-memory): five merges, no refusal. Four of the five began with a figure of something which waits or is lost (forks, dropped answers, a pause of a millisecond, a copy kept by a waiting client) and
took away a factor of 2 to 17. The fifth, once more the cost of a small request, gave no speed; its count of wake-ups of the origin did give a lead. So an item for that gap states the count it wants to change and stops once a crude trial shows no gain.
The random sample of the running proxy found a wrong subtraction which all tests passed: it answers in an optimised build and ends the connection in a debug build. Run it on debug builds, where such a thing shows, with new seeds after every full measurement.
A script which "failed" in the sample is a finding too: `stick.py` got the answer of another script's server, as both had taken the same port from the kernel's range. Its `free_port()` keeps a port to itself; take that one over into any other script whose results
turn strange only when several run.

Retrospective of 30 December, late (tables-spoe-rest to lua-strings): six merges, no refusal. Two faults came out of the coordinator's own small scripts and not out of the fuzzers or the sample (a quadratic walk after `debug.sethook`; entries missing from a table learnt while they expire was seen by the side of a timing run):
for each hand-in write one script which mixes the features it touched at a large size. One item was made of a figure taken from two programs one after the other on a busy machine, and found nothing: an item for a wait or a time needs the figure from the same seconds. request-state gave half of a kilobyte for ten thousand seconds of work:
an aim which asks for half of a spread cost is not reached by moving pieces. Before a hand-in "same on main" is noted, look whether several of them are one cause: five filter cases with a missing callback came from five items.

Retrospective of 31 December (cache-cost-rest, peers-learn, response-order, fcgi-ends, h2-last-reset): five merges, no refusal; one hand-in sent back before its merge (lua-sort: a gain for sort paid by all calls). Items had grown by appending to them: 48 lines in overtaken-rest, 17 points in ends-told, none of which one hand-in can finish. A leftover goes into an
item of its own cause, and an item with more than about eight points is split before it is started. An item about one function asks for the table of all others before and after, with a limit for them. A figure of a measuring script which another script contradicts is settled at once: an idle connection seemed to take a kilobyte more, which was the program's own code.

Retrospective of 31 December, second (peers-lesson-time, lua-sort, tls-first-second, ends-told, tls-resume-name): five merges, no refusal; three hand-ins sent back before their merge, each for a cost the item had not asked to measure (sort paid by calls, table growth under a lock, turns of Lua tasks which starved the sockets: 16 ms for 1.3). So: an item which changes who runs when, or what is done under a lock, asks for the p50 and p99 of light requests beside the heavy work, from the start. A test which fails a little more often than with the reference is worth its cause: `tcp-check_min-recv` led to every timer being a millisecond late, `strace` of a listening socket to an option which was read and never used. Look at the system calls and at waiting times too, not only at bytes and CPU.

Retrospective of 31 December, third (lua-calls, tls-resume-rest, lua-host-calls, timer-rounding, table-insert): one refusal, by a unit test which had failed by chance before; its cause (ports of the kernel's range let go before the proxy binds them) took half an hour to find and mend, less than the two refusals cost. A test which fails twice by chance is mended, not repeated. Two items found that ours could be ended by its own watchdog or lose a thread to a panic (`clear table` of 3M entries, `dump_all_vars()` from Lua, a third large Lua dump): sizes ten times those of the comparisons and calls with missing arguments belong into the report of every item which walks, clears or calls something. One wide item (timer-rounding, `touches` over most of hap-proxy) kept every other item from starting for two hours: split such work by directory, or plan disjoint items beside it beforehand. The coordinator started an implementer before looking whether the merge below it had gone through: look at `MERGED` and at `status = "active"` first.

Retrospective of 31 December, fourth (lua-args-last, tls-names-last, smart-accept, compressed-chunks, lua-long-work): no merge was refused. One hand-in went back for a listing without an end, which the implementer had copied from C knowingly: a fault of C which repeats something is copied only after asking whether it ends. The largest find of the week, 44 ms for each request written in two parts, came from counting which settings nothing reads; the regular figures had missed it, since every client of ours wrote whole requests. So: vary the client's way of writing, not only what it asks for (now a row of performance.py). An item without a change of code (burst-latency) came back with a guess in place of a cause: send it back with the experiment which would decide it. Figures taken at a load above 4 have led to one needless hunt (`return`, p99): write the load beside each figure and repeat at rest before planning anything on it.

Retrospective of 31 December, fifth (keylog-env, cache-bodies, lua-memory, env-last, burst-latency): no merge was refused. burst-latency took three hand-ins, as its figures came from builds which could not be compared: for an item about latency the coordinator builds the two optimised binaries (this commit and its base, 20 minutes each) as soon as the change stands, not after the last hand-in. Items had reserved whole directories and changed three files; that kept others waiting: narrow `touches` to what the branch has changed once it is handed in. A counter which differs only now and then in a random comparison was set aside twice as noise of the test (`dst_conn`) before it turned out to be the order in which connections are counted: ask what else depends on such a value before calling it noise.

Retrospective of 31 December, sixth (accept-order, cache-forward, accept-inline, old-worker-end, burst-cost): no merge was refused, yet three of the five brought no speed: two were planned from figures of the development build, and a change with 4 to 17% less CPU in a quick build had none in the shipped one. The owner asked whether the right things are done, and one broad measurement of ten minutes with the shipped build (`saturate.py` with 1 and 4 threads, bodies of 1 MB in the clear and over TLS, FastCGI) found more than a day of narrow items: 35% more CPU for downloads over TLS, 78% for FastCGI. A cause which a note names without an item is lost: write the item with the note. So: once a day the broad measurement first, items by how many people meet the case times the gap, rare differences behind them.

Retrospective of 31 December, seventh (timers-last, tls-bulk, pattern-duplicates, fcgi-cost, retry-rest): no merge was refused, one hand-in went back. accept-last removed a lock which its item had named as a cost, and new connections in the clear took 22% more CPU at 4 threads: an item which changes a lock or who is woken counts failed calls and wake-ups at 1, 2 and 4 threads, and compares with a copy of the build before (`twin`), which shows what chance is worth. Two causes named for weeks without a figure were wrong (the cipher for downloads over TLS, now this lock). A retry sent on a connection which the first answer had closed came from comparing what servers receive: the matrix of settings against shapes of a message is worth writing wherever a setting has more than five values. Up to 22 minutes of a hand-in were spent waiting for the lock of quiet.sh behind measurements of the coordinator: long ones are split into runs of a few minutes, which let others in between.

Retrospective of 1 January 2027, ninth (h2-download-rest, request-thin, checks-cost, hit-cost, h1-bulk-rest, h2-client-ends): six merges, no refusal, no hand-in sent back. What paid was counting in C and in ours before any change: clock reads (8.4 and 0.2), reads in one turn (32 and 8), bytes moved for
one check (11 kB). What did not: hit-cost hunted a gap of 7 us which the shipped build does not have (1.4 there), since its figures came from a release build without the profile; the lesson noted with its merge ("waiting, not work") is wrong for the same reason. The coordinator now keeps a shipped build of a
recent `main` for the implementers and renews it with every full measurement. Two faults of the coordinator: a merge started before its own sample had ended (wait for `exited with`), and a test called a race whose port a left-over process of his own had held for five hours: look who holds the port
first (`repeat_test.py` now ends what it leaves).

Retrospective of 1 January 2027, tenth (queue-cost, hit-time, h1-bulk-last, h2-bulk-last, request-thin-rest): five merges, one refusal by a unit test. Ten of the some thirty points were gone or had never been once measured with the shipped build beside a twin: an
item made of leftovers opens with one table of all its points, shipped build, C and twin, and drops what is no gap before any code is read. One hand-in went back for a fault of ours which its author had found and called older: where the new code runs through the same place it is mended in the same item.
What random bodies had not found in weeks a matrix of sizes around a buffer's edge found at once; write one for every limit a body, head or frame can meet.
Fault of the coordinator: two checks of a review had not run for want of `OURS=` and their output was cut to the last lines, which looked like nothing to report; a check counts once its number of cases is read.

Retrospective of 1 January, eleventh (p99-threads to sticky-back): eight merges, no refusal. Three times a check of the coordinator's own had compared nothing: a helper deleted to make room (`target/debug/examples/lua-run`, keep it), a budget
too small for its areas (`--budget` is for all of them; give http1-exchange 300 seconds under load), and a cache scenario whose cache did not take the objects. So look at the number of cases, and at one proof that the case is the one meant
(a hit which says it is a hit), before the result. Implementers waited while merges stood in a row: an active item whose branch is finished reserves only what it changed, so cut its `touches` to that and start the next before the merge.
A differing case of a random sample turned into an item at once found lost log messages; a column "lost" in a table of speed found transfers which stop. Of two speed items which had instruction counts as their aim, neither changed the time.

Retrospective of 1 January, afternoon (quic-stalls to checks-batches): no refusal in seven merges. A cure which copies what C does inside is timed in ordinary use before it is merged: the first version of quic-in-flight made up to a quarter of all plain transfers fail, which its own report showed only as a side figure. Ask of each report: what happens to those who do not have the problem?
An item which starts from a count beside C (turns of the loop, CPU by part) ended within two hours, also where the cause lay in other files; items which started from the code took twice that. Write the count into the item as its first point.
New worktrees of implementers start from the branch of the directory the session stands in: check `git rev-list --count HEAD..main` and `main..HEAD` of each right after its start, and use `git -C` instead of `cd`.
A test which hangs or fails by chance under load is repeated with `repeat_test.py` (VTC) or `repeat_bin.py` of compare-http-exchanges (integration tests).

Retrospective of 1 January, thirteenth (h2-updates-left to filter-cost): eight merges, no refusal by a gate, and one fault which an earlier merge had brought past every gate: large answers of HTTP/2 servers stood still beside small requests for two hours on `main`. The gates and samples look at one exchange after the other; nobody had run many large
ones at once and counted those lost. So each timing run counts lost requests and is void with any, and an item which changes who runs when is run with many large transfers beside small ones, in each direction and version it touches. A regression test is run without the cure until it fails each time: the first version of this one failed 2 of 6 times.
Twice a comparison was a table of zeros which had not run (a binary which did not exist, a shell variable which the script took for a setting): a script says DONE with what it did, and a row without it is no result. Of four speed items two gave no time (`new-connections` fewer instructions, `h3-beside-bulk` nothing), as the cause was guessed from counts; the items which
follow from them ask for the cause first. When the first item by priority holds the directories of all others, put it behind those which can run side by side.

Retrospective of 1 January, fourteenth (short-kept to quic-servers-loss): five merges, no refusal. Two speed items ended without code, both started from a gap seen once: two copies of one build differed by more than it (short-kept), or the base was a build from before its area had changed (checks-pace). So a gap becomes an item only after a second run beside a twin, with a base built from `main` of that moment.
Two hand-ins went back with one clear request each and came back within 50 minutes: fixes without a regression test in the tree, and failures put down to a rule which has to stay, although what brought it into play was ours to choose. Ask of "no cure without differing from C": what on our side leads there, and is that visible to anyone?
Memory given back was left out where it doubled a pause: a change which helps one of latency, CPU and memory is measured on the other two before the hand-in, and the report names the trade.

Retrospective of 2 January, fifteenth (checks-reuse-random to h2-stalled-output): seven merges, one refusal by a test which fails by chance. The figures of two items came from a development build and were mostly gone in the shipped one (h2-stalled-output), or the gap lay elsewhere than named (h3-small-rest, h3-many-streams): the comparison with a second
protocol under the same load showed in one table that the engine and not HTTP/3 costs the most, which three items on HTTP/3 alone had not. Compare across protocols before the third item on one of them.
A full measurement fell from 783 to 779 equal configuration files, and the cause was a real fault in a text which only a file with all its places taken brings up: read what differs in `failing.json` before calling a lower number noise. Faults of the coordinator: a merge queued before its own sample was read, and disk down to 7 GB from
`target/release-pgo` of worktrees handed in: remove these at the hand-in.

Retrospective of 2 January, sixteenth (h3-many-streams to filters-rare): five merges, no refusal. The item which named no gap but uses nobody had measured (tcp-paths: mode tcp, SNI, WebSockets) took a standing connection from 48 kB to 7; the one which went once more for a known gap (waiting-memory) gave 0.3 of 3 kB. Before a slot stays empty: which use of a
proxy has no row in docs/analysis/runtime-cost.md? One hand-in went back, as a wait copied from C held clients C does not hold: the implementer had named it in the report's "left" list, as a side figure, which is where to look first. The coordinator called a new script of an implementer without reading its usage, and only the
error at the end of eleven minutes showed it: try a command once with the smallest count before it goes behind a long one.

Retrospective of 2 January, seventeenth (service-bodies to filter-read-room): six merges, one refusal by chance (tcp-check_min-recv fails 1 run in 20 under load, C's as often). The two largest finds again came from looking where no item pointed: authorities of real size (5 GB to 228 MB) and samples of the running load in place of counted instructions, which took a day's premise away
(the stream engine was never above C in a shipped build). So each speed item starts with samples of a shipped build, and a cause found in one protocol is looked for in the others at once (walks over idle connections, trees of streams: HTTP/2 had what HTTP/3 was cured of). Three implementers each built the same base for a quarter of an hour: the coordinator builds
a shipped base and its twin after every few merges and names them in the prompt. Temporary directories of our scripts had grown to 4 GB in /tmp: the stall watch removes those older than six hours.

Retrospective of 2 January, eighteenth (idle-index to h2-end-reached): seven merges, four refusals, all four for the scratch files of the strictness cases and none for code. `shm-stats-file 1` leaves a file with 64 places in the directory of the cases, each
run keeps one, and full ones make both binaries warn. The coordinator called them left over by runs cut short and deleted them, which cost 40 minutes more: other cases read `1`, `0` and `-1` as a map or a certificate and were recorded with them there. Before a file of a gate is
touched: who writes it, who reads it, and one full run of the gate behind it. Nearly empty copies are put in place before each merge.
An item was planned from one figure of C taken once (18.8 us, in turns 35.8): a gap goes into an item only after rounds in turns beside a twin. The largest fault, server connections left open, came from counting descriptors after all clients had gone: each item which touches connections ends with that count.
A panic stood in a report under "Private, same on main": read that section first, as what breaks rule 4 is mended before the merge.
