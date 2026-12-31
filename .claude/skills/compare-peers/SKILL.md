---
name: compare-peers
description: Compare the peers protocol of the reference haproxy and ours, between each pairing of the two and against a script which says wrong things - streams, tables, teaching, shards, dictionary, reload, show peers, memory. Use for any work on crates/hap-proxy/src/peers, the order of stick table updates (hap-stick's sync.rs) or what a peers section does at run time.
---

All scripts take `<reference dir>/haproxy target/debug/haproxy`, run for about a minute or less, use free ports and end what they start.

| Script | What it compares |
| --- | --- |
| `traces.py` | `trace peers` of one traced instance at all levels, developer lines included, the script its peer: `<ref> <ours> <lo> <hi>` or `show <seed>`. Handler runs which only come and go are left out, the lines of the session it makes itself are compared apart, and whether C makes such a session anew after an error is random: a case or two of 40. |
| `peers.py` | Random `set table`/`clear table` on two instances, a recording proxy between them: tables and the decoded streams, per pairing CC, CR, RC, RR (`--bytes`). |
| `features.py` | Teaching a newcomer, shards, recv-only, write-to, the dictionary of server keys, `show peers dict`, and many changes while they are sent (`busy`). |
| `reload.py` | A process replaced with `-sf`/`-st` teaches its successor; `--remote` with a peer besides. |
| `hostile.py` | The script is the peer: handshakes and damaged copies of a lesson the reference taught; replies, tables, `proto_err`. `--split` sends in pieces, `--tls` speaks and damages inside TLS, `--only N` sends case N of a seed alone 20 times and counts the replies of each side. |
| `leak.py` | Each way a peer can behave for some seconds, and the growth of VmRSS. `--stuck`: how long a session whose peer reads nothing is held after each way of ending it. |
| `mesh.py` | Five nodes of four threads written at once, one killed and started again: what each holds in the end (`--mix CRCRC`, `--no-kill`). |
| `takeover_peers.py` | `takeover_peers.py <ref> <old> <new>` as root: how long a process replaced with `-x -sf` lives and what the new one and a remote peer get, with remote peers which refuse, say nothing or answer. |
| `softstop.py` | What `show table` of a stopping process holds, over random tables, streams and peers sections. |
| `master.py` | A master-worker reloaded while written; `show peers` and tables of a worker which an open stream keeps. |
| `lesson.py` | How many of the entries of one burst a lesson asked in its middle holds (one program; run both). |
| `load.py` | Many connections counting requests in a shared table: both nodes must hold the exact number of every key. |
| `hours.py` | Two nodes written all the time for `--minutes`, one restarted, strangers coming and going: VmRSS and entries, C and ours at once. |
| `speed.py` | Time a newcomer takes to learn a table, per pairing (release builds; prints the load and how many runs took over a second: at sizes which are learnt well below that, a lesson sent twice; `--shuffle`: keys in no order). |
| `table_stalls.py` | p50, p99.9 and max of `track-sc0` requests at a steady rate while a table of a given size grows and is walked, filtered and cleared over the CLI. A single stall which no timing of the code under way shows may be glibc merging what was freed in small pieces: sample all threads with `gdb` (`_int_malloc`, `malloc_consolidate`). |
| `entry_mem.py` | Resident bytes an entry takes, by shape of key and data, before and after a walk of the table. |
| `lesson_waits.py` | Where the time of a lesson goes: CPU, wait for a core, sleeps and the teacher's `TCP_INFO` (segments, stopped by the window), pairings in turns (release builds, root). |
| `resync.py` | What a teacher sends a newcomer while entries expire, and what each holds over time (release builds). |

## Cost

`instr.py learn|teach <reference> <binary> <out> [entries]` counts instructions under callgrind, which a busy machine
does not move; `callgrind_annotate <out>`. CPU time can differ where instructions do not (caches, `malloc`).
Run each side three times: now and then a lesson is sent twice in part, in both programs, and the figure is half as large
again.
Better than running until the counts are alike: `callgrind_annotate --tree=calling <out>` says how often the functions of
one entry ran (`Table::insert`, C's `stktable_set_entry`), with their inclusive cost; compare per call. The reference can
be the measured binary (`instr.py learn $R/haproxy $R/haproxy out`). Before a structure is changed, time it alone: a
single file with the old and the new one, `rustc -O`, 100,000 entries.

Keys are found by hash and put in order only when something walks the table (`show table`, dumps, `clear table`), so
time a walk of a table which has just been filled as well as the next one. To time the structures without the program,
write one file with the old and the new one behind a trait and run each with 100k, 1M and 3M keys in order and shuffled:
in order hides most misses, and hides what a structure which puts keys at random places costs. The same holds for a
lesson: `speed.py`, `cost.py` and `instr.py` send keys in ascending order, which a tree takes far faster than the
shuffled keys of real tables; give both (`speed.py --shuffle`).

To time the table without the program, depend on `hap-stick` by path from a crate of your own in the scratchpad
(copy `Cargo.lock`, build `--release --offline` with a `CARGO_TARGET_DIR` there) and call what `learn.rs` calls
(`entry_from_peer`, `touch_remote_later`, `place` every 200) at 100k, 1M and 3M keys, in order and shuffled; under
callgrind add `--cache-sim=yes`. Sequential keys hide most of the misses of a lookup.

`cost.py teach|five|reload|rate2|rate5|slow|many|expiry <binary>...` (release builds, under `quiet.sh`, C and ours in
turns): time, CPU, memory and the wait of a small request on the thread (longest/p99). `cost.py idle <binary>...` asks
all binaries' filled nodes in the same seconds. Waits of 4 to 6 ms on an idle node are the machine's: one window per
binary, one after the other, gave "ours 4 to 6, C 0.5 to 1" and led to an item. Paired windows, or `chrt -r 5 cost.py`
(root), showed no difference. Under `chrt` the kernel holds a process which computes for a second back for 50 ms, so a
longest wait of that size on a learning node says nothing there. p99 while a node computes moves with the load: compare
at several loads and with `chrt` before looking for a cause. Two faults it found, both invisible to the
comparisons, both a matter for any task which talks over a `Transport`:

- `timeout(Duration::ZERO, future)` to take what is there without waiting costs a millisecond when nothing is there
  (tokio's timers tick by the millisecond). Poll the future once instead (`at_once` in `peers/session.rs`).
- A loop around `select!` over a socket which is always ready does not yield until tokio's budget is spent: a peer
  taught held its thread for a quarter of a second. `strace -tt` shows it as many `sendto` with no `epoll_wait`.

## What is not a fault

- Which of two connections survives when both sides connect at once, and with it `new_conn`, `coll` and the `xprt=` line of `show peers`.
- Entries which arrived in the same burst as a resync request are not in the lesson (the reference orders them in a task of its
  own, and ours copies that), but where a burst ends goes by how the bytes were read.
- `mesh.py` with a kill: a few stale or missing values around the kill and on the restarted node, in the reference too
  (a lesson and live updates cross). Without the kill all tables must end alike.
- `hostile.py --tls`: the reference's close often reads as `reset` where ours reads as closed or as an alert.
- A reply which the reference loses because it closes with unread input (its end reads as `reset`).
- `hostile.py --split` differs in a few cases of a hundred by these; a difference in tables of a whole, unsplit input is a fault.
  Under load the reference differs from itself in one case of ten with `--tls`: the resync request (`00 00` behind `200`) and
  the acknowledgements are written or not by whether the section's task ran before the next bytes came. Run such a case with
  `--only`: the reference gives both replies over 20 runs.
- A newcomer which takes a second or more to learn a table: the two ends connected to each other at once and the lesson
  started again (`coll=1` in the newcomer's `show peers`), in the reference too (`speed.py` with `CC`, 30 runs).

## Facts which cost time

- A lesson of a million entries is as long as the newcomer's CPU: the teacher takes a third of it and is stopped by the
  newcomer's receive window for most of it, in every pairing (`lesson_waits.py`). Look for time in `peers/learn.rs`,
  `peers/turn.rs` and `hap-stick`, not in the sockets.
- To see lines under callgrind: `CARGO_PROFILE_QUICK_DEBUG=line-tables-only CARGO_PROFILE_QUICK_STRIP=none cargo build
  --profile quick` (6 minutes the first time), then `callgrind_annotate --auto=yes`. Totals of `instr.py` move by a third
  with how much of the lesson is sent again: compare a function's instructions over its calls.

- A lesson is followed by all of the table once more: the acknowledgements which come while it is taught count for
  nothing, so the confirm sets the teacher back to what was acknowledged before the request, and it sends from there as
  plain updates, which give each entry a whole `expire` again. The newcomer keeps what that second round reaches before
  it expires on the teacher. So what a newcomer of an expiring table holds goes by the speed of the two, not by a rule:
  with a million entries of 20 s the reference keeps all when asked at 19 s (`resync.py`), and 632,000 when asked at
  21 s. Compare the time of the lesson and of the confirm before looking for a fault in what is kept. 190,000 entries
  are learnt at the same speed by both.
- An accepted session which ends for an error of its own is released only when its peer is next heard from or its
  applet woken (the heartbeat, 3 s); one the process connected is released at once. A session which has been made and
  not yet run (`CONNECT`) is left alone by `peer_session_forceshutdown()` and goes on beside its successor.
- Read the last local number of a table before looking in the order of its updates, never after: a change made between the two
  would count as sent. Only `busy` shows it.
- A connect refused at start makes the reference try three times, a second apart, and an outgoing session which is replaced meanwhile
  still sends its hello. So `coll=1` is usual when one side starts before the other.
- A stopping process with nobody to teach tries its own address for 5 s before it ends, but only once it has finished its own
  resync, which takes a little more than 5 s from the start: signal well before or well after that, or the two differ by 6 s.
- With `grace`, a peers section is told of the stop when the grace ends, and runs no resync meanwhile.
- A stream timeout (the hello, a silent session) closes at once; a status line which refuses is followed by a wait for the
  peer to send or close, and the connection holds its slot of the frontend's `maxconn` (3 per `peer` line) until then.
  What the peer sends is taken once, a buffer at most, and the socket closed: a sender which goes on is reset, and with
  it what it had not read yet. A probe which sends at set gaps after the refusal, and one which sends more than two
  buffers and half-closes, show both (`trace peers` differed by the first: the script stopped at its own send error).
- While output does not go, the stream's write timeout runs from the last byte that went, however the session ends.
- A soft stop empties the tables of stopped proxies (`manage_proxy`), but a table of a section is first looked at
  again after a second, and with only a local peer is released after about 7 s: watch at least that long.
- A held entry which is the oldest of its bucket ends a round of that emptying, and rounds start in a random bucket:
  what is left next to held entries is random in the reference.
- A lesson asked for within one burst holds what was learnt in earlier turns (200 messages each), and nothing of the turn
  which asks, however many turns the lesson takes; ours keeps what it has learnt waiting while a lesson is written. With a
  table which other bursts have filled before, the reference is now and then 100 entries behind (its tasklet places 100 a
  run), and by where its reads ended: run each size in a fresh process before calling it a fault.
- TLS to a bind line: after a read which fails the reference closes at once, so data sent afterwards is answered by a
  reset; after a protocol error it waits for the peer to close. To see it, send again after the end has arrived.
- `Transport::poll_flush` does nothing: a TLS write returns only once it is on the socket.
- An old worker shows `refcnt=0` and, in the reference, an emptied table once it has taught its successor.
- A peer sends its local changes only; what it learnt goes out in lessons alone.
- The expiry a peer sends may be shorter than the table's, down to a millisecond: such an entry is gone before anyone looks.
- `show peers` of the reference prints addresses, task calls and a date of 1970 (its clock starts there); mask them.
- A remote peer is taught only after the teacher has itself finished learning: wait more than five seconds after a start.

`reload.py` and `features.py` show how to start three nodes; to reduce a difference of `hostile.py`, make the case again from
its seed and drop messages while it still differs.
