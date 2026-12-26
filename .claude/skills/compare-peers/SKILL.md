---
name: compare-peers
description: Compare the peers protocol of the reference haproxy and ours, between each pairing of the two and against a script which says wrong things - streams, tables, teaching, shards, dictionary, reload, show peers, memory. Use for any work on crates/hap-proxy/src/peers, the order of stick table updates (hap-stick's sync.rs) or what a peers section does at run time.
---

All scripts take `<reference dir>/haproxy target/debug/haproxy`, run for about a minute or less, use free ports and end what they start.

| Script | What it compares |
| --- | --- |
| `peers.py` | Random `set table`/`clear table` on two instances, a recording proxy between them: tables and the decoded streams, per pairing CC, CR, RC, RR (`--bytes`). |
| `features.py` | Teaching a newcomer, shards, recv-only, write-to, the dictionary of server keys, `show peers dict`, and many changes while they are sent (`busy`). |
| `reload.py` | A process replaced with `-sf`/`-st` teaches its successor; `--remote` with a peer besides. |
| `hostile.py` | The script is the peer: handshakes and damaged copies of a lesson the reference taught; replies, tables, `proto_err`. `--split` sends in pieces, `--tls` speaks and damages inside TLS. |
| `leak.py` | Each way a peer can behave for some seconds, and the growth of VmRSS. `--stuck`: how long a session whose peer reads nothing is held after each way of ending it. |
| `mesh.py` | Five nodes of four threads written at once, one killed and started again: what each holds in the end (`--mix CRCRC`, `--no-kill`). |
| `master.py` | A master-worker reloaded while written; `show peers` and tables of a worker which an open stream keeps. |
| `speed.py` | Time a newcomer takes to learn a table, per pairing (release builds; prints the load). |

## What is not a fault

- Which of two connections survives when both sides connect at once, and with it `new_conn`, `coll` and the `xprt=` line of `show peers`.
- Entries which arrived in the same burst as a resync request are not in the lesson (the reference orders them in a task of its
  own, and ours copies that), but where a burst ends goes by how the bytes were read.
- `mesh.py` with a kill: a few stale or missing values around the kill and on the restarted node, in the reference too
  (a lesson and live updates cross). Without the kill all tables must end alike.
- `hostile.py --tls`: the reference's close often reads as `reset` where ours reads as closed or as an alert.
- A reply which the reference loses because it closes with unread input (its end reads as `reset`).
- `hostile.py --split` differs in a few cases of a hundred by these; a difference in tables of a whole, unsplit input is a fault.

## Facts which cost time

- Read the last local number of a table before looking in the order of its updates, never after: a change made between the two
  would count as sent. Only `busy` shows it.
- A connect refused at start makes the reference try three times, a second apart, and an outgoing session which is replaced meanwhile
  still sends its hello. So `coll=1` is usual when one side starts before the other.
- A stopping process with nobody to teach tries its own address for 5 s before it ends, but only once it has finished its own
  resync, which takes a little more than 5 s from the start: signal well before or well after that, or the two differ by 6 s.
- With `grace`, a peers section is told of the stop when the grace ends, and runs no resync meanwhile.
- A stream timeout (the hello, a silent session) closes at once; a status line which refuses is followed by a wait for the
  peer's close, and the connection holds its slot of the frontend's `maxconn` (3 per `peer` line) until then.
- While output does not go, the stream's write timeout runs from the last byte that went, however the session ends.
- `Transport::poll_flush` does nothing: a TLS write returns only once it is on the socket.
- An old worker shows `refcnt=0` and, in the reference, an emptied table once it has taught its successor.
- A peer sends its local changes only; what it learnt goes out in lessons alone.
- The expiry a peer sends may be shorter than the table's, down to a millisecond: such an entry is gone before anyone looks.
- `show peers` of the reference prints addresses, task calls and a date of 1970 (its clock starts there); mask them.
- A remote peer is taught only after the teacher has itself finished learning: wait more than five seconds after a start.

`reload.py` and `features.py` show how to start three nodes; to reduce a difference of `hostile.py`, make the case again from
its seed and drop messages while it still differs.
