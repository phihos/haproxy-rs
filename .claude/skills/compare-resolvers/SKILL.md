---
name: compare-resolvers
description: Compare what the reference haproxy and ours make of the same DNS answers - server addresses, SRV records and server-template, holds, truncation and TCP, do-resolve, show resolvers, the log - with a scripted name server on 127.0.0.1; measure templates and leaks. Use for any work on crates/hap-proxy/src/resolvers, resolvers sections at run time, set server fqdn or do-resolve.
---
# Compare name resolution with the reference

```sh
cargo build
S=.claude/skills/compare-resolvers
REF=/home/user/upstream/ref/haproxy   # port.py where says where the reference is
python3 -B $S/compare.py $REF target/debug/haproxy --seed 3                  # damaged answers, ~1000 cases
python3 -B $S/compare.py $REF target/debug/haproxy --mode sequence --seed 1  # answers which change
python3 -B $S/compare.py $REF target/debug/haproxy --mode tcp --seed 1       # truncated, TCP, split and endless
python3 -B $S/compare.py $REF target/debug/haproxy --seed 9 --only 207       # one case, both sides
python3 -B $S/compare.py $REF target/debug/haproxy --extra "dns-accept-family ipv4,ipv6"
python3 -B $S/doresolve.py $REF target/debug/haproxy
python3 -B $S/leak.py timeout target/debug/haproxy 15                        # then on $REF
python3 -B $S/templates.py srv target/debug/haproxy 1
python3 -B $S/churn.py target/debug/haproxy 40 leastconn      # state changes under traffic; then on $REF
python3 -B $S/tlsns.py $REF target/debug/haproxy               # `nameserver ... ssl`, send-proxy, source
python3 -B $S/nsline.py $REF target/debug/haproxy              # every server keyword of a `tcp@` line
python3 -B $S/nsline.py $REF target/debug/haproxy --random 100 --seed 4  # several keywords at once
python3 -B $S/reconnect.py $REF $REF target/debug/haproxy      # how often a failing name server is tried
NS=4 python3 -B $S/leak.py tlsstall target/debug/haproxy 60    # also tlsok tlsclose tlsjunk tlslate tlsslow
```

`--mode sequence` and `--mode tcp` go by the clock: with other work on the machine the reference differs from itself on
30 to 300 of 1000 sequence cases. Run ours, C against C and a build from before in turns, several times, and judge the
spread; a tcp case which differs only in a whole run is printed equal by `--only N` (two sections, not a diff).

`dns.py` is the name server (UDP and TCP on one port): `answer(query, tcp, times)`
returns `(delay, bytes)` pairs; `reply`, `record`, `a`, `aaaa`, `srv`, `cname`
build them. `run.py` starts a proxy and asks its stats socket.

`cost.py names|srv|doresolve <binary>...` (release builds): 5000 names, a template from 1000 SRV records, do-resolve a
request. How long the first round of 5000 names takes goes by how many answers the socket's buffer drops, in C too:
some 256 fit (212992 bytes, neither side asks for more), so what counts is how soon the socket is read again. C reads
until it is empty, then changes at most 100 servers before it looks again. `drops.py <binary>` shows both sockets'
drops and fill every 100 ms.

## Telling a difference from chance

- `compare.py` runs 5 rounds of 200 cases at once; several such runs side by side overload the script's name server and
  half of the cases differ, also reference against reference. With `side.py` use `--cases 100 --rounds 3 --jobs 1`.
- A case which differs alone (`--only`) is run reference against reference
  (`compare.py $REF $REF --only N`), several times. `sequence` mode differs on a
  few percent of its cases that way: which resolution's answer comes first
  decides which server takes which address.
- `--mode tcp` can differ on a tenth of its cases in `sent`, `timeout` and
  `outdated`, also reference against reference: a session which answers late.
- `hold obsolete 0` together with records kept from an earlier invalid answer
  makes the chosen family depend on timing.
- The first answer of a case is deterministic, later ones depend on how often
  each proxy has asked: keep what is compared to what the answers settle to.

## `/etc/resolv.conf`

`resolvconf.sh $REF target/debug/haproxy` gives `parse-resolv-conf` and the
implicit `default` section made-up files, each run in a mount namespace of its
own, and prints what differs. C tries the implicit section again for every
internal HTTP client proxy while it cannot be made, so its complaints repeat.

## Behaviour of C worth knowing

- A check without rules closes before the handshake is over, so a listener never accepts it: count checks of a
  server with `option httpchk`. A check due at start runs before the first answer of a name server is read.
- The port in a server's address is that of its line only when the line has an IP literal; a host name, and an
  address taken away once, carry 0. Only the comparison of equal dynamic cookies sees it.
- A server whose name gave no address at start counts one down transition (`chkdown`), and so does its backend.
- A resolution which never ran is due at once because C's clock starts 20 s
  before it wraps; answers do not run the section's task, they only move its
  timer.
- A server with no `default-server` line and no `resolve-prefer` prefers no
  address family: the first record in the order of the records' hashes wins.
  A copy of a written line prefers IPv6.
- Without `hold obsolete`, an SRV record is told apart by target and port: a
  port that changes is a new record and takes another free server.
- `resolvers default` exists whenever `/etc/resolv.conf` does, so `show
  resolvers` lists the machine's name servers on both sides.
- Servers of an SRV record whose names from a server state file no record takes are freed all at once, and which of
  them then gets which record is random in C (threads): compare only cases where the names match.
- A change of state must not cost a walk over the backend: `templates.py srv`
  with a release build shows it (C: 0.1 CPU s per 8 s). Without `perf`, sample
  with `gdb -batch -p PID -ex "thread apply all bt"` in a loop; `pgrep -x`
  the binary, `pgrep -f` also finds the script which names it.
- `balance.py` of compare-http-exchanges with `CHANGES=0.5` compares which
  server answers, and the messages, over many changes; `REF=` and `OURS=` set
  the binaries, so a build from before a change can be the reference.
- A stream name server whose sessions are all full drops the query and counts
  `snd_error`, on both sides; nothing waits for room.
- C never reaches a datagram name server at an `abns@` or `abnsz@` address and
  says `can't connect socket` for each query, to the global log.
- This machine has no IPv6 sockets, so `nameserver x [::1]:53` says `can't
  create socket for nameserver`.
- What a `tcp@ ssl` line gets wrong stops the start and `-c` is silent: C
  prepares these contexts after the checks (`cfg_post_check_resolvers`).
- `parse-resolv-conf` messages: `unshare -m sh -c 'mount --bind FILE
  /etc/resolv.conf; haproxy -c -f CFG'` gives each side a file of its own.
- A `nameserver tcp@` line is a `server` line of an anonymous proxy of the
  section. A TLV of `send-proxy-v2` (`set-proxy-v2-tlv-fmt(0xe1) %[...]`) shows
  what a fetch or alias gives there, which `nsline.py --add` prints. Ours takes
  the fetches whose value is the reference's (`sections/resolvers.rs`).
- To compare many fetches at once, give one line a TLV each (ids 1 to 40),
  write it as `<%[name]>` so that an empty value still shows, and decode the
  header a listener on the address receives. `haproxy -c -dKsmp -f CFG` lists
  the fetches with their arguments. A batch whose header does not arrive is
  taken again one fetch at a time.
- C puts queries on a session only once the handshake is done, so a failing
  handshake keeps them and the session connects again every second, while a
  failing plain session has sent them and goes. A refused connect shows as two
  `connect()` calls per attempt in C.
- What a connection is made with which no packet shows (`cc`, `tcp-ut`,
  `tcp-md5sig`, `namespace`, the delayed ACK) is compared with
  `strace -f -e trace=socket,setsockopt,bind,connect,setns`.
