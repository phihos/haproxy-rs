#!/usr/bin/env python3
"""The order of the proxy's reads and writes in one burst, from a trace of `burst.py --strace DIR`:

    burstorder.py TRACE [which-burst]

A line per round of the event loop (between two epoll_wait): what it did in order, run-length encoded. Cr/Cw: read from
and write to a client, Sr/Sw: the same with a server; `-` behind: nothing was there. `40/10`: 40 calls on 10 sockets.
`t` is the time since SIGCONT, which strace stretches: the order counts, not the times.
"""
import re
import sys
from collections import Counter

kind, pending, events, bursts = {}, {}, [], []
for line in open(sys.argv[1]):
    m = re.match(r"(\d+)\s+(\d+):(\d+):([\d.]+) (.*)", line)
    if not m:
        continue
    pid, hours, minutes, seconds, rest = m.groups()
    t = int(hours) * 3600 + int(minutes) * 60 + float(seconds)
    if "SIGCONT {" in rest:
        events = []
        bursts.append((t, events))
        continue
    if "SIGSTOP" in rest or rest.startswith("---"):
        continue
    if "unfinished" in rest:
        pending[pid] = rest.split(" <unfinished")[0]
        continue
    if rest.startswith("<..."):
        rest = pending.pop(pid, "") + rest.split("resumed>", 1)[1]
    call = re.match(r"(\w+)\((-?\d+)?", rest)
    if not call:
        continue
    name, fd = call.group(1), call.group(2)
    result = re.search(r"= (-?\d+)", rest.rsplit(")", 1)[-1])
    ret = int(result.group(1)) if result else 0
    if name == "accept4":
        if ret >= 0:
            kind[ret] = "C"
    elif name == "connect":
        kind[int(fd)] = "S"
    elif name.startswith("epoll"):
        events.append((t, "P", ret, None))
    elif name == "close":
        kind.pop(int(fd), None)
    elif int(fd) in kind:
        way = "r" if name in ("read", "recvfrom", "recvmsg") else "w"
        events.append((t, kind[int(fd)] + way + ("" if ret > 0 else "-"), ret, int(fd)))

since, events = bursts[int(sys.argv[2]) if len(sys.argv) > 2 else 2]
calls = Counter(e[1] for e in events)
rounds, current = [], []
for e in events:
    if e[1] == "P":
        if current:
            rounds.append(current)
            current = []
    else:
        current.append(e)
if current:
    rounds.append(current)
print("calls", dict(calls), "rounds with i/o", len(rounds))
for current in rounds:
    runs = []
    for e in current:
        if runs and runs[-1][0] == e[1]:
            runs[-1][1] += 1
            runs[-1][2].add(e[3])
        else:
            runs.append([e[1], 1, {e[3]}])
    text = " ".join(f"{k}{n}" + (f"/{len(fds)}" if len(fds) != n else "") for k, n, fds in runs)
    print(f"t={(current[0][0] - since) * 1e3:7.2f}ms {text}"[:300])
