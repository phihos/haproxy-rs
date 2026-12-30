#!/usr/bin/env python3
"""What goes over the wire when a newcomer asks for a table whose entries are about to expire.

    resync.py TEACHER LEARNER [ENTRIES] [EXPIRE_s] [START_s]      release builds, 1000000 20 19 by default

A holds ENTRIES, B is started START seconds after A was filled, both through a recording proxy. Printed: what `show
table` counts over time, and each run of messages of one kind with its number, its first and last time and, of timed
updates, the milliseconds left (`zero`: how many had none). START near EXPIRE shows who loses what.
"""
import os, sys, time, socket, select, threading, struct
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cost

def varint(b, i):
    v = b[i]; i += 1
    if v >= 240:
        s = 4
        while True:
            c = b[i]; i += 1
            v += c << s; s += 7
            if c < 128: break
    return v, i

def proxy(listen, target, log, t0):
    l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("127.0.0.1", listen)); l.listen(8)
    def run(c):
        try: s = socket.create_connection(("127.0.0.1", target), 5)
        except OSError: c.close(); return
        conn = len(log); log.append([[], []])
        other = {c: s, s: c}
        while True:
            r, _, _ = select.select([c, s], [], [])
            for x in r:
                try:
                    d = x.recv(1 << 18)
                    if not d: raise OSError
                    log[conn][0 if x is c else 1].append((time.time() - t0, d))
                    other[x].sendall(d)
                except OSError:
                    c.close(); s.close(); return
    def acc():
        while True:
            c, _ = l.accept()
            threading.Thread(target=run, args=(c,), daemon=True).start()
    threading.Thread(target=acc, daemon=True).start()

NAMES = {0x80: "update", 0x81: "inc", 0x82: "define", 0x83: "switch", 0x84: "ack", 0x85: "timed", 0x86: "inctimed"}
def parse(chunks, hello_lines):
    buf = b"".join(d for _, d in chunks)
    ends, n = [], 0
    for t, d in chunks:
        n += len(d); ends.append((n, t))
    i = 0
    for _ in range(hello_lines):
        i = buf.find(b"\n", i) + 1
    out, k = [], 0
    while i + 2 <= len(buf):
        cls, typ = buf[i], buf[i+1]; start = i; i += 2
        body = b""
        if typ >= 128:
            try: ln, i = varint(buf, i)
            except IndexError: break
            if i + ln > len(buf): break
            body = buf[i:i+ln]; i += ln
        while ends[k][0] < i: k += 1
        out.append((ends[k][1], cls, typ, body))
    return out

def summary(msgs, label):
    runs = []
    for t, cls, typ, body in msgs:
        if cls == 10: name = NAMES.get(typ, hex(typ))
        elif cls == 0: name = ["req", "finished", "partial", "confirm", "heartbeat"][typ]
        else: name = "c%d_%d" % (cls, typ)
        if name in ("update", "inc"): group = "untimed"
        elif name in ("timed", "inctimed"): group = "timed"
        elif name in ("switch", "define", "ack"): continue
        elif name == "heartbeat": continue
        else: group = name
        left = None
        if name == "timed": left = struct.unpack(">I", body[4:8])[0]
        if name == "inctimed": left = struct.unpack(">I", body[:4])[0]
        if not runs or runs[-1][0] != group:
            runs.append([group, 0, t, t, left, left, 0])
        r = runs[-1]; r[1] += 1; r[3] = t
        if left is not None:
            r[5] = left
            if left == 0: r[6] += 1
    for g, n, a, b, first, last, zero in runs:
        extra = f" left {first}..{last} zero {zero}" if g == "timed" else ""
        print(f"  {label} {g:8} {n:8} {a:6.2f}..{b:6.2f}{extra}")

a, b = sys.argv[1], sys.argv[2]
N = int(sys.argv[3]) if len(sys.argv) > 3 else 1000000
E = float(sys.argv[4]) if len(sys.argv) > 4 else 20
START = float(sys.argv[5]) if len(sys.argv) > 5 else E - 1
table = cost.table_of("t", "gpc0,conn_cnt,http_req_rate(10s)").replace("expire 30m", f"expire {int(E*1000)}ms")
nodes = cost.Nodes(os.path.abspath(a), "AB", table)
try:
    pa, pb = cost.free_port(), cost.free_port()
    for n, other, via in (("A", "B", pb), ("B", "A", pa)):
        p = f"{nodes.d}/{n}.cfg"
        text = open(p).read().replace(f"peer {other} 127.0.0.1:{nodes.port[other]}", f"peer {other} 127.0.0.1:{via}")
        open(p, "w").write(text)
    log = []
    nodes.start("A")
    t0 = time.time()
    proxy(pb, nodes.port["B"], log, t0)
    proxy(pa, nodes.port["A"], log, t0)
    took, _ = cost.fill(nodes, "A", ["t"], N)
    time.sleep(max(0, t0 + START - time.time()))
    nodes.binary = os.path.abspath(b)
    bstart = time.time() - t0
    nodes.start("B")
    samples = []
    end = t0 + max(E + took + 1.5, START + 3)
    while time.time() < end:
        samples.append((time.time() - t0, nodes.used("A"), nodes.used("B")))
        time.sleep(0.1 if N > 100000 else 0.02)
    print(f"fill {took:.2f}s, B started {bstart:.2f}, A left {samples[-1][1]} B has {samples[-1][2]} (max {max(s[2] for s in samples)}) at {samples[-1][0]:.1f}")
    print("  samples", " ".join(f"{t:.1f}:{x}/{y}" for t, x, y in samples[::max(1, len(samples)//14)]))
    for c, (up, down) in enumerate(log):
        if not up: continue
        who = bytes(up[0][1][:60]).split(b"\n")[2].split()[0].decode() if b"HAProxyS" in up[0][1][:8] else "?"
        print(f"conn {c}: opened by {who}")
        summary(parse(up, 3), who + "->")
        summary(parse(down, 1), "<-to " + who)
finally:
    nodes.close()
