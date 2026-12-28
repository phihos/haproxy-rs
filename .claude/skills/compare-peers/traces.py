#!/usr/bin/env python3
"""Random comparison of `trace peers`: one traced haproxy, the script as its peer.

    traces.py <ref> <ours> <first seed> <last seed>   or   traces.py <ref> <ours> show <seed>

The script listens where the traced process connects to (and keeps silent there)
and connects to it as the other peer: handshakes right and wrong, then messages
of the protocol, right, damaged and unknown, and one of several ends. Compared
are the lines of the levels error, proto and state (and in half of the cases
developer): place, message, side and applet state, the table; in the verbosity
simple also what is said of the peer. Times, pointers and repeats of one line are
taken out: how often a waiting applet is woken is timing.
"""
import concurrent.futures
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time


def number(v):
    if v < 240:
        return bytes([v])
    out = [(v | 240) & 255]
    v = (v - 240) >> 4
    while v >= 128:
        out.append((v | 128) & 255)
        v = (v - 128) >> 7
    out.append(v)
    return bytes(out)


def frame(cls, kind, body=None):
    head = bytes([cls, kind])
    return head if body is None else head + number(len(body)) + body


def definition(ident=1, name=b"t", key=6, size=33, data=4, tail=b""):
    body = number(ident) + number(len(name)) + name + number(key) + number(size) + number(data)
    return body + tail


def update(rng, identified, timed):
    body = struct.pack(">I", rng.randrange(1, 9)) if identified else b""
    if timed:
        body += struct.pack(">I", 50000)
    key = b"k%d" % rng.randrange(4)
    return body + number(len(key)) + key + number(rng.randrange(300))


def message(rng):
    """One message, most of them sound."""
    pick = rng.choice(["request", "finished", "partial", "confirm", "heartbeat", "define", "switch",
                       "update", "update", "update", "ack", "odd", "error"])
    if pick == "request":
        return frame(0, 0)
    if pick == "finished":
        return frame(0, 1)
    if pick == "partial":
        return frame(0, 2)
    if pick == "confirm":
        return frame(0, 3)
    if pick == "heartbeat":
        return frame(0, 4)
    if pick == "define":
        body = definition(tail=number(60000)) if rng.random() < 0.5 else rng.choice([
            definition(name=b"zz"), definition(key=2), definition(size=8), definition(key=12),
            definition()[:rng.randrange(1, 7)], definition(data=1 << 7), definition(data=1 << 7, tail=b"\x01"),
            definition(data=4, tail=b"")])
        return frame(10, 0x82, body)
    if pick == "switch":
        return frame(10, 0x83, rng.choice([number(1), number(1), number(9), b""]))
    if pick == "update":
        kind = rng.choice([0x80, 0x81, 0x85, 0x86])
        body = update(rng, kind in (0x80, 0x85), kind >= 0x85)
        if rng.random() < 0.3:
            body = body[:rng.randrange(len(body))]
        return frame(10, kind, body)
    if pick == "ack":
        return frame(10, 0x84, rng.choice([number(1) + struct.pack(">I", 2), number(1), b""]))
    if pick == "odd":
        return rng.choice([frame(0, 9), frame(7, 1), frame(10, 0x90, b"ab"), frame(1, 0)])
    return rng.choice([frame(255, 0), bytes([10, 0x80]) + b"\xff" * 12,
                       bytes([10, 0x80]) + number(70000), bytes([10, 0x80, 20, 1, 2])])


def case(seed):
    rng = random.Random(seed)
    hello = [b"HAProxyS 2.1", b"a", b"b 1 1"]
    if rng.random() < 0.15:
        which = rng.randrange(3)
        hello[which] = rng.choice([[b"HAProxyS 3.0", b"HAProxyS 2.0", b"nonsense"],
                                   [b"other", b""], [b"nobody 1 1", b"b", b"a 1 1"]][which])
    data = b"".join(line + b"\n" for line in hello)
    if rng.random() < 0.05:
        data = data[:rng.randrange(len(data))]
    parts = [message(rng) for _ in range(rng.choice([0, 1, 1, 2, 3, 5]))]
    keys = rng.choice([0, 1, 3])
    end = rng.choice(["close", "close", "close", "reset", "kill", "again"])
    level = rng.choice(["proto", "state", "state", "developer"])
    verbosity = rng.choice(["clean", "clean", "simple", "minimal"])
    listening = rng.random() < 0.3
    return data, parts, keys, end, level, verbosity, listening


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def pause():
    time.sleep(0.25)


def drain(s):
    s.settimeout(0.2)
    try:
        while s.recv(65536):
            pass
    except OSError:
        pass


def run(binary, seed):
    data, parts, keys, end, level, verbosity, listening = case(seed)
    d = tempfile.mkdtemp(prefix="trace-peers-")
    silent = socket.socket()
    silent.bind(("127.0.0.1", 0))
    if listening:
        silent.listen(8)
    port = free_port()
    with open(f"{d}/a.cfg", "w") as f:
        f.write(f"""global
  stats socket {d}/a.sock level admin
  nbthread 1
  localpeer a
traces
  trace peers sink stderr level {level} verbosity {verbosity} start now
peers p
  peer a 127.0.0.1:{port}
  peer b 127.0.0.1:{silent.getsockname()[1]}
defaults
  mode http
  timeout client 5s
  timeout server 5s
  timeout connect 5s
backend t
  stick-table type string size 100 expire 1m peers p store gpc0
""")
    with open(f"{d}/err", "wb") as err:
        p = subprocess.Popen([binary, "-db", "-f", f"{d}/a.cfg"], stdout=subprocess.DEVNULL, stderr=err)
    taken = []
    try:
        pause()
        for i in range(keys):
            with socket.socket(socket.AF_UNIX) as c:
                c.connect(f"{d}/a.sock")
                c.sendall(b"set table t key own%d data.gpc0 %d\n" % (i, i))
                c.recv(100)
        for _ in range(2 if end == "again" else 1):
            s = socket.create_connection(("127.0.0.1", port), 2)
            taken.append(s)
            s.sendall(data)
            pause()
            for part in parts:
                try:
                    s.sendall(part)
                except OSError:
                    break
                pause()
        s = taken[-1]
        drain(s)
        if end == "reset":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.close()
        elif end != "kill":
            s.close()
        pause()
    except OSError:
        pass
    finally:
        p.kill()
        p.wait()
        for s in taken:
            s.close()
        silent.close()
    with open(f"{d}/err", "rb") as f:
        out = f.read().decode("latin1")
    shutil.rmtree(d)
    found = lines(out)
    # A connect which is refused races the script's connection.
    return found if case(seed)[-1] else [x for x in found if " : [F," not in x]


def lines(out):
    found = []
    for line in out.split("\n"):
        line = re.sub(r"^<\d+>", "", line)
        if not line.startswith("[00|peers|"):
            continue
        line = re.sub(r"\.(reco|heart|last_hdshk)=[^,)]*", r".\1=T", line)
        # Whether a period without a word is over goes by a random delay.
        line = re.sub(r"(?<=peer=\(\.fl=0x)[0-9a-f]{8}", lambda m: "%08x" % (int(m[0], 16) & ~0x20), line)
        line = re.sub(r"appctx=\(0x[0-9a-f]+", "appctx=(P", line)
        # Whether a period without a word is over goes by a random delay.
        if re.search(r"peers\.c:(3819|3835|3850)\]", line):
            continue
        # What is sent goes out in turns of its own, and an outgoing session
        # waits without end.
        if not found or found[-1] != line:
            found.append(line)
    found = busy_runs(found)
    # The lines of the session the traced process makes itself (side F) come in
    # between those of the other by timing.
    return sorted(found, key=lambda line: " : [F," in line or "peer_session_create" in line)


# What a run of the applet says which has found nothing to do.
IDLE = re.compile(r"(peer_io_handler|peer_getline|peer_recv_msg|peer_send_msgs|peer_send_teachmsgs)\(\): (entering|leaving)|"
                  r"get (status|version line|host line|peer line)|is waiting for sync task")


def busy_runs(found):
    """Without the runs of the applet which only come and go: how often it is
    woken is timing."""
    kept, run = [], None
    for line in found:
        if "peer_io_handler(): entering" in line:
            kept += run or []
            run = []
        if run is None:
            kept.append(line)
            continue
        run.append(line)
        if "peer_io_handler(): leaving" in line:
            if not all(IDLE.search(x) for x in run):
                kept += run
            run = None
    return kept + (run or [])


def check(ref, ours, seed):
    for _ in range(2):
        a, b = run(ref, seed), run(ours, seed)
        if a == b:
            return None
    return a, b


def main():
    ref, ours = sys.argv[1], sys.argv[2]
    if sys.argv[3] == "show":
        import difflib
        seed = int(sys.argv[4])
        print(case(seed))
        a, b = run(ref, seed), run(ours, seed)
        print("\n".join(difflib.unified_diff(a, b, "ref", "ours", lineterm="", n=2)) or f"equal, {len(a)} lines")
        return
    seeds = range(int(sys.argv[3]), int(sys.argv[4]))
    bad = []
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        for seed, result in zip(seeds, pool.map(lambda s: check(ref, ours, s), seeds)):
            if result:
                bad.append(seed)
    print(f"differ {len(bad)} of {len(seeds)} {bad[:30]}")


main()
