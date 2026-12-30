#!/usr/bin/env python3
"""timeline.py CASES.py [name-part...]: when the log line comes, what it says and what client, server and `show stat`
see, on a time line rounded to half a second, on both proxies (OURS=, SHOW=1: the reference only, STAT=1: counters, BRIEF=1: only the lines which differ).

A case is a dict: send (bytes, floats to sleep, "SHUT", "CLOSE", "RESET"), serve (steps of the server: "head",
("send", bytes), ("sleep", s), "drain", "close", "reset"), rules, tc and ts (timeout client and server), wait (seconds
after the last step), base (a whole configuration), extra (more sections), second ((delay, bytes) of another client),
cli ((delay, command) on the stats socket)."""
import itertools, json, os, re, shutil, socket, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
REF = "/home/user/upstream/ref/haproxy"
OURS = os.path.abspath(os.environ.get("OURS", "target/debug/haproxy"))

# Ports below the ephemeral ones, handed out in turn: a port which the system chooses is free only until the next
# socket asks, and with `SO_REUSEPORT` two proxies share it without a word.
NEXT_PORT = itertools.count(10000 + int.from_bytes(os.urandom(4), "big") % 22000)

def port():
    while True:
        p = 10000 + (next(NEXT_PORT) - 10000) % 22000
        with socket.socket() as s:
            try: s.bind(("127.0.0.1", p))
            except OSError: continue
        return p

class Server:
    """script: list of 'head' (read head), ('send',bytes), ('sleep',s), 'close', 'reset', 'drain'"""
    def __init__(self, script):
        self.s = socket.socket(); self.s.bind(("127.0.0.1", 0)); self.s.listen(100)
        self.port = self.s.getsockname()[1]; self.script = script; self.events = []; self.t0 = 0
        threading.Thread(target=self.accept, daemon=True).start()
    def accept(self):
        n = 0
        while True:
            try: c, _ = self.s.accept()
            except OSError: return
            n += 1
            threading.Thread(target=self.handle, args=(c, n), daemon=True).start()
    def ev(self, n, what):
        self.events.append((time.monotonic() - self.t0, "c%d %s" % (n, what)))
    def handle(self, c, n):
        buf = b""; c.settimeout(6); got = 0
        try:
            for step in self.script:
                if step == "head":
                    while b"\r\n\r\n" not in buf:
                        d = c.recv(65536)
                        if not d: raise EOFError
                        buf += d
                    self.ev(n, "head")
                    buf = buf.split(b"\r\n\r\n", 1)[1]
                elif step == "close":
                    break
                elif step == "reset":
                    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0"); break
                elif step == "drain":
                    total = len(buf)
                    while True:
                        d = c.recv(65536)
                        if not d: self.ev(n, "eof after %d" % total); break
                        total += len(d)
                        self.ev(n, "body %d" % total)
                elif step[0] == "send": c.sendall(step[1])
                elif step[0] == "sleep": time.sleep(step[1])
        except socket.timeout: self.ev(n, "timeout")
        except (EOFError, OSError) as e: self.ev(n, type(e).__name__)
        c.close()

def mask(line):
    line = re.sub(r"^<\d+>\w+ +\d+ [\d:]+ \S+?\[\d+\]: ", "", line)
    line = re.sub(r"127\.0\.0\.1:\d+", "IP", line)
    line = re.sub(r"\[\d+/\w+/\d+:[\d:.]+\]", "[D]", line)
    def timers(m):
        return " " + "/".join(v if v in ("-1", "0") else str(round(int(v.lstrip("+")) / 500) * 500) for v in m.group(1).split("/")) + " "
    line = re.sub(r" (\+?-?\d+(?:/\+?-?\d+){4}) ", timers, line)
    return line.rstrip("\n\0")

def run(binary, case):
    server = Server(case.get("serve", ["head", ("send", OK), "drain"]))
    logs = []; u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("127.0.0.1", 0)); u.settimeout(0.1)
    fe, dead, stats = port(), port(), port()
    cfg = case.get("base", BASE).replace("{rules}", case.get("rules", "")).replace("{log}", str(u.getsockname()[1])).replace("{fe}", str(fe)).replace("{s1}", str(server.port)).replace("{dead}", str(dead)).replace("{tc}", case.get("tc","2s")).replace("{ts}", case.get("ts","2s")).replace("{stats}", str(stats))
    cfg += case.get("extra", "").replace("{s1}", str(server.port)).replace("{dead}", str(dead))
    f = tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False, dir=HERE); f.write(cfg + "\n"); f.close()
    proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    events = []; t0 = [0]; stop = []
    def logger():
        while not stop:
            try: d = u.recv(65536)
            except socket.timeout: continue
            events.append((time.monotonic() - t0[0], "LOG " + mask(d.decode(errors="replace"))))
    lt = threading.Thread(target=logger, daemon=True); lt.start()
    try:
        for _ in range(200):
            try: c = socket.create_connection(("127.0.0.1", fe), timeout=1); break
            except OSError:
                if proc.poll() is not None: return [proc.stdout.read().decode(errors="replace")]
                time.sleep(0.02)
        t0[0] = server.t0 = time.monotonic()
        closed = []
        def reader():
            got = b""; frames = b""
            c.settimeout(0.05)
            while not stop and not closed:
                try: d = c.recv(65536)
                except socket.timeout: continue
                except OSError as e:
                    if c.fileno() >= 0: events.append((time.monotonic() - t0[0], "CLIENT " + type(e).__name__))
                    return
                if not d:
                    events.append((time.monotonic() - t0[0], "CLIENT eof")); return
                if case.get("h2"):
                    # One event for each frame which says something; how the bytes were read does not count.
                    frames += d
                    while len(frames) >= 9 and len(frames) >= 9 + int.from_bytes(frames[:3], "big"):
                        n, kind, flags, sid = int.from_bytes(frames[:3], "big"), frames[3], frames[4], frames[5:9]
                        body, frames = frames[9:9 + n], frames[9 + n:]
                        if kind in (4, 6, 8): continue
                        what = {0: "DATA", 1: "HEADERS", 3: "RST", 7: "GOAWAY"}.get(kind, str(kind))
                        more = (body[:1].hex() if kind == 1 else "%d" % n if kind == 0 else body[:4].hex() if kind == 3 else body[4:8].hex())
                        events.append((time.monotonic() - t0[0], "CLIENT %s %d %x %s" % (what, sid[-1], flags, more)))
                    continue
                d = re.sub(rb"(date|Date): [^\r]*\r\n", b"", d)
                events.append((time.monotonic() - t0[0], "CLIENT " + repr(d[:200])))
        rt = threading.Thread(target=reader, daemon=True); rt.start()
        def second():
            delay, data = case["second"]
            time.sleep(delay)
            d2 = socket.create_connection(("127.0.0.1", fe), timeout=4); d2.settimeout(4)
            d2.sendall(data)
            try:
                got = d2.recv(65536)
                got = re.sub(rb"(date|Date): [^\r]*\r\n", b"", got)
                events.append((time.monotonic() - t0[0], "SECOND " + repr(got[:40])))
            except OSError as e: events.append((time.monotonic() - t0[0], "SECOND " + type(e).__name__))
            d2.close()
        def cli():
            delay, cmd = case["cli"]
            time.sleep(delay)
            q = socket.create_connection(("127.0.0.1", stats), timeout=1)
            q.sendall(cmd.encode() + b"\n"); out = b""
            while True:
                d = q.recv(65536)
                if not d: break
                out += d
            out = re.sub(rb"0x[0-9a-f]+|exp=\d+", b"X", out)
            events.append((time.monotonic() - t0[0], "CLI " + repr(out)))
        for name, fn in (("second", second), ("cli", cli)):
            if name in case: threading.Thread(target=fn, daemon=True).start()
        for step in case["send"]:
            try:
                if step == "SHUT": c.shutdown(socket.SHUT_WR)
                elif step == "CLOSE": closed.append(1); time.sleep(0.07); c.close()
                elif step == "RESET":
                    closed.append(1); time.sleep(0.07)
                    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0"); c.close()
                elif isinstance(step, float): time.sleep(step)
                else: c.sendall(step)
            except OSError as e:
                events.append((time.monotonic() - t0[0], "SEND " + type(e).__name__))
        end = time.monotonic() + case.get("wait", 1.0)
        time.sleep(max(0, end - time.monotonic()))
        closed.append(1)
        c.close()
        time.sleep(0.15)
        if os.environ.get("STAT"):
            try:
                q = socket.create_connection(("127.0.0.1", stats), timeout=1)
                q.sendall(b"show stat\n"); out = b""
                while True:
                    d = q.recv(65536)
                    if not d: break
                    out += d
                rows = out.decode().splitlines(); names = rows[0][2:].split(",")
                for row in rows[1:]:
                    v = dict(zip(names, row.split(",")))
                    if v.get("pxname") == "li":
                        keep = {k: v[k] for k in ("scur","stot","bin","bout","dreq","ereq","econ","eresp","wretr","cli_abrt","srv_abrt","hrsp_2xx","hrsp_4xx","hrsp_5xx","req_tot","intercepted","eint","wrew","dresp","dreq") if v.get(k) not in (None,"","0")}
                        events.append((99, "STAT %s %s" % (v["svname"], keep)))
            except (OSError, IndexError) as e: events.append((99, "STAT fail %r" % e))
    finally:
        stop.append(1)
        # What the server sees from now on is the proxy being killed, which its thread may or may not have noted
        # by the time the events are put together.
        killed = time.monotonic() - t0[0]
        if (proc.poll() or 0) < 0: events.append((99, "CRASHED %d" % proc.returncode))
        proc.kill(); proc.wait(); server.s.close(); os.unlink(f.name)
    events += [(t, "SERVER " + w) for t, w in server.events if t < killed]
    events.sort(key=lambda e: e[0])
    return ["%4.1f %s" % (min(99.0, round(t * 2) / 2), w) for t, w in events]

HERE = tempfile.mkdtemp(prefix="timeline-")
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
BASE = """
global
    nbthread 1
    stats socket ipv4@127.0.0.1:{stats} level admin
    log 127.0.0.1:{log} local0
defaults
    mode http
    log global
    option httplog
    timeout client {tc}
    timeout server {ts}
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe}
    {rules}
    server s1 127.0.0.1:{s1}
"""
def norm(events):
    # order within the same half second is not fixed between proxies
    if not all(re.match(r" *[\d.]+ ", e) for e in events): return events
    # Each connection of the server has a thread of its own: which of two writes first within a moment is chance.
    def place(e):
        words = e[5:].split()
        return float(e[:4]), words[0], words[1] if words[0] == "SERVER" else ""
    return sorted(events, key=place)

def main():
    scope = {"OK": OK, "BASE": BASE}
    exec(open(sys.argv[1]).read(), scope)
    cases = [c for c in scope["CASES"] if len(sys.argv) < 3 or any(w in c["name"] for w in sys.argv[2:])]
    base = scope.get("BASE")
    if base:
        for c in cases: c.setdefault("base", base)
    show = os.environ.get("SHOW")
    def both(c):
        with ThreadPoolExecutor(1 if show else 2) as p:
            r = run(REF, c)
            o = None if show else run(OURS, c)
        return c, r, o
    diff = 0
    sample = {"cases": [], "reached": [], "differ": [], "crashed": []}
    with ThreadPoolExecutor(int(os.environ.get("WORKERS", 2))) as pool:
        for c, r, o in pool.map(both, cases):
            if show:
                print("==", c["name"]); print("\n".join(norm(r))); continue
            sample["cases"].append(c["name"])
            if any(" CRASHED " in e for e in r): sample["crashed"].append(c["name"])
            # The point: the reference logged the exchange.
            if any(" LOG " in e for e in r): sample["reached"].append(c["name"])
            if norm(r) != norm(o):
                sample["differ"].append(c["name"])
                diff += 1
                if os.environ.get("BRIEF"):
                    print("==", c["name"])
                    a, b = Counter(r), Counter(o)
                    for sign, lines in (("-", a - b), ("+", b - a)):
                        for line in lines.elements(): print("  %s %s" % (sign, line[:200]))
                    continue
                print("==", c["name"]); print(" ref:"); print("   " + "\n   ".join(norm(r))); print(" ours:"); print("   " + "\n   ".join(norm(o)))
    if not show: print(diff, "of", len(cases), "differ")
    shutil.rmtree(HERE)
    print("SAMPLE " + json.dumps(sample))
main()
