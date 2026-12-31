#!/usr/bin/env python3
"""bodies_random.py BINARY... [--seed N] [--cases N]: random bodies between two connections of HTTP/1, both ways, compared
with the reference byte for byte: what the client gets, what the server gets and how each side ends.

Lengths around one and several buffers, `content-length`, chunked (random chunks and extensions) and close-delimited,
`GLOBAL="tune.bufsize 1024"` adds a line to `global`. Both sides write in random pieces with pauses, a server or a client which stops short or half-closes. Chunk framing
on the wire follows the chunks which arrive and not the reads, so it is compared as it is; a case whose reference run
differs from a second one is reported as unstable and not counted."""
import argparse, atexit, os, random, socket, subprocess, sys, tempfile, threading, time, shutil, hashlib
from concurrent.futures import ThreadPoolExecutor

a = argparse.ArgumentParser()
a.add_argument("binaries", nargs="+")
a.add_argument("--seed", type=int, default=1)
a.add_argument("--cases", type=int, default=150)
args = a.parse_args()
threading.stack_size(262144)
REF = "/home/user/upstream/ref/haproxy"
SIZES = [0, 1, 100, 1000, 15300, 16000, 16343, 16344, 16345, 16384, 16385, 20000, 32768, 40000, 100000, 300000]


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def pieces(r, data):
    out, at = [], 0
    mode = r.choice(["whole", "few", "many"])
    while at < len(data):
        n = len(data) if mode == "whole" else r.randint(1, len(data) // (3 if mode == "few" else 12) + 1)
        out.append(data[at:at + n])
        at += n
    return out


def encode(r, body, framing):
    if framing != "chunked":
        return body
    out, at = [], 0
    while at < len(body):
        n = r.choice([len(body), r.randint(1, len(body)), r.randint(1, 20000), 16384])
        chunk = body[at:at + n]
        ext = b";a=b" if r.random() < .1 else b""
        out.append(b"%x%s\r\n%s\r\n" % (len(chunk), ext, chunk))
        at += n
    out.append(b"0\r\n" + (b"x-t: 1\r\n" if r.random() < .1 else b"") + b"\r\n")
    return b"".join(out)


def make(seed):
    r = random.Random(seed)
    body = bytes((i * 7 + seed) % 251 for i in range(251)) * 1300
    up = r.random() < .5
    size = r.choice(SIZES)
    framing = r.choice(["length", "chunked"] + ([] if up else ["close"]))
    data = body[:size]
    head = b"content-length: %d\r\n" % size if framing == "length" else (b"transfer-encoding: chunked\r\n" if framing == "chunked" else b"")
    wire = encode(r, data, framing)
    short = r.random() < .12 and len(wire) > 1
    if short:
        wire = wire[:r.randint(0, len(wire) - 1)]
    if up:
        request = b"POST /%d HTTP/1.1\r\nhost: x\r\n%s\r\n" % (seed, head)
        response = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"
    else:
        request = b"GET /%d HTTP/1.1\r\nhost: x\r\n\r\n" % seed
        response = b"HTTP/1.1 200 OK\r\n%s\r\n" % head
    together = r.random() < .5
    return dict(up=up, size=size, framing=framing, short=short, half=r.random() < .2 and up and not short,
                client=[request + wire] if up and together else [request] + (pieces(r, wire) if up else []),
                server=[response] + ([] if up else pieces(r, wire)) if not together or up else [response + wire],
                pause=r.choice([0, 0.002, 0.01]))


def send(s, parts, pause):
    for p in parts:
        s.sendall(p)
        if pause:
            time.sleep(pause)


def read_all(s, into, stop):
    s.settimeout(.2)
    end = time.time() + 6
    while time.time() < end and not stop.is_set():
        try:
            d = s.recv(65536)
        except socket.timeout:
            continue
        except OSError:
            into.append(b"<reset>")
            return "reset"
        if not d:
            return "eof"
        into.append(d)
    return "open"


class Run:
    def __init__(self, binary, work, cases):
        self.cases = cases
        self.seen = {}
        self.raw = {}
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(256)
        self.port = free()
        cfg = os.path.join(work, "c%d.cfg" % self.port)
        open(cfg, "w").write(f"global\n nbthread 2\n {os.environ.get('GLOBAL', 'nbthread 2')}\ndefaults\n mode http\n option http-server-close\n timeout client 2s\n timeout server 2s\n"
                             f" timeout connect 2s\nlisten l\n bind 127.0.0.1:{self.port}\n server s 127.0.0.1:{self.srv.getsockname()[1]}\n")
        self.p = subprocess.Popen([binary, "-db", "-q", "-f", cfg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        atexit.register(self.p.kill)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                break
            except OSError:
                time.sleep(.05)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        got = []
        c.settimeout(6)
        try:
            buf = b""
            while b"\r\n\r\n" not in buf:
                d = c.recv(65536)
                if not d:
                    return
                buf += d
            seed = int(buf.split()[1][1:])
            case = self.cases[seed]
            record = self.seen.setdefault(seed, {})
            got.append(buf)
            head = buf.split(b"\r\n\r\n")[0].lower()

            def complete():
                body = b"".join(got).split(b"\r\n\r\n", 1)[1]
                if b"chunked" in head:
                    return body.endswith(b"\r\n\r\n") and b"0\r\n" in body[-40:]
                for line in head.split(b"\r\n"):
                    if line.startswith(b"content-length:"):
                        return len(body) >= int(line.split(b":")[1])
                return True

            end = "open"
            while case["up"] and not complete():
                d = c.recv(65536)
                if not d:
                    end = "eof"
                    break
                got.append(d)
            if end == "open" and not (case["up"] and case["short"]):
                send(c, case["server"], case["pause"])
                if not case["up"] and (case["short"] or case["framing"] == "close"):
                    c.shutdown(socket.SHUT_WR)
                stop = threading.Event()
                end = read_all(c, got, stop)
            self.raw.setdefault(seed, {})["server"] = b"".join(got)
            record["server"] = (hashlib.sha1(b"".join(got)).hexdigest()[:12], sum(map(len, got)), end)
        except (OSError, ValueError, KeyError) as e:
            self.seen.setdefault(int(b"".join(got).split()[1][1:]) if got else -1, {})["server"] = (type(e).__name__,)
        finally:
            c.close()

    def client(self, seed):
        case = self.cases[seed]
        record = self.seen.setdefault(seed, {})
        got, stop = [], threading.Event()
        s = socket.create_connection(("127.0.0.1", self.port), 5)

        def write():
            try:
                send(s, case["client"], case["pause"])
                if case["half"] or (case["up"] and case["short"]):
                    s.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        t = threading.Thread(target=write)
        t.start()
        s.settimeout(.2)
        end, deadline = "open", time.time() + 6
        while time.time() < deadline:
            try:
                d = s.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                end = "reset"
                break
            if not d:
                end = "eof"
                break
            got.append(d)
            whole = b"".join(got)
            if b"\r\n\r\n" in whole:
                head, body = whole.split(b"\r\n\r\n", 1)
                low = head.lower()
                if b"content-length:" in low:
                    n = int(low.split(b"content-length:")[1].split(b"\r\n")[0])
                    if len(body) >= n:
                        end = "whole"
                        break
                elif b"chunked" in low and body.endswith(b"\r\n\r\n") and b"0\r\n" in body[-40:]:
                    end = "whole"
                    break
        t.join(5)
        s.close()
        whole = b"".join(got)
        self.raw.setdefault(seed, {})["client"] = whole
        record["client"] = (whole[:15].decode("latin1"), hashlib.sha1(whole).hexdigest()[:12], len(whole), end)

    def finish(self):
        time.sleep(3)
        self.p.kill()
        self.p.wait()
        self.srv.close()


def chunks(message):
    """The sizes of the chunks of a chunked body, for what `SHOW=1` prints."""
    head, _, body = message.partition(b"\r\n\r\n")
    if b"chunked" not in head.lower():
        return len(body)
    sizes, at = [], 0
    while (end := body.find(b"\r\n", at)) > at:
        size = int(body[at:end].split(b";")[0], 16)
        sizes.append(size)
        if size == 0:
            break
        at = end + 2 + size + 2
    return sizes


def run(binary, work, cases):
    r = Run(binary, work, cases)
    with ThreadPoolExecutor(6) as pool:
        list(pool.map(r.client, list(cases)))
    r.finish()
    return r.seen, r.raw


work = tempfile.mkdtemp(prefix="bodies-random-")
cases = {s: make(s) for s in range(args.seed, args.seed + args.cases)}
with ThreadPoolExecutor(len(args.binaries) + 2) as pool:
    results = list(pool.map(lambda b: run(b, work, cases), [REF, REF] + args.binaries))
raws = [raw for _, raw in results]
results = [seen for seen, _ in results]
first, second = results[0], results[1]
unstable = [s for s in cases if first.get(s) != second.get(s)]
print(f"{len(cases)} cases, {len(unstable)} unstable in the reference")
for binary, seen, raw in zip(args.binaries, results[2:], raws[2:]):
    differ = [s for s in cases if s not in unstable and seen.get(s) != first.get(s)]
    print(f"{binary}: {len(differ)} differ")
    for s in differ[:12]:
        c = cases[s]
        print(f"  seed {s} up={c['up']} {c['framing']} size={c['size']} short={c['short']} half={c['half']}\n    ref  {first.get(s)}\n    ours {seen.get(s)}")
        if os.environ.get("SHOW"):
            for side in ("client", "server"):
                ref, ours = raws[0].get(s, {}).get(side, b""), raw.get(s, {}).get(side, b"")
                if ref != ours:
                    print(f"    {side} gets: ref {chunks(ref)} ours {chunks(ours)}")
shutil.rmtree(work)
