#!/usr/bin/env python3
"""Plays a peer which says wrong things to the reference and to ours, and
compares what each answers, what its tables hold afterwards and what it
counts in `show peers`.

  hostile.py <reference haproxy> <our haproxy> [--seed N] [--seconds S] [--split] [--tls] [--keep-going N]

The script is the peer X. It first learns from a reference instance what a
lesson looks like on the wire, then sends handshakes and damaged copies of
those messages to one instance of each. With --tls the section listens with
TLS, the messages are damaged the same way inside it, and now and then a byte
of a record is damaged too.
"""
import argparse, json, os, random, re, shutil, socket, ssl, subprocess, sys, tempfile, time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from peers import ARRAYS, SCALAR, cli, free_port  # noqa: E402

TABLES = {
    "str": ("string len 20", "server_id,gpt0,gpc0,gpc0_rate(100s),conn_cur,bytes_in_cnt,server_key"),
    "int": ("integer", ",".join(ARRAYS + ["conn_cnt"])),
    "ip": ("ip", "gpc0,conn_rate(100s)"),
    "bin": ("binary len 8", "gpc0"),
}
# What goes by the clock: expiry and rates.
SHOW_KEYS = re.compile(r" (exp|use)=\d+|(?<=_rate\(100000\))=\d+")


TLS = []  # the certificate, with --tls
RECORDS = random.Random(0)  # which records to damage


def certificate(d):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-keyout", f"{d}/key", "-out", f"{d}/crt", "-nodes", "-days", "2", "-subj", "/CN=A"],
                   check=True, capture_output=True)
    with open(f"{d}/pem", "w") as f:
        f.write(open(f"{d}/crt").read() + open(f"{d}/key").read())
    return f"{d}/pem"


class Instance:
    def __init__(self, program):
        self.d = tempfile.mkdtemp(prefix="peers-hostile-")
        self.port = free_port()
        closed = free_port()
        text = (f"global\n  stats socket {self.d}/s level admin\n  nbthread 2\n"
                "defaults\n  timeout client 30s\n  timeout server 30s\n  timeout connect 1s\n"
                "peers p\n")
        if TLS:
            text += (f"  bind 127.0.0.1:{self.port} ssl crt {TLS[0]}\n  server A\n"
                     f"  server X 127.0.0.1:{closed} ssl verify none\n")
        else:
            text += f"  peer A 127.0.0.1:{self.port}\n  peer X 127.0.0.1:{closed}\n"
        for name, (key, data) in TABLES.items():
            text += f"backend {name}\n  stick-table type {key} size 50 expire 1h store {data} peers p\n"
        with open(f"{self.d}/cfg", "w") as f:
            f.write(text)
        self.log = open(f"{self.d}/log", "w")
        self.proc = subprocess.Popen([program, "-db", "-L", "A", "-f", f"{self.d}/cfg"],
                                     stdout=subprocess.DEVNULL, stderr=self.log)
        for _ in range(100):
            if os.path.exists(f"{self.d}/s"):
                break
            time.sleep(0.02)

    def cli(self, command):
        return cli(f"{self.d}/s", command)

    def state(self):
        rows = []
        for name in TABLES:
            text = self.cli(f"show table {name}")
            rows += [SHOW_KEYS.sub("", line.split(": ", 1)[-1]) for line in text.splitlines()]
        text = self.cli("show peers p")
        at = text.find("id=X(")
        found = re.search(r"proto_err=(\d+)", text[at:])
        rows.append(f"proto_err={found and found.group(1)}")
        return rows

    def clear(self):
        for name in TABLES:
            self.cli(f"clear table {name}")

    def alive(self):
        return self.proc.poll() is None

    def stop(self):
        self.proc.kill()
        self.proc.wait()
        shutil.rmtree(self.d, ignore_errors=True)


def hello(version=b"HAProxyS 2.1", host=b"A", peer=b"X 7 1"):
    return version + b"\n" + host + b"\n" + peer + b"\n"


def exchange_tls(port, chunks, wait, damage):
    """As `exchange`, inside TLS; `damage` is where to flip a bit of what goes
    out after the handshake, if anywhere."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing)
    out = b""
    with socket.create_connection(("127.0.0.1", port), 2) as s:
        s.settimeout(wait)
        try:
            while True:
                try:
                    tls.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    s.sendall(outgoing.read())
                    x = s.recv(65536)
                    if not x:
                        return out, "no handshake"
                    incoming.write(x)
            s.sendall(outgoing.read())
            for chunk in chunks:
                if chunk:
                    tls.write(chunk)
                record = bytearray(outgoing.read())
                if damage is not None and record:
                    record[damage % len(record)] ^= 1
                    damage = None
                s.sendall(record)
                if len(chunks) > 1:
                    time.sleep(0.002)
            time.sleep(0.03)
            s.shutdown(socket.SHUT_WR)
            while len(out) < 100000:
                x = s.recv(65536)
                if not x:
                    return out, "closed"
                incoming.write(x)
                try:
                    while True:
                        y = tls.read(65536)
                        if not y:
                            return out, "closed"
                        out += y
                except ssl.SSLWantReadError:
                    pass
        except socket.timeout:
            return out, "open"
        except ssl.SSLError:
            return out, "alert"
        except OSError:
            return out, "reset"
    return out, "long"


def exchange(port, chunks, wait=1.0, damage=None):
    """Sends and half-closes; what comes back until the end, and how it ends."""
    if TLS:
        return exchange_tls(port, chunks, wait, damage)
    out = b""
    with socket.create_connection(("127.0.0.1", port), 2) as s:
        s.settimeout(wait)
        try:
            for i, chunk in enumerate(chunks):
                s.sendall(chunk)
                if len(chunks) > 1 and i + 1 < len(chunks):
                    time.sleep(0.002)
            # A peer which closes at once may be gone before it is asked for
            # anything, in one as in the other.
            time.sleep(0.03)
            s.shutdown(socket.SHUT_WR)
            while len(out) < 100000:
                x = s.recv(65536)
                if not x:
                    return out, "closed"
                out += x
        except socket.timeout:
            return out, "open"
        except OSError as e:
            return out, "reset"
    return out, "long"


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


def decode(data, at):
    v = data[at]
    at += 1
    if v >= 240:
        shift = 4
        while at < len(data):
            b = data[at]
            v += b << shift
            at += 1
            shift += 7
            if b < 128:
                break
    return v, at


def messages(stream):
    """Splits into (class, type, body or None)."""
    out, at = [], 0
    while at + 2 <= len(stream):
        kind, what = stream[at], stream[at + 1]
        at += 2
        body = None
        if what & 0x80:
            n, at = decode(stream, at)
            body = stream[at:at + n]
            at += n
        out.append((kind, what, body))
    return out


def frame(m):
    kind, what, body = m
    return bytes([kind, what]) + (b"" if body is None else number(len(body)) + body)


def lessons(reference):
    """What the reference teaches X, table by table."""
    a = Instance(reference)
    try:
        for i in range(6):
            a.cli(f"set table str key k{i} data.server_id {i} data.gpt0 7 data.gpc0 {i * 300} "
                  f"data.bytes_in_cnt {10 ** (i * 3)} data.conn_cur 2 data.gpc0_rate 3")
            a.cli(f"set table int key {i * 100003} data.gpt 1 data.conn_cnt {i}")
            a.cli(f"set table ip key 10.0.{i}.1 data.gpc0 {i} data.conn_rate 5")
            a.cli(f"set table bin key 00ff{i:02d} data.gpc0 {i}")
        time.sleep(0.2)
        with socket.create_connection(("127.0.0.1", a.port), 2) as s:
            s.settimeout(1)
            if TLS:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                s = context.wrap_socket(s)
            s.sendall(hello())
            assert s.recv(4) == b"200\n"
            s.sendall(b"\0\0")
            out = b""
            try:
                while not out.endswith((b"\0\1", b"\0\2")):
                    out += s.recv(65536)
            except socket.timeout:
                pass
    finally:
        a.stop()
    return [m for m in messages(out) if m[0] == 10]


def damage_body(body, rng):
    body = bytearray(body)
    for _ in range(rng.choice([1, 1, 1, 2, 4])):
        what = rng.randrange(7)
        at = rng.randrange(len(body) + 1)
        if what == 0 and body:
            body[at % len(body)] = rng.randrange(256)
        elif what == 1:
            del body[at:]
        elif what == 2:
            body[at:at] = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 9)))
        elif what == 3 and body:
            del body[at % len(body)]
        elif what == 4:
            body[at:at + 1] = number(rng.choice([0, 1, 127, 128, 239, 240, 255, 2287, 2288, 65535,
                                                 2 ** 31 - 1, 2 ** 31, 2 ** 32 - 1, 2 ** 32, 2 ** 63,
                                                 2 ** 64 - 1]))
        elif what == 5 and body:
            body[at % len(body)] = (body[at % len(body)] + rng.choice([1, 255])) & 255
        elif what == 6:
            body += bytes([rng.choice([0, 1, 255])]) * rng.randrange(1, 40)
    return bytes(body)


def case(corpus, rng):
    """One connection's bytes."""
    r = rng.random()
    if r < 0.08:
        version = rng.choice([b"HAProxyS 2.0", b"HAProxyS 2.2", b"HAProxyS 3.0", b"HAProxyS 1.9",
                              b"HAProxyS 2", b"HAProxyS", b"haproxys 2.1", b"HAProxyS 2.1 x", b"",
                              b"HAProxyS  2.1", b"HAProxyS 2.1\r", b"HAProxyS -2.1", b"HAProxyS 2.x",
                              b"HAProxyS 02.01", b"x" * rng.choice([10, 16000, 16383, 16384, 17000])])
        host = rng.choice([b"A", b"A", b"X", b"", b"A ", b"a", b"A\r", b"A" * 20000])
        peer = rng.choice([b"X 7 1", b"X", b"X 7", b"A 7 1", b"Y 7 1", b"", b" X 7 1", b"X x y",
                           b"X 7 1 2", b"X\r", b"X " + b"9" * 20000])
        data = hello(version, host, peer)
        return data[:rng.randrange(len(data) + 1)] if rng.random() < 0.3 else data
    data = bytearray(hello())
    # Mostly whole definitions first, so that updates have a table.
    definitions = [m for m in corpus if m[1] == 0x82]
    for _ in range(rng.randrange(1, 12)):
        r = rng.random()
        m = rng.choice(corpus)
        if r < 0.25:
            data += frame(rng.choice(definitions))
        elif r < 0.45:
            data += frame(m)
        elif r < 0.75:
            data += frame((m[0], m[1], damage_body(m[2], rng)))
        elif r < 0.80:
            # Every kind of update with the body of another.
            what = rng.choice([0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0xff])
            data += frame((10, what, m[2]))
        elif r < 0.85:
            data += bytes([rng.choice([0, 0, 1, 10, 255]), rng.choice([0, 1, 2, 3, 4, 5, 127])])
        elif r < 0.90:
            data += frame((rng.choice([0, 1, 2, 10, 255]), 0x80 | rng.randrange(128),
                           bytes(rng.randrange(256) for _ in range(rng.randrange(30)))))
        elif r < 0.95:
            data += bytes([10, 0x80]) + number(rng.choice([16000, 16380, 16381, 16384, 16385, 2 ** 31,
                                                           2 ** 32, 2 ** 64 - 1]))
            data += bytes(rng.randrange(20))
        else:
            whole = frame(m)
            data += whole[:rng.randrange(1, len(whole))]
    return bytes(data)


def normalise(reply):
    """Heartbeats come with time. Entries which arrived in the same burst as a
    resync request are not part of the lesson (the reference orders them in a
    task of their own), but where a burst ends goes by how it was read, so the
    entries of lessons are left out."""
    if reply.startswith(b"200\n"):
        return b"200\n" + b"".join(frame(m) for m in messages(reply[4:])
                                    if m[:2] not in ((0, 4), (10, 0x85), (10, 0x86), (10, 0x80), (10, 0x81)))
    return reply


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("reference")
    ap.add_argument("ours")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--split", action="store_true", help="send in pieces")
    ap.add_argument("--tls", action="store_true", help="speak to them through TLS")
    ap.add_argument("--keep-going", type=int, default=3)
    ap.add_argument("--only", type=int, default=0, help="send case N of the seed alone, 20 times, and count the replies")
    ap.add_argument("--cases", type=int, default=0, help="so many connections instead of a time, and a SAMPLE line")
    args = ap.parse_args()
    reference, ours = os.path.abspath(args.reference), os.path.abspath(args.ours)
    keys = tempfile.mkdtemp(prefix="peers-hostile-keys-")
    if args.tls:
        TLS.append(certificate(keys))
        RECORDS.seed(args.seed)
    corpus = lessons(reference)
    rng = random.Random(args.seed)
    pair = [Instance(reference), Instance(ours)]
    failed = cases = 0
    end = time.time() + (600 if args.cases else args.seconds)
    if args.cases:
        args.keep_going = args.cases
    sample = {"cases": [], "reached": [], "differ": [], "crashed": []}
    try:
        time.sleep(0.3)
        while time.time() < end and failed < args.keep_going and not (args.cases and cases >= args.cases):
            data = case(corpus, rng)
            chunks = [data]
            if args.split:
                cuts = sorted(rng.sample(range(1, len(data)), min(len(data) - 1, rng.choice([1, 5, 40])))) if len(data) > 1 else []
                chunks = [data[a:b] for a, b in zip([0] + cuts, cuts + [len(data)])]
            damage = RECORDS.randrange(1 << 16) if args.tls and RECORDS.random() < 0.15 else None
            if args.only:
                cases += 1
                if cases == args.only:
                    print("chunks", [c.hex() for c in chunks], "damage", damage)
                    for who, instance in zip("CR", pair):
                        seen = {}
                        for _ in range(20):
                            reply, how = exchange(instance.port, chunks, damage=damage)
                            seen[(reply.hex()[:80], how)] = seen.get((reply.hex()[:80], how), 0) + 1
                            instance.clear()
                        print(who, seen)
                    return
                continue
            results = []
            for instance in pair:
                reply, how = exchange(instance.port, chunks, damage=damage)
                results.append((normalise(reply), how, instance.state()))
                instance.clear()
            cases += 1
            sample["cases"].append(cases)
            # The point: the reference took the handshake, so the messages were read.
            if results[0][0].startswith(b"200\n"):
                sample["reached"].append(cases)
            if not pair[1].alive():
                print("ours ended", open(f"{pair[1].d}/log").read()[-2000:], data.hex())
                failed = 99
                break
            if not pair[0].alive():
                sample["crashed"].append(cases)
                print(f"case {cases}: the reference ended; input {data.hex()[:4000]}")
                pair[0].stop()
                pair[0] = Instance(reference)
                time.sleep(0.3)
                continue
            if results[0] != results[1]:
                sample["differ"].append(cases)
                failed += 1
                a, b = results
                print(f"case {cases} differs, input {data.hex()[:600]}")
                for what, x, y in zip(("reply", "end", "state"), a, b):
                    if x != y:
                        if what == "state":
                            print("  only C", [r for r in x if r not in y][:4])
                            print("  only R", [r for r in y if r not in x][:4])
                        else:
                            print(f"  {what}: C {x.hex() if what == 'reply' else x}\n  {what}: R {y.hex() if what == 'reply' else y}")
                # What one has counted must not fail every case after it.
                for i, program in enumerate((reference, ours)):
                    pair[i].stop()
                    pair[i] = Instance(program)
                time.sleep(0.3)
    finally:
        for instance in pair:
            instance.stop()
        shutil.rmtree(keys, ignore_errors=True)
    print(f"seed {args.seed}: {cases} cases, {failed} differ")
    if args.cases:
        print("SAMPLE " + json.dumps(sample))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
