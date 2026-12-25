#!/usr/bin/env python3
"""Two instances with shared tables, random `set table`/`clear table` on both,
a recording proxy between them, for every pairing of the reference and ours.

  peers.py <reference haproxy> <our haproxy> [--seed N] [--ops N] [--only CR] [--bytes] [--shards]

Prints, per pairing (C = reference, R = ours; first letter A, which connects,
second B), the entries of each table which differ from the pairing CC, how
many entries of each data type arrived, and with --bytes the first difference
of the two streams from CC.
"""
import argparse, os, random, re, shutil, socket, subprocess, sys, tempfile, threading, time

SCALAR = ["server_id", "gpt0", "gpc0", "gpc0_rate(100s)", "gpc1", "gpc1_rate(100s)",
          "conn_cnt", "conn_rate(100s)", "conn_cur", "sess_cnt", "sess_rate(100s)",
          "http_req_cnt", "http_req_rate(100s)", "http_err_cnt", "http_err_rate(100s)",
          "http_fail_cnt", "http_fail_rate(100s)", "bytes_in_cnt", "bytes_in_rate(100s)",
          "bytes_out_cnt", "bytes_out_rate(100s)", "glitch_cnt", "glitch_rate(100s)"]
ARRAYS = ["gpt(3)", "gpc(4)", "gpc_rate(2,100s)"]
ULL = {"bytes_in_cnt", "bytes_out_cnt"}
TABLES = {
    "str": ("string len 40", SCALAR),
    "int": ("integer", ARRAYS + ["conn_cnt", "server_id"]),
    "ip": ("ip", ["gpc0", "conn_rate(100s)"]),
    "ip6": ("ipv6", ["gpc0"]),
    "bin": ("binary len 8", ["gpc0", "bytes_in_cnt"]),
}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Proxy:
    def __init__(self, to):
        self.to = to
        self.data = []  # (connection, direction, bytes)
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(20)
        self.port = self.listener.getsockname()[1]
        self.connections = 0
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                a, _ = self.listener.accept()
            except OSError:
                return
            try:
                b = socket.create_connection(("127.0.0.1", self.to), 1)
                b.settimeout(None)
            except OSError:
                a.close()
                continue
            n = self.connections
            self.connections += 1
            for s, d, way in ((a, b, 0), (b, a, 1)):
                threading.Thread(target=self.pump, args=(s, d, n, way), daemon=True).start()

    def pump(self, s, d, n, way):
        try:
            while True:
                x = s.recv(65536)
                if not x:
                    break
                self.data.append((n, way, x))
                d.sendall(x)
        except OSError:
            pass
        for k in (d, s):
            try:
                k.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def stream(self, way):
        conns = [n for n, w, _ in self.data]
        if not conns:
            return b""
        last = max(conns)
        return b"".join(x for n, w, x in self.data if w == way and n == last)


def cli(path, command):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    s.connect(path)
    s.sendall(command.encode() + b"\n")
    out = b""
    while True:
        x = s.recv(65536)
        if not x:
            break
        out += x
    s.close()
    return out.decode("latin1")


def config(name, sock, listen, other_name, other_port, shards):
    peers = f"peers p\n  peer {name} 127.0.0.1:{listen}\n  peer {other_name} 127.0.0.1:{other_port}\n"
    if shards:
        peers = (f"peers p\n  shards 2\n  peer {name} 127.0.0.1:{listen}\n"
                 f"  server {other_name} 127.0.0.1:{other_port} shard 1\n")
    text = f"""global
  stats socket {sock} level admin
  nbthread 2
defaults
  timeout client 30s
  timeout server 30s
  timeout connect 1s
{peers}"""
    for table, (key, data) in TABLES.items():
        text += f"backend {table}\n  stick-table type {key} size 1000 expire 1h store {','.join(data)} peers p\n"
    return text


def key(rng, table):
    n = rng.randrange(12)
    if table == "str":
        return ["a", "b", "key%d" % n, "x" * 39, "x" * 60, "%c" % (65 + n)][rng.randrange(6)]
    if table == "int":
        return str([0, 1, 255, 65536, 4294967295, n][rng.randrange(6)])
    if table == "ip":
        return "10.0.%d.%d" % (n % 3, n)
    if table == "ip6":
        return "fe80::%x" % n
    return "%016x" % (n * 0x0101010101010101 % 2 ** 64)


def number(rng, ull):
    top = 2 ** 63 if ull else 2 ** 32 - 1
    return rng.choice([0, 1, 2, 239, 240, 241, 2287, 2288, 2 ** 31 - 1, 2 ** 31, top,
                       rng.randrange(top), rng.randrange(1000)])


def operation(rng):
    table = rng.choice(["str", "str", "str", "int", "int", "ip", "ip6", "bin"])
    k = key(rng, table)
    if rng.random() < 0.08:
        return f"clear table {table} key {k}"
    fields = []
    for _ in range(rng.randrange(1, 4)):
        data = rng.choice(TABLES[table][1])
        base = data.split("(")[0]
        if base in ("gpt", "gpc", "gpc_rate"):
            size = int(data.split("(")[1].split(",")[0].rstrip(")"))
            fields.append(f"data.{base}[{rng.randrange(size)}] {number(rng, False)}")
        else:
            fields.append(f"data.{base} {number(rng, base in ULL)}")
    return f"set table {table} key {k} " + " ".join(fields)


def table(path, name):
    """The entries: key -> the data as shown, rates rounded away."""
    entries = {}
    for line in cli(path, f"show table {name}").splitlines():
        m = re.match(r"0x[0-9a-f]+: key=(.*?) use=(\d+) exp=(\d+) shard=(\d+) ?(.*)", line)
        if m:
            entries[m[1]] = m[5]
    return entries


# The data types in the order of their numbers, and how each is encoded.
TYPES = ["int"] * 3 + ["rate"] + ["int", "rate", "int", "int", "rate", "int", "rate", "int", "rate",
         "int", "rate", "int", "rate", "int", "rate", "dict", "int", "rate", "int", "int", "rate", "int", "rate"]
ARRAY_TYPES = (22, 23, 24)


class Reader:
    def __init__(self, data):
        self.data, self.at = data, 0

    def int(self):
        value = self.data[self.at]
        self.at += 1
        if value >= 240:
            shift = 4
            while True:
                byte = self.data[self.at]
                self.at += 1
                value += byte << shift
                shift += 7
                if byte < 128:
                    break
        return value

    def take(self, n):
        x = self.data[self.at:self.at + n]
        self.at += n
        return x


def update(body, kind, table):
    """An update as its parts, the ages of the rates and the expiry left out."""
    r = Reader(body)
    out = []
    if kind in (0x80, 0x85):
        out.append(("id", int.from_bytes(r.take(4), "big")))
    if kind >= 0x85:
        r.take(4)
    key_type, key_size, data, elements = table
    out.append(("key", r.take(r.int() if key_type == 6 else key_size).hex()))
    for number, form in enumerate(TYPES):
        if not data >> number & 1:
            continue
        for _ in range(elements.get(number, 1)):
            if form == "int":
                out.append(r.int())
            elif form == "rate":
                r.int()
                out.append((r.int(), r.int()))
            else:
                length = r.int()
                out.append(r.take(length).hex() if length else None)
    if r.at != len(body):
        out.append(("left", body[r.at:].hex()))
    return out


def define(body):
    r = Reader(body)
    number = r.int()
    r.take(r.int())
    key_type, key_size, data = r.int(), r.int(), r.int()
    r.int()
    elements = {}
    for n, form in enumerate(TYPES):
        if data >> n & 1 and (n in ARRAY_TYPES or form == "rate"):
            r.int()
            if n in ARRAY_TYPES:
                elements[n] = r.int()
            if form == "rate":
                r.int()
    return number, (key_type, key_size, data, elements)


def decode(data):
    """The stream of one direction as a list of readable messages."""
    out = []
    at = 0
    # the handshake's lines
    while at < len(data) and data[at] not in (0, 1, 10):
        end = data.find(b"\n", at)
        if end < 0:
            break
        line = data[at:end]
        line = re.sub(rb"^([AB]) \d+ 1$", rb"\1 PID 1", line)
        out.append(line)
        at = end + 1
    r = Reader(data)
    r.at = at
    tables, current = {}, None
    while r.at + 2 <= len(data):
        cls, kind = r.take(2)
        if kind < 0x80:
            if (cls, kind) != (0, 4):
                out.append(("control", cls, kind))
            continue
        body = r.take(r.int())
        # Acknowledgements come when the reader is done, which is timing.
        if (cls, kind) == (10, 0x84):
            continue
        try:
            if cls == 10 and kind == 0x82:
                current, table = define(body)
                tables[current] = table
            elif cls == 10 and kind == 0x83:
                current = Reader(body).int()
            elif cls == 10 and kind in (0x80, 0x81, 0x85, 0x86):
                out.append((cls, kind, update(body, kind, tables[current])))
                continue
        except (IndexError, KeyError):
            out.append("broken")
        out.append((cls, kind, body.hex()))
    return out


def run(pair, ref, ours, args, work):
    binaries = {"C": ref, "R": ours}
    d = os.path.join(work, pair)
    os.makedirs(d, exist_ok=True)
    la, lb = free_port(), free_port()
    proxy = Proxy(lb)
    # B cannot connect to A, so that there is one connection, made by A.
    # A listener which never answers: a refused connection of B would be tried again.
    silent = socket.socket()
    silent.bind(("127.0.0.1", 0))
    silent.listen(50)
    nowhere = silent.getsockname()[1]
    for name, listen, other, port in (("A", la, "B", proxy.port), ("B", lb, "A", nowhere)):
        with open(f"{d}/{name}.cfg", "w") as f:
            f.write(config(name, f"{d}/{name}.sock", listen, other, port, args.shards and name == "A"))
    procs = []
    try:
        for name, letter in (("B", pair[1]), ("A", pair[0])):
            log = open(f"{d}/{name}.log", "w")
            procs.append(subprocess.Popen([binaries[letter], "-db", "-L", name, "-f", f"{d}/{name}.cfg"],
                                          stdout=log, stderr=log))
            deadline = time.time() + 5
            while not os.path.exists(f"{d}/{name}.sock"):
                if time.time() > deadline:
                    raise RuntimeError(f"{name} did not start: " + open(f"{d}/{name}.log").read())
                time.sleep(0.05)
        # The sessions, then the resynchronisation of five seconds.
        time.sleep(args.settle)
        rng = random.Random(args.seed)
        for _ in range(args.ops):
            side = "A" if rng.random() < 0.6 else "B"
            answer = cli(f"{d}/{side}.sock", operation(rng))
            if answer.strip() and "unable" not in answer:
                pass
            time.sleep(0.05)
        time.sleep(1.0)
        state = {(n, t): table(f"{d}/{n}.sock", t) for n in "AB" for t in TABLES}
        streams = [decode(proxy.stream(0)), decode(proxy.stream(1))]
        alive = [p.poll() is None for p in procs]
        if not all(alive):
            print(pair, "a process has died", alive)
        return state, streams, proxy.connections
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(3)
            except subprocess.TimeoutExpired:
                p.kill()
        proxy.listener.close()


def main():
    a = argparse.ArgumentParser()
    a.add_argument("ref")
    a.add_argument("ours")
    a.add_argument("--seed", type=int, default=1)
    a.add_argument("--ops", type=int, default=300)
    a.add_argument("--settle", type=float, default=6.0)
    a.add_argument("--only")
    a.add_argument("--bytes", action="store_true")
    a.add_argument("--shards", action="store_true")
    args = a.parse_args()
    ref, ours = os.path.abspath(args.ref), os.path.abspath(args.ours)
    work = tempfile.mkdtemp(prefix="peers-")
    pairs = args.only.split(",") if args.only else ["CC", "CR", "RC", "RR"]
    base = None
    bad = 0
    for pair in pairs:
        state, streams, connections = run(pair, ref, ours, args, work)
        counts = {}
        for (node, t), entries in state.items():
            for data in entries.values():
                for name in re.findall(r"([a-z0-9_]+(?:\[\d\])?)(?:\(\d+\))?=(?!0 |0$)", data):
                    counts[name] = counts.get(name, 0) + 1
        print(f"{pair}: seed {args.seed}, {connections} connections, {sum(map(len, state.values()))} entries,"
              f" {len(counts)} data types non-zero: {sum(counts.values())}")
        if base is None:
            base = (state, streams)
            print("   ", " ".join(f"{k}={v}" for k, v in sorted(counts.items())))
            continue
        for k in state:
            want, got = base[0][k], state[k]
            diff = [x for x in sorted(set(want) | set(got)) if want.get(x) != got.get(x)]
            if diff:
                bad += 1
                x = diff[0]
                print(f"    {k}: {len(diff)} differ, first key={x}\n      CC: {want.get(x)}\n      {pair}: {got.get(x)}")
        if args.bytes:
            for way in (0, 1):
                want, got = base[1][way], streams[way]
                for i in range(max(len(want), len(got))):
                    w = want[i] if i < len(want) else None
                    g = got[i] if i < len(got) else None
                    if w != g:
                        bad += 1
                        print(f"    stream {way}: message {i} of {len(want)}/{len(got)}\n      CC: {w}\n      {pair}: {g}")
                        break
    shutil.rmtree(work, ignore_errors=True)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
