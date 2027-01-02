#!/usr/bin/env python3
"""Which server connection each request gets (`http-reuse`, the idle pools).

The server numbers its connections and says `c<conn>r<request>` for each
request. The same steps go through the reference and ours; the answers, what
became of the server's connections and the idle counts of `show stat` are
compared.

    python3 -B reuse.py [name-part] [-v]

Cases with `nbthread` depend on which thread accepts each client, which is not
the same in the two yet: they are compared by what was answered, not by which
connection carried it.
"""

import os, re, socket, subprocess, sys, tempfile, threading, time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))


def reference():
    out = subprocess.run(
        ["python3", os.path.join(ROOT, ".claude/skills/catch-up/scripts/port.py"), "where"],
        capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        if line.startswith("C reference"):
            return os.path.join(line.split(": ", 1)[1].strip(), "haproxy")
    raise SystemExit("no reference")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Server:
    """Keeps connections open. `/slow<ms>` answers late, `/bye` closes after
    its answer, `/die` closes without one, `/later<ms>` closes that long after
    its answer, `/junk` sends bytes nobody asked for after it, `/ntlm` and
    `/nego` answer 401 with that scheme."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(128)
        self.port = self.sock.getsockname()[1]
        self.count = 0
        self.events = []
        self.lock = threading.Lock()
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with self.lock:
                self.count += 1
                number = self.count
            threading.Thread(target=self.serve, args=(conn, number), daemon=True).start()

    def serve(self, conn, number):
        data, requests = b"", 0
        try:
            while True:
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(4096)
                    if not chunk:
                        with self.lock:
                            self.events.append(f"c{number} closed by proxy")
                        return
                    data += chunk
                head, data = data.split(b"\r\n\r\n", 1)
                requests += 1
                path = head.split(b" ")[1].decode()
                if path.startswith("/die") and requests > 1:
                    with self.lock:
                        self.events.append(f"c{number} died on r{requests}")
                    return
                if path.startswith("/slow"):
                    time.sleep(int(path[5:].split("-")[0]) / 1000)
                body = f"c{number}r{requests}".encode()
                status, extra = b"200 OK", b""
                if path in ("/ntlm", "/nego"):
                    status = b"401 Unauthorized"
                    scheme = b"NTLM" if path == "/ntlm" else b"Negotiate"
                    extra = b"www-authenticate: Basic\r\nwww-authenticate: " + scheme + b" abc\r\n"
                conn.sendall(b"HTTP/1.1 %s\r\n%scontent-length: %d\r\n\r\n%s" % (status, extra, len(body), body))
                if path.startswith("/bye"):
                    return
                if path.startswith("/later"):
                    time.sleep(int(path[6:]) / 1000)
                    return
                if path.startswith("/junk"):
                    time.sleep(0.05)
                    conn.sendall(b"HTTP/1.1 408 Timeout\r\n\r\n")
        except OSError as error:
            with self.lock:
                self.events.append(f"c{number} {type(error).__name__}")
        finally:
            conn.close()


class Client:
    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.data = b""

    def send(self, path):
        self.sock.sendall(f"GET {path} HTTP/1.1\r\nhost: h\r\n\r\n".encode())

    def answer(self):
        try:
            while True:
                if b"\r\n\r\n" in self.data:
                    head, rest = self.data.split(b"\r\n\r\n", 1)
                    length = 0
                    for line in head.lower().split(b"\r\n"):
                        if line.startswith(b"content-length:"):
                            length = int(line.split(b":")[1])
                    if len(rest) >= length:
                        self.data = rest[length:]
                        status = head.split(b" ")[1].decode()
                        body = rest[:length].decode()
                        return body if status == "200" else status + " " + body[:12].strip()
                chunk = self.sock.recv(4096)
                if not chunk:
                    return "closed" if not self.data else "cut " + self.data.decode()
                self.data += chunk
        except socket.timeout:
            return "timeout"
        except OSError as error:
            return type(error).__name__


def command(path, text):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(3)
    s.connect(path)
    s.sendall(text.encode() + b"\n")
    data = b""
    while chunk := s.recv(65536):
        data += chunk
    s.close()
    return data


def stats(path, proxy):
    data = command(path, "show stat")
    lines = data.decode().splitlines()
    names = lines[0].lstrip("# ").split(",")
    for line in lines[1:]:
        row = dict(zip(names, line.split(",")))
        if row.get("pxname") == proxy and row.get("svname") not in ("FRONTEND", "BACKEND", None):
            keys = ("srv_icur", "idle_conn_cur", "safe_conn_cur", "used_conn_cur",
                    "need_conn_est", "priv_idle_cur", "connect", "reuse", "src_ilim")
            return " ".join(f"{k}={row.get(k)}" for k in keys)
    return "no row"


# A case: (name, global lines, lines of the listen section, server options, steps).
# Steps: ("req", client, path), ("burst", [clients], path), ("sleep", seconds),
# ("stat",), ("close", client), ("cli", command).
def reqs(*clients, path="/"):
    return [("req", c, path) for c in clients]


MIXED = reqs("a", "a", "a", "b", "b", "b", "c", "a", "c", "d", "d") + [("stat",)]
MANY = [("burst", list("abcdef"), "/slow200"), ("stat",)] + \
    reqs("a", "a", "b", "b", "g", "g", "h", "c", "c", "c", "d", "e", "f") + [("stat",)]

CASES = []
for mode in ("safe", "never", "aggressive", "always", None):
    lines = [f"http-reuse {mode}"] if mode else []
    name = mode or "default"
    CASES.append((f"mixed-{name}", [], lines, "", MIXED))
    CASES.append((f"many-{name}", [], lines, "", MANY))
    CASES.append((f"threads-{name}", ["nbthread 4"], lines, "", MIXED + MANY))
CASES += [
    ("max-conn-1", [], [], "pool-max-conn 1", MANY),
    ("max-conn-0", [], [], "pool-max-conn 0", MANY),
    ("max-conn-3", [], ["http-reuse always"], "pool-max-conn 3", MANY),
    ("low-conn", ["nbthread 4"], ["http-reuse always"], "pool-low-conn 3", MANY),
    ("not-shared", ["nbthread 2", "tune.idle-pool.shared off"], ["http-reuse always"], "pool-max-conn 1",
     reqs("a", "b", "c", "d", "e", "f") + [("stat",)]),
    ("purge", [], [], "pool-purge-delay 500",
     [("burst", list("abcdefgh"), "/slow200"), ("stat",)] + reqs("a", "a") + [("sleep", 0.75), ("stat",),
      ("sleep", 0.5), ("stat",), ("sleep", 0.5), ("stat",), ("sleep", 0.5), ("stat",), ("sleep", 1.0), ("stat",)]),
    ("purge-0", [], [], "pool-purge-delay 0", reqs("a", "a", "a") + [("stat",)]),
    ("server-closes", [], ["http-reuse always"], "",
     [("req", "a", "/bye"), ("sleep", 0.2), ("stat",)] + reqs("a", "b") +
     [("req", "a", "/later100"), ("sleep", 0.3), ("stat",)] + reqs("a", "b") +
     [("req", "a", "/junk"), ("sleep", 0.3), ("stat",)] + reqs("a", "b")),
    ("dies-on-reused", [], [], "",
     reqs("a") + [("req", "a", "/die"), ("req", "a", "/"), ("req", "b", "/"), ("req", "b", "/die"), ("stat",)]),
    ("dies-first-aggressive", [], ["http-reuse always"], "",
     reqs("a", "a") + [("req", "b", "/die"), ("req", "c", "/"), ("stat",)]),
    ("ntlm", [], [], "",
     reqs("a", "a") + [("req", "a", "/ntlm"), ("stat",)] + reqs("a", "b", "b", "a") + [("stat",), ("close", "a"),
      ("sleep", 0.2), ("stat",)] + reqs("b")),
    ("never-limit", [], ["http-reuse never"], "", reqs("a", "a", "b", "a", "b") + [("stat",), ("close", "a"),
      ("sleep", 0.2), ("stat",)]),
    ("never-zero", [], ["http-reuse never", "max-session-srv-conns 0"], "", reqs("a", "a", "a") + [("stat",)]),
    ("pool-name", [], ["http-reuse always"], "pool-conn-name path",
     [("req", "a", "/x"), ("req", "b", "/y"), ("req", "c", "/x"), ("req", "d", "/y"), ("req", "e", "/z"), ("stat",)]),
    *((f"cli-{name}", [], [f"http-reuse {mode}"], "",
       [("burst", list("abc"), "/slow200"), ("stat",), ("cli", text), ("stat",)] +
       reqs("a", "d") + [("cli", undo), ("stat",)] + reqs("a", "d") + [("stat",)])
      for mode in ("safe", "never")
      for name, text, undo in (
          (f"maint-{mode}", "disable server l/s", "enable server l/s"),
          (f"drain-{mode}", "set server l/s state drain", "set server l/s state ready"),
          (f"down-{mode}", "set server l/s health down", "set server l/s health up"),
          (f"port-{mode}", "set server l/s addr 127.0.0.1 port 1", "set server l/s addr 127.0.0.2"),
          (f"maxconn-{mode}", "set server l/s weight 0", "set server l/s weight 1"))),
    ("prefer-last", [], ["http-reuse never", "option prefer-last-server"], "",
     reqs("a", "b", "a", "a", "b") + [("stat",)]),
    ("fd-high", ["tune.pool-high-fd-ratio 0"], ["http-reuse always"], "", reqs("a", "a", "b") + [("stat",)]),
    ("fd-low", ["tune.pool-low-fd-ratio 0"], ["http-reuse always"], "", MANY),
]


def run(binary, case):
    name, glob, lines, options, steps = case
    server = Server()
    port = free_port()
    with tempfile.TemporaryDirectory() as tmp:
        sock = os.path.join(tmp, "cli")
        if not any(l.startswith("nbthread") for l in glob):
            glob = glob + ["nbthread 1"]
        config = "global\n    thread-groups 1\n    stats socket %s level admin\n%s" % (
            sock, "".join(f"    {l}\n" for l in glob))
        config += "defaults\n    mode http\n    timeout client 10s\n    timeout server 10s\n    timeout connect 1s\n"
        config += "listen l\n    bind 127.0.0.1:%d\n%s    server s 127.0.0.1:%d %s\n" % (
            port, "".join(f"    {l}\n" for l in lines), server.port, options)
        path = os.path.join(tmp, "h.cfg")
        open(path, "w").write(config)
        proxy = subprocess.Popen([binary, "-db", "-f", path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        out, clients = [], {}
        try:
            for _ in range(200):
                try:
                    socket.create_connection(("127.0.0.1", port), 0.1).close()
                    break
                except OSError:
                    if proxy.poll() is not None:
                        return ["did not start: " + proxy.stderr.read().decode()]
                    time.sleep(0.01)

            def client(c):
                if c not in clients:
                    clients[c] = Client(port)
                return clients[c]

            for step in steps:
                if step[0] == "req":
                    client(step[1]).send(step[2])
                    answer = client(step[1]).answer()
                    out.append(f"{step[1]} {step[2]}: {answer}")
                    if answer == "closed":
                        del clients[step[1]]
                    time.sleep(0.03)
                elif step[0] == "burst":
                    for c in step[1]:
                        client(c).send(step[2])
                        time.sleep(0.02)
                    out.append("burst " + " ".join(client(c).answer() for c in step[1]))
                    time.sleep(0.05)
                elif step[0] == "sleep":
                    time.sleep(step[1])
                elif step[0] == "close":
                    clients.pop(step[1]).sock.close()
                elif step[0] == "cli":
                    out.append("cli " + command(sock, step[1]).decode().strip())
                    time.sleep(0.05)
                elif step[0] == "stat":
                    time.sleep(0.05)
                    out.append("stat " + stats(sock, "l"))
                    out.append("server saw " + ", ".join(sorted(server.events)))
                    server.events.clear()
        finally:
            for c in clients.values():
                c.sock.close()
            proxy.kill()
            proxy.wait()
            server.sock.close()
    return out


def main():
    args = [a for a in sys.argv[1:] if a != "-v"]
    verbose = "-v" in sys.argv
    ours = os.path.join(ROOT, "target/debug/haproxy")
    theirs = reference()
    failed = 0
    cases = [c for c in CASES if not args or any(a in c[0] for a in args)]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda c: (c, run(theirs, c), run(ours, c)), cases))
    for case, expected, got in results:
        same = expected == got
        if any(line.startswith("nbthread") for line in case[1]):
            def answered(lines):
                lines = [l for l in lines if not l.startswith(("stat", "server"))]
                return [re.sub(r"c\d+r\d+", "ok", l) for l in lines]
            same = answered(expected) == answered(got)
        failed += not same
        if verbose or not same:
            print(f"== {case[0]}: {'same' if same else 'DIFFERENT'}")
            for i in range(max(len(expected), len(got))):
                a = expected[i] if i < len(expected) else ""
                b = got[i] if i < len(got) else ""
                if a == b:
                    print("   ", a)
                else:
                    print("  C", a)
                    print("  R", b)
    print(f"{len(cases) - failed} of {len(cases)} the same")
    return failed != 0


if __name__ == "__main__":
    sys.exit(main())
