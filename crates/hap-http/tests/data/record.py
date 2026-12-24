#!/usr/bin/env python3
"""Records what C does with the corpus of cases.py.

    python3 -B record.py proxy <reference haproxy>    writes proxy.txt
    python3 -B record.py parser <harness>             writes parser.txt

`proxy` runs the reference as a proxy on ports 21000-21199. `parser` needs a
harness around h1.c and h1_htx.c built outside the repository (see the skill
compare-with-c-internals): it reads case lines, as described in
../support/mod.rs, on stdin and prints for each the dump made there, then ".".
"""
import itertools, os, socket, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from cases import REQUESTS, RESPONSES  # noqa: E402

# name, accept violations, "http-hardening" profile
PROFILES = [
    ("trusted", False, None),
    ("lenient", True, None),
    ("basic-web", False, "basic-web"),
    ("all-reject", False, "all-reject"),
]
# HTTP_HRD_BASIC_WEB_DEFAULT and HTTP_HRD_ALL_REJECT of http-t.h
BASIC_WEB = sum(1 << b for b in (1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18))
ALL_REJECT = sum(1 << b for b in (0, 1, 2, 3, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18))
MASKS = {"trusted": 0, "lenient": 0, "basic-web": BASIC_WEB, "all-reject": ALL_REJECT}


def pack(data):
    """Hex, with runs of a byte written as `xx*count`, joined by `+`."""
    parts, plain = [], bytearray()
    for byte, run in itertools.groupby(data):
        n = sum(1 for _ in run)
        if n >= 24:
            if plain:
                parts.append(plain.hex())
                plain = bytearray()
            parts.append("%02x*%d" % (byte, n))
        else:
            plain += bytes([byte]) * n
    if plain:
        parts.append(plain.hex())
    return "+".join(parts) or "-"


def all_cases():
    for name, data in REQUESTS:
        yield name, "Q", data, "0"
    for name, data, method in RESPONSES:
        yield name, "R", data, {"HEAD": "H", "CONNECT": "C"}.get(method, "0")


def record_parser(harness):
    cases = list(all_cases())
    lines = []
    for name, direction, data, method in cases:
        for profile, *_ in PROFILES:
            lines.append("%s %d %x ffffffff %s 101 16384 1024 - %s" % (
                direction, profile == "lenient", MASKS[profile], method, data.hex() or "-"))
    out = subprocess.run([harness], input="\n".join(lines) + "\n", capture_output=True,
                         text=True, check=True).stdout.split("\n.\n")[:-1]
    assert len(out) == len(lines), (len(out), len(lines))
    outputs = iter(out)
    with open(os.path.join(HERE, "parser.txt"), "w") as f:
        for name, direction, data, method in cases:
            f.write("== %s %s %s %s\n" % (name, direction, method, pack(data)))
            first = None
            for profile, *_ in PROFILES:
                dump = next(outputs) + "\n"
                if dump == first:
                    f.write("-- %s same\n" % profile)
                    continue
                first = first or dump
                f.write("-- %s\n" % profile)
                for line in dump.splitlines():
                    words = line.split(" ")
                    words = [pack(bytes.fromhex(w)) if len(w) > 48 and words[0] in ("data", "out", "hdr", "tlr", "rq", "rs") else w for w in words]
                    f.write(" ".join(words) + "\n")


class Server(threading.Thread):
    """A raw TCP server: collects what arrives until it pauses, then answers."""

    def __init__(self, port):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(64)
        self.received = bytearray()
        self.answer = b""
        self.close_after = False

    def run(self):
        while True:
            conn, _ = self.sock.accept()
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        received, answer, close_after = self.received, self.answer, self.close_after
        conn.settimeout(0.12)
        answered = False
        deadline = time.time() + 2
        while time.time() < deadline:
            try:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                received += chunk
            except socket.timeout:
                if received and not answered:
                    conn.sendall(answer)
                    answered = True
                    if close_after:
                        break
            except OSError:
                break
        conn.close()


def exchange(port, data):
    s = socket.create_connection(("127.0.0.1", port))
    s.settimeout(0.6)
    got = bytearray()
    try:
        s.sendall(data)
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            got += chunk
    except (socket.timeout, OSError):
        pass
    s.close()
    return bytes(got)


def config():
    text = ["global", "    maxconn 200", "http-hardening all-reject", "    all off", "    all-reject on",
            "defaults", "    mode http", "    timeout connect 1s", "    timeout client 1s",
            "    timeout server 1s", "    option http-server-close"]
    for i, (name, lenient, hardening) in enumerate(PROFILES):
        suffix = " http-hardening %s" % hardening if hardening else ""
        text += ["frontend f%d" % i, "    bind 127.0.0.1:%d%s" % (21000 + i, suffix)]
        if lenient:
            text.append("    option accept-unsafe-violations-in-http-request")
        text += ["    default_backend b%d" % i, "backend b%d" % i, "    http-reuse never"]
        if lenient:
            text.append("    option accept-unsafe-violations-in-http-response")
        text.append("    server s1 127.0.0.1:%d%s" % (21100 + i, suffix))
    return "\n".join(text) + "\n"


def record_proxy(haproxy):
    servers = [Server(21100 + i) for i in range(len(PROFILES))]
    for s in servers:
        s.start()
    with tempfile.NamedTemporaryFile("w", suffix=".cfg") as cfg:
        cfg.write(config())
        cfg.flush()
        proc = subprocess.Popen([haproxy, "-db", "-q", "-f", cfg.name])
        try:
            time.sleep(0.5)
            assert proc.poll() is None, "haproxy did not start"
            results = [dict() for _ in PROFILES]

            def run_profile(i):
                server = servers[i]
                for name, direction, data, method in all_cases():
                    server.received = bytearray()
                    if direction == "Q":
                        server.close_after = False
                        server.answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                        got = exchange(21000 + i, data)
                        kept = bytes(server.received)
                    else:
                        server.close_after = True
                        server.answer = data
                        verb = {"H": "HEAD", "C": "CONNECT"}.get(method, "GET")
                        target = "a:80" if method == "C" else "/r"
                        got = exchange(21000 + i, ("%s %s HTTP/1.1\r\nHost: a:80\r\n\r\n" % (verb, target)).encode())
                        kept = got
                    status = got[9:].split()[0].decode("latin-1") if got.startswith(b"HTTP/") else "-"
                    results[i][name, direction] = (status, kept)

            threads = [threading.Thread(target=run_profile, args=(i,)) for i in range(len(PROFILES))]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        finally:
            proc.terminate()
            proc.wait()
    with open(os.path.join(HERE, "proxy.txt"), "w") as f:
        for name, direction, data, method in all_cases():
            first = None
            for i, (profile, *_) in enumerate(PROFILES):
                status, kept = results[i][name, direction]
                entry = "%s %s" % (status, pack(kept))
                if entry == first:
                    f.write("%s %s %s same\n" % (name, direction, profile))
                else:
                    first = first or entry
                    f.write("%s %s %s %s\n" % (name, direction, profile, entry))


if __name__ == "__main__":
    {"proxy": record_proxy, "parser": record_parser}[sys.argv[1]](sys.argv[2])
