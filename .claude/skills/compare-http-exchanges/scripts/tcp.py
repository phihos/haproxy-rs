#!/usr/bin/env python3
"""Script both ends of a connection through the reference haproxy and ours, and
compare what each end receives, how it ends (eof, reset, still open) and when.

    python3 -B tcp.py CASES.py [name-substring ...]

CASES.py defines CASES (a list of dicts) and may define CONFIG. A case:
  name    shown on a difference
  client  steps of the client, default []
  server  steps of the server on each connection, default []
  config  lines appended to CONFIG (rules for the last section, or sections)
  port    "dead" to connect to the {dead} port, which config then binds
  wait    seconds after its steps an end stays open, default 1.0
A step is: bytes (send), float (pause), SHUT (half-close), RST (abort), CLOSE,
("recv", n) (read n bytes), ("until", b"x") (read until x has come) or
("slow", size, pause) (read slowly until the end). After its steps an end reads
until the other closes or `wait` seconds pass without anything.
CONFIG may use {fe} (listen port), {s1} (server port) and {dead} (closed port).
Times within 0.4 s of each other count as the same.
"""
import hashlib
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

REF = "/home/user/upstream/ref/haproxy"
OURS = os.path.abspath("target/debug/haproxy")
SHUT, RST, CLOSE = "shut", "rst", "close"

DEFAULT_CONFIG = """
global
    nbthread 1
defaults
    mode tcp
    timeout client 2s
    timeout server 2s
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe}
    server s1 127.0.0.1:{s1}
"""


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class End:
    """One end of a connection, run through its steps."""

    def __init__(self, conn, steps, wait, start):
        self.conn, self.steps, self.wait, self.start = conn, steps, wait, start
        self.got, self.end, self.times = bytearray(), None, []

    def stamp(self):
        return round(time.time() - self.start, 1)

    def receive(self, size=65536):
        """False at the end of the stream."""
        try:
            data = self.conn.recv(size)
        except socket.timeout:
            self.finish("open")
            return False
        except OSError:
            self.finish("reset")
            return False
        if not data:
            self.finish("eof")
            return False
        self.got += data
        return True

    def finish(self, how):
        if self.end is None:
            self.end = how
            self.times.append(self.stamp())

    def run(self):
        self.conn.settimeout(8)
        for step in self.steps:
            try:
                if step == SHUT:
                    self.conn.shutdown(socket.SHUT_WR)
                elif step == RST:
                    self.conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    self.conn.close()
                    self.end = "aborted"
                    return
                elif step == CLOSE:
                    self.conn.close()
                    self.end = "closed"
                    return
                elif isinstance(step, float):
                    time.sleep(step)
                elif isinstance(step, bytes):
                    self.conn.sendall(step)
                elif step[0] == "recv":
                    target = len(self.got) + step[1]
                    while len(self.got) < target and self.end is None:
                        self.receive(target - len(self.got))
                elif step[0] == "until":
                    while step[1] not in self.got and self.end is None:
                        self.receive()
                elif step[0] == "slow":
                    self.conn.settimeout(step[2] + 8)
                    while self.end is None:
                        time.sleep(step[2])
                        self.receive(step[1])
            except socket.timeout:
                self.finish("send-stuck")
            except OSError:
                # What cannot be sent any more is not an end yet.
                self.times.append(("send-failed", self.stamp()))
        if self.end is None:
            self.conn.settimeout(self.wait)
            while self.receive():
                pass
        self.conn.close()

    def summary(self, ports=()):
        got = bytes(self.got)
        # The ports differ from run to run; PROXY headers carry them.
        for port, name in ports:
            if got.startswith(b"PROXY "):
                got = got.replace(b" %d" % port, b" " + name)
            elif got.startswith(b"\r\n\r\n\0\r\nQUIT\n"):
                # Only in the addresses: a checksum may hold any two bytes.
                got = got[:52].replace(struct.pack(">H", port), name) + got[52:]
        if len(got) > 200:
            got = (len(got), hashlib.sha1(got).hexdigest()[:10])
        return got, self.end, self.times


def run(binary, case, base):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    fe, dead, s1 = free_port(), free_port(), listener.getsockname()[1]
    fill = lambda t: t.replace("{fe}", str(fe)).replace("{s1}", str(s1)).replace("{dead}", str(dead))
    text = fill(base) + fill(case.get("config", ""))
    with tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False) as f:
        f.write(text + "\n")
    proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    wait = case.get("wait", 1.0)
    servers, threads = [], []
    start = [0]

    def accept():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            end = End(conn, case.get("server", []), wait, start[0])
            servers.append(end)
            thread = threading.Thread(target=end.run, daemon=True)
            threads.append(thread)
            thread.start()

    try:
        # Wait for the listener without connecting, which a server would see.
        for _ in range(200):
            if proc.poll() is not None:
                return {"startup": proc.stdout.read().decode(errors="replace")}
            with open("/proc/net/tcp") as table:
                if any(f"0100007F:{fe:04X}" in line and " 0A " in line for line in table):
                    break
            time.sleep(0.02)
        else:
            return {"startup": "no listener"}
        start[0] = time.time()
        threading.Thread(target=accept, daemon=True).start()
        port = dead if case.get("port") == "dead" else fe
        try:
            client = socket.create_connection(("127.0.0.1", port), timeout=2)
        except ConnectionResetError:
            # Refused so fast that the reset came with the handshake.
            return {"client": (b"", "reset", [0.0]), "servers": []}
        ports = [(client.getsockname()[1], b"<c>"), (port, b"<fe>")]
        end = End(client, case.get("client", []), wait, start[0])
        end.run()
        time.sleep(0.1)
        for thread in threads:
            thread.join(wait + 10)
        alive = proc.poll() is None
    finally:
        proc.kill()
        proc.wait()
        listener.close()
        os.unlink(f.name)
    result = {"client": end.summary(), "servers": [s.summary(ports) for s in servers]}
    if not alive:
        result["died"] = proc.stdout.read().decode(errors="replace")[-2000:]
    return result


def same(a, b):
    """Equal, but for times."""
    if isinstance(a, float) and isinstance(b, float):
        return abs(a - b) <= 0.4
    if isinstance(a, (list, tuple)) and type(a) is type(b) and len(a) == len(b):
        return all(map(same, a, b))
    if isinstance(a, dict) and isinstance(b, dict) and a.keys() == b.keys():
        return all(same(a[k], b[k]) for k in a)
    return a == b


def main():
    scope = {"SHUT": SHUT, "RST": RST, "CLOSE": CLOSE, "struct": struct}
    with open(sys.argv[1]) as f:
        exec(compile(f.read(), sys.argv[1], "exec"), scope)
    cases = [c for c in scope["CASES"]
             if len(sys.argv) < 3 or any(w in c["name"] for w in sys.argv[2:])]
    base = scope.get("CONFIG", DEFAULT_CONFIG)

    def compare(case):
        return case, run(REF, case, base), run(OURS, case, base)

    differences = 0
    with ThreadPoolExecutor(2) as pool:
        for case, ref, ours in pool.map(compare, cases):
            if os.environ.get("SHOW"):
                print("--- " + case["name"], ref)
            if not same(ref, ours):
                differences += 1
                print("=== " + case["name"])
                for key in sorted(set(ref) | set(ours)):
                    if not same(ref.get(key), ours.get(key)):
                        print(f"  {key}\n    ref : {ref.get(key)!r}\n    ours: {ours.get(key)!r}")
    print(f"{len(cases)} cases, {differences} differ")


if __name__ == "__main__":
    main()
