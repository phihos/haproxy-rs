#!/usr/bin/env python3
# How long the proxy holds a connection it closes itself: `maxconn 1`, a peer
# which makes it close and keeps its own side open, then the next one.
#
#   close_slot.py HAPROXY [h2|qmux|log ...]     ms per connection, median of 5 rounds
#   close_slot.py HAPROXY fcgi                  ms from END_REQUEST to the end the application reads
import os, socket, statistics, struct, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
N = 100


def port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def rec(kind, flags, sid, payload):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", sid) + payload


# SETTINGS on a stream: GOAWAY and the end.
H2 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + rec(4, 0, 0, b"") + rec(4, 0, 1, b"")
# A record with a frame of an unknown type: CONNECTION_CLOSE and the end.
QMUX = b"\x02\x40\x21"
# A length which no message may have.
LOG = b"99999999 x"

GLOBAL = "global\n  nbthread 1\n  expose-experimental-directives\ndefaults\n  mode http\n  timeout client 20s\n  timeout server 20s\n  timeout connect 5s\n"


def config(kind, p, app):
    if kind == "h2":
        return GLOBAL + f"frontend f\n  bind 127.0.0.1:{p} proto h2\n  maxconn 1\n  http-request return status 200\n"
    if kind == "qmux":
        return GLOBAL + f"frontend f\n  bind 127.0.0.1:{p} proto qmux\n  maxconn 1\n  http-request return status 200\n"
    if kind == "log":
        return GLOBAL + f"ring r\n  format raw\n  size 65536\nlog-forward l\n  bind 127.0.0.1:{p}\n  maxconn 1\n  timeout client 20s\n  log ring@r local0\n"
    return (GLOBAL + f"frontend f\n  bind 127.0.0.1:{p}\n  default_backend b\n"
            f"backend b\n  use-fcgi-app a\n  server s 127.0.0.1:{app} proto fcgi\n"
            "fcgi-app a\n  docroot /\n  no option keep-conn\n")


def start(binary, text, p):
    f = tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False)
    f.write(text)
    f.close()
    proc = subprocess.Popen([binary, "-db", "-q", "-f", f.name], stdout=subprocess.DEVNULL)
    for _ in range(200):
        try:
            # Not connected: that would take the one slot.
            if f":{p:04X} 00000000:0000 0A" in open("/proc/net/tcp").read():
                return proc, f.name
        except OSError:
            pass
        time.sleep(0.02)
    proc.kill()
    raise SystemExit("did not start")


def slot(p, hello):
    kept, began = [], time.perf_counter()
    for _ in range(N):
        s = socket.create_connection(("127.0.0.1", p), timeout=5)
        s.sendall(hello)
        while s.recv(4096):
            pass
        kept.append(s)
    took = (time.perf_counter() - began) / N * 1000
    for s in kept:
        s.close()
    return took


def fcgi(p, listener):
    waits = []

    def app():
        for _ in range(N):
            c, _a = listener.accept()
            data = b""
            while b"\x01\x05\x00\x01\x00\x00\x00\x00" not in data:  # empty STDIN
                data += c.recv(4096)
            began = time.perf_counter()
            # Without `keep-conn` the proxy closes behind the answer.
            r = lambda kind, body: struct.pack(">BBHHBB", 1, kind, 1, len(body), 0, 0) + body
            c.sendall(r(6, b"Status: 200\r\nContent-Length: 2\r\n\r\nok") + r(6, b"") + r(3, bytes(8)))
            try:
                while c.recv(4096):
                    pass
            except ConnectionResetError:
                pass
            waits.append((time.perf_counter() - began) * 1000)
            c.close()

    t = threading.Thread(target=app, daemon=True)
    t.start()
    for _ in range(N):
        s = socket.create_connection(("127.0.0.1", p), timeout=5)
        s.sendall(b"GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n")
        while s.recv(4096):
            pass
        s.close()
    t.join(30)
    return statistics.median(waits)


def main():
    binary = sys.argv[1]
    for kind in sys.argv[2:] or ["h2", "qmux", "log", "fcgi"]:
        p, listener = port(), socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        listener.settimeout(20)
        proc, path = start(binary, config(kind, p, listener.getsockname()[1]), p)
        try:
            if kind == "fcgi":
                values = [fcgi(p, listener) for _ in range(5)]
            else:
                hello = {"h2": H2, "qmux": QMUX, "log": LOG}[kind]
                values = [slot(p, hello) for _ in range(5)]
            print(f"{kind}: {statistics.median(values):.3f} ms  (rounds {' '.join(f'{v:.3f}' for v in values)})")
        except (OSError, statistics.StatisticsError) as e:
            print(f"{kind}: {e!r}")
        finally:
            proc.kill()
            proc.wait()
            os.unlink(path)


main()
