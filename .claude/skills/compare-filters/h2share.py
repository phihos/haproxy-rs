#!/usr/bin/env python3
"""A limited stream beside an unlimited one, on one HTTP/2 connection on both sides.

h2share.py <haproxy> <reference haproxy> down|up [limit]

curl speaks HTTP/2 to the proxy under test, which speaks HTTP/2 to a reference haproxy in front of a small
server.  Both sides use one connection for both streams.  `/slow` is limited, `/fast` is not and starts later:
it must not wait for the other.
SLOW_STREAMS sets how many limited ones there are.  Prints each stream's bytes and seconds and the connections to the server.
"""
import os, socket, subprocess, sys, tempfile, threading, time

binary, reference, direction = sys.argv[1:4]
limit = sys.argv[4] if len(sys.argv) > 4 else "500k"
SLOW, FAST = 2000000, 8000000
beside = int(os.environ.get("SLOW_STREAMS", "1"))
work = tempfile.mkdtemp()

def serve(c):
    f = c.makefile("rb")
    try:
        while True:
            line = f.readline()
            if not line:
                break
            length, chunked = 0, False
            while True:
                field = f.readline().lower()
                if field in (b"\r\n", b""):
                    break
                if field.startswith(b"content-length:"):
                    length = int(field.split()[1])
                chunked |= b"chunked" in field
            if line.startswith(b"POST"):
                got = 0
                while chunked:
                    n = int(f.readline().split(b";")[0], 16)
                    got += len(f.read(n + 2)) - 2
                    if not n:
                        break
                got += len(f.read(length))
                body = b"%d" % got
            else:
                body = b"x" * (SLOW if b"/slow" in line else FAST)
            c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n" % len(body) + body)
    except (OSError, ValueError):
        pass
    c.close()

listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", 8062))
listener.listen(100)

def accept():
    while True:
        c, _ = listener.accept()
        threading.Thread(target=serve, args=(c,), daemon=True).start()

threading.Thread(target=accept, daemon=True).start()

common = """global
    nbthread 1
defaults
    mode http
    timeout connect 2s
    timeout client 60s
    timeout server 60s
"""
def start(program, name, text):
    path = os.path.join(work, name + ".cfg")
    with open(path, "w") as f:
        f.write(common + text)
    log = open(os.path.join(work, name + ".log"), "w")
    return subprocess.Popen([program, "-db", "-f", path], stderr=log, stdout=log)

word = "bwlim-in" if direction == "up" else "bwlim-out"
gateway = start(reference, "gateway", """listen g
    bind 127.0.0.1:8061 proto h2
    server s 127.0.0.1:8062
""")
proxy = start(binary, "proxy", """frontend f
    bind 127.0.0.1:8060 proto h2
    filter %s l default-limit %s default-period 1s
    http-request set-bandwidth-limit l if { path /slow }
    default_backend b
backend b
    http-reuse always
    server s 127.0.0.1:8061 proto h2
""" % (word, limit))
time.sleep(0.5)

def server_connections():
    with open("/proc/net/tcp") as f:
        rows = [row.split() for row in f.readlines()[1:]]
    # Established ones towards the gateway's port.
    return sum(r[2].endswith(":%04X" % 8061) and r[3] == "01" for r in rows)

upload = os.path.join(work, "upload")
seen = []
def watch():
    while proxy.poll() is None:
        seen.append(server_connections())
        time.sleep(0.1)

args = ["curl", "-s", "--http2-prior-knowledge", "--parallel", "--parallel-immediate", "--max-time", "60",
        "-w", "%{url_effective} %{size_download} %{size_upload} %{time_total} new=%{num_connects}\n"]
url = "http://127.0.0.1:8060/"
# A first request opens both connections, which the two then share.
curl = args[:3] + args[5:]
first = curl + ["-o", "/dev/null", url + "warm"]
if direction == "up":
    with open(upload, "wb") as f:
        f.write(b"x" * SLOW)
    data = ["--data-binary", "@" + upload]
else:
    data = []
command = first + ["--next"] + curl[1:] + data + ["-o", "/dev/null"] * (beside + 1) + [url + "slow"] * beside + [url + "fast"]
threading.Thread(target=watch, daemon=True).start()
out = subprocess.run(command, capture_output=True, text=True).stdout
for line in out.splitlines():
    part = line.split()
    path, down, up, took, new = part
    if not path.endswith("warm"):
        print("%s down %s up %s seconds %.1f %s" % (path.rsplit("/", 1)[1], down, up, float(took), new))
print("server connections %d" % max(seen, default=0))
proxy.terminate()
gateway.terminate()
