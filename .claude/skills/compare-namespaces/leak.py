#!/usr/bin/env python3
"""leak.py <haproxy> [seconds]  (as root)
Connections of one namespace to a server of another, one way of ending after the other: how many, what is left open,
and what VmRSS grew by. Run it for the reference and ours side by side."""
import os, shutil, socket, struct, subprocess, sys, tempfile, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lab

lab.enter()
BIN, SECS = os.path.abspath(sys.argv[1]), float(sys.argv[2]) if len(sys.argv) > 2 else 15
TMP = tempfile.mkdtemp(prefix="netns-leak-")
open("/run/netns/file", "w").close()


def serve(port, answer):
    with lab.inns("b"):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        s.listen(500)

    def one(c):
        c.settimeout(2)
        try:
            c.recv(4096)
            if answer:
                c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
            c.recv(4096)
        except OSError:
            pass
        c.close()

    def run():
        while True:
            c, _ = s.accept()
            threading.Thread(target=one, args=(c,), daemon=True).start()

    threading.Thread(target=run, daemon=True).start()


serve(9000, True)
serve(9001, False)
WAYS = {  # server line, what the client does
    "answered": ("127.0.0.1:9000 namespace b", "read"),
    "client-reset": ("127.0.0.1:9001 namespace b", "reset"),
    "client-close": ("127.0.0.1:9001 namespace b", "close"),
    "refused": ("127.0.0.1:9002 namespace b", "read"),
    "server-silent": ("127.0.0.1:9001 namespace b", "read"),
    "no-namespace": ("127.0.0.1:9000 namespace file", "read"),
    "star": ("127.0.0.1:9000 namespace *", "read"),
}
# Every way is a backend of one process, told apart by the port.
cfg = "global\n    nbthread 4\ndefaults\n    mode http\n    timeout connect 200ms\n    timeout client 1s\n    timeout server 100ms\n    retries 1\n"
for i, (name, (server, _)) in enumerate(WAYS.items()):
    cfg += f"frontend f{i}\n    bind 127.0.0.1:{8000 + i} namespace a\n    default_backend b{i}\nbackend b{i}\n    server s {server}\n"
open(f"{TMP}/c.cfg", "w").write(cfg)
shutil.copy(BIN, f"{TMP}/h")
subprocess.run(["strip", f"{TMP}/h"], check=True)
p = subprocess.Popen([f"{TMP}/h", "-f", f"{TMP}/c.cfg", "-db"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def status(key):
    return int([l for l in open(f"/proc/{p.pid}/status") if l.startswith(key)][0].split()[1])


def fds():
    return len(os.listdir(f"/proc/{p.pid}/fd"))


def client(port, how, end, count):
    while time.time() < end:
        try:
            with lab.inns("a"):
                s = socket.socket()
            s.settimeout(3)
            s.connect(("127.0.0.1", port))
            s.sendall(b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
            if how == "read":
                while s.recv(4096):
                    pass
            else:
                time.sleep(0.01)
                if how == "reset":
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.close()
            count.append(1)
        except OSError:
            s.close()


try:
    time.sleep(0.5)
    print(f"{BIN}: at the start fds={fds()} rss={status('VmRSS')}kB")
    for i, (name, (_, how)) in enumerate(WAYS.items()):
        count, marks = [], []
        end = time.time() + SECS
        threads = [threading.Thread(target=client, args=(8000 + i, how, end, count)) for _ in range(20)]
        for t in threads:
            t.start()
        time.sleep(SECS / 3)
        marks.append(status("VmRSS"))
        for t in threads:
            t.join()
        time.sleep(1.5)
        marks.append(status("VmRSS"))
        ns = os.readlink(f"/proc/{p.pid}/ns/net") == os.readlink("/proc/thread-self/ns/net")
        print(f"  {name:14} n={len(count):6} fds={fds()} rss {marks[0]} -> {marks[1]} threads={status('Threads')} main-ns-kept={ns} alive={p.poll() is None}")
finally:
    p.terminate()
    p.wait()
    shutil.rmtree(TMP, ignore_errors=True)
