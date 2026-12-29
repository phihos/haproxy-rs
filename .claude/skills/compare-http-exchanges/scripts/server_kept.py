#!/usr/bin/env python3
"""Whether the server connection of a stream which a rule ends serves the next request.

    server_kept.py BINARY...

Two requests from two clients per rule. `s1 req, s1 req`: kept; `s2 req, s3 req`: not; `eof`, `reset`: closed."""
import os, socket, subprocess, sys, time, threading, resource, tempfile, shutil
resource.setrlimit(resource.RLIMIT_AS, (2<<30, 2<<30))
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(64)
seen = []
def serve(c, n):
    b = b""
    while True:
        try: d = c.recv(4096)
        except OSError: seen.append("s%d reset" % n); return
        if not d: seen.append("s%d eof" % n); return
        b += d
        while b"\r\n\r\n" in b:
            b = b.split(b"\r\n\r\n", 1)[1]; seen.append("s%d req" % n)
            c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
def acc():
    n = 0
    while True:
        c, _ = srv.accept(); n += 1
        threading.Thread(target=serve, args=(c, n), daemon=True).start()
threading.Thread(target=acc, daemon=True).start()
work = tempfile.mkdtemp(prefix="server-kept-")
open(work + "/act.lua", "w").write("""
core.register_action("ab", {"http-req","http-res"}, function(txn) return act.ABORT end, 0)
core.register_action("dn", {"http-req","http-res"}, function(txn) return act.DONE end, 0)
core.register_action("txndone", {"http-req","http-res"}, function(txn) txn:done() end, 0)
""")
RES = ["lua.txndone", "lua.ab", "lua.dn", "silent-drop", "deny", "return status 200", "redirect location /x"]
rules = [""] + ["http-response " + r for r in RES] + ["tcp-response content reject", "http-request lua.ab",
         "http-response wait-for-body time 1s\n  http-response lua.ab"]
for binary in sys.argv[1:]:
    for rule in rules:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        open(work + "/c.cfg", "w").write("global\n  nbthread 1\n  lua-load %s/act.lua\ndefaults\n  mode http\n  http-reuse always\n  timeout client 3s\n  timeout server 3s\n  timeout connect 3s\nlisten l\n  bind 127.0.0.1:%d\n  %s\n  server s 127.0.0.1:%d\n" % (work, port, rule, srv.getsockname()[1]))
        p = subprocess.Popen([binary, "-db", "-q", "-f", work + "/c.cfg"], stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.3); seen.clear(); got = []
            for i in range(2):
                c = socket.create_connection(("127.0.0.1", port), 2); c.settimeout(1)
                c.sendall(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n")
                try: got.append(c.recv(100)[:12])
                except OSError as e: got.append(type(e).__name__)
                c.close(); time.sleep(0.2)
            print("%-8s %-36s %s %s" % ("ref" if "upstream" in binary else "ours", rule, got, list(seen)))
        finally:
            p.kill(); p.wait()
shutil.rmtree(work)
