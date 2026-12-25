#!/usr/bin/env python3
"""Random header and request-line rewrites, then every block of the request as
`internal.htx*` shows it, diffed between the reference and ours.

usage: htxblocks.py [seed] [--ours PATH]
"""
import os
import random
import socket
import subprocess
import sys
import tempfile
import time

REF = "/home/user/upstream/ref/haproxy"
NAMES = ["a", "bb", "ccc", "x-one", "host", "cookie", "x-two"]


def rules(rng):
    out = []
    for _ in range(rng.randrange(0, 9)):
        n = rng.choice(NAMES)
        v = "v" * rng.randrange(0, 30)
        x = v or "1"
        out.append(rng.choice([
            f"set-header {n} {x}", f"add-header {n} {x}", f"del-header {n}", f"replace-header {n} .* {x}",
            f"set-path /{v}", f"set-method M{v}", f"set-uri /{v}?q", f"replace-value {n} v+ {x}"]))
    return out


def fmt():
    keys = ["nbblks", "size", "data", "used", "free", "free_data", "has_eom"]
    out = [" ".join(f"%[internal.htx.{k}]" for k in keys)]
    for p in ["head", "tail", "first"] + [str(i) for i in range(20)]:
        out.append(",".join(f"%[internal.htx_blk.{k}({p})]"
                            for k in ["type", "size", "start_line", "hdrname", "hdrval"]))
    return ";".join(out)


def run(exe, directory, cases):
    socks = [socket.socket() for _ in cases]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    cfg = "global\n expose-experimental-directives\ndefaults\n mode http\n timeout client 2s\n" \
          " timeout server 2s\n timeout connect 1s\n"
    for i, (r, _) in enumerate(cases):
        cfg += f"frontend f{i}\n bind 127.0.0.1:{ports[i]}\n" + "".join(f" http-request {x}\n" for x in r)
        cfg += f' http-request return status 200 content-type text/plain lf-string "{fmt()}"\n'
    path = os.path.join(directory, "htx.cfg")
    with open(path, "w") as f:
        f.write(cfg)
    process = subprocess.Popen([exe, "-db", "-f", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    out = []
    try:
        time.sleep(0.4)
        for i, (_, request) in enumerate(cases):
            data = b""
            with socket.create_connection(("127.0.0.1", ports[i]), timeout=2) as c:
                c.sendall(request)
                try:
                    while chunk := c.recv(65536):
                        data += chunk
                except OSError:
                    pass
            out.append(data.split(b"\r\n\r\n", 1)[-1].decode(errors="replace"))
    finally:
        process.terminate()
        process.wait()
    return out


def main():
    args = sys.argv[1:]
    ours = "target/debug/haproxy"
    if "--ours" in args:
        at = args.index("--ours")
        ours = args[at + 1]
        del args[at:at + 2]
    rng = random.Random(int(args[0]) if args else 1)
    cases = []
    for _ in range(150):
        headers = "".join(f'{rng.choice(NAMES)}: {"v" * rng.randrange(0, 20)}\r\n'
                          for _ in range(rng.randrange(0, 7)))
        body = "b" * rng.choice([0, 0, 5, 100])
        length = f"content-length: {len(body)}\r\n" if body else ""
        cases.append((rules(rng), f"GET /p HTTP/1.1\r\n{headers}{length}connection: close\r\n\r\n{body}".encode()))
    with tempfile.TemporaryDirectory(prefix="htxblocks-") as directory:
        a = run(REF, directory, cases)
        b = run(ours, directory, cases)
    bad = [i for i in range(len(cases)) if a[i] != b[i]]
    print(f"{len(cases) - len(bad)} same, {len(bad)} differ, {sum(1 for x in a if x)} answered")
    for i in bad[:3]:
        print(cases[i])
        for j, (x, y) in enumerate(zip(a[i].split(";"), b[i].split(";"))):
            if x != y:
                print("  ", j, "ref", x, "| ours", y)


main()
