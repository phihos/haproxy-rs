#!/usr/bin/env python3
"""The lines of `trace h1` or `trace pt` for one scripted exchange a case, the reference's against ours.

h1_traces.py REFERENCE OURS [-s h1|pt] [-l state] [-v simple] [-d] [CASE...]
-d prints the differing lines. Give the reference twice first. Addresses are replaced; lines which begin with
white space (C's `htx=` dumps) and the ` - h1c=..` tail are left out.
"""
import argparse, difflib, os, random, re, socket, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor

import h1_trace_cases as cases


def free_port():
    while True:
        port = random.randint(10000, 30000)
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port


def run(binary, case, source, level, verbosity):
    front, back = free_port(), free_port()
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", back))
    listener.listen(20)
    server = cases.SERVERS.get(case, cases.server_default)

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=server, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    with tempfile.TemporaryDirectory() as d:
        with open(d + "/c.cfg", "w") as f:
            f.write(f"""global
    nbthread 1
    maxconn 100
defaults
    mode {"tcp" if case.startswith("pt") else "http"}
    timeout client 1s
    timeout server 1s
    timeout connect 1s
    timeout http-request 600ms
listen l
    bind 127.0.0.1:{front}
    server s1 127.0.0.1:{1 if case == "s_down" else back}
""")
        with open(d + "/err", "w") as err:
            p = subprocess.Popen([binary, "-db", "-f", d + "/c.cfg", "-dt", f"{source}:{level}:{verbosity}"],
                                 stdout=subprocess.DEVNULL, stderr=err)
        try:
            for _ in range(200):
                if ":%04X 00000000:0000 0A" % front in open("/proc/net/tcp").read():
                    break
                time.sleep(0.02)
            try:
                cases.CASES[case](front)
            except OSError:
                pass
            time.sleep(0.3)
        finally:
            p.kill()
            p.wait()
            listener.close()
        out = open(d + "/err", errors="replace").read()
    lines = []
    for line in out.splitlines():
        if line[:1].isspace() or re.match(r"\[(NOTICE|WARNING|ALERT)\]", line):
            continue
        lines.append(re.sub(r" - h1c=.*", "", re.sub(r"0x[0-9a-f]{6,}", "0xP", line)))
    return lines


def main():
    a = argparse.ArgumentParser()
    a.add_argument("reference")
    a.add_argument("ours")
    a.add_argument("-s", default="h1")
    a.add_argument("-l", default="state")
    a.add_argument("-v", default="simple")
    a.add_argument("-d", action="store_true")
    a.add_argument("cases", nargs="*")
    o = a.parse_args()
    names = o.cases or [c for c in cases.CASES if c.startswith("pt") == (o.s == "pt")]

    def both(case):
        return case, *(run(os.path.abspath(b), case, o.s, o.l, o.v) for b in (o.reference, o.ours))

    differ = empty = 0
    with ThreadPoolExecutor(2) as pool:
        for case, c, ours in pool.map(both, names):
            empty += not c
            if c != ours:
                differ += 1
                lines = [x for x in difflib.unified_diff(c, ours, "C", "ours", lineterm="", n=1)]
                print(case, sum(x[0] in "+-" for x in lines[2:]), "lines")
                if o.d:
                    print("\n".join(lines))
    print(f"{differ} of {len(names)} differ, {empty} without a line of the reference")


main()
