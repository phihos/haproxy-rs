#!/usr/bin/env python3
"""mux_sessions.py's cases by chance (`r<seed>`), many seeds, two at a time: streams which are reset,
failed, tunnels or unfinished, GOAWAY, several streams or connections.

    mux_random.py REF OURS FIRST COUNT     CMD="show fd" for the connections; VERBOSE=1 prints the diffs

Give REF twice first: what differs then is chance and no finding. Seed % 4 is the leg (HTTP/2 client,
HTTP/2 server, FastCGI, HTTP/1). Prints the cases which differ, and their lines which differ, counted."""
import collections, difflib, os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def mask(text):
    out = []
    for line in text.split("\n"):
        if re.search(r"p_con|fd\.state|NOTICE|WARNING", line):
            continue
        line = re.sub(r"(?<![=x0-9a-f])0x[0-9a-f]{7,}", "PTR", line)
        line = re.sub(r"(=|@)(0x[0-9a-f]{7,}|\(nil\))", r"\1P", line)
        line = re.sub(r"(\.subs|tl|tl\.ctx|ctx|\.task)=0x0\b", r"\1=P", line)
        line = re.sub(r"(127\.0\.0\.1):\d+", r"\1:PORT", line)
        line = re.sub(r"\[\d+/\w+/\d+:[\d:.]+\]", "[DATE]", line)
        line = re.sub(r"(fd=1?/?)\d+\b", r"\1N", line)
        line = re.sub(r"\b(id=)\d+( proto| mode|\))", r"\1N\2", line)
        line = re.sub(r"\b[rl]port=\d+", "port=N", line)
        line = re.sub(r"=(\d+(ms|[smhd]))+\b", "=T", line)
        out.append(re.sub(r"calls=\d+|sd\.kop=\d+|age=\d+s|rate=\d+|cpu=\d+|lat=\d+", "", line))
    # `show fd` goes by descriptor, and the two do not open theirs in one order.
    if os.environ.get("CMD") == "show fd":
        out = out[:1] + sorted(out[1:])
    return out


def run(binary, seed, ref, port):
    env = dict(os.environ, PORT=str(port))
    command = [sys.executable, HERE + "/mux_sessions.py", "--one", binary, f"r{seed}", ref]
    return subprocess.run(command, env=env, capture_output=True, timeout=60).stdout.decode("latin1")


ref, ours = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
first, count = int(sys.argv[3]), int(sys.argv[4])
base = int(os.environ.get("BASE", "25300"))
lines, different = collections.Counter(), []


def case(seed):
    port = base + (seed % 2) * 200
    a, b = run(ref, seed, ref, port), run(ours, seed, ref, port + 100)
    diff = list(difflib.unified_diff(mask(a), mask(b), "ref", "ours", lineterm="", n=0))
    return seed, a.split("\n")[0], diff


# Seeds of one parity share their ports: one worker for each.
with ThreadPoolExecutor(1) as even, ThreadPoolExecutor(1) as odd:
    for seed, what, diff in [f.result() for f in
                             [(even if s % 2 == 0 else odd).submit(case, s) for s in range(first, first + count)]]:
        if not diff:
            continue
        different.append(seed)
        if os.environ.get("VERBOSE"):
            print("==", seed, what, *diff, sep="\n")
        lines.update({re.sub(r"\s+", " ", d)[:110] for d in diff[2:] if d[:1] in "+-"})
for line, n in lines.most_common(40):
    print(n, line)
print(f"{sum(lines.values())} lines; {len(different)} of {count} differ: {different}")
