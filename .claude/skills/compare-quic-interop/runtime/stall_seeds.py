#!/usr/bin/env python3
"""stall.py over many seeds, two at a time, with one line for each which had trouble and totals.

    stall_seeds.py BIN DIR [SEED|FIRST-LAST ...] [K=V ...]
K=V are stall.py's settings (CUT=5). J= runs at once (2), PB= the base port, SECONDS_EACH= of load (12).
DIR/SEED.txt keeps each output, DIR/wSEED the run's own directory of those with a report."""
import concurrent.futures as cf, os, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
binary, out = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
seeds, settings = [], {}
for a in sys.argv[3:]:
    if "=" in a:
        key, value = a.split("=", 1)
        settings[key] = value
    else:
        first, _, last = a.partition("-")
        seeds += range(int(first), int(last or first) + 1)
if not os.path.exists(binary) or not seeds:
    sys.exit("usage: stall_seeds.py BIN DIR SEED|FIRST-LAST ... [K=V ...]")
base = int(os.environ.get("PB", "24000"))
each = os.environ.get("SECONDS_EACH", "12")
os.makedirs(out, exist_ok=True)

def one(at):
    place, seed = at
    work = f"{out}/w{seed}"
    os.makedirs(work, exist_ok=True)
    env = dict(os.environ, W=work, BASE=str(base + place * 8), **settings)
    # SIGINT, so that stall.py ends its processes.
    run = subprocess.run(["timeout", "-s", "INT", "150", sys.executable, f"{HERE}/stall.py", binary, str(seed), each],
                         env=env, capture_output=True, text=True)
    open(f"{out}/{seed}.txt", "w").write(run.stdout + run.stderr)
    if "\nFAIL" not in run.stdout and "\nSTALL" not in run.stdout and not env.get("TRACE"):
        shutil.rmtree(work, ignore_errors=True)

with cf.ThreadPoolExecutor(int(os.environ.get("J", "2"))) as pool:
    list(pool.map(one, enumerate(seeds)))

failed = stalls = void = transfers = 0
for seed in seeds:
    text = open(f"{out}/{seed}.txt").read()
    lines = text.splitlines()
    done = next((l for l in lines if l.startswith("DONE")), None)
    if not done:
        print(seed, "VOID", text[-200:])
        void += 1
        continue
    count, bad = int(done.split()[1]), int(done.split("MB, ")[1].split()[0])
    # Only the first 20 are printed; the summary line has them all.
    said = next((l for l in lines if " reports {" in l), "")
    stood = int(said.split("'STALL': ")[1].split(",")[0].rstrip("}")) if "'STALL': " in said else 0
    transfers, failed, stalls = transfers + count, failed + bad, stalls + stood
    if bad or stood:
        print(f"seed {seed}: {count} transfers, {bad} failed, {stood} stood still")
print(f"DONE {len(seeds)} seeds, {void} void, {transfers} transfers, {failed} failed, {stalls} stood still")
