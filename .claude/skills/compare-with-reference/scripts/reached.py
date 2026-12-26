#!/usr/bin/env python3
"""Run case files through both binaries, diff them, and say which uncompared messages of some C files they reach.

    reached.py <ref dir> <our binary> <work dir> -m acl.c,sample.c case.cfg...

The instrumented reference is <ref dir>-cov (messages.py builds it). Its counts go to <work dir>, which is emptied first, and
gcov runs there too: nothing is written into that tree (messages.reached() would). A case with `# args: ...` as first line adds
arguments. A message is "left" while no case so far reached it; `-v` shows the output of the reference for every case.
"""
import argparse, json, os, shutil, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / ".claude/skills/catch-up/scripts"))
import configs, messages  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("ref", type=Path); ap.add_argument("ours", type=Path); ap.add_argument("work", type=Path)
ap.add_argument("-m", "--messages", default="", help="C files, e.g. acl.c,sample.c")
ap.add_argument("-v", "--verbose", action="store_true")
ap.add_argument("cases", nargs="*", type=Path)
a = ap.parse_args()
tree = a.ref.resolve().with_name(a.ref.resolve().name + "-cov")
shutil.rmtree(a.work, ignore_errors=True)
a.work.mkdir(parents=True)
work = a.work.resolve()
differ = 0
for cfg in a.cases:
    cfg = cfg.resolve()
    want = configs.observe(a.ref.resolve() / "haproxy", cfg)
    got = configs.observe(a.ours.resolve(), cfg)
    configs.observe(tree / "haproxy", cfg, {"GCOV_PREFIX": str(work)})
    if a.verbose:
        print(f"=== {cfg.name}\n{want}")
    if want != got:
        differ += 1
        print(f"### DIFFERS {cfg}\n--- reference\n{want[:3000]}\n--- ours\n{got[:3000]}")
print(f"{len(a.cases)} cases, {differ} differ")
files = [f for f in a.messages.split(",") if f]
if files:
    base = Path(f"{work}{tree}")
    for f in files:
        note = base / "src" / f.replace(".c", ".gcno")
        note.parent.mkdir(parents=True, exist_ok=True)
        if not note.exists():
            note.symlink_to(tree / "src" / f.replace(".c", ".gcno"))
    hits, function = {}, {}
    data = [str(base / "src" / f.replace(".c", ".gcda")) for f in files if (base / "src" / f.replace(".c", ".gcda")).exists()]
    out = subprocess.run(["gcov", "--json-format", "--stdout", *data], cwd=base, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, check=True).stdout if data else b""
    for document in out.splitlines():
        for file in json.loads(document)["files"]:
            for line in file["lines"]:
                at = file["file"], line["line_number"]
                hits[at] = hits.get(at, 0) + line["count"]
                function[at] = line.get("function_name", "")
    wanted = set(json.loads((ROOT / "port/parity/uncompared-messages.json").read_text()))
    for f in files:
        lines = (tree / "src" / f).read_text(errors="replace").splitlines()
        seen, left = set(), []
        for n, line in enumerate(lines, 1):
            if not messages.SITE.search(line):
                continue
            at = f"src/{f}", n
            text = " ".join(p.strip() for p in lines[n - 1:n + 3]).split(");")[0]
            import re
            quoted = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', text)) or text
            key = f"src/{f}: {function.get(at, '')}: {quoted[:140]}"
            if at not in function:  # no data: match the text alone
                key = next((k for k in wanted if k.startswith(f"src/{f}: ") and k.split(": ", 2)[2] == quoted[:140]), None)
                if key:
                    left.append((n, key))
            elif key in wanted and not hits[at]:
                left.append((n, key))
        print(f"== {f}: {len(left)} left")
        for n, key in left:
            print(f"{n}: {key.split(': ', 1)[1][:170]}")
