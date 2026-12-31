#!/usr/bin/env python3
"""User time of a perf profile by the source of the innermost inlined frame, so that the few large functions a build
with a profile is made of come apart: runtime, parser, streams, allocator, clock.

    bysource.py PERF.DATA BINARY REQUESTS [HZ]      microseconds a request (HZ of the recording, default 25000)

`perf record -e cpu-clock -F 25000 -p PID` of the proxy while the load runs (perf is under /usr/lib/linux-tools/*/).
The binary needs line tables and the code of the shipped one: scripts/release/build.sh --profile FILE with
`RUSTC_WRAPPER` set to a script which runs `"$@" -Cdebuginfo=line-tables-only -Cstrip=none`. A debuginfo setting of
cargo or of RUSTFLAGS renames every symbol, and the profile then matches nothing without a word."""
import collections, glob, re, subprocess, sys

if len(sys.argv) < 4:
    sys.exit(__doc__)
data, binary, requests = sys.argv[1], sys.argv[2], int(sys.argv[3])
hz = int(sys.argv[4]) if len(sys.argv) > 4 else 25000
perf = sorted(glob.glob("/usr/lib/linux-tools/*/perf"))[-1]
script = subprocess.run([perf, "script", "-i", data, "-F", "ip,sym,symoff,dso", "--no-demangle"], capture_output=True, text=True).stdout
symbols = {}
for line in subprocess.run(["nm", binary], capture_output=True, text=True).stdout.splitlines():
    fields = line.split()
    if len(fields) == 3 and fields[1] in "tTwW":
        symbols[fields[2]] = int(fields[0], 16)
wanted, totals, parts = collections.Counter(), collections.Counter(), collections.defaultdict(collections.Counter)
for line in script.splitlines():
    fields = line.split()
    if len(fields) < 3 or fields[-1].startswith("([kernel"):
        continue
    name, _, offset = fields[1].rpartition("+")
    if fields[-1].strip("()") == binary and name in symbols:
        wanted[symbols[name] + int(offset, 16)] += 1
    else:
        other = "libc and vdso: " + fields[-1].strip("()").rsplit("/", 1)[-1]
        totals[other] += 1
        parts[other][name or fields[1]] += 1
found = subprocess.run(["addr2line", "-a", "-i", "-f", "-C", "-e", binary],
                       input="\n".join(map(hex, wanted)), capture_output=True, text=True).stdout.splitlines()
frames = []
for line in found:
    if line.startswith("0x"):
        frames.append([])
    else:
        frames[-1].append(line)


def place(frame):
    for location in frame[1::2]:
        location = location.split(" (disc")[0].rsplit(":", 1)[0]
        if "/library/" in location or location.startswith("/rustc/") or "?" in location:
            continue
        ours = re.search(r"crates/(hap-[a-z]+)/src/(.*)", location)
        if ours:
            crate, file = ours[1], ours[2]
            group = crate if crate != "hap-proxy" else "hap-proxy " + "/".join(file.split("/")[:2 if file.startswith("stream/transfer") else 1])
            return group, f"{crate}/{file}"
        other = re.search(r"registry/src/[^/]+/([a-z0-9_-]+)-[0-9.]+/(.*)", location)
        if other:
            return other[1], other[2]
        return "other", location[-60:]
    return "std alone", frame[0][:60] if frame else "?"


for address, frame in zip(wanted, frames):
    group, file = place(frame)
    totals[group] += wanted[address]
    parts[group][file] += wanted[address]
scale = 1e6 / hz / requests
print(f"user {sum(totals.values()) * scale:.2f} us a request")
for group, count in totals.most_common():
    largest = ", ".join(f"{name[:50]} {c * scale:.2f}" for name, c in parts[group].most_common(6))
    print(f"{count * scale:6.2f} {group}: {largest}")
