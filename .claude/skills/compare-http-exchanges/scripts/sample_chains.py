#!/usr/bin/env python3
"""sample_chains.py PERF.data BINARY PATTERN: the share of the samples whose chain of inlined functions matches PATTERN
(a regex over function names and source paths, as `collections/btree`), and the chains which weigh most.

`perf report --sort sym` names the function which holds an instruction, so what is inlined (a map's look-up, a queue's
push) shows nowhere. BINARY has line tables (`CARGO_PROFILE_QUICK_DEBUG=line-tables-only cargo build --profile quick`;
shipped builds have none) and is the one which was sampled, as with `RECORD=DIR saturate.py`. The shares are of all
samples, the kernel's and the libraries' included."""
import collections
import glob
import re
import subprocess
import sys

data, binary, pattern = sys.argv[1], sys.argv[2], re.compile(sys.argv[3])
perf = next(iter(sorted(glob.glob("/usr/lib/linux-tools/*/perf"))), "perf")


def script(*args):
    return subprocess.run([perf, "script", "-i", data, *args, "-F", "ip,dso"], capture_output=True, text=True,
                          check=True).stdout.splitlines()


name = binary.rsplit("/", 1)[-1]
base = None
for line in script("--show-mmap-events"):
    mapped = re.search(r"PERF_RECORD_MMAP2? .*?\[(0x[0-9a-f]+)\(0x[0-9a-f]+\) @ (0x[0-9a-f]+|0) .*r-xp (\S+)", line)
    if mapped and mapped.group(3).endswith("/" + name):
        base = int(mapped.group(1), 16) - int(mapped.group(2), 16)
        break
if base is None:
    sys.exit(f"{data} has no mapping of {name}")
ips, total = collections.Counter(), 0
for line in script():
    part = line.split()
    if len(part) == 2:
        total += 1
        if part[1].endswith(f"/{name})"):
            ips[int(part[0], 16) - base] += 1
addresses = list(ips)
out = subprocess.run(["addr2line", "-a", "-f", "-i", "-C", "-e", binary], input="\n".join(map(hex, addresses)),
                     capture_output=True, text=True, check=True).stdout
chains = []
for line in out.splitlines():
    if re.fullmatch(r"0x[0-9a-f]+", line):
        chains.append([])
    else:
        chains[-1].append(line)
found = collections.Counter()
for address, chain in zip(addresses, chains):
    if any(pattern.search(line) for line in chain):
        # Names are the even lines; the innermost comes first.
        found[" < ".join(part[:80] for part in chain[0::2][:5])] += ips[address]
print(f"{total} samples, {100 * sum(ips.values()) / total:.1f}% in {name}, {100 * sum(found.values()) / total:.2f}% match")
for chain, count in found.most_common(15):
    print(f"{100 * count / total:6.2f}%  {chain}")
