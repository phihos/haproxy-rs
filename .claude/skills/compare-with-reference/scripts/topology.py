#!/usr/bin/env python3
"""Random processor topologies for both binaries: a fake /sys/devices/system bound over the real one.

  topology.py FIRST LAST            compare `-dD -c` for seeds FIRST..LAST (needs root, unshare, taskset)
  topology.py --show SEED           print the tree of one seed and what the reference's `-dc` makes of it

The configurations vary the thread keywords, `cpu-map`, `cpu-policy` and `cpu-set`.

Only as many processors as the host has can be bound, so groups of more than 16 threads are not reached.
"""
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from compare import ROOT, reference

N = os.cpu_count()


def w(root,path,text):
    p=os.path.join(root,path); os.makedirs(os.path.dirname(p),exist_ok=True)
    open(p,'w').write(text+'\n')
def parts(r):
    lab=[r.randrange(r.choice([1,2,3,4])) for _ in range(N)]
    return [','.join(str(j) for j in range(N) if lab[j]==lab[i]) for i in range(N)]
def tree(r,root):
    shutil.rmtree(root,ignore_errors=True)
    online=list(range(N)) if r.random()<0.7 else sorted(r.sample(range(N),r.randrange(1,N+1)))
    w(root,'cpu/online',','.join(map(str,online)))
    levels=[l for l in (1,2,3,4) if r.random()<{1:.5,2:.6,3:.6,4:.15}[l]]
    cache={l:parts(r) for l in levels}
    sib=parts(r) if r.random()<0.8 else None
    clus=parts(r) if r.random()<0.6 else None
    pkg=parts(r) if r.random()<0.4 else None
    capa=r.choice([None,'cpu_capacity','cpufreq/scaling_max_freq','acpi_cppc/nominal_perf'])
    speeds=r.choice([[1024,400],[1000,960],[3000000,2000000],[100,79],[50,100],[200,250]])
    for i in range(N):
        d='cpu/cpu%d'%i; os.makedirs(os.path.join(root,d),exist_ok=True)
        for k,l in enumerate(levels):
            w(root,'%s/cache/index%d/level'%(d,k),str(l))
            w(root,'%s/cache/index%d/shared_cpu_list'%(d,k),cache[l][i])
        if sib: w(root,d+'/topology/thread_siblings_list',sib[i])
        if clus: w(root,d+'/topology/cluster_cpus_list',clus[i])
        if pkg: w(root,d+'/topology/package_cpus_list',pkg[i])
        if capa: w(root,d+'/'+capa,str(r.choice(speeds)))
    if r.random()<0.3:
        lab=parts(r); seen=[]
        for s in lab:
            if s not in seen: seen.append(s)
        for n,s in enumerate(seen): w(root,'node/node%d/cpulist'%n,s)
def thread_lines(r):
    """nbthread and friends, `thread-group`, `cpu-map`, `cpu-policy`, `cpu-set`."""
    out = ""
    if r.random() < 0.35:
        out += f"  nbthread {r.choice([1, 2, 3, 4, 8, 17, 70])}\n"
    if r.random() < 0.25:
        out += f"  thread-groups {r.choice([1, 2, 3, 8])}\n"
    if r.random() < 0.1:
        out += f"  max-threads-per-group {r.choice([1, 2, 3, 64])}\n"
    if r.random() < 0.15:
        out += f"  thread-hard-limit {r.choice([1, 2, 3, 6])}\n"
    for _ in range(r.choice([0] * 7 + [1, 2, 3])):
        first = r.choice([1, 1, 2, 3, 5])
        out += f"  thread-group {r.choice([1, 1, 2, 2, 3])} {first}-{first + r.choice([0, 1, 2, 4])}\n"
    if r.random() < 0.25:
        for _ in range(r.choice([1, 2])):
            target = r.choice(["1", "1/1", "1/2-3", "1/all", "auto:1/1-4", "1/odd", "2/1", "1/1-", "all"])
            out += f"  cpu-map {target} {r.choice(['0', '0-1', '0-3', '1 2', '3', '4-7', '0,2', '0-'])}\n"
    if r.random() < 0.5:
        names = ["none", "performance", "efficiency", "resource", "group-by-ccx", "group-by-2-ccx",
                 "group-by-3-ccx", "group-by-cluster", "group-by-2-clusters", "group-by-4-clusters",
                 "first-usable-node"]
        out += f"  cpu-policy {r.choice(names)}{r.choice(['', '', ' threads-per-core 1'])}\n"
    if r.random() < 0.1:
        out += f"  cpu-affinity {r.choice(['per-core', 'per-group', 'per-group loose', 'per-thread', 'per-ccx'])}\n"
    for _ in range(r.choice([0] * 6 + [1, 2])):
        kind = r.choice(["cpu", "node", "cluster", "core", "thread"])
        out += f"  cpu-set {r.choice(['drop', 'only'])}-{kind} {r.choice(['0', '1', '0-1', '2,3', '0-3'])}\n"
    if r.random() < 0.05:
        out += "  cpu-set reset\n"
    if r.random() < 0.08:
        out += "  no numa-cpu-mapping\n"
    return out


def run(exe, root, cfg, affinity, *args):
    cmd = ["unshare", "-m", "sh", "-c", 'mount --bind "$1" /sys/devices/system && shift && exec "$@"', "x",
           root, "taskset", "-c", affinity, str(exe), *args, "-c", "-f", cfg]
    p = subprocess.run(cmd, capture_output=True, timeout=10)
    text = (p.stderr + b"|" + p.stdout).decode()
    return p.returncode, re.sub(r"\(\d+\)", "(P)", text).replace(str(exe), "BIN")


def case(seed, root, cfg):
    r = random.Random(seed)
    tree(r, root)
    Path(cfg).write_text("global\n  stats socket abns@topology\n" + thread_lines(r))
    if r.random() < 0.6:
        return f"0-{N - 1}"
    return ",".join(map(str, sorted(r.sample(range(N), r.randrange(1, N + 1)))))


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root, cfg = f"{tmp}/sys", f"{tmp}/c.cfg"
        if sys.argv[1] == "--show":
            affinity = case(int(sys.argv[2]), root, cfg)
            subprocess.run(["grep", "-r", ".", "."], cwd=root)
            print("taskset", affinity, Path(cfg).read_text())
            print(run(reference(), root, cfg, affinity, "-dc")[1])
            return
        ref, ours, bad = reference(), ROOT / "target/debug/haproxy", 0
        for seed in range(int(sys.argv[1]), int(sys.argv[2])):
            affinity = case(seed, root, cfg)
            a, b = (run(exe, root, cfg, affinity, "-dD") for exe in (ref, ours))
            if a != b:
                bad += 1
                if bad < 4:
                    print("seed", seed, affinity, Path(cfg).read_text(), "\nref", a, "\nours", b)
        print("differences:", bad)


if __name__ == "__main__":
    main()
