#!/usr/bin/env python3
"""Resident bytes an entry of a stick table takes, by the shape of its keys and data.

    entry_mem.py SHAPE BINARY...        ENTRIES=n (1060000)

SHAPE: str ip int ipv6 str23 str65 big peers peersbig. Each binary is filled over its CLI, then `show table` walks
all of it (what is only made for a walk shows in the second figure). Give the reference and ours, release or quick
builds; the figures do not move with the load. Growth by doubling makes them depend on ENTRIES: 930000 too.
"""
import os, resource, sys, time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cost  # noqa: E402

resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
EIGHT = "gpc0,conn_cnt,http_req_cnt,http_req_rate(10s),bytes_in_cnt,bytes_out_cnt,conn_rate(10s),gpt0"
SHAPES = {  # type, data, key of i, shared with peers
    "str": ("string len 32", "gpc0", lambda i: b"key-%08d" % i, False),
    "ip": ("ip", "gpc0", lambda i: b"10.%d.%d.%d" % (i >> 16 & 255, i >> 8 & 255, i & 255), False),
    "int": ("integer", "gpc0", lambda i: b"%d" % i, False),
    "ipv6": ("ipv6", "gpc0", lambda i: b"2001:db8::%x:%x" % (i >> 16, i & 0xffff), False),
    "str23": ("string len 32", "gpc0", lambda i: b"key-%019d" % i, False),
    "str65": ("string len 80", "gpc0", lambda i: b"key-%061d" % i, False),
    "big": ("string len 80", EIGHT, lambda i: b"key-%061d" % i, False),
    "peers": ("string len 32", "gpc0", lambda i: b"key-%08d" % i, True),
    "peersbig": ("string len 80", EIGHT, lambda i: b"key-%061d" % i, True),
}


def resident(process):
    with open(f"/proc/{process.pid}/statm") as f:
        return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")


def main():
    shape, entries = sys.argv[1], int(os.environ.get("ENTRIES", 1_060_000))
    kind, data, key, shared = SHAPES[shape]
    peers = " peers p" if shared else ""
    for binary in map(os.path.abspath, sys.argv[2:]):
        table = f"backend t\n stick-table type {kind} size 2m expire 30m store {data}{peers}\n"
        nodes = cost.Nodes(binary, "AB", table)
        try:
            nodes.start("A")
            time.sleep(0.3)
            before = resident(nodes.proc["A"])
            nodes.feed("A", [b"set table t key %s data.gpc0 1\n" % key(i) for i in range(entries)])
            used = nodes.used("A")
            filled = (resident(nodes.proc["A"]) - before) / used
            began = time.time()
            nodes.cli("A", "show table t data.gpc0 gt 5")
            took = time.time() - began
            walked = (resident(nodes.proc["A"]) - before) / used
            print(f"{shape} {binary}: used {used}, {filled:.0f} B an entry, {walked:.0f} after a walk of {took:.2f} s", flush=True)
        finally:
            nodes.close()


if __name__ == "__main__":
    main()
