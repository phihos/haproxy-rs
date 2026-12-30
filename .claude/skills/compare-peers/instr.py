#!/usr/bin/env python3
"""Instructions of a node which learns a table, or of the one which teaches it, under callgrind; the other node is
the reference. Release builds (they keep their symbols): the figures do not move with the load of the machine.

    instr.py learn|teach REFERENCE BINARY OUT [ENTRIES]      SHARDS=1: the learner takes one of two shards
    callgrind_annotate OUT
"""
import os, subprocess, sys, time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cost  # noqa: E402

role, reference, binary, out = sys.argv[1], *map(os.path.abspath, sys.argv[2:5])
count = int(sys.argv[5]) if len(sys.argv) > 5 else 100_000
shards = bool(os.environ.get("SHARDS"))


class Nodes(cost.Nodes):
    under = None

    def start(self, node, more=()):
        cfg = f"{self.d}/{node}.cfg"
        text = open(cfg).read()
        if "chroot" not in text:
            # As root the process makes a chroot of its own, where callgrind cannot write its file.
            open(cfg, "w").write(text.replace("global\n", "global\n chroot /\n"))
        under = (role == "learn") == (node == "B")
        self.binary = binary if under else reference
        real = subprocess.Popen

        def wrap(args, **kw):
            if under and args[0] == binary:
                args = ["valgrind", "--tool=callgrind", "--instr-atstart=no", f"--callgrind-out-file={out}", *args]
            return real(args, **kw)
        cost.subprocess.Popen = wrap
        try:
            process = super().start(node, more)
        finally:
            cost.subprocess.Popen = real
        if under:
            self.under = process
            if role == "learn":
                count_from_now(process)
        return process


def count_from_now(process, on="on"):
    subprocess.run(["callgrind_control", "-i", on, str(process.pid)], stdout=subprocess.DEVNULL)


nodes = Nodes(reference, "AB", cost.table_of("t", "gpc0,conn_cnt,http_req_rate(10s)"), shards)
try:
    nodes.start("A")
    cost.fill(nodes, "A", ["t"], count)
    time.sleep(8)
    if role == "teach":
        count_from_now(nodes.under)
    nodes.start("B")
    took, used = cost.learn(nodes, "B", count // 2 if shards else count, 150)
    time.sleep(3)
    print("learnt", used, "in", took)
    count_from_now(nodes.under, "off")
    nodes.under.terminate()
    nodes.under.wait(60)
finally:
    nodes.close()
