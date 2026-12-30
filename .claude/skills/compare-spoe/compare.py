#!/usr/bin/env python3
"""Run drive.py with two binaries and show the cases which differ.

  compare.py <reference haproxy> <ours> [case-name-prefix...]

Lists their names; with one case name given in full, shows its diff.
"""
import difflib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def transcripts(binary, wanted):
    out = subprocess.run([sys.executable, os.path.join(HERE, "drive.py"), binary] + wanted,
                         capture_output=True, text=True).stdout
    # C gives back a connection's share of the server a little later.
    out = re.sub(r"used_conn_cur=\d+", "used_conn_cur=X", out)
    return {block.split("\n")[0]: block.split("\n") for block in re.split(r"^== ", out, flags=re.M)[1:]}


def main():
    reference, ours, wanted = sys.argv[1], sys.argv[2], sys.argv[3:]
    a, b = transcripts(reference, wanted), transcripts(ours, wanted)
    different = [name for name in a if a[name] != b.get(name)]
    print("%d of %d cases differ: %s" % (len(different), len(a), " ".join(different)))
    if os.environ.get("SPOE_RANDOM") or os.environ.get("SPOE_STRAY"):
        # The point: the agent of the reference got a NOTIFY.
        print("SAMPLE " + json.dumps({"cases": list(a), "differ": different, "crashed": [n for n in a if "alive False" in a[n] and "no start" not in a[n]],
                                      "reached": [n for n in a if any(" NOTIFY " in line for line in a[n])]}))
    if len(wanted) == 1 and wanted[0] in different:
        print("\n".join(difflib.unified_diff(a[wanted[0]], b.get(wanted[0], []), "ref", "ours", lineterm="")))


if __name__ == "__main__":
    main()
