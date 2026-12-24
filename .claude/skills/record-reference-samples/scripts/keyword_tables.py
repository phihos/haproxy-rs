#!/usr/bin/env python3
"""Every fetch, converter and ACL keyword of the reference, read out of the running binary with gdb.

    keyword_tables.py REFERENCE_DIR > crates/hap-sample/tests/data/keywords.tsv

One line each: `fetch name min args output use checked`, `conv name min args input output checked` and
`acl name fetch matching-method`, in the words of the Rust types. tests/keywords.rs compares the registry with it.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ARGS = "STOP Sint Str Id Ipv4 Mask4 Ipv6 Mask6 Time Size Fe Be Tab Srv Usr Map Reg Var PbufFnum Ptr".split()
TYPES = "Any Same Bool Sint Addr Ipv4 Ipv6 Str Bin Meth".split()
METHODS = "Found Bool Int Ip Bin Len Str Beg Sub Dir Dom End Reg Regm".split()

DUMP = r'''
import gdb, json
gdb.execute("set pagination off")
gdb.execute("break exit")
gdb.execute("run -c -f %(cfg)s", to_string=True)

def lists(head, kind):
    pointer = gdb.lookup_type("struct " + kind)
    offset = [f.bitpos // 8 for f in pointer.fields() if f.name == "list"][0]
    end = gdb.parse_and_eval("&%%s.list" %% head)
    at = end.dereference()["n"]
    while int(at) != int(end):
        words = gdb.Value(int(at) - offset).cast(pointer.pointer())["kw"]
        i = 0
        while int(words[i]["kw"]):
            yield words[i]
            i += 1
        at = at.dereference()["n"]

def text(v):
    return v.string() if int(v) else None

out = []
for e in lists("sample_fetches", "sample_fetch_kw_list"):
    out.append(["fetch", text(e["kw"]), int(e["arg_mask"]), int(e["out_type"]), int(e["use"]), int(e["val_args"]) != 0])
for e in lists("sample_convs", "sample_conv_kw_list"):
    out.append(["conv", text(e["kw"]), int(e["arg_mask"]), int(e["in_type"]), int(e["out_type"]), int(e["val_args"]) != 0])
for e in lists("acl_keywords", "acl_kw_list"):
    out.append(["acl", text(e["kw"]), text(e["fetch_kw"]), int(e["match_type"])])
json.dump(out, open("%(out)s", "w"))
gdb.execute("kill")
'''


def arguments(mask: int) -> tuple[int, str]:
    """`arg_mask`: the mandatory count in four bits, then five for each type."""
    least, mask, types = mask & 15, mask >> 4, []
    while mask & 31:
        types.append(ARGS[mask & 31])
        mask >>= 5
    return least, ",".join(types) or "-"


def main() -> None:
    reference = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as work:
        cfg, out, script = (Path(work) / n for n in ("k.cfg", "out.json", "dump.py"))
        cfg.write_text("listen l\n\tbind 127.0.0.1:18999\n")
        script.write_text(DUMP % {"cfg": cfg, "out": out})
        subprocess.run(["gdb", "-q", "-batch", "-x", script, reference / "haproxy"], check=True, capture_output=True)
        lines = []
        for row in json.loads(out.read_text()):
            kind, name = row[0], row[1]
            if kind == "acl":
                # a keyword without a fetch of its own name uses the one named like it
                lines.append((kind, name, row[2] or name, METHODS[row[3]]))
                continue
            least, types = arguments(row[2])
            checked = "checked" if row[5] else "-"
            if kind == "fetch":
                lines.append((kind, name, least, types, TYPES[row[3]], row[4], checked))
            else:
                lines.append((kind, name, least, types, TYPES[row[3]], TYPES[row[4]], checked))
    for line in sorted(lines, key=lambda x: (x[0], x[1])):
        print(*line, sep="\t")


if __name__ == "__main__":
    main()
