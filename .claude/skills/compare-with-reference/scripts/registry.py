#!/usr/bin/env python3
"""The keywords and section names of the reference in the order C registers them, which decides ties between
"did you mean" suggestions. Needs gdb and a reference binary with symbols.

    registry.py REFERENCE_DIR [SECTION_NUMBER]      SECTION_NUMBER: CFG_* of cfgparse.h (default 1, global)

Prints two lines: `KW ...` for the keywords of that section and `SEC ...` for the section names (repeats are
harmless: only the first of equal candidates wins).
"""
import pathlib
import subprocess
import sys
import tempfile

WALK = r"""
import gdb
def entries(head, type_name):
    kind = gdb.lookup_type(type_name)
    offset = [f.bitpos // 8 for f in kind.fields() if f.name == "list"][0]
    end = int(head.address)
    node = head["n"]
    while int(node) != end:
        yield gdb.Value(int(node) - offset).cast(kind.pointer()).dereference()
        node = node.dereference()["n"]
names = []
for table in entries(gdb.parse_and_eval("cfg_keywords.list"), "struct cfg_kw_list"):
    i = 0
    while int(table["kw"][i]["kw"]) != 0:
        if int(table["kw"][i]["section"]) == SECTION:
            names.append(table["kw"][i]["kw"].string())
        i += 1
print("KW " + " ".join(names))
print("SEC " + " ".join(s["section_name"].string() for s in entries(gdb.parse_and_eval("sections"), "struct cfg_section")))
"""

reference = pathlib.Path(sys.argv[1]).resolve()
section = int(sys.argv[2]) if len(sys.argv) > 2 else 1
with tempfile.TemporaryDirectory() as tmp:
    directory = pathlib.Path(tmp)
    (directory / "walk.py").write_text(f"SECTION = {section}\n{WALK}")
    # An unknown word makes the parser look for a suggestion: stop there, with both lists complete.
    (directory / "bad.cfg").write_text("global\n  zzz\n")
    out = subprocess.run(["gdb", "-batch", "-ex", "break cfg_find_best_match", "-ex", "run -c -f bad.cfg",
                          "-ex", "source walk.py", str(reference / "haproxy")],
                         cwd=directory, capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout
print("\n".join(line for line in out.splitlines() if line.startswith(("KW ", "SEC "))))
