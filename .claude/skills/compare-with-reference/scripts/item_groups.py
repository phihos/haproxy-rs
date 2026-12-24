#!/usr/bin/env python3
"""The strictness groups of a work item in one run (`strict.py` takes a single prefix).

Usage: item_groups.py ITEM [PREFIX...]

Compares target/debug/haproxy on every case of the item's `strict` prefixes and of those given, shows the first
differences and names the prefixes which have no case.
"""
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / ".claude/skills/catch-up/scripts"))
import strict  # noqa: E402


def main():
    where = subprocess.run([sys.executable, "-B", str(ROOT / ".claude/skills/catch-up/scripts/port.py"), "where"],
                           capture_output=True, text=True, check=True, cwd=ROOT).stdout
    reference = pathlib.Path(re.search(r"C reference.*: (\S+)", where).group(1))
    item = tomllib.loads((ROOT / f"port/items/{sys.argv[1]}.toml").read_text())
    prefixes = tuple(item.get("strict", []) + sys.argv[2:])
    answers = strict.expected(reference)[1]
    names = {n for n in answers if n.startswith(prefixes)}
    result = strict.compare(names, reference, ROOT / "target/debug/haproxy")
    different = {n: d for n, d in result.items() if d}
    for name, difference in list(different.items())[:10]:
        print(f"=== {name}\n{difference}\n")
    print(f"{len(result) - len(different)} of {len(result)} identical")
    for prefix in prefixes:
        if not any(n.startswith(prefix) for n in answers):
            print(f"no case: {prefix}")


if __name__ == "__main__":
    main()
