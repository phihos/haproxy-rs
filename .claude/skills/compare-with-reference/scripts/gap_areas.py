#!/usr/bin/env python3
"""Which area of the configuration keeps strictness cases from being identical?

    python3 -B gap_areas.py <our binary>          some minutes; run it in the background

port/parity/strictness-gaps.json counts by the line a case was made from (listen, use_backend). This sorts the cases that differ by the keyword ours
refuses: "alone" are those where no other area shows, and what no pattern below knows is printed at the end. Add a pattern when an area is new.
"""
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / ".claude/skills/catch-up/scripts"))
import port  # noqa: E402
import strict  # noqa: E402

AREAS = [
    ("log sections", r"log-profile|'ring'|log-forward|proxy mode 'log'|do-log action|dgram-bind|'maxlen'|'format'|'size'"),
    ("decompression", r"decomp"), ("fastcgi", r"fcgi"), ("spoe", r"spoe|proxy mode 'spop'"), ("acme", r"acme"), ("jwt globals", r"'jwt\."),
    ("crt-store", r"crt-store|crt-base|key-base|'load'"), ("peers", r"'peers'|'peer'"), ("resolvers", r"resolv|'nameserver'|do-resolve"),
    ("QUIC server", r"QUIC"), ("Lua", r"Lua"), ("stats-file", r"stats-file"), ("ocsp", r"ocsp"),
]


def main() -> None:
    if Path(sys.argv[1]).name != "haproxy":
        sys.exit("the binary must be called haproxy: its name is part of the messages (copy it into a directory of its own)")
    differ = {n: d for n, d in strict.compare(None, port.REFERENCE, Path(sys.argv[1]).resolve()).items() if d}
    alone, needed, rest = Counter(), Counter(), Counter()
    for text in differ.values():
        reference, _, ours = text.partition("--- ours")
        known = set(reference.splitlines())
        extra = [line for line in ours.splitlines() if line not in known and line.startswith(("[ALERT", "[WARN"))]
        areas = {next((a for a, p in AREAS if re.search(p, line)), None) for line in extra} - {None}
        if not areas:
            rest[re.sub(r"\[[^\]]*:\d+\]|\d+", "#", extra[0])[:150] if extra else "nothing extra"] += 1
        needed.update(areas)
        if len(areas) == 1:
            alone.update(areas)
    print(len(differ), "cases differ")
    for area, count in needed.most_common():
        print(f"{area:16} {count:5}, alone {alone[area]:5}")
    for text, count in rest.most_common(15):
        print(f"{count:5} {text}")


if __name__ == "__main__":
    main()
