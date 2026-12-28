#!/usr/bin/env python3
"""The tests of the reference which the gates leave out: REGTEST_TYPE=broken, or REGTEST_EXTRA (clients of their own).

    python3 -B .claude/skills/catch-up/left_out_tests.py <our binary>

Runs each with both binaries, one after the other, and prints which pass. No gate counts them, so look here at each retrospective:
one which passes with the reference alone needs an item or a line in docs/DEVIATIONS.md. Checks for the version of OpenSSL are
taken out, as ours fails them whatever it can do.
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
UPSTREAM = (ROOT / "../upstream/ref").resolve()
if not UPSTREAM.exists():
    UPSTREAM = Path("/home/user/upstream/ref")
binaries = {"reference": UPSTREAM / "haproxy", "ours": Path(sys.argv[1]).resolve()}
WORDS = {0: "pass", 77: "skipped"}


def run(binary: Path, test: Path) -> str:
    try:
        done = subprocess.run([UPSTREAM / "../bin/vtest", "-t", "40", test], cwd=UPSTREAM, capture_output=True, timeout=60,
                              env=dict(os.environ, HAPROXY_PROGRAM=str(binary)))
    except subprocess.TimeoutExpired:
        return "timeout"
    return WORDS.get(done.returncode, "FAIL")


alone = 0
with tempfile.TemporaryDirectory() as place:
    for test in sorted((UPSTREAM / "reg-tests").glob("**/*.vtc")):
        text = test.read_text(errors="replace")
        kind = re.search(r"#\s*REGTEST_TYPE=(\S+)", text)
        if (kind is None or kind[1] in ("default", "bug", "devel", "slow")) and "REGTEST_EXTRA" not in text:
            continue
        copy = Path(place) / test.name
        copy.write_text(re.sub(r"(?m)^feature cmd .*OpenSSL \d.*\n", "", text).replace("${testdir}", str(test.parent)))
        results = {name: run(binary, copy) for name, binary in binaries.items()}
        differs = results["reference"] == "pass" != results["ours"]
        alone += differs
        print(f"{test.relative_to(UPSTREAM)}: {results['reference']} / {results['ours']}{'  <-- ours only' if differs else ''}", flush=True)
print(f"{alone} pass with the reference alone")
