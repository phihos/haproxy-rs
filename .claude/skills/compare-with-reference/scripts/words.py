#!/usr/bin/env python3
"""Put words the parser is unlikely to expect into every argument position of every keyword, and compare `-c`.

The keywords are those of the reference (`-dKall`), the arguments to start from are those upstream's test suite gives
them. A word is raw bytes (control characters, 0x7f-0xff, broken UTF-8), quotes, backslashes, something very long or
nothing at all; it replaces an argument, is stuck to one, goes inside its parentheses or follows the line. Standard
error, standard output (as bytes) and the exit status must be equal.

    python3 words.py REFERENCE_DIR OURS [--start N] [--seconds S] [--only REGEX] [--keep DIR]

Cases are numbered in a fixed random order, so `--start` goes on where a run stopped (it prints where). Cases the
reference crashes on or never returns from are counted apart. With `--keep` one case of each way of differing is kept.

The texts of invalid regular expressions differ until the item `regex-pcre2` is in.
"""
from __future__ import annotations

import argparse
import collections
import random
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "catch-up" / "scripts"))
import strict  # noqa: E402

WORDS = [b"\x01", b"a\x02b", b"\x1b[0m", b"\x7f", b"\x80", b"\xe9", b"x\xffy", b"caf\xc3\xa9", b"\xc3", b"\xed\xa0\x80",
         b"\x0b", b"\x0c1", b"1\xe9", b'"', b"'", b'""', b"''", b'"\xe9 \x01"', b"'a b'", b'a"b', b"\\", b"a\\",
         b"\\x00", b"a\\x00b", b"\\x01\\xff", b"\\ ", b"\\#", b"#", b"$HOME", b'"$\xe9"', b"%[\xe9]", b"%\xe9",
         b"a" * 300, b"\xe9" * 70, b"9" * 40, b"A" * 20000, b"-\x01", b"1s\xe9", b"a,\xe9", b"proc.\xe9",
         b"txn.a\x01", b"{", b"\xe9}", b"(\xe9)", b"str(\xe9)", b"int(1\xe9)"]

NOT_TOUCHED = re.compile(rb"backing-file|shm-stats-file|/dev/|master-worker|^daemon")

PROXY = (b"listen l\n\tmode %s\n\ttimeout client 1s\n\ttimeout connect 1s\n\ttimeout server 1s\n"
         b"\tbind 127.0.0.1:20001\n")


def home(section: str) -> bytes:
    if section in ("listen", "frontend", "backend"):
        return PROXY % b"http"
    if section == "defaults":
        return b"defaults\n\tmode http\n"
    if section in strict.UNNAMED:
        return section.encode() + b"\n"
    return section.encode() + b" x\n"


def lines(reference: Path) -> list[tuple[bytes, list[bytes]]]:
    """(what precedes, the words of the line) for every keyword and every kind of line of the test suite."""
    seen: dict[tuple, tuple[bytes, list[bytes]]] = {}
    keywords, fetches, converters = strict.registered(reference / "haproxy")
    examples: dict[tuple[str, str], list[list[str]]] = collections.defaultdict(list)
    for _, conf in strict.vtc_configs(reference / "reg-tests"):
        section = ""
        for line in conf.splitlines():
            words = line.split()
            if not words or words[0].startswith(("#", ".")):
                continue
            if words[0] in strict.SECTIONS and not line.startswith("\t"):
                section = words[0]
                continue
            skip = {"server": 3, "bind": 2, "default-server": 1}.get(words[0])
            kind = (section, words[0], *map(strict.shape, words[skip:skip + 2] if skip else words[1:3]))
            if kind not in seen:
                seen[kind] = (home(section), [w.encode() for w in words])
                examples[section, words[0]].append(words)
    out = list(seen.values())
    for section, keyword in keywords:
        if section not in strict.SECTIONS:
            continue
        words = [w for w in keyword.split() if not re.fullmatch(r"\+\d+|\(.*\)|\[.*\]|<.*>|\*", w)]
        words = [w.rstrip("*") for w in words]
        more = int(m[1]) if (m := re.search(r"\+(\d+)$", keyword)) else 0
        for extra in ({more} if more else {1, 3}):
            out.append((home(section), [w.encode() for w in words] + [b"1"] * extra))
    for f in fetches:
        out.append((PROXY % b"http", [b"http-request", b"set-header", b"x", f"%[{f}(a,b,c)]".encode()]))
        out.append((PROXY % b"http", [b"http-request", b"deny", b"if", b"{", f.encode() + b"(a)", b"-m", b"str", b"x", b"}"]))
    for c in converters:
        out.append((PROXY % b"http", [b"http-request", b"set-header", b"x", f"%[str(a),{c}(b,c)]".encode()]))
        out.append((PROXY % b"http", [b"http-request", b"set-var(txn.a)", f"str(a),{c}(1)".encode()]))
    return [(h, w) for h, w in out if not NOT_TOUCHED.search(b" ".join(w))]


def cases(found: list[tuple[bytes, list[bytes]]]):
    """(line, position, how, word), in an order which spreads any stretch over all of them."""
    out = []
    for at, (_, words) in enumerate(found):
        for position in range(1, len(words) + 1):
            out.append((at, position, "instead"))
            if position == len(words):
                continue
            out.append((at, position, "after"))
            if b"(" in words[position]:
                out.append((at, position, "inside"))
    out = [(*case, word) for case in out for word in range(len(WORDS))] + [
        (at, position, "instead", -1) for at, (_, words) in enumerate(found) for position in range(1, len(words) + 1)]
    random.Random(1).shuffle(out)
    return out


def build(found, case) -> bytes:
    at, position, how, word = case
    before, words = found[at]
    words = list(words)
    new = WORDS[word] if word >= 0 else b'""'
    if position == len(words):
        words.append(new)
    elif how == "instead":
        words[position] = new
    elif how == "after":
        words[position] += new
    else:
        head, _, tail = words[position].partition(b"(")
        first = re.match(rb"[^,)]*", tail)[0]
        words[position] = head + b"(" + new + tail[len(first):]
    return before + b"\t" + b" ".join(words) + b"\n"


NOISE = [(rb"\(\d+\)", b"(PID)"), (rb"(?m)^.*path to executable is .*\n", b""), (rb"(?m)^.*haproxy version is .*\n", b""),
         (rb"(?m)^\d{10}\.\d{6} ", b"TIME ")]


def observe(exe: Path, directory: Path) -> tuple[object, bytes]:
    def limit() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
    try:
        p = subprocess.run([exe, "-c", "-f", "h.cfg"], cwd=directory, stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=10, preexec_fn=limit, env={"PATH": "/usr/bin:/bin", "HOME": "/"})
    except subprocess.TimeoutExpired:
        return "timeout", b""
    text = p.stderr + b"--- stdout\n" + p.stdout
    for pattern, repl in NOISE:
        text = re.sub(pattern, repl, text)
    return p.returncode, text


def kind_of(a: tuple, b: tuple) -> tuple:
    """What makes two differences the same one."""
    ours, theirs = b[1].split(b"\n"), a[1].split(b"\n")
    first = next(((x, y) for x, y in zip(theirs + [b""], ours + [b""]) if x != y), (b"", b""))
    plain = tuple(re.sub(rb"\[[^]]*\]|'[^']*'|[0-9]+|[^ -~]+|a{8,}|A{8,}", b"_", x)[:90] for x in first)
    return a[0], b[0], plain


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("reference", type=Path)
    parser.add_argument("ours", type=Path)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--seconds", type=float, default=60)
    parser.add_argument("--only", help="keywords to take, matched against the line's words")
    parser.add_argument("--keep", type=Path)
    args = parser.parse_args()
    reference, ours = args.reference.resolve(), args.ours.resolve()
    found = lines(reference)
    if args.only:
        found = [(h, w) for h, w in found if re.search(args.only.encode(), b" ".join(w))]
    todo = cases(found)
    work = Path(tempfile.mkdtemp(prefix="words-"))
    deadline = time.monotonic() + args.seconds
    workers = 2

    def share(k: int):
        directory = work / str(k)
        counts, differ, n = collections.Counter(), {}, args.start + k
        while n < len(todo) and time.monotonic() < deadline:
            config = build(found, todo[n])
            shutil.rmtree(directory, ignore_errors=True)  # what a case wrote must not change the next one
            directory.mkdir()
            (directory / "h.cfg").write_bytes(config)
            a = observe(reference / "haproxy", directory)
            if a[0] == "timeout" or a[0] < 0:
                counts["reference crashes or hangs"] += 1
                b = observe(ours, directory)
                counts["of those ours too"] += b[0] == "timeout" or b[0] < 0
                if args.keep:
                    args.keep.mkdir(parents=True, exist_ok=True)
                    (args.keep / f"crash-{n}.cfg").write_bytes(config)
            else:
                b = observe(ours, directory)
                counts["cases"] += 1
                counts["reference accepts"] += a[0] == 0
                if a != b:
                    counts["differ"] += 1
                    key = kind_of(a, b)
                    previous = differ.get(key, (0, None, None, None, None))
                    if previous[1] is None or len(config) < len(previous[2]):
                        previous = (previous[0], n, config, a, b)
                    differ[key] = (previous[0] + 1, *previous[1:])
            n += workers
        return counts, differ, n

    with ThreadPoolExecutor(workers) as pool:
        parts = list(pool.map(share, range(workers)))
    shutil.rmtree(work, ignore_errors=True)
    counts = sum((p[0] for p in parts), collections.Counter())
    differ: dict = {}
    for part in parts:
        for key, value in part[1].items():
            old = differ.get(key)
            differ[key] = value if old is None else (old[0] + value[0], *min(old[1:], value[1:], key=lambda v: len(v[1])))
    print(f"{len(found)} lines, {len(todo)} cases; from {args.start} to {min(p[2] for p in parts)}: " +
          ", ".join(f"{v} {k}" for k, v in counts.items()) + f", {len(differ)} ways of differing")
    if args.keep:
        args.keep.mkdir(parents=True, exist_ok=True)
    for count, n, config, a, b in sorted(differ.values(), key=lambda v: -v[0]):
        print(f"== case {n}, {count} like it, exit {a[0]} / {b[0]}: {config.splitlines()[-1][:120]!r}")
        theirs, mine = a[1].split(b"\n"), b[1].split(b"\n")
        shown = [(x, y) for x, y in zip(theirs + [b""] * len(mine), mine + [b""] * len(theirs)) if x != y][:1]
        for x, y in shown:
            print(f"   ref  {x[-200:]!r}\n   ours {y[-200:]!r}")
        if args.keep:
            (args.keep / f"{n}.cfg").write_bytes(config)


if __name__ == "__main__":
    main()
