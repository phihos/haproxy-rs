"""Third oracle: is the configuration parser exactly as strict as the reference's?

Thousands of small configurations are derived from the reference itself, so nobody has to think of them:

- vtc    every configuration of upstream's test suite, also with -dD (diagnostic warnings)
- mut    each kind of line in those, broken in turn: argument missing, extra or absurd, keyword misspelled, line repeated
- kw     every registered keyword: without argument, with wrong ones, with too many, in a section it does not belong to
- fetch, conv   every sample fetch and converter: without arguments, with wrong ones, with too many

Exit code and complete output of `-c` must be equal. What the reference answers is recorded once per version.

    python3 strict.py REFERENCE_DIR OURS [PREFIX]        differences, for all cases whose name starts with PREFIX
    python3 strict.py REFERENCE_DIR --show NAME          one case, and what the reference says
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import configs

SECTIONS = ("global defaults frontend backend listen userlist mailers namespace_list traces healthcheck http-hardening ring acme "
            "cache spoe-agent spoe-group spoe-message fcgi-app peers log-forward log-profile loggers http-errors crt-store "
            "resolvers program").split()
UNNAMED = {"global", "traces", "namespace_list", "crt-store", "http-hardening"}
PROXY = "listen l\n\tmode http\n\ttimeout client 1s\n\ttimeout connect 1s\n\ttimeout server 1s\n\tbind 127.0.0.1:20001\n"
WRONG = {"none": "", "word": " bogus", "minus": " -1", "zero": " 0", "many": " 1 2 3 4 5 6 7 8"}


# --- deriving the cases ----------------------------------------------------------

def vtc_configs(tests: Path) -> list[tuple[str, str]]:
    out = []
    for file in sorted(tests.rglob("*.vtc")):
        text, count = file.read_text(errors="replace"), 0
        for m in re.finditer(r"-conf(-OK|-BAD)?\s*(?=[{\"])", text):
            conf, end = vtc_word(text, m.end())
            if m[1] == "-BAD":  # the expected message comes first
                conf, end = vtc_word(text, end)
            out.append((f"{file.relative_to(tests).with_suffix('')}.{count}", concrete(conf, file.parent)))
            count += 1
    return out


def vtc_word(text: str, at: int) -> tuple[str, int]:
    """The {...} or "..." word that starts at or after `at`, and where it ends."""
    while text[at] not in '{"':
        at += 1
    if text[at] == '"':
        end = text.index('"', at + 1)
        return text[at + 1:end], end + 1
    depth, end = 1, at + 1
    while depth and end < len(text):
        depth += {"{": 1, "}": -1}.get(text[end], 0)
        end += 1
    return text[at + 1:end - 1], end


def concrete(conf: str, testdir: Path) -> str:
    """Replaces what vtest fills in at run time by fixed values."""
    ports: dict[str, int] = {}

    def port(name: str) -> str:
        return str(ports.setdefault(name, 21001 + len(ports)))

    conf = conf.replace("${testdir}", str(testdir)).replace("${tmpdir}", "/tmp/vtc")
    conf = re.sub(r"(quic\+)?fd@\$\{(\w+)\}", lambda m: f"{'quic4@' if m[1] else ''}127.0.0.1:{port(m[2])}", conf)
    conf = re.sub(r"\$\{(\w+)_sock\}", lambda m: f"127.0.0.1:{port(m[1])}", conf)
    conf = re.sub(r"\$\{(\w+)_port\}", lambda m: port(m[1]), conf)
    conf = re.sub(r"\$\{(\w+)_addr\}", "127.0.0.1", conf)
    return "\n".join(line.strip() if line.strip().split(" ")[0] in SECTIONS else "\t" + line.strip()
                     for line in conf.strip().splitlines()) + "\n"


def shape(word: str) -> str:
    """Names and numbers do not make a new kind of line, keywords and functions do."""
    word = re.split(r"[(,=]", word.strip("\"'"))[0]
    if word.startswith("%["):
        return word.rstrip("]")
    if re.fullmatch(r"-?[a-z][a-z]+([._-][a-z0-9]+)*", word):
        return word
    return "N" if word[:1].isdigit() else "W"


def mutations(found: list[tuple[str, str]]) -> dict[str, str]:
    hosts: dict[tuple, tuple[list[str], int]] = {}  # kind of line -> the shortest configuration that has one
    for _, conf in found:
        section, lines = "", conf.splitlines()
        for at, line in enumerate(lines):
            words = line.split()
            if not words or words[0].startswith(("#", ".")):
                continue
            if words[0] in SECTIONS and not line.startswith("\t"):
                section = words[0]
            skip = {"server": 3, "bind": 2, "default-server": 1}.get(words[0])  # then the options tell the kind
            kind = (section, words[0], *map(shape, words[skip:skip + 2] if skip else words[1:3]))
            if kind not in hosts or len(lines) < len(hosts[kind][0]):
                hosts[kind] = (lines, at)
    out = {}
    for (section, *kind), (lines, at) in hosts.items():
        line = lines[at]
        head, _, last = line.rpartition(" ")
        first = line.split()[0]
        broken: dict[str, list[str]] = {"extra": [line + " bogus-arg"], "twice": [line, line],
                  "typo": [line.replace(first, first[:-1] + ("x" if first[-1] != "x" else "y"), 1)]}
        if head.strip():
            broken |= {"cut": [head], "minus": [head + " -1"], "huge": [head + " 99999999999999999999"]}
        for how, new in broken.items():
            out[name("mut", f"{section}.{'.'.join(kind)}.{how}", "\n".join(new))] = "\n".join(lines[:at] + new + lines[at + 1:]) + "\n"
    return out


def registered(exe: Path) -> tuple[list[tuple[str, str]], list[str], list[str]]:
    listed = subprocess.run([exe, "-dKall", "-q", "-c", "-f", "/dev/null"], stdout=subprocess.PIPE, text=True).stdout
    topic, section, keywords, fetches, converters = "", "", [], [], []
    for line in listed.splitlines():
        if line.startswith("# List of registered"):
            topic = line
        elif "configuration" in topic:
            if not line.startswith("\t"):
                section = line.strip()
            elif section:
                line = re.sub(r"\s*(\[.*\]|\+\d+|\(\d+\)|\*)\s*$", "", line.strip())
                keywords.append((section, line.replace("<addr>", "127.0.0.1:20002", 1 if line.startswith("bind") else 0)
                                 .replace("<name> <addr>", "s 127.0.0.1:20003")))
        elif "converter" in topic and (m := re.match(r"([\w.\-]+)[(:]", line)):
            converters.append(m[1])
        elif "fetch" in topic and (m := re.match(r"\[.*\] ([\w.\-]+)", line)):
            fetches.append(m[1])
    return sorted(set(keywords)), sorted(set(fetches)), sorted(set(converters))


def group(case: str) -> str:
    """What a case is about, usable as a prefix: `kw:global.maxconn`, `mut:listen.server`, `conv:json`, `vtc:cache/basic`."""
    kind, what = case.split(":")[:2]
    parts = what.rsplit(".", 1)[0].split(".")
    return f"{kind}:{'.'.join(parts[:2]) if kind == 'mut' else '.'.join(parts)}"


def name(kind: str, what: str, content: str) -> str:
    return f"{kind}:{re.sub(r'[^A-Za-z0-9_.+-]+', '_', what)[:70]}:{hashlib.sha1((what + content).encode()).hexdigest()[:8]}"


def derive(reference: Path, tests: Path) -> dict[str, str]:
    found = vtc_configs(tests)
    out = {f"vtc:{n}": c for n, c in found} | {f"vtc-diag:{n}": c for n, c in found} | mutations(found)
    keywords, fetches, converters = registered(reference / "haproxy")
    for section, keyword in keywords:
        home = PROXY if section == "listen" else section + ("" if section in UNNAMED else " x") + "\n"
        if section in SECTIONS:
            for how, args in WRONG.items():
                out[name("kw", f"{section}.{keyword}.{how}", "")] = f"{home}\t{keyword}{args}\n"
        out[name("kw", f"{section}.{keyword}.elsewhere", "")] = f"{'global' if section != 'global' else 'backend b'}\n\t{keyword} 1\n"
    for f in fetches:
        for how, args in {"none": "", "empty": "()", "word": "(bogus)", "many": "(1,2,3,4,5,6,7)"}.items():
            out[name("fetch", f"{f}.{how}", "")] = f"{PROXY}\thttp-request set-header x %[{f}{args}]\n"
        out[name("fetch", f"{f}.early", "")] = f"{PROXY}\ttcp-request connection reject if {{ {f} -m found }}\n"
    for c in converters:
        for how, args in {"none": "", "empty": "()", "word": "(bogus)", "minus": "(-1)", "many": "(1,2,3,4,5,6,7)"}.items():
            out[name("conv", f"{c}.{how}", "")] = f"{PROXY}\thttp-request set-header x %[str(a),{c}{args}]\n"
    return out


# --- running them ------------------------------------------------------------------

def observe(exe: Path, case: str, directory: Path, env: dict[str, str]) -> str:
    extra = ["-dD"] if case.startswith("vtc-diag:") else []
    try:
        p = subprocess.run([exe, "-c", *extra, "-f", file_name(case)], cwd=directory, stdin=subprocess.DEVNULL, timeout=10,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={"PATH": "/usr/bin:/bin", "HOME": "/"} | env)
        text, code = p.stdout.decode(errors="replace"), p.returncode
    except subprocess.TimeoutExpired:
        text, code = "", "timeout"
    for pattern, repl in configs.NOISE:
        text = pattern.sub(repl, text)
    return f"exit={code}\n{text}"


def file_name(case: str) -> str:
    return hashlib.sha1(case.removeprefix("vtc-diag:").removeprefix("vtc:").encode()).hexdigest()[:12] + ".cfg"


def run(exe: Path, names, directory: Path, coverage: Path | None = None) -> dict[str, str]:
    names, jobs = list(names), os.cpu_count() or 4

    def share(k: int) -> dict[str, str]:  # own coverage files each, else they wait for each other's locks
        env = {"GCOV_PREFIX": str(coverage / str(k))} if coverage else {}
        return {n: observe(exe, n, directory, env) for n in names[k::jobs]}

    with ThreadPoolExecutor(jobs) as pool:
        return {n: a for part in pool.map(share, range(jobs)) for n, a in part.items()}


def home_of(reference: Path) -> tuple[Path, dict[str, str]]:
    cases = derive(reference, reference / "reg-tests")
    key = hashlib.sha1((reference / "haproxy").read_bytes() + json.dumps(cases, sort_keys=True).encode()).hexdigest()[:12]
    return reference.with_name(f"{reference.name}-strict") / key, cases


def recorded(reference: Path) -> set[str]:
    """Names of the recorded cases, without running anything. Empty: never recorded."""
    record = home_of(reference)[0] / "expected.json.gz"
    return set(json.loads(gzip.decompress(record.read_bytes()))) if record.exists() else set()


def expected(reference: Path, instrumented: Path | None = None) -> tuple[Path, dict[str, str]]:
    """The directory of the cases, and the reference's answer to each. Recorded once per reference and corpus.

    `instrumented`: a second build for the control run, which then also records coverage in `coverage/`.
    """
    final, cases = home_of(reference)
    home, key = final.parent, final.name
    home = reference.with_name(f"{reference.name}-strict")
    record, directory = home / key / "expected.json.gz", home / key / "cases"
    if record.exists():
        return directory, json.loads(gzip.decompress(record.read_bytes()))
    work = home / f"{key}.{os.getpid()}"
    shutil.copytree(reference / "reg-tests", work / "reg-tests")  # a copy: checking may write next to the files
    (work / "cases").mkdir()
    for case, text in cases.items():
        (work / "cases" / file_name(case)).write_text(text.replace(str(reference / "reg-tests"), str(final / "reg-tests")))
    shutil.rmtree(final, ignore_errors=True)  # left by an interrupted recording
    work.rename(final)
    first = run(reference / "haproxy", cases, directory)
    second = run((instrumented or reference) / "haproxy", cases, directory, final / "coverage" if instrumented else None)
    crashes = sorted(c for c in cases if first[c].startswith("exit=-") or second[c].startswith("exit=-"))
    (final / "crashes.txt").write_text("\n".join(crashes))  # bugs of C, nothing to copy
    answers = {c: a for c, a in first.items() if a == second[c] and not a.startswith(("exit=timeout", "exit=-"))}
    unstable = sorted(set(cases) - set(answers) - set(crashes))
    if len(unstable) > len(cases) // 50:
        sys.exit(f"the two runs of the reference differ in {len(unstable)} of {len(cases)} cases; that is a mistake in the setup: {unstable[:3]}")
    (home / key / "unstable.txt").write_text("\n".join(unstable))
    record.write_bytes(gzip.compress(json.dumps(answers).encode()))
    print(f"strictness: {len(answers)} cases recorded, {len(unstable)} dropped because the reference is not consistent, {len(crashes)} because it crashes", file=sys.stderr)
    return directory, answers


def compare(names, reference: Path, ours: Path) -> dict[str, str]:
    """Case -> empty string when identical, else the configuration and both answers. None: all cases."""
    directory, answers = expected(reference)
    todo = [n for n in answers if names is None or n in names]
    out = {}
    for n, got in run(ours, todo, directory).items():
        out[n] = "" if got == answers[n] else (
            f"--- configuration ({directory / file_name(n)})\n{(directory / file_name(n)).read_text()[-900:]}"
            f"--- reference\n{answers[n][:1500]}\n--- ours\n{got[:1500]}")
    return out


def main() -> None:
    reference = Path(sys.argv[1]).resolve()
    if sys.argv[2] == "--show":
        directory, answers = expected(reference)
        sys.exit(f"{(directory / file_name(sys.argv[3])).read_text()}---\n{answers[sys.argv[3]]}")
    prefix = sys.argv[3] if len(sys.argv) > 3 else ""
    names = {n for n in expected(reference)[1] if n.startswith(prefix)}
    result = compare(names, reference, Path(sys.argv[2]).resolve())
    different = {n: d for n, d in result.items() if d}
    for n, d in list(different.items())[:10]:
        print(f"=== {n}\n{d}\n")
    print(f"{len(result) - len(different)} of {len(result)} identical")


if __name__ == "__main__":
    main()
