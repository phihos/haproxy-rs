#!/usr/bin/env python3
"""Fields of the configuration types, and of the runtime's, that nothing reads.

Every named field of every struct and enum variant of the crates is marked
`#[deprecated]` for one `cargo check`, so that the compiler names each place
that uses it (tests and derives are left out by that build). The sources are
put back afterwards; commit first all the same.

    python3 -B unread_settings.py [--crate hap-config] [--all]

A table of `crate Struct.field`, the keyword the writer seems to parse, the
writers, and the readers outside the defining crate. By default it shows the
fields of hap-config which no other crate reads, with their readers inside
hap-config (often a method the runtime calls: look), and the fields of the
other crates which nothing reads at all, which is where a value that was
copied ends up. `--all` shows every field.
"""
import argparse
import collections
import glob
import json
import os
import re
import subprocess

ITEM = re.compile(r"^(\s*)(pub(\([^)]*\))?\s+)?(struct|enum)\s+(\w+)[^;]*\{\s*$")
FIELD = re.compile(r"^\s*(pub(\([^)]*\))?\s+)?(r#)?([a-z_]\w*)\s*:(?!:)")
VARIANT = re.compile(r"^\s*(\w+)\s*\{\s*$")


def mark(text, crate):
    """The text with an attribute before every named field, on lines of their own."""
    out, names = [], []
    stack = []  # (name, depth of its brace)
    depth = 0
    for line in text.split("\n"):
        code = re.sub(r'b?"(\\.|[^"\\])*"|\'(\\.|[^\'\\])\'|//.*', "", line)
        item = ITEM.match(code)
        if item:
            stack.append((item.group(5), depth + 1, item.group(4)))
        elif stack and stack[-1][2] == "enum" and depth == stack[-1][1]:
            variant = VARIANT.match(code)
            if variant:
                stack.append((stack[-1][0] + "::" + variant.group(1), depth + 1, "struct"))
        elif stack and stack[-1][2] == "struct" and depth == stack[-1][1]:
            field = FIELD.match(code)
            if field:
                name = f"{crate} {stack[-1][0]}.{field.group(4)}"
                out.append(f'#[deprecated(note = "FIELD {name}")]')
                names.append(name)
        out.append(line)
        depth += code.count("{") - code.count("}")
        while stack and depth < stack[-1][1]:
            stack.pop()
    return "\n".join(out), names


def enclosing(lines, at):
    """The function around line `at` (0-based) and the last keyword-like literal in it."""
    word = None
    for i in range(at, -1, -1):
        if word is None:
            found = re.findall(r'b?"([a-z][\w.\- ]{2,40})"', lines[i])
            if found:
                word = found[-1]
        function = re.search(r"\bfn\s+(\w+)", lines[i])
        if function:
            return function.group(1), word
    return "?", word


def is_write(line, column_end):
    rest = line[column_end:]
    if "mem::take(" in line[:column_end] or "mem::replace(" in line[:column_end]:
        return False
    return bool(
        re.match(r"\s*(=(?![=>])|\|=|&=|\+=|-=|:(?!:))", rest)
        or re.match(r"\.(push|insert|extend|add|push_back|get_or_insert\w*|clear|retain|truncate)\(", rest)
        or re.match(r"(\.\w+)*\s*=(?![=>])", rest)
        or re.search(r"&mut\s+[\w.\[\]]*$", line[: column_end])
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--crate", default=None)
    ap.add_argument("--all", action="store_true")
    args = ap.parse_args()
    root = subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip()
    os.chdir(root)
    original, fields = {}, []
    try:
        for path in sorted(glob.glob("crates/*/src/**/*.rs", recursive=True)):
            if re.search(r"(^|/)tests?(\.rs|/)|_tests?\.rs$", path):
                continue
            with open(path) as f:
                text = f.read()
            marked, names = mark(text, path.split("/")[1])
            if names:
                original[path] = text
                fields += names
                with open(path, "w") as f:
                    f.write(marked)
        done = subprocess.run(
            ["cargo", "check", "--message-format=json"],
            capture_output=True, text=True,
        )
        marked_lines = {}
        for path in glob.glob("crates/*/src/**/*.rs", recursive=True):
            with open(path) as f:
                marked_lines[path] = f.read().split("\n")
    finally:
        for path, text in original.items():
            with open(path, "w") as f:
                f.write(text)
    uses = collections.defaultdict(lambda: {"read": [], "write": []})
    errors = []
    seen = set()
    for line in done.stdout.splitlines():
        message = json.loads(line).get("message")
        if not message:
            continue
        if message["level"] == "error":
            errors.append(message["rendered"])
            continue
        note = re.search(r"FIELD (\S+ \S+)", message["message"])
        if not note:
            continue
        for span in message["spans"]:
            if not span["is_primary"]:
                continue
            path, number = span["file_name"], span["line_end"] - 1
            key = (path, number, span["column_start"], note.group(1))
            if key in seen or path not in marked_lines:
                continue
            seen.add(key)
            lines = marked_lines[path]
            text = lines[number].encode()
            before_end = len(text[: span["column_end"] - 1].decode(errors="ignore"))
            kind = "write" if is_write(lines[number], before_end) else "read"
            function, word = enclosing(lines, number)
            shown = number + 1 - sum(1 for l in lines[: number + 1] if l.startswith('#[deprecated(note = "FIELD '))
            uses[note.group(1)][kind].append((path, shown, function, word))
    if errors:
        print("".join(errors[:5]))
        raise SystemExit("cargo check failed")
    place = lambda u: f"{u[0].split('/')[1]}/{u[0].split('/src/')[1]}:{u[1]} {u[2]}"
    total = 0
    for name in fields:
        crate = name.split()[0]
        if args.crate and crate != args.crate:
            continue
        reads, writes = uses[name]["read"], uses[name]["write"]
        outside = [u for u in reads if u[0].split("/")[1] != crate]
        if not args.all:
            if crate == "hap-config" and outside:
                continue
            if crate != "hap-config" and reads:
                continue
        total += 1
        words = sorted({w[3] for w in writes if w[3] and w[0].startswith("crates/hap-config")})
        # A copy of a section's settings, a default and the parser which
        # looks whether the value was set already do not make it act.
        writers = {(u[0], u[2]) for u in writes}
        acting = [
            u for u in reads
            if (u[0], u[2]) not in writers and u[2] not in ("default", "new", "inherit", "shell", "clone")
        ]
        print(f"{name}  [{', '.join(words[:3])}]")
        print("    written: " + "; ".join(sorted({place(u) for u in writes})[:3]))
        readers = sorted({f"{u[0].split('/src/')[1]} {u[2]}" for u in (outside or acting)})
        print("    read: " + ("; ".join(readers[:6]) if readers else "NONE"))
    print(f"# {total} of {len(fields)} fields shown", flush=True)


if __name__ == "__main__":
    main()
