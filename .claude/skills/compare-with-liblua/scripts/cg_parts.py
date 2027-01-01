#!/usr/bin/env python3
"""Where the instructions of one thing go, from two callgrind files.

    cg_parts.py CASE.callgrind BASE.callgrind PER [--fn TEXT]

Self instructions per function of CASE less BASE, divided by PER (calls made in CASE and not in BASE), with the
calls of each function per one of them. With `--fn`, per source line inside the functions whose name has TEXT;
that needs files written with `--dump-instr=yes` of a binary with line tables (`host_calls.py --lines`).
For `host_calls.py --instructions --keep DIR` the files are DIR/NAME.CASE.callgrind and DIR/NAME.base.callgrind,
and PER is 10000."""
import argparse, collections, re


def load(path):
    """({(function, file, line): instructions}, {function: calls made to it})"""
    files, functions = {}, {}
    cost, calls = collections.Counter(), collections.Counter()

    def name(seen, text):
        found = re.match(r"\((\d+)\)(?: (.*))?$", text)
        if not found:
            return text
        if found[2] is not None:
            seen[found[1]] = found[2]
        return seen[found[1]]

    positions, last = 1, [0, 0]
    function = file = called = None
    skip = False
    for line in open(path, errors="replace"):
        line = line.rstrip("\n")
        if line.startswith("positions:"):
            positions = len(line.split()) - 1
        elif line.startswith(("fl=", "fi=", "fe=")):
            file = name(files, line[3:])
        elif line.startswith("fn="):
            function = name(functions, line[3:])
        elif line.startswith("cfn="):
            called = name(functions, line[4:])
        elif line.startswith(("cfi=", "cfl=")):
            name(files, line[4:])
        elif line.startswith("calls="):
            calls[called] += int(line[6:].split()[0])
            skip = True
        elif line and (line[0].isdigit() or line[0] in "+-*"):
            parts = line.split()
            for i in range(positions):
                text = parts[i]
                if text != "*":
                    last[i] = last[i] + int(text) if text[0] in "+-" else int(text, 0)
            # The line after `calls=` is what the callee cost, with its own callees.
            if skip:
                skip = False
            elif len(parts) > positions:
                at = (file or "?").rsplit("/", 1)[-1]
                cost[function, at, last[positions - 1]] += int(parts[positions])
    return cost, calls


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("case")
    parser.add_argument("base")
    parser.add_argument("per", type=float)
    parser.add_argument("--fn")
    args = parser.parse_args()
    (a, a_calls), (b, b_calls) = load(args.case), load(args.base)
    difference = {k: (a[k] - b[k]) / args.per for k in set(a) | set(b)}
    print(f"total {sum(difference.values()):.0f}")
    grouped = collections.Counter()
    for (function, file, line), value in difference.items():
        if args.fn is None:
            grouped[function] += value
        elif args.fn in (function or ""):
            grouped[f"{file}:{line}"] += value
    for key, value in grouped.most_common():
        if value < 5:
            break
        calls = "" if args.fn else f"{(a_calls[key] - b_calls[key]) / args.per:6.2f}  "
        print(f"{value:8.0f}  {calls}{str(key)[:150]}")


if __name__ == "__main__":
    main()
