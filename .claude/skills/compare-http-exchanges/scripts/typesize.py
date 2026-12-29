#!/usr/bin/env python3
"""What a future holds, by the output of `-Zprint-type-sizes`: the fields of its largest wait, and of what it awaits there.

    RUSTC_BOOTSTRAP=1 cargo rustc -p hap-proxy --lib -- -Zprint-type-sizes > sizes      (again after each edit)
    typesize.py sizes 'phases::run<h1::front::Front>' [DEPTH] [MIN]

The second argument is a part of the type's name; of several which have it, the first `async fn` is taken. DEPTH (default
6) awaits deep, fields of MIN bytes and more (default 100). A field which is as large as two of what it names is a
future taken by value in an `async fn`, which holds it twice."""
import re
import sys

HEAD = re.compile(r"print-type-size type: `(.*)`: (\d+) bytes")
VARIANT = re.compile(r"print-type-size     variant `(.*)`: (\d+) bytes")
FIELD = re.compile(r"print-type-size +(?:upvar|local|field) `(.*)`: (\d+) bytes(?:.*, type: (.*))?$")


def read(path):
    types, variants = {}, None
    for line in open(path):
        line = line.rstrip("\n")
        if m := HEAD.match(line):
            variants = []
            types[m[1]] = (int(m[2]), variants)
        elif variants is not None and (m := VARIANT.match(line)):
            variants.append((m[1], int(m[2]), []))
        elif variants and (m := FIELD.match(line)):
            variants[-1][2].append((m[1], int(m[2]), m[3]))
    return types


def short(name):
    """A field's type is named with less of its path than the type itself."""
    return re.sub(r"\b(stream|h1|h2|quic|server)::", "", name)


def show(types, names, name, depth, least, indent):
    size, variants = types[name]
    if not variants:
        return
    ordered = sorted(variants, key=lambda v: -v[1])
    print(" " * indent + "[%s %d; next %s]" % (ordered[0][0], ordered[0][1], " ".join("%s=%d" % v[:2] for v in ordered[1:5])))
    for field, bytes_, inner in ordered[0][2]:
        if bytes_ < least:
            continue
        print(" " * indent + "%6d %s: %s" % (bytes_, field, (inner or "")[:150]))
        found = inner and (inner if inner in types else names.get(short(inner)))
        if found and depth > 1:
            show(types, names, found, depth - 1, least, indent + 4)


def main():
    types = read(sys.argv[1])
    wanted = sys.argv[2]
    depth = int(sys.argv[3]) if len(sys.argv) > 3 else 6
    least = int(sys.argv[4]) if len(sys.argv) > 4 else 100
    matches = [n for n in types if wanted in n]
    matches.sort(key=lambda n: not n.startswith("{async"))
    if not matches:
        sys.exit("no type has %r in its name" % wanted)
    names = {short(n): n for n in types}
    print(types[matches[0]][0], matches[0])
    show(types, names, matches[0], depth, least, 2)


if __name__ == "__main__":
    main()
