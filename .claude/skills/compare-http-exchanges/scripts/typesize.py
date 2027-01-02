#!/usr/bin/env python3
"""What a future holds, by the output of `-Zprint-type-sizes`: the fields of its largest wait, and of what it awaits there.

    RUSTC_BOOTSTRAP=1 cargo rustc -p hap-proxy --lib -- -Zprint-type-sizes > sizes      (again after each edit)
    typesize.py sizes 'phases::run<h1::front::Front>' [DEPTH] [MIN]

The second argument is a part of the type's name; of several which have it, the first `async fn` is taken. DEPTH (default
6) awaits deep, fields of MIN bytes and more (default 100). A field which is as large as two of what it names is a
future taken by value in an `async fn`, which holds it twice. The instances of a generic `async` block
have one name: `name=SIZE` takes the one of that size (the sizes are listed), and what is awaited is
followed by its size. A `pin!`ned future has no type in the output: the futures of its size are named
behind it, and the right one is asked for in a call of its own.

    typesize.py --layout sizes 'receive_response<h1::' [MIN]

Every wait of one future with what it awaits, and where its fields of MIN bytes and more lie: `[N]` of one is the number of
waits which have it. A field of several waits has a place of its own in front of all of them (mostly at the low offsets),
which every wait pays for, also those long after it is gone."""
import re
import sys

HEAD = re.compile(r"print-type-size type: `(.*)`: (\d+) bytes")
VARIANT = re.compile(r"print-type-size     variant `(.*)`: (\d+) bytes")
FIELD = re.compile(r"print-type-size +(?:upvar|local|field) `(.*)`: (\d+) bytes(?:.*, type: (.*))?$")


def read(path):
    """{name: {size: variants}}"""
    types, variants = {}, None
    for line in open(path):
        line = line.rstrip("\n")
        if m := HEAD.match(line):
            variants = []
            if int(m[2]) in types.setdefault(m[1], {}):
                # The same again, of another crate's build: the first stays.
                variants = None
            else:
                types[m[1]][int(m[2])] = variants
        elif variants is not None and (m := VARIANT.match(line)):
            variants.append((m[1], int(m[2]), []))
        elif variants and (m := FIELD.match(line)):
            variants[-1][2].append((m[1], int(m[2]), m[3]))
    return types


def short(name):
    """A field's type is named with less of its path than the type itself."""
    return re.sub(r"\b(stream|h1|h2|quic|server)::", "", name)


def pick(types, name, size):
    """The instance of `name` of `size` bytes, or the largest."""
    return size if size in types[name] else max(types[name])


def show(types, names, name, size, depth, least, indent):
    variants = types[name][pick(types, name, size)]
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
            show(types, names, found, bytes_, depth - 1, least, indent + 4)
        elif not inner and field in (".pinned", ".served"):
            same = [n for n, sizes in types.items() if bytes_ in sizes and n.startswith("{async")]
            print(" " * (indent + 4) + "of this size: " + ", ".join(same[:6]))


def layout(path, wanted, least):
    """The waits of the first `async fn` or block whose name has `wanted`, and the places of their fields."""
    on, wait, at, found, places = False, None, 0, {}, {}
    for line in open(path):
        if m := HEAD.match(line.rstrip("\n")):
            if found:
                break
            name, _, size = wanted.partition("=")
            on = name in m[1] and m[1].startswith("{async") and (not size or int(size) == int(m[2]))
            if on:
                print(m[2], m[1])
        elif not on:
            continue
        elif m := re.match(r"print-type-size     variant `(.*)`: (\d+)", line):
            wait, at = m[1], 1
            found[wait] = [int(m[2]), ""]
        elif m := re.match(r"print-type-size +padding: (\d+)", line):
            at += int(m[1])
        elif (m := re.match(r"print-type-size +(?:upvar|local|field) `(.*?)`: (\d+) bytes(?:, offset: (\d+))?(?:.*, type: (.*))?", line)) and wait:
            start = at if m[3] is None else int(m[3])
            at = start + int(m[2])
            places.setdefault((start, int(m[2]), m[1]), []).append(wait)
            if m[1] == ".__awaitee":
                found[wait][1] = m[4] or ""
    for name, (size, awaits) in found.items():
        print("  %-10s %5d %s" % (name, size, awaits[:120]))
    print("offset  size field [waits]")
    for (start, size, name), waits in sorted(places.items()):
        if size >= least:
            print("%6d %5d %s [%d] %s..%s" % (start, size, name, len(waits), waits[0], waits[-1]))


def main():
    if sys.argv[1] == "--layout":
        return layout(sys.argv[2], sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 16)
    types = read(sys.argv[1])
    wanted = sys.argv[2]
    depth = int(sys.argv[3]) if len(sys.argv) > 3 else 6
    least = int(sys.argv[4]) if len(sys.argv) > 4 else 100
    wanted, _, size = wanted.partition("=")
    size = int(size or 0)
    matches = [n for n in types if wanted in n and (not size or size in types[n])]
    matches.sort(key=lambda n: not n.startswith("{async"))
    if not matches:
        sys.exit("no type has %r in its name" % wanted)
    names = {short(n): n for n in types}
    sizes = sorted(types[matches[0]])
    print(pick(types, matches[0], size), matches[0], "(instances: %s)" % sizes if len(sizes) > 1 else "")
    show(types, names, matches[0], size, depth, least, 2)


if __name__ == "__main__":
    main()
