#!/usr/bin/env python3
"""Settings which are taken and never used: for every public field of a structure of options, who reads
and who sets it, counted by name in the code (tests left out).

  unused_settings.py                 the fields which nothing reads outside the parser, or which nothing sets
  unused_settings.py --all           every field with its counts
  unused_settings.py NAME            where the field is read and set

A count of 0 is a finding to look at by hand: a method of the structure may read the field for others,
and a name shared by two structures hides the one which nobody uses (the second column says how many
structures have it)."""
import collections
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[4] / 'crates'
# Where options are declared: all of the parser, and those of the others which take options.
OWNERS = re.compile(r'(Options|Settings|Config|Limits|Tune|Policy)$')


def code(path):
    """The file without comments and without its `#[cfg(test)]` tail."""
    text = path.read_text(errors='replace')
    text = text.split('#[cfg(test)]\nmod tests {')[0]
    return re.sub(r'//[^\n]*', '', text)


FILES = {p: code(p) for p in ROOT.glob('*/src/**/*.rs')
         if not ('tests' in p.parts or p.name.endswith('tests.rs'))}


def fields():
    for path, text in FILES.items():
        crate = path.relative_to(ROOT).parts[0]
        for m in re.finditer(r'^pub(?:\([a-z]+\))? struct (\w+)(?:<[^>]*>)? \{\n(.*?)^\}', text, re.M | re.S):
            struct, body = m.groups()
            if crate != 'hap-config' and not (crate in ('hap-net', 'hap-proxy') and OWNERS.search(struct)):
                continue
            for f in re.findall(r'^    pub(?:\([a-z]+\))? (\w+):', body, re.M):
                yield crate, path, struct, f


def index():
    """Every word of the code, with the places it is at."""
    words = collections.defaultdict(list)
    for path, text in FILES.items():
        for number, line in enumerate(text.split('\n'), 1):
            for m in re.finditer(r'\b[a-z_][a-z0-9_]*\b', line):
                words[m.group()].append((path, number, line, m.start(), m.end()))
    return words


WORDS = index()


def uses(name):
    """(reads, sets) of `name` by crate, as lists of places."""
    reads, sets = collections.defaultdict(list), collections.defaultdict(list)
    for path, number, line, start, end in WORDS.get(name, []):
        crate = path.relative_to(ROOT).parts[0]
        before, after = line[:start], line[end:].lstrip()
        place = '%s:%d: %s' % (path.relative_to(ROOT), number, line.strip())
        if re.match(r'\s*pub(\([a-z]+\))? ', before) and after.startswith(':'):
            continue  # the declaration
        if before.endswith('.') and not before.endswith('..'):
            if after.startswith('('):
                continue  # a method
            assigned = re.match(r'([-+|&*/]=|=(?!=)|\.(push|insert|extend|get_or_insert)\b)', after)
            (sets if assigned else reads)[crate].append(place)
        elif after.startswith(':') and not after.startswith('::'):
            sets[crate].append(place)
        elif re.search(r'[{,]\s*$|^\s*$', before) and re.match(r'[,}]|$', after):
            # Shorthand: a literal or a pattern, which cannot be told apart by the line.
            sets[crate].append(place)
            reads[crate].append(place)
    return reads, sets


def main():
    declared = list(fields())
    if sys.argv[1:] and sys.argv[1] != '--all':
        for title, found in zip(('read', 'set'), uses(sys.argv[1])):
            print(title)
            for places in found.values():
                print('  ' + '\n  '.join(places))
        return
    shared = collections.Counter(f for *_, f in declared)
    print('structure.field  structures-with-the-name  reads-in-the-parser  reads-elsewhere  sets')
    for crate, path, struct, f in sorted(declared, key=lambda d: (str(d[1]), d[2])):
        reads, sets = uses(f)
        parser = len(reads.get('hap-config', []))
        elsewhere = sum(len(v) for k, v in reads.items() if k != 'hap-config')
        written = sum(len(v) for v in sets.values())
        if '--all' in sys.argv or not elsewhere or not written:
            print('%s %s.%s %d %d %d %d' % (path.relative_to(ROOT), struct, f, shared[f], parser, elsewhere, written))


if __name__ == '__main__':
    main()
