#!/usr/bin/env python3
"""ucd.py DIR: writes crates/hap-sample/src/regex/ucd.rs, the characters which
the system's libpcre2 gives a `\\p` name otherwise than the tables of
regex-syntax do. DIR is for the build of the program which asks ours. Run it
again when either of the two changes."""
import ctypes, os, re, subprocess, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../../../..'))
TABLE = os.path.join(ROOT, 'crates/hap-sample/src/regex/ucd.rs')

HEAD = '''//! Where the tables of PCRE2 10.42, those of Unicode 14, differ from the ones
//! at hand: for a name of `\\\\p`, the characters to add and to take away.
//! Written by `scripts/regex/ucd.py` of the skill compare-with-c-internals.

type Ranges = &'static [(u32, u32)];

pub(super) fn changes(name: &str, narrow: bool) -> Option<(Ranges, Ranges)> {
    let table = if narrow { NARROW } else { NAMES };
    let at = table.binary_search_by_key(&name, |e| e.0).ok()?;
    table.get(at).and_then(|e| SETS.get(usize::from(e.1)).copied())
}

'''

def write(names, narrow, sets):
    lines = [HEAD]
    lines.append('#[rustfmt::skip]\nconst SETS: &[(Ranges, Ranges)] = &[\n')
    for added, removed in sets:
        f = lambda rs: '&[' + ', '.join('(0x%x, 0x%x)' % r for r in rs) + ']'
        lines.append('    (%s, %s),\n' % (f(added), f(removed)))
    lines.append('];\n\n')
    for name, table in (('NAMES', names), ('NARROW', narrow)):
        lines.append('#[rustfmt::skip]\nconst %s: &[(&str, u16)] = &[\n' % name)
        lines += ['    ("%s", %d),\n' % e for e in sorted(table.items())]
        lines.append('];\n\n')
    open(TABLE, 'w').write(''.join(lines).rstrip() + '\n')

# Prints for each pattern of its input the characters it matches, as ranges.
ASK = r'''
use std::io::BufRead;

fn main() {
    let all: Vec<char> = (0..=0x10ffff).filter_map(char::from_u32).collect();
    for line in std::io::stdin().lock().lines() {
        let pattern = line.expect("line");
        let Ok(re) = hap_sample::regex::Regex::new(pattern.as_bytes(), false) else {
            println!("invalid");
            continue;
        };
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        for chunk in all.chunks(2048) {
            let text: String = chunk.iter().collect();
            let mut at = 0;
            while let Some((from, to)) = text.get(at..).and_then(|t| re.captures(t.as_bytes())?[0]) {
                for c in text[at + from..at + to].chars() {
                    let c = u32::from(c);
                    match ranges.last_mut() {
                        Some(last) if last.1 + 1 >= c || (last.1 == 0xd7ff && c == 0xe000) => last.1 = c,
                        _ => ranges.push((c, c)),
                    }
                }
                at += to;
            }
        }
        let shown: Vec<String> = ranges.iter().map(|(a, b)| format!("{a}-{b}")).collect();
        println!("{}", shown.join(","));
    }
}
'''

def library():
    L = ctypes.CDLL('libpcre2-8.so.0')
    L.pcre2_compile_8.restype = ctypes.c_void_p
    L.pcre2_compile_8.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p]
    L.pcre2_match_data_create_8.restype = ctypes.c_void_p
    L.pcre2_match_data_create_8.argtypes = [ctypes.c_uint32, ctypes.c_void_p]
    L.pcre2_match_8.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p]
    L.pcre2_get_ovector_pointer_8.restype = ctypes.POINTER(ctypes.c_size_t)
    L.pcre2_get_ovector_pointer_8.argtypes = [ctypes.c_void_p]
    return L

def theirs(L, pattern, chunks):
    e, o = ctypes.c_int(), ctypes.c_size_t()
    code = L.pcre2_compile_8(pattern, len(pattern), 0, ctypes.byref(e), ctypes.byref(o), None)
    if not code:
        return None
    md = L.pcre2_match_data_create_8(10, None)
    out = []
    for buf, size, where in chunks:
        at = 0
        # PCRE2_NO_UTF_CHECK: the check would be of the whole rest each time.
        while L.pcre2_match_8(code, buf, size, at, 0x40000000, md, None) > 0:
            v = L.pcre2_get_ovector_pointer_8(md)
            for c in range(where[v[0]], where[v[1]] if v[1] < size else where[size]):
                c = c if c < 0xd800 else c
                if 0xd800 <= c <= 0xdfff:
                    continue
                if out and (out[-1][1] + 1 >= c or (out[-1][1] == 0xd7ff and c == 0xe000)):
                    out[-1][1] = c
                else:
                    out.append([c, c])
            at = v[1]
    return [tuple(r) for r in out]

def subtract(a, b):
    """What is in the ranges `a` and not in `b`."""
    out, j = [], 0
    for lo, hi in a:
        while j < len(b) and b[j][1] < lo:
            j += 1
        k = j
        while k < len(b) and b[k][0] <= hi:
            if b[k][0] > lo:
                out.append((lo, b[k][0] - 1))
            lo = b[k][1] + 1
            k += 1
        if lo <= hi:
            out.append((lo, hi))
    # Surrogates are in no set, and no range may start or end at one.
    out = [(0xe000 if 0xd800 <= lo <= 0xdfff else lo, 0xd7ff if 0xd800 <= hi <= 0xdfff else hi) for lo, hi in out]
    return [(lo, hi) for lo, hi in out if lo <= hi]

def main():
    build = os.path.abspath(sys.argv[1])
    source = open(os.path.join(ROOT, 'crates/hap-sample/src/regex/ucp.rs')).read()
    lists = [b.replace('\\\n', '').split() for b in re.findall(r'= "\\\n(.*?)";', source, re.S)]
    extended, scripts, others = lists
    keys = [(n, False, '(*UTF)\\p{%s}+' % n) for n in extended + scripts + others if n not in ('any', 'cs')]
    keys += [(n, True, '(*UTF)\\p{sc:%s}+' % n) for n in extended]
    keys += [(n, False, '(*UTF)(*UCP)[[:%s:]]+' % n) for n in ('graph', 'print', 'punct')]

    os.makedirs(os.path.join(build, 'src'), exist_ok=True)
    open(os.path.join(build, 'src/main.rs'), 'w').write(ASK)
    open(os.path.join(build, 'Cargo.toml'), 'w').write(
        '[package]\nname = "ucd"\nversion = "0.0.0"\nedition = "2024"\n[dependencies]\nhap-sample = { path = "%s/crates/hap-sample" }\n[workspace]\n[profile.dev]\nopt-level = 2\n' % ROOT)
    subprocess.run(['cp', os.path.join(ROOT, 'Cargo.lock'), build], check=True)
    write({}, {}, [])
    subprocess.run(['cargo', 'build', '--offline', '-q'], cwd=build, check=True)
    ours = subprocess.run([os.path.join(build, 'target/debug/ucd')], input=''.join(k[2] + '\n' for k in keys), capture_output=True, text=True, check=True).stdout.split('\n')

    L = library()
    chunks = []
    every = [c for c in range(0x110000) if not 0xd800 <= c <= 0xdfff]
    for i in range(0, len(every), 2048):
        part = every[i:i + 2048]
        data, where = bytearray(), {}
        for c in part:
            where[len(data)] = c
            data += chr(c).encode()
        where[len(data)] = part[-1] + 1
        chunks.append((bytes(data), len(data), where))

    sets, names, narrow, numbers = [], {}, {}, {}
    for (name, is_narrow, pattern), line in zip(keys, ours):
        want = theirs(L, pattern.encode(), chunks)
        have = [] if line in ('', 'invalid') else [tuple(map(int, r.split('-'))) for r in line.split(',')]
        if want is None:
            print('the library does not take', pattern)
            continue
        change = (tuple(subtract(want, have)), tuple(subtract(have, want)))
        if change == ((), ()):
            continue
        if change not in numbers:
            numbers[change] = len(sets)
            sets.append(change)
        (narrow if is_narrow else names)[name] = numbers[change]
    write(names, narrow, sets)
    print(len(names), 'names and', len(narrow), 'narrow ones differ;', len(sets), 'sets,', sum(len(a) + len(b) for a, b in sets), 'ranges')

main()
