#!/usr/bin/env python3
"""Every item against every other one and random sequences of them, each under a small limit on the depth or
the matches of PCRE2, against hap-sample's Regex: shows where a frame is made or a repeat is possessified
otherwise than in PCRE2, which diff.py's patterns hardly ever do. About 50,000 pairs a second a process.

limits.py MODE SEED SECONDS DIR    MODE: plain ucp utf uu (UTF and UCP) i utfi (pairs of items with each
quantifier), seq sequ seqc (random sequences with groups and verbs; sequ with UTF and UCP, seqc with (*ANY)).
DIR is where diff.py built its harness, else it is built there."""
import collections, ctypes, os, random, subprocess, sys, time

here = os.path.dirname(os.path.abspath(__file__))
ns = {'__file__': here + '/diff.py', '__name__': 'diff'}
exec(compile(open(here + '/diff.py').read().replace('\nmain()\n', '\n'), 'diff.py', 'exec'), ns)
L, pcre = ns['L'], ns['pcre']

CHARS = ['a', 'z', '1', '_', ' ', '#', '$', '@', '\\n', '\\r', '\\x85', '\\xa0', '\\x{100}', '\\x{2028}', '\\x{e9}', 'K', '\\x{212a}']
ATOMS = CHARS + ['.', '\\d', '\\D', '\\w', '\\W', '\\s', '\\S', '\\h', '\\H', '\\v', '\\V', '\\R', '\\N', '\\C', '\\X', '[a]', '[ab]',
                 '[^a]', '[^ab]', '[\\d]', '[\\x{100}-\\x{101}]', '[^\\x{100}]', '[[:alpha:]]', '[\\s\\d]', '[^\\s]',
                 '\\p{L}', '\\P{L}', '\\p{Lu}', '\\p{Ll}', '\\p{L&}', '\\p{Nd}', '\\p{Xan}', '\\p{Xsp}', '\\p{Xps}', '\\p{Xwd}',
                 '\\p{Xuc}', '\\P{Xuc}', '\\p{Any}', '\\p{Greek}', '\\P{Greek}', '\\p{Latin}', '\\p{bidi_control}', '\\p{bc:L}',
                 '[\\p{L}]', '[^\\p{Xuc}]', '[\\p{Xuc}a]']
FOLLOW = ATOMS + ['$', '(?m:$)', '\\Z', '\\z', '\\b', '(?:a)', '(a)', '(?=a)', 'a?b', 'a|b', '(?:x)?\\d', '']
SUBJECTS = ['a', 'z', '1', '_', ' ', '#', '$', '@', '\n', '\r', '\x85', '\xa0', '\u0100', '\u2028', '\xe9', 'K', '\u212a', 'A', '\u03b1']
PREFIX = {'plain': '', 'ucp': '(*UCP)', 'utf': '(*UTF)', 'uu': '(*UTF)(*UCP)', 'utfi': '(*UTF)(?i)', 'i': '(?i)',
          'seq': '', 'sequ': '(*UTF)(*UCP)', 'seqc': '(*ANY)'}
QUANTIFIERS = ['', '*', '+', '?', '{0,3}', '{2,}', '{3}', '*?', '+?', '??', '*+', '{1,3}?']
ALONE = ['$', '(?m:$)', '\\b', '\\Z', '\\z', '^', '(?m:^)', '(*MARK:m)', '(*COMMIT)', '(*PRUNE)', '(*SKIP)', '(*THEN)',
         '(*ACCEPT)', '(*F)', '\\K', '\\G', '\\B']


def sequence(r, depth=0):
    out = ''
    for _ in range(r.choice([1, 2, 2, 3])):
        k = r.random()
        if depth < 2 and k < .2:
            x = r.choice(['(', '(?:', '(?>', '(?=', '(?!', '(?m:', '(?s:', '(?i:']) + sequence(r, depth + 1)
            x += ('|' + sequence(r, depth + 1) if r.random() < .3 else '') + ')'
        elif k < .5:
            x = r.choice(['a', 'a', '1', ' ', '_', '#'])
        elif k < .6:
            x = r.choice(ALONE)
        else:
            x = r.choice(ATOMS)
        out += x
        if x not in ALONE:
            out += r.choice(QUANTIFIERS)
    return out


def patterns(mode, r):
    if mode.startswith('seq'):
        while True:
            yield sequence(r)
    pairs = [a + q + f for a in ATOMS for q in ('*', '+', '?', '{0,3}') for f in FOLLOW]
    r.shuffle(pairs)
    yield from pairs


def main():
    mode, seed, seconds, out = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), os.path.abspath(sys.argv[4])
    exe = out + '/target/debug/rxh'
    if not os.path.exists(exe):
        exe = ns['build'](out)
    r = random.Random(seed)
    prefix = PREFIX[mode]
    alphabet = [s.encode() for s in SUBJECTS] if 'UTF' in prefix else [s.encode('latin-1') for s in SUBJECTS if ord(s) < 256]
    p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    pairs, differ, found = 0, 0, {}
    start = time.time()
    for body in patterns(mode, r):
        if time.time() - start > seconds:
            break
        limits = ['DEPTH=%d' % n for n in (1, 2, 3, 4, 6)] + ['MATCH=%d' % n for n in (3, 5, 9, 20, 100000)]
        limit = r.choice(limits) if mode.startswith('seq') else 'DEPTH=%d' % r.choice([1, 2, 2, 2, 3])
        pattern = ('(*LIMIT_%s)' % limit + prefix + body).encode()
        e, o = ctypes.c_int(), ctypes.c_size_t()
        code = L.pcre2_compile_8(pattern, len(pattern), 0, ctypes.byref(e), ctypes.byref(o), None)
        if not code:
            continue
        subjects = [b''.join(r.choice(alphabet) for _ in range(r.choice([1, 2, 2, 3, 4]))) for _ in range(8)]
        p.stdin.write(('%s - %s\n' % (pattern.hex(), ' '.join(s.hex() for s in subjects))).encode())
        p.stdin.flush()
        for s, mine in zip(subjects, p.stdout.readline().decode().split()):
            theirs = pcre(code, s, False)
            pairs += 1
            if theirs != mine:
                differ += 1
                key = (theirs == '-', mine == '-', len(pattern) // 8)
                found.setdefault(key, (pattern, s, theirs, mine))
                break
        L.pcre2_code_free_8(code)
    p.kill()
    print(mode, 'seed', seed, 'pairs', pairs, 'differ', differ)
    for case in list(found.values())[:30]:
        print(case)


main()
