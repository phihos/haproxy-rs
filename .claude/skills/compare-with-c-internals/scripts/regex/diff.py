#!/usr/bin/env python3
"""Random regular expressions and subjects: what pcre2_match() of the system's
libpcre2 answers (the reference links the same) against hap-sample's Regex.

diff.py SEED SECONDS DIR [show]    DIR is a directory of your own for the build.
Prints counts and the smallest case of each way of differing; `show` adds some
patterns which are valid and cannot run."""
import os
import resource
import shutil
resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
import select
import ctypes, random, subprocess, sys, collections, resource, time
L = ctypes.CDLL('libpcre2-8.so.0')
L.pcre2_compile_8.restype = ctypes.c_void_p
L.pcre2_compile_8.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p]
L.pcre2_match_data_create_8.restype = ctypes.c_void_p
L.pcre2_match_data_create_8.argtypes = [ctypes.c_uint32, ctypes.c_void_p]
L.pcre2_match_8.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p]
L.pcre2_get_ovector_pointer_8.restype = ctypes.POINTER(ctypes.c_size_t)
L.pcre2_get_ovector_pointer_8.argtypes = [ctypes.c_void_p]
L.pcre2_code_free_8.argtypes = [ctypes.c_void_p]
MD = L.pcre2_match_data_create_8(10, None)
ERRORS = collections.Counter()

def pcre(code, subject, notbol):
    global MD
    r = L.pcre2_match_8(code, subject, len(subject), 0, 1 if notbol else 0, MD, None)
    if r < 0:
        # A limit, a call without end or a subject which is not UTF-8 is no
        # match, as HAProxy takes it.
        if r < -1:
            ERRORS[r] += 1
        return '-'
    if r == 0:
        r = 10
    o = L.pcre2_get_ovector_pointer_8(MD)
    unset = ctypes.c_size_t(-1).value
    return ','.join('u' if i >= r or o[2*i] == unset else '%d:%d' % (o[2*i], max(o[2*i+1], o[2*i])) for i in range(10))

LIMITED = float(os.environ.get('LIMITED', '.15'))
# Fewer letters and longer subjects, so that there is much to go back over.
DEEP = 'DEEP' in os.environ
# How often a pattern has (*UTF), and (*UCP).
WIDE = float(os.environ.get('WIDE', '.08'))

class Gen:
    def __init__(s, r):
        s.r = r
        s.utf = r.random() < WIDE
        s.ucp = r.random() < WIDE
        s.groups = 0
        s.names = []
        s.dup = r.random() < .1
        s.hard = DEEP or r.random() < .35
        if DEEP:
            s.utf = r.random() < .1
            s.ucp = r.random() < .05

    def lit(s):
        r = s.r
        if DEEP and r.random() < .9:
            return r.choice('aaabbc')
        c = r.choice('aabbAB01_ -./x:=')
        k = r.random()
        if k < .06:
            return r.choice(['\\n', '\\r', '\\t', '\\x41', '\\x{62}', '\\101', '\\o{101}', '\\0', '\\cA', '\\e', '\\.', '\\-', '\\^', '\\$', '\\ '])
        if k < .14:
            if s.utf:
                return r.choice(['é', 'É', 'ß', 'k', 's', 'ſ', 'K', '\\x{e9}', '\\x{2028}', 'σ', 'ς', 'Σ'])
            return r.choice(['\udce9', '\udcc9', '\udc85', '\udca0', '\udcff', '\\xe9', '\\xC9', '\\x85', 'é'])
        if c == '.':
            return '\\.'
        return c

    def esc(s):
        l = ['\\d', '\\D', '\\w', '\\W', '\\s', '\\S', '\\h', '\\H', '\\v', '\\V', '\\N', '.', '.', '\\R']
        if s.ucp or s.utf:
            l += ['\\p{L}', '\\P{L}', '\\p{Lu}', '\\p{Ll}', '\\p{Nd}', '\\p{Greek}', '\\p{Latin}', '\\pL', '\\p{Xan}', '\\p{Xwd}', '\\p{Xsp}', '\\p{Xuc}', '\\p{L&}', '\\p{Any}', '\\p{Zs}', '\\p{sc:Latin}']
        if not s.utf or DEEP:
            l += ['\\C']
        return s.r.choice(l)

    def cls(s):
        r = s.r
        out = '['
        if r.random() < .3:
            out += '^'
        for _ in range(r.randint(1, 4)):
            k = r.random()
            if k < .2:
                out += r.choice(['a-c', 'A-Z', '0-9', 'a-z', ' -/', '\\x80-\\xff', '\\n-\\r', 'b-b', '\\x41-\\x62'])
            elif k < .4:
                out += r.choice(['\\d', '\\D', '\\w', '\\W', '\\s', '\\S', '\\h', '\\H', '\\v', '\\V'])
            elif k < .52:
                out += '[:%s%s:]' % (r.choice(['', '', '^']), r.choice(['alpha', 'lower', 'upper', 'alnum', 'ascii', 'blank', 'cntrl', 'digit', 'graph', 'print', 'punct', 'space', 'word', 'xdigit']))
            elif k < .56 and (s.ucp or s.utf):
                out += r.choice(['\\p{L}', '\\P{Lu}', '\\p{Greek}', '\\p{Ll}'])
            else:
                c = s.lit()
                out += c if c not in (']', '^', '-') else 'a'
        return out + ']'

    def atom(s, depth):
        r = s.r
        k = r.random()
        if k < .36:
            return s.lit(), True
        if k < .50:
            return s.esc(), True
        if k < .60:
            return s.cls(), True
        if k < .68:
            return r.choice(['^', '$', '$', '\\A', '\\z', '\\Z', '\\b', '\\B', '\\G']), False
        if k < .84 and depth < 3:
            kind = r.choice(['(', '(', '(', '(?:', '(?:', '(?|', '(?<n%d>', '(?i:', '(?-i:', '(?s:', '(?m:'])
            if kind in ('(', '(?<n%d>'):
                s.groups += 1
                if '%d' in kind:
                    n = 'n%d' % (r.randint(1, s.groups) if s.dup else s.groups)
                    s.names.append(n)
                    kind = '(?<%s>' % n
            if s.hard and r.random() < .4:
                kind = r.choice(['(?>', '(?=', '(?!', '(?<=', '(?<!'])
            if kind in ('(?<=', '(?<!'):
                body = '|'.join(''.join(r.choice(['a', 'b', '\\d', '[ab]', 'ab', '\\n', '\\b', '^', '.']) for _ in range(r.randint(1, 3))) for _ in range(r.randint(1, 2)))
            else:
                body = s.alt(depth + 1)
            return kind + body + ')', True
        if k < .87:
            return r.choice(['(?i)', '(?-i)', '(?m)', '(?s)', '(?x)', '(?-x)', '(?U)', '(?xx)', '(?^)', '(?n)', '(?#c)', ' ', '#c\n', '\\Qa.b\\E', '\\E', '(*MARK:m)']), False
        if k < .89:
            return '\\K', False
        if s.hard and s.names and k < .91:
            n = r.choice(s.names)
            return r.choice(['\\k<%s>' % n, '(?P=%s)' % n, '(?&%s)' % n, '(?(<%s>)a|b)' % n, '(?(%s)a)' % n, '(?(R&%s)a|b)' % n, '\\g{%s}' % n]), True
        if s.hard and s.groups and k < .93:
            n = r.randint(1, s.groups)
            return r.choice(['\\%d' % n, '\\%d' % n, '\\g{%d}' % n, '(?(%d)a|b)' % n, '(?(%d)a)' % n, '(?%d)' % n, '(?%d)' % n, '\\g<%d>' % n, '(?(R%d)a|b)' % n]), True
        if s.hard and k < .96:
            return r.choice(['(*F)', '(*ACCEPT)', '(?(DEFINE)(?<d>a|b))(?&d)', '(?(?=a)ab|c)', '(?(?!a)b)', '(?(?<=a)b|a)', '(?(VERSION>=10)a|b)', '(?R)', '(?R)?', '(?(R)a|b)',
                             '(*COMMIT)', '(*PRUNE)', '(*SKIP)', '(*THEN)', '(*SKIP:m)', '(*MARK:m)', '(*PRUNE:m)', '(*THEN:m)', '(*COMMIT:n)', '(*SKIP:n)', '\\X', '\\R', '(?*a|ab)', '(?<*a)']), r.random() < .3
        return s.lit(), True

    def seq(s, depth):
        r = s.r
        out = ''
        for _ in range(r.choice([0, 1, 1, 2, 2, 3, 3, 4, 5])):
            a, rep = s.atom(depth)
            out += a
            if rep and r.random() < .33:
                out += r.choice(['*', '+', '?', '{2}', '{1,3}', '{0,2}', '{2,}', '{0}', '{,2}']) + r.choice(['', '', '?', '+'])
        return out

    def alt(s, depth):
        return '|'.join(s.seq(depth) for _ in range(s.r.choice([1, 1, 1, 2, 3])))

    def pattern(s):
        r = s.r
        prefix = ''
        if s.utf:
            prefix += '(*UTF)'
        if s.ucp:
            prefix += '(*UCP)'
        if r.random() < .08:
            prefix += r.choice(['(*CR)', '(*CRLF)', '(*ANY)', '(*ANYCRLF)', '(*NUL)', '(*BSR_ANYCRLF)', '(*LF)', '(*NO_START_OPT)'])
        if r.random() < .06:
            prefix += r.choice(['(?m)', '(?s)', '(?x)', '(?i)'])
        if r.random() < .05:
            prefix = r.choice(['(*NO_AUTO_POSSESS)', '(*NO_DOTSTAR_ANCHOR)', '(*NOTEMPTY)', '(*NOTEMPTY_ATSTART)']) + prefix
        # Small limits show whether matches are counted as PCRE2 counts them,
        # a large one only that the pattern goes to the matcher which goes back.
        if r.random() < LIMITED:
            prefix = r.choice(['(*LIMIT_MATCH=%d)' % r.choice([1, 2, 3, 5, 8, 12, 20, 40, 100, 1000]),
                               '(*LIMIT_DEPTH=%d)' % r.choice([0, 1, 2, 3, 5, 8, 12, 20]),
                               '(*LIMIT_HEAP=%d)' % r.choice([0, 1, 2, 5]),
                               '(*LIMIT_MATCH=100000)']) + prefix
        if s.dup:
            prefix += '(?J)'
        return (prefix + s.alt(0)).encode('utf-8', 'surrogateescape')

def subject(r, utf):
    alpha = [b'a', b'a', b'a', b'b', b'b', b'A', b'B', b'0', b'1', b'_', b' ', b'-', b'.', b'/', b'x', b'\n', b'\n', b'\r', b'\t', b':', b'=', b'c']
    if utf:
        alpha += ['é'.encode(), 'É'.encode(), 'σ'.encode(), 'Σ'.encode(), 'ſ'.encode(), '\u2028'.encode(), '\u212a'.encode(), '\xa0'.encode(), '\x85'.encode(), 'ß'.encode()]
        if r.random() < .03:
            return b'a\xff'
    else:
        alpha += [b'\xe9', b'\xc9', b'\x85', b'\xa0', b'\xff', b'\x0b', b'\x0c', b'\0', b'\xc3', b'\xa9']
    n = r.choice([0, 1, 2, 2, 3, 3, 4, 5, 6, 8, 12])
    if DEEP:
        alpha = [b'a'] * 6 + [b'b'] * 4 + [b'c', b'x', b'\n', b'\r', b' ', b'A']
        n = r.choice([3, 6, 8, 12, 16, 20, 30, 60])
    return b''.join(r.choice(alpha) for _ in range(n))

def build(D):
    """Builds harness.rs against the hap-sample of this checkout in D."""
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(here + '/../../../../..')
    os.makedirs(D + '/h/src', exist_ok=True)
    shutil.copy(here + '/harness.rs', D + '/h/src/main.rs')
    shutil.copy(root + '/Cargo.lock', D + '/h/Cargo.lock')
    with open(D + '/h/Cargo.toml', 'w') as f:
        f.write('[package]\nname = "rxh"\nversion = "0.0.0"\nedition = "2024"\n[dependencies]\n'
                'hap-sample = { path = "%s/crates/hap-sample" }\n[workspace]\n[profile.dev]\nopt-level = 1\n' % root)
    subprocess.run(['cargo', 'build', '--offline', '-q'], cwd=D + '/h', check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=D + '/target'))
    return D + '/target/debug/rxh'

def main():
    global MD
    seed, seconds = int(sys.argv[1]), float(sys.argv[2])
    D = os.path.abspath(sys.argv[3])
    exe = build(D)
    show = len(sys.argv) > 4
    r = random.Random(seed)
    p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    stats = collections.Counter()
    found = {}
    start = time.time()
    while time.time() - start < seconds:
        g = Gen(r)
        pat = g.pattern()
        if 0 in pat or len(pat) > 300:
            continue
        flags = ('i' if r.random() < .25 else '') + ('n' if r.random() < .1 else '') or '-'
        opts = (8 if 'i' in flags else 0) | (0x2000 if 'n' in flags else 0)
        e, o = ctypes.c_int(), ctypes.c_size_t()
        code = L.pcre2_compile_8(pat, len(pat), opts, ctypes.byref(e), ctypes.byref(o), None)
        if not code:
            stats['invalid'] += 1
            continue
        subjects = []
        # The library keeps the frames of the last search, so how many a
        # limit on the heap allows depends on what ran before.
        if b'LIMIT_HEAP' in pat:
            MD = L.pcre2_match_data_create_8(10, None)
        for _ in range(12):
            t = subject(r, b'(*UTF)' in pat)
            subjects.append((t, r.random() < .15))
        p.stdin.write(('%s %s %s\n' % (pat.hex(), flags, ' '.join(('^' if nb else '') + t.hex() for t, nb in subjects))).encode())
        prev = globals().get("prev_case"); globals()["prev_case"] = (pat, flags, subjects)
        open("%s/last%d" % (D, seed), "w").write(repr(prev))
        p.stdin.flush()
        if not select.select([p.stdout], [], [], 5)[0]:
            stats['ours slow'] += 1
            found.setdefault(('slow', stats['ours slow']), (len(pat), pat, flags, subjects))
            p.kill()
            p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            continue
        line = p.stdout.readline().decode().rstrip('\n')
        if not line:
            print('harness died', pat, flags, subjects)
            break
        stats['patterns'] += 1
        if line == 'invalid':
            stats['ours invalid'] += 1
        elif line == 'unrunnable':
            stats['unrunnable'] += 1
            if show and len(pat) < 24:
                found.setdefault(('unrunnable', len(found)), (len(pat), pat, flags))
        else:
            began = time.time()
            for (t, nb), mine in zip(subjects, line.split(' ')):
                if time.time() - began > .5:
                    stats['C slow'] += 1
                    break
                if b'LIMIT_HEAP' in pat:
                    MD = L.pcre2_match_data_create_8(10, None)
                theirs = pcre(code, t, nb)
                stats['subjects'] += 1
                if theirs != mine:
                    key = (mine == '-', theirs == '-')
                    stats['differ'] += 1
                    cur = found.get(key)
                    if cur is None or len(pat) + len(t) < cur[0]:
                        found[key] = (len(pat) + len(t), pat, flags, t, nb, theirs, mine)
                    break
        L.pcre2_code_free_8(code)
        if b'LIMIT_HEAP' in pat:
            MD = L.pcre2_match_data_create_8(10, None)
    p.kill()
    print(dict(stats), 'errors of C', dict(ERRORS))
    for k, v in list(found.items())[:30]:
        print(k, v)

main()
