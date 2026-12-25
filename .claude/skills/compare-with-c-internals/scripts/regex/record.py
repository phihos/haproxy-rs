#!/usr/bin/env python3
"""record.py > crates/hap-sample/src/regex/matches.rs: what the system's libpcre2
answers for the cases below. Add a case here for each difference fixed."""
import ctypes
L = ctypes.CDLL('libpcre2-8.so.0')
L.pcre2_compile_8.restype = ctypes.c_void_p
L.pcre2_compile_8.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p]
L.pcre2_match_data_create_8.restype = ctypes.c_void_p
L.pcre2_match_data_create_8.argtypes = [ctypes.c_uint32, ctypes.c_void_p]
L.pcre2_match_8.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p]
L.pcre2_get_ovector_pointer_8.restype = ctypes.POINTER(ctypes.c_size_t)
L.pcre2_get_ovector_pointer_8.argtypes = [ctypes.c_void_p]
MD = L.pcre2_match_data_create_8(10, None)
def pcre(code, subject, notbol):
    r = L.pcre2_match_8(code, subject, len(subject), 0, 1 if notbol else 0, MD, None)
    if r < 0:
        return '-'
    r = r or 10
    o = L.pcre2_get_ovector_pointer_8(MD)
    unset = ctypes.c_size_t(-1).value
    return ','.join('u' if i >= r or o[2*i] == unset else '%d:%d' % (o[2*i], max(o[2*i+1], o[2*i])) for i in range(10))
CASES = [
 (r'1(?=(b1?)\B)', '', ['.1bb']),
 (r'a$', '', ['a', 'a\n', 'a\n\n', 'xa\nb']), (r'a\Z', '', ['a\n', 'a\r\n']), (r'$', '', ['', 'a\n', '\n\n']), (r'(a$)|b', '', ['a\n', 'ab']),
 (r'(*CRLF)a$', '', ['a\r\n', 'a\n']), (r'(*ANYCRLF)a\r$', '', ['a\r\n']), (r'(?m)^b$', '', ['a\nb\nc', 'b\n']), (r'(?m)a\n^', '', ['a\n', 'a\nb']),
 (r'\R+', '', ['\r\n\n', 'x\x0b\x85']), (r'\R{2}', '', ['\r\n', '\n\r']), (r'\R\n', '', ['\r\n', '\r\n\n']), (r'(*BSR_ANYCRLF)\R', '', ['\x0b\r']),
 (r'\h+\v+', '', [' \t\xa0\n\x0b']), (r'.+', '', ['a\rb\n\x85']), (r'(*ANY).+', '', ['ab\x85c', 'a\x0bb']), (r'(*CRLF)a.', '', ['a\r\n', 'a\ra\n']),
 (r'(?s).\N', '', ['\n\na']), (r'[[:alpha:]]+', '', ['1a\xe9B']), (r'[[:^print:]]+', '', ['a\x00\x80\xffb']), (r'\w\W\d\D\s\S', '', ['a-1x y']),
 (r'\xe9+', 'i', ['\xc9\xe9']), (r'[\x80-\xff]{2}', '', ['a\xc3\xa9']), (r'[^a-z]+', 'i', ['aB3_']), (r'(*UTF)\x{e9}.', 'i', ['\u00c9\u00e9x']),
 (r'(*UTF)[^a]', '', ['a\ue000']), (r'(*UTF)k+', 'i', ['kK\u212a']), (r'(*UCP)\w+', '', ['\xe9a_ ']), (r'(*UCP)[[:punct:][:graph:]]+', '', ['\xa1\xa9a']),
 (r'(*UTF)[\W[:cntrl:]]', '', ['a\u0100\x01']), (r'(*UTF)[[:cntrl:]\W]', '', ['a\u0100']), (r'\101\x41\o{101}\cA', '', ['AAA\x01']), (r'\Qa.b\E+', '', ['a.bbb']),
 (r'(?x) a \  b # c', '', ['a b']), (r'(?i)a(?-i)b', '', ['Ab', 'AB']), (r'(?U)a+', '', ['aaa']), (r'(?n)(a)(?<x>b)', '', ['ab']),
 (r'foo\Kbar', '', ['foobar']), (r'(a\Kb)+c', '', ['ababc']), (r'(?|(a)|(b))c', '', ['bc']), (r'(a)|b(c)?', '', ['b', 'bc']),
 (r'(?:(a)|b)+', '', ['ab', 'ba']), (r'a++b', '', ['aaab']), (r'a++a', '', ['aaa']), (r'(?>a+)a', '', ['aaa']), (r'(?>ab|a)b', '', ['ab', 'abb']),
 (r'.*\R', '', ['a\r', 'a\n']),
 (r'(a)\1', 'i', ['aA', 'ab']), (r'(?<=a|bc)d', '', ['bcd', 'cd']),
 (r'(?<!a|bc)d', '', ['bcd', 'cd']), (r'a(?=b$)', '', ['ab\n']), (r'(?=(a+))\1b', '', ['aaab']), (r'(a)?(?(1)b|c)', '', ['ab', 'c']),
 (r'(?(?=a)ab|cd)', '', ['cd', 'ab']), (r'(?(DEFINE)(?<d>\d+))(?&d)\.(?&d)', '', ['10.2']), (r'(a|b)(?1)', '', ['ab']), (r'(?:a(*ACCEPT))?', '', ['a']),
 (r'ab(*ACCEPT)', '', ['ab']), (r'a(*FAIL)|b', '', ['ab']), (r'[[:<:]]ab[[:>:]]', '', ['cab ab']), (r'\bab\B', '', ['ab abc']),
 (r'(*UCP)\b\xe9', '', ['a \xe9']), (r'x{0}y{,2}', '', ['y{,2}']), (r'^/api/(v\d+)/(.*)$', '', ['/api/v2/x/y', '/api/v/']),
]
out = []
for pat, flags, subjects in CASES:
    utf = '(*UTF)' in pat
    p = pat.encode('utf-8' if utf else 'latin-1')
    e, o = ctypes.c_int(), ctypes.c_size_t()
    code = L.pcre2_compile_8(p, len(p), 8 if 'i' in flags else 0, ctypes.byref(e), ctypes.byref(o), None)
    assert code, (pat, e.value)
    for s in subjects:
        t = s.encode('utf-8' if utf else 'latin-1')
        for notbol in ([False, True] if '^' in pat.replace('[^', '') else [False]):
            found = pcre(code, t, notbol).split(',')
            while found and found[-1] == 'u':
                found.pop()
            out.append((p, 'i' in flags, t, notbol, ','.join(found)))
def lit(b):
    return 'b"' + ''.join('\\"' if c == 34 else '\\\\' if c == 92 else chr(c) if 32 <= c < 127 else '\\x%02x' % c for c in b) + '"'
print('//! What `pcre2_match()` of 10.42 answers: pattern, whether case is ignored,\n//! subject, `REG_NOTBOL` and the spans. Recorded by the script\n//! `scripts/regex/record.py` of the skill compare-with-c-internals.\n')
print("type Case = (&'static [u8], bool, &'static [u8], bool, &'static str);")
print()
print('#[rustfmt::skip]')
print('pub(super) const CASES: &[Case] = &[')
for p, i, t, nb, f in out:
    print('    (%s, %s, %s, %s, "%s"),' % (lit(p), str(i).lower(), lit(t), str(nb).lower(), f))
print('];')
