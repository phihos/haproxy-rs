//! What `pcre2_compile()` of PCRE2 10.42 says about patterns, recorded from
//! the library the reference is linked with, with `PCRE2_NO_AUTO_CAPTURE` off.

use super::check;

type Refused = Option<(usize, &'static str)>;

fn said(pattern: &[u8]) -> Option<(usize, &'static str)> {
    check(pattern, false, true)
        .err()
        .map(|e| (e.offset, e.text))
}

#[test]
fn errors_and_offsets() {
    const CASES: &[(&[u8], Refused)] = &[
        (b"(*MARK:)", Some((7, "(*MARK) must have an argument"))),
        (b"(*:", Some((3, "(*VERB) not recognized or malformed"))),
        (b"9.(*x", Some((5, "(*alpha_assertion) not recognized"))),
        (
            b"(?(DEFINE)|)",
            Some((3, "DEFINE subpattern contains more than one branch")),
        ),
        (
            b"\\L",
            Some((
                2,
                "PCRE2 does not support \\F, \\L, \\l, \\N{name}, \\U, or \\u",
            )),
        ),
        (
            b"[=((?U)a,=]\\81$(*SKIP:",
            Some((0, "POSIX collating elements are not supported")),
        ),
        (
            b"\\c[[:>:]]_",
            Some((3, "POSIX named classes are supported only within a class")),
        ),
        (
            b"(*UTF)\xc7",
            Some((6, "UTF-8 error: 1 byte missing at end")),
        ),
        (
            b"(*UTF)\xe2",
            Some((6, "UTF-8 error: 2 bytes missing at end")),
        ),
        (
            b"(*UTF)(*UCP))\xf7",
            Some((13, "UTF-8 error: 3 bytes missing at end")),
        ),
        (
            b"(*UTF)_$}{2,3}\xfc\xe9",
            Some((14, "UTF-8 error: 4 bytes missing at end")),
        ),
        (
            b"(*UTF)<(?'m'[[:alpha:]]x\x0ds\\bR#\xfd",
            Some((30, "UTF-8 error: 5 bytes missing at end")),
        ),
        (
            b"(*UTF)\xc0*",
            Some((6, "UTF-8 error: byte 2 top bits not 0x80")),
        ),
        (
            b"(*UTF)\\x8\xe9\x85 ",
            Some((9, "UTF-8 error: byte 3 top bits not 0x80")),
        ),
        (
            b"(*UTF)(*UCP)C\xfc\x85\x95a-z(?|Q(*naplb:9#<(?(R1)E\x0d",
            Some((13, "UTF-8 error: byte 4 top bits not 0x80")),
        ),
        (
            b"(*UTF)\xed\xa0\x807",
            Some((6, "UTF-8 error: code points 0xd800-0xdfff are not defined")),
        ),
        (
            b"(*UTF)C\xf4\x90\x80\x80",
            Some((
                7,
                "UTF-8 error: code points greater than 0x10ffff are not defined",
            )),
        ),
        (
            b"(*UTF)(?U)\xfe(*LIMIT_MATCH=5)",
            Some((10, "UTF-8 error: illegal byte (0xfe or 0xff)")),
        ),
        (
            b"(*UTF)\x91",
            Some((6, "UTF-8 error: isolated byte with 0x80 bit set")),
        ),
        (
            b"(*UTF)\xc0\x85Q\\G\\p{bc:L}\xf3",
            Some((6, "UTF-8 error: overlong 2-byte sequence")),
        ),
        (b"\\", Some((1, "\\ at end of pattern"))),
        (
            b"(?=\\K)",
            Some((
                6,
                "\\K is not allowed in lookarounds (but see PCRE2_EXTRA_ALLOW_LOOKAROUND_BSK)",
            )),
        ),
        (b"x[\\N", Some((4, "\\N is not supported in a class"))),
        (
            b"\\N{U+41}",
            Some((2, "\\N{U+dddd} is supported only in Unicode (UTF) mode")),
        ),
        (b"\\c", Some((2, "\\c at end of pattern"))),
        (
            b"\\c\xe9",
            Some((2, "\\c must be followed by a printable ASCII character")),
        ),
        (
            b"\\g",
            Some((
                2,
                "\\g is not followed by a braced, angle-bracketed, or quoted name/number or by a plain number",
            )),
        ),
        (
            b"\\k",
            Some((
                2,
                "\\k is not followed by a braced, angle-bracketed, or quoted name",
            )),
        ),
        (
            b"(?-0",
            Some((4, "a relative value of zero is not allowed")),
        ),
        (
            b"(?(?=",
            Some((2, "assertion expected after (?( or (?(?C)")),
        ),
        (
            b"\\x{100}",
            Some((
                6,
                "character code point value in \\x{} or \\o{} is too large",
            )),
        ),
        (
            b"(?(R)||)",
            Some((3, "conditional subpattern contains more than two branches")),
        ),
        (
            b"(*UTF)(?&n)||\\g'+3'(?|\\g{R}|(?<n>(*ACCEPT){1}|a)|(?n)(?<m>(?R)))(?<m>..)",
            Some((
                58,
                "different names for subpatterns of the same number are not allowed",
            )),
        ),
        (
            b"\\o{",
            Some((3, "digits missing in \\x{} or \\o{} or \\N{U+}")),
        ),
        (
            b"(*UTF){\\x{d800}",
            Some((14, "disallowed Unicode code point (>= 0xd800 && <= 0xdfff)")),
        ),
        (
            b"[\\X",
            Some((2, "escape sequence is invalid in character class")),
        ),
        (b"(?^-", Some((3, "invalid hyphen in option setting"))),
        (b"[\\h-\xe9]", Some((3, "invalid range in character class"))),
        (
            b"(?<=\\X)",
            Some((0, "lookbehind assertion is not fixed length")),
        ),
        (
            b"(?<=bc{65535})(x)",
            Some((0, "lookbehind assertion is too long")),
        ),
        (b"\\P", Some((2, "malformed \\P or \\p sequence"))),
        (b"(?#", Some((3, "missing ) after (?# comment"))),
        (b"(", Some((1, "missing closing parenthesis"))),
        (
            b"\\o\\\\x{|\\Pname(?<=(*UCP) _\xe9]a",
            Some((2, "missing opening brace after \\o")),
        ),
        (b"[", Some((1, "missing terminating ] for character class"))),
        (
            b"\\x{b",
            Some((3, "non-hex character in \\x{} (closing brace missing?)")),
        ),
        (
            b"\\o{a",
            Some((3, "non-octal character in \\o{} (closing brace missing?)")),
        ),
        (
            b"(?C256)",
            Some((6, "number after (?C is greater than 255")),
        ),
        (b"{65536}", Some((6, "number too big in {} quantifier"))),
        (b"{3,2}", Some((4, "numbers out of order in {} quantifier"))),
        (
            b"*",
            Some((0, "quantifier does not follow a repeatable item")),
        ),
        (b"[=-0", Some((3, "range out of order in character class"))),
        (b"\\1", Some((1, "reference to non-existent subpattern"))),
        (
            b"(?R){65535}",
            Some((11, "regular expression is too large")),
        ),
        (b"\\g'", Some((3, "subpattern name expected"))),
        (
            b"\\k<nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn>",
            Some((36, "subpattern name is too long (maximum 32 code units)")),
        ),
        (
            b"\\k{7",
            Some((3, "subpattern name must start with a non-digit")),
        ),
        (b"\\g{65536}", Some((2, "subpattern number is too big"))),
        (
            b"\\g'C",
            Some((4, "syntax error in subpattern name (missing terminator?)")),
        ),
        (
            b"(?<n>)(?<n>)",
            Some((
                11,
                "two named subpatterns have the same name (PCRE2_DUPNAMES not set)",
            )),
        ),
        (b"[[[:<:]]", Some((4, "unknown POSIX class name"))),
        (b"\\PH", Some((3, "unknown property after \\P or \\p"))),
        (b")", Some((0, "unmatched closing parenthesis"))),
        (b"(?^[", Some((3, "unrecognized character after (? or (?-"))),
        (
            b"(*UTF)(*UCP)\\T",
            Some((13, "unrecognized character follows \\")),
        ),
        (
            b"((*sr:(?=(?(E))(?<=\\2))))((\\1))",
            Some((15, "lookbehind assertion is not fixed length")),
        ),
        (b"((?<=|L)(.|))(?<=(?1))", None),
        (
            b"(.|)(?<=(?1))",
            Some((4, "lookbehind assertion is not fixed length")),
        ),
        (
            b"(?<=a(?=b(?<=c+)))",
            Some((9, "lookbehind assertion is not fixed length")),
        ),
        (b"(?<=(?=a)*bc)", None),
        (
            b"a{65535}{2}",
            Some((10, "quantifier does not follow a repeatable item")),
        ),
        (
            b"(?:ab){30000}",
            Some((13, "regular expression is too large")),
        ),
        (b"x|(?(n)a)(?<n>)", None),
        (
            b"[[:alpha:]-z]",
            Some((10, "invalid range in character class")),
        ),
        (
            b"(?C'ab')(?(?=a)||){2,}",
            Some((3, "conditional subpattern contains more than two branches")),
        ),
        (
            b"(?<n>a)(?<n>b)",
            Some((
                12,
                "two named subpatterns have the same name (PCRE2_DUPNAMES not set)",
            )),
        ),
        (
            b"(?J)(?<n>a)(?<n>b)\\k<n>(?<=\\k<n>)",
            Some((23, "lookbehind assertion is not fixed length")),
        ),
    ];
    for &(pattern, expected) in CASES {
        let shown = String::from_utf8_lossy(pattern);
        assert_eq!(said(pattern), expected, "{shown:?}");
    }
}

/// The limit of the compiled size: a unit repeated, and a tail.
#[test]
fn large_patterns() {
    const CASES: &[(&[u8], usize, &[u8], Refused)] = &[
        (
            b"a",
            32765,
            b"",
            Some((32765, "regular expression is too large")),
        ),
        (
            b"a",
            32766,
            b"",
            Some((32766, "regular expression is too large")),
        ),
        (b"[ab]", 1984, b"|", None),
        (
            b"[ab]",
            1985,
            b"\\9",
            Some((7941, "reference to non-existent subpattern")),
        ),
        (
            b"[ab]",
            1986,
            b"\\9",
            Some((7946, "regular expression is too large")),
        ),
        (
            b"a",
            32750,
            b"|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            Some((32791, "regular expression is too large")),
        ),
        (
            b"a",
            32750,
            b"|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|",
            Some((0, "regular expression is too large")),
        ),
        (b"a", 32746, b"[ab]|", None),
        (
            b"a",
            32747,
            b"[ab]|",
            Some((0, "regular expression is too large")),
        ),
    ];
    for &(unit, times, tail, expected) in CASES {
        let pattern = [unit.repeat(times), tail.to_vec()].concat();
        assert_eq!(said(&pattern), expected, "{times} times, then {tail:?}");
    }
}
