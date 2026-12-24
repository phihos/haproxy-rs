//! `-cc` against a table recorded from the reference binary: the condition, the
//! exit status and the alert, if any. Only conditions whose answer does not
//! depend on features this build does not have yet are listed.

use std::process::Command;

const CASES: &[(&str, i32, &str)] = &[
    ("1", 0, ""),
    ("0", 1, ""),
    ("", 1, ""),
    ("  ", 1, ""),
    ("!0", 0, ""),
    ("!!1", 0, ""),
    ("-1", 0, ""),
    ("0x10", 0, ""),
    (
        "0x",
        2,
        "Failed to evaluate condition: unexpected character 'x' at the end of conditional expression '0x'",
    ),
    (
        "08",
        2,
        "Failed to evaluate condition: unexpected character '8' at the end of conditional expression '08'",
    ),
    ("1 && 1", 0, ""),
    ("1 || 0", 0, ""),
    ("0 && 1 || 1", 0, ""),
    ("!(1 && 0)", 0, ""),
    ("( 0 || ( 1 ) ) && 1", 0, ""),
    ("defined(HOME)", 0, ""),
    ("defined(NOPE_X)", 1, ""),
    ("defined", 1, ""),
    ("defined()", 1, ""),
    ("feature(THREAD)", 0, ""),
    ("!feature(NO_SUCH)", 0, ""),
    ("feature()", 1, ""),
    ("streq(a,a)", 0, ""),
    ("streq(\"a b\",\"a b\")", 0, ""),
    (
        "streq('a,)',\"a,)\")",
        2,
        "Failed to evaluate condition: unexpected character ',' at the end of conditional expression 'streq(a,),a,))'",
    ),
    ("strneq(a,b)", 0, ""),
    ("strstr(abc,bc)", 0, ""),
    ("strstr(abc,)", 0, ""),
    ("version_atleast(3.6-dev1)", 0, ""),
    ("version_atleast(3.6)", 1, ""),
    ("version_atleast(abc)", 0, ""),
    ("version_before(3.7)", 0, ""),
    ("version_before(3.6-dev2)", 1, ""),
    ("enabled(FOO)", 1, ""),
    ("enabled(SERVER-SSL-VERIFY-NONE)", 1, ""),
    ("fips_mode", 1, ""),
    ("fips_mode()", 1, ""),
    ("streq(\"${NOPE-d}\",d)", 0, ""),
    ("\"${NOPE[*]}\"", 1, ""),
    ("\"${.LINE}\"", 1, ""),
    ("\"${.FILE}\"", 1, ""),
    (
        "\"${.NOPE}\"",
        2,
        "Unhandled error in condition, please report this to the developers.",
    ),
    (
        "1 &&",
        2,
        "Failed to evaluate condition: unparsable conditional expression '&&'",
    ),
    (
        "1 ||",
        2,
        "Failed to evaluate condition: unparsable conditional expression '1 ||'",
    ),
    (
        "&&",
        2,
        "Failed to evaluate condition: unparsable conditional expression '&&'",
    ),
    (
        "!",
        2,
        "Failed to evaluate condition: unparsable conditional expression '!'",
    ),
    (
        "()",
        2,
        "Failed to evaluate condition: unparsable conditional expression ')'",
    ),
    (
        "(1",
        2,
        "Failed to evaluate condition: expected ')' after conditional expression '(1'",
    ),
    (
        "1)",
        2,
        "Failed to evaluate condition: unexpected character ')' at the end of conditional expression '1)'",
    ),
    (
        "1 2",
        2,
        "Failed to evaluate condition: unexpected character '2' at the end of conditional expression '1 2'",
    ),
    (
        "foo",
        2,
        "Failed to evaluate condition: unparsable conditional expression 'foo'",
    ),
    (
        "1 && foo",
        2,
        "Failed to evaluate condition: unparsable conditional expression 'foo'",
    ),
    (
        "0 || 1 &&",
        2,
        "Failed to evaluate condition: unparsable conditional expression '&&'",
    ),
    (
        "streq(a)",
        2,
        "Failed to evaluate condition: missing arguments (got 1/2), type 'string' expected in argument 1 of predicate 'streq' used in conditional expression",
    ),
    (
        "streq(a,b,c)",
        2,
        "Failed to evaluate condition: expected ')' before ',c)' in argument 1 of predicate 'streq' used in conditional expression",
    ),
    (
        "streq (\"a\", \"a\")",
        2,
        "Failed to evaluate condition: missing arguments (got 1/2), type 'string' expected in argument 1 of predicate 'streq' used in conditional expression",
    ),
    (
        "defined (HOME)",
        2,
        "Failed to evaluate condition: unexpected character '(' at the end of conditional expression 'defined (HOME)'",
    ),
    (
        "defined(A",
        2,
        "Failed to evaluate condition: expected ')' in argument 1 of predicate 'defined' used in conditional expression",
    ),
    (
        "defined(a\\",
        2,
        "Failed to evaluate condition: failed to parse '\\' after 'a' as type 'string' at position 1 in argument 0 of predicate 'defined' used in conditional expression",
    ),
    ("streq('a\\',b)", 1, ""),
    (
        "fips_mode(x)",
        2,
        "Failed to evaluate condition: expected ')' before 'x)' in argument 0 of predicate 'fips_mode' used in conditional expression",
    ),
    (
        "openssl_version_atleast(zz)",
        2,
        "Failed to evaluate condition: invalid argument to conditional expression predicate 'openssl_version_atleast': 'zz'",
    ),
    (
        "openssl_version_before(x)",
        2,
        "Failed to evaluate condition: invalid argument to conditional expression predicate 'openssl_version_before': 'x'",
    ),
    (
        "awslc_api_atleast(3)",
        2,
        "Failed to evaluate condition: invalid argument to conditional expression predicate 'awslc_api_atleast': '3'",
    ),
    (
        "awslc_api_before(3)",
        2,
        "Failed to evaluate condition: invalid argument to conditional expression predicate 'awslc_api_before': '3'",
    ),
    ("\"abc", 2, "Syntax Error in condition: Unmatched quote."),
    ("'abc", 2, "Syntax Error in condition: Unmatched quote."),
    (
        "$",
        2,
        "Failed to evaluate condition: unparsable conditional expression '$'",
    ),
    (
        "\"$\"",
        2,
        "Unhandled error in condition, please report this to the developers.",
    ),
    (
        "\"${A\"",
        2,
        "Unhandled error in condition, please report this to the developers.",
    ),
    (
        "streq(\"\\x4\",a)",
        2,
        "Syntax Error in condition: Truncated or invalid hexadecimal sequence.",
    ),
    ("streq(\"\\x41\",A)", 0, ""),
    (
        "1 # not a comment",
        2,
        "Failed to evaluate condition: unexpected character '#' at the end of conditional expression '1 # not a comment'",
    ),
    (
        "a b c d e f g h i j k l m n o p q r s t u v w x y z a b c d e f g h i j k l m n o p q r s t u v w x y z a b c d e f g h i j k l m n o",
        2,
        "Error in condition: Too many words.",
    ),
];

#[test]
fn matches_the_reference() {
    for &(condition, status, alert) in CASES {
        let out = Command::new(env!("CARGO_BIN_EXE_haproxy"))
            .args(["-cc", condition])
            .env_clear()
            .env("HOME", "/root")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        let said = stderr
            .lines()
            .find(|l| l.starts_with("[ALERT]"))
            .and_then(|l| l.split_once(") : "))
            .map_or("", |(_, message)| message);
        assert_eq!(
            (out.status.code(), said),
            (Some(status), alert),
            "{condition:?}"
        );
    }
}
