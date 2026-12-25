//! Messages as the reference prints them.

use super::{MacAlgorithm, ready};
use crate::cond::{Facts, Switches};
use crate::diag::{Diagnostics, ErrorCode};
use crate::env::Environment;
use crate::global::FakeSystem;
use crate::parse::Parser;

const EXPERIMENTAL: &str = "global\nexpose-experimental-directives\n";

fn load(config: &str) -> (Parser, ErrorCode, Vec<String>) {
    let (mut diag, _, err) = Diagnostics::captured();
    let facts = Facts::of_this_build(Switches::default());
    let mut parser = Parser::new(facts, Box::new(FakeSystem::default()));
    let mut env = Environment::default();
    let status = parser
        .parse(b"t.cfg", config.as_bytes(), &mut env, &mut diag, false)
        .unwrap_or(ErrorCode::ABORT);
    let messages = err
        .text()
        .lines()
        .filter(|m| !m.contains("haproxy version"))
        .filter_map(|m| m.split_once(") : "))
        .map(|(_, m)| m.trim_end().trim_start_matches("config : ").to_string())
        .collect();
    (parser, status, messages)
}

#[test]
fn what_a_section_holds() {
    let config = format!(
        "{EXPERIMENTAL}acme le\ndirectory https://ca/dir\nchallenge dns-01\nkeytype RSA\n\
         bits 4096\ncurves P-256\ndns-delay 2m\neab-mac-alg HS512\nacme-vars a\\\"b\n\
         "
    );
    let parser = load(&config).0;
    let [le] = parser.sections.acme.list.as_slice() else {
        panic!("{:?}", parser.sections.acme.list);
    };
    assert_eq!(le.challenge_ready, ready::CLI);
    assert_eq!((le.key.rsa, le.key.bits, le.key.curve), (true, 4096, 23));
    assert_eq!((le.dns_delay, le.dns_timeout), (120, 600));
    assert_eq!(le.eab_mac_algorithm, MacAlgorithm::Hs512);
    assert_eq!(le.vars.as_deref(), Some(&b"a\\\"b"[..]));
    assert_eq!(le.account_key.as_deref(), Some(&b"le.account.key"[..]));

    let config = format!(
        "{EXPERIMENTAL}acme a\ndirectory x\nchallenge dns-persist-01\nchallenge-ready cli,delay\n"
    );
    let waits = ready::CLI | ready::DELAY | ready::INITIAL_DNS;
    assert_eq!(load(&config).0.sections.acme.list[0].challenge_ready, waits);
}

#[test]
fn lines_that_are_refused() {
    let cases = [
        (
            "directory",
            "keyword 'directory' in 'acme' section requires an argument",
        ),
        (
            "account-key",
            "keyword 'account-key' in 'acme' section requires a filename argument",
        ),
        (
            "challenge x",
            "keyword 'challenge' in 'acme' must be one of the following: http-01, dns-01, \
             dns-persist-01",
        ),
        (
            "challenge-ready cli",
            "keyword 'challenge-ready' in 'acme' section, \"http-01\" is not compatible with the \
             \"challenge-ready\" option",
        ),
        (
            "challenge-ready cli,none",
            "keyword 'challenge-ready' in 'acme' can't combine 'none' with other keywords.",
        ),
        ("curves nope", "unsupported curves 'nope'"),
        (
            "dns-delay 1x",
            "unexpected character 'x' in argument to 'dns-delay'",
        ),
        (
            "profile a.b",
            "keyword 'profile' in 'acme' section contains unauthorized character '.'",
        ),
        (
            "reuse-key yes",
            "keyword 'reuse-key' in 'acme' section requires either the 'on' or 'off' parameter",
        ),
    ];
    for (line, expected) in cases {
        let (_, status, messages) = load(&format!("{EXPERIMENTAL}acme le\n{line}\n"));
        assert!(status.contains(ErrorCode::FATAL), "{line}");
        assert!(
            messages[0].ends_with(&format!(": {expected}")),
            "{line}: {messages:?}"
        );
        assert!(messages[1].ends_with(" : (null)"), "{line}: {messages:?}");
    }
}

#[test]
fn headers_and_the_end_of_a_section() {
    let says = |config: &str, expected: &str| {
        let messages = load(config).2;
        let found = messages.iter().any(|m| m.contains(expected));
        assert!(found, "{config}: {messages:?}");
    };
    says(
        "acme le\n",
        "section 'acme' is experimental, must be allowed via a global",
    );
    let with = |tail: &str| format!("{EXPERIMENTAL}{tail}");
    says(&with("acme\n"), "section 'acme' requires an ID argument.");
    says(
        &with("acme a\n"),
        "acme: No directory defined in ACME section 'a'.",
    );
    says(
        &with("acme a\neab-key-id k\n"),
        "acme: section 'a': EAB MAC key and key id are mutually dependent",
    );
    says(
        &with("acme a\neab-key-id /none\neab-mac-key /none\n"),
        "acme: section 'a': couldn't load EAB key id from '/none', code -2.",
    );
    // The test system writes nothing.
    says(
        &with("acme a\ndirectory x\n"),
        "acme: generate account key 'a.account.key'",
    );
    says(
        &with("acme a\ndirectory x\n"),
        "acme: cannot create the file 'a.account.key', check your permissions.",
    );
}

#[test]
fn a_name_used_before_its_section() {
    let (mut parser, ..) = load(&format!("{EXPERIMENTAL}acme b\ndirectory x\nmap nomap\n"));
    parser.sections.acme.used(b"a", b"store.cfg", 7);
    parser.sections.acme.used(b"b", b"store.cfg", 8);
    let (mut diag, _, err) = Diagnostics::captured();
    let status = parser.check_validity(&mut diag);
    assert!(status.contains(ErrorCode::FATAL));
    let text = err.text();
    let missing = text.find("acme 'a' was used on a crt line [store.cfg:7], but no 'a'");
    let map = text.find("acme section 'b' line [t.cfg:3] has the map 'nomap' configured");
    assert!(missing.unwrap() < map.unwrap(), "{text}");
}
