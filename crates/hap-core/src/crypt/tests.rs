use super::*;

fn unhex(text: &str) -> Vec<u8> {
    let digit = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
    let pairs = text.as_bytes().chunks(2);
    pairs
        .map(|p| digit(p[0]) << 4 | digit(*p.get(1).unwrap_or(&b'0')))
        .collect()
}

/// What libxcrypt answered (`tests/record.py`).
#[test]
fn as_libxcrypt() {
    let mut hashed = 0;
    for line in include_str!("tests/vectors.txt").lines() {
        if line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(' ');
        let (phrase, setting, expected) = (
            unhex(fields.next().unwrap_or_default()),
            unhex(fields.next().unwrap_or_default()),
            fields.next().unwrap_or_default(),
        );
        let expected = (expected != "-").then(|| unhex(expected));
        hashed += usize::from(expected.is_some());
        let got = crypt(&phrase, &setting);
        assert_eq!(got, expected, "{line}");
    }
    assert!(hashed > 200);
}

/// Settings of every method as `mkpasswd` makes them, for `password`.
#[test]
fn known_hashes() {
    let hashes: &[&str] = &[
        "abJnggxhB/yWI",
        "_J9..rasmvWp020RGJGg",
        "$3$$a9fdfa038c4b75ebc76dc855dd74f0da",
    ];
    for hash in hashes {
        let got = crypt(b"password123", hash.as_bytes());
        assert_eq!(got.as_deref(), Some(hash.as_bytes()));
        assert_ne!(crypt(b"Password123", hash.as_bytes()), got);
    }
}

#[test]
fn nothing_matches_what_cannot_be_hashed() {
    let settings: &[&[u8]] = &[
        b"",
        b"a",
        b"*0",
        b"*1",
        b"!",
        b"x",
        b"$",
        b"$9$a",
        b"{SHA}x",
        b"a b",
        b"ab:",
        b"$6$rounds=999$s",
        b"$2b$03$abcdefghijklmnopqrstuu",
        b"$y$j9T$a",
        // More memory than any machine has.
        b"$7$zzzzzz/....salt",
        b"$y$jUD$salt",
    ];
    for setting in settings {
        assert_eq!(crypt(b"password", setting), None, "{setting:?}");
    }
    assert_eq!(crypt(&[b'a'; 512], b"$1$salt"), None);
    assert!(crypt(&[b'a'; 511], b"$1$salt").is_some());
    // C strings end at a NUL.
    assert_eq!(crypt(b"ab\0cd", b"$1$salt"), crypt(b"ab", b"$1$salt"));
    // A SHA-1 salt too long for C's buffer: nothing matches, but it is no
    // unknown method.
    let long = [b"$sha1$1$".as_slice(), &[b'a'; 400]].concat();
    assert_eq!(crypt(b"password", &long), Some(Vec::new()));
}

/// yescrypt's smaller first run, and more lanes than one.
#[test]
fn large_yescrypt() {
    let wrong = |setting: &[u8]| {
        let hash = crypt(b"password", setting).unwrap_or_default();
        assert!(!hash.is_empty(), "{setting:?}");
        assert_eq!(crypt(b"password", &hash).as_ref(), Some(&hash));
        assert_ne!(crypt(b"passwore", &hash).as_ref(), Some(&hash));
    };
    wrong(b"$y$j9T$abcdefgh");
    wrong(b"$y$j9T..$abcdefgh");
}
