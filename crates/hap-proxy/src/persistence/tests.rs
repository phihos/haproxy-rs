use hap_config::proxy::persistence::CookieFlags;

use super::ClientCookie;
use super::request::{Found, Rules, Seen};
use super::response::{Change, Insert, Rules as ResponseRules};

/// The header as it goes on, and what was found, with servers `a` and `b` of
/// which `b` is down.
fn scan(flags: CookieFlags, header: &str) -> (Option<String>, Seen) {
    let lookup = |value: &[u8]| match value {
        b"a" => Found::Use {
            server: 0,
            up: true,
        },
        b"b" => Found::Down,
        _ => Found::None,
    };
    let rules = Rules {
        name: b"S",
        flags,
        max_idle: 100,
        max_life: 0,
        capture: Some((b"S", 64)),
        ignore: false,
        lookup: &lookup,
        now: 1_000_000,
    };
    let mut seen = Seen::default();
    let mut text = header.as_bytes().to_vec();
    let left = rules.header(&mut seen, &mut text, 0, header.len());
    text.truncate(left.unwrap_or(header.len()));
    let sent = (!text.is_empty()).then(|| String::from_utf8(text).unwrap());
    (sent, seen)
}

const INDIRECT: CookieFlags = CookieFlags::INSERT.union(CookieFlags::INDIRECT);

#[test]
fn the_server_never_sees_an_indirect_cookie() {
    for (header, sent) in [
        ("S=a", None),
        ("S=a; x=1", Some("x=1")),
        ("x=1; S=a", Some("x=1")),
        ("x=1; S=a; y=2", Some("x=1; y=2")),
        ("x=1;S=a;y=2", Some("x=1; y=2")),
        ("x=1 ; S = a ; y = 2", Some("x=1; y=2")),
        ("S=a; $Path=/; x=1", Some("x=1")),
        ("x, S=a, y", Some("x, y")),
    ] {
        let (left, seen) = scan(INDIRECT, header);
        assert_eq!(left.as_deref(), sent, "{header}");
        assert_eq!(seen.server, Some(0), "{header}");
    }
}

#[test]
fn which_server_and_what_the_log_says() {
    for (header, server, state) in [
        ("S=a", Some(0), ClientCookie::Valid),
        ("S=\"a\"", None, ClientCookie::Invalid),
        ("S=b", None, ClientCookie::Down),
        ("S=b; S=a", Some(0), ClientCookie::Valid),
        // What the first of a name has said stays.
        ("S=a; S=a", Some(0), ClientCookie::Valid),
        ("S=zz; S=b", None, ClientCookie::Down),
        ("S=", None, ClientCookie::Invalid),
        ("S", None, ClientCookie::None),
        ("xS=a; Sx=a", None, ClientCookie::None),
    ] {
        let (_, seen) = scan(CookieFlags::default(), header);
        assert_eq!((seen.server, seen.state), (server, state), "{header}");
    }
}

#[test]
fn prefix_mode_takes_the_server_off_the_value() {
    let (left, seen) = scan(CookieFlags::PREFIX, "S=a~user; x=1");
    assert_eq!(left.as_deref(), Some("S=user; x=1"));
    assert_eq!(seen.server, Some(0));
    assert_eq!(seen.captured.as_deref(), Some(&b"S=a~user"[..]));
    let (left, seen) = scan(CookieFlags::PREFIX, "S=a");
    assert_eq!((left.as_deref(), seen.server), (Some("S=a"), Some(0)));
}

#[test]
fn dates_expire() {
    // 1000000 seconds are 250000 units of 4.
    let date = |seconds: u32| {
        String::from_utf8(hap_core::base64::encode_30bits(seconds / 4).to_vec()).unwrap()
    };
    let (_, seen) = scan(INDIRECT, &format!("S=a|{}", date(999_950)));
    assert_eq!(seen.server, Some(0));
    let (_, seen) = scan(INDIRECT, &format!("S=a|{}", date(999_000)));
    assert_eq!((seen.server, seen.state), (None, ClientCookie::Expired));
    let (_, seen) = scan(INDIRECT, &format!("S=a|{}", date(1_100_000)));
    assert_eq!((seen.server, seen.state), (None, ClientCookie::Expired));
}

fn answer(flags: CookieFlags, direct: bool, header: &str) -> (Option<usize>, Change) {
    let rules = ResponseRules {
        name: b"S",
        flags,
        capture: None,
        ignore: false,
        direct,
        server: Some(Some(b"a")),
    };
    let mut text = header.as_bytes().to_vec();
    let scanned = rules.header(&mut None, &mut text, 0, header.len());
    (scanned.shortened, scanned.change)
}

#[test]
fn the_servers_cookie() {
    let replace = |new: &str| Change::Replace(new.into());
    assert_eq!(
        answer(CookieFlags::REWRITE, false, "S=zz; path=/"),
        (None, replace("S=a; path=/"))
    );
    assert_eq!(
        answer(CookieFlags::PREFIX, false, "S = zz"),
        (Some(4), replace("S=a~zz"))
    );
    assert_eq!(
        answer(CookieFlags::INSERT, false, "S=zz"),
        (None, Change::Delete)
    );
    assert_eq!(
        answer(CookieFlags::INDIRECT, true, "S=zz"),
        (None, Change::Delete)
    );
    assert_eq!(
        answer(CookieFlags::INDIRECT, false, "S=zz"),
        (None, Change::Found)
    );
    // Only the first pair counts.
    assert_eq!(
        answer(CookieFlags::INSERT, false, "x=1; S=zz"),
        (None, Change::None)
    );
}

#[test]
fn the_inserted_cookie() {
    let mut insert = Insert {
        name: b"S",
        cookie: Some(b"a"),
        flags: CookieFlags::HTTPONLY | CookieFlags::SECURE,
        domain: Some(b".x.org"),
        attributes: Some(b"SameSite=Lax"),
        max_idle: 0,
        max_life: 0,
        first_date: 0,
        now: 4000,
    };
    assert_eq!(
        insert.value(),
        b"S=a; path=/; domain=.x.org; HttpOnly; Secure; SameSite=Lax"
    );
    (insert.max_life, insert.first_date) = (10, 400);
    assert!(insert.value().starts_with(b"S=a|AAAPo|AAABk; path=/"));
    insert.cookie = None;
    assert!(
        insert
            .value()
            .starts_with(b"S=; Expires=Thu, 01-Jan-1970 00:00:01 GMT; path=/; domain")
    );
}
