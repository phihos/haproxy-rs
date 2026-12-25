use hap_config::sections::userlist::{Group, Userlist};

use super::*;

/// `insecure-password open` for `plain`, the DES hash of `password123` for
/// `hashed`, no password for `none`, an empty one for `empty`.
fn accounts() -> Accounts {
    let user = |name: &str, password: Option<&str>, insecure| {
        User::new(
            name.as_bytes().to_vec(),
            password.map(|p| p.as_bytes().to_vec()),
            insecure,
        )
    };
    let mut lists = Userlists::default();
    let mut plain = user("plain", Some("open"), true);
    plain.groups = vec![1, 0];
    lists.lists.push(Userlist {
        name: b"l".to_vec(),
        users: vec![
            plain,
            user("hashed", Some("abJnggxhB/yWI"), false),
            user("none", None, false),
            user("empty", Some(""), true),
            user("broken", Some("*0"), false),
        ],
        groups: [b"a".as_slice(), b"b"]
            .map(|name| Group::new(name.to_vec()))
            .into(),
    });
    Accounts::new(lists)
}

const NO_PAGE: Option<&StatsPage> = None;

#[test]
fn only_the_password_of_the_user() {
    let accounts = accounts();
    let check = |user: &str, password: &str| {
        accounts.check(b"l", NO_PAGE, user.as_bytes(), password.as_bytes())
    };
    assert!(check("plain", "open"));
    assert!(check("hashed", "password123"));
    assert!(check("empty", ""));
    for (user, password) in [
        ("plain", ""),
        ("plain", "ope"),
        ("plain", "open "),
        ("plain", "openopen"),
        ("Plain", "open"),
        ("hashed", "Password123"),
        ("hashed", ""),
        ("hashed", "abJnggxhB/yWI"),
        ("none", ""),
        ("none", "open"),
        ("empty", "x"),
        ("broken", "*0"),
        ("broken", ""),
        ("", ""),
        ("nobody", "open"),
    ] {
        assert!(!check(user, password), "{user} {password}");
    }
    assert!(!accounts.check(b"L", NO_PAGE, b"plain", b"open"));
}

#[test]
fn groups_of_a_user() {
    let accounts = accounts();
    assert_eq!(accounts.groups(b"l", NO_PAGE, b"plain"), [b"b", b"a"]);
    assert!(accounts.groups(b"l", NO_PAGE, b"nobody").is_empty());
}

#[test]
fn accounts_of_the_page() {
    let accounts = accounts();
    let mut page = StatsPage::default();
    page.users.push((b"u".to_vec(), b"p".to_vec()));
    let page = Some(&page);
    assert!(accounts.check(STATS_USERLIST, page, b"u", b"p"));
    assert!(!accounts.check(STATS_USERLIST, page, b"u", b"q"));
    assert!(!accounts.check(STATS_USERLIST, NO_PAGE, b"u", b"p"));
    assert!(!accounts.check(b"l", page, b"u", b"p"));
}

#[test]
fn comparison() {
    assert!(same(b"", b""));
    assert!(same(b"ab", b"ab"));
    for (a, b) in [
        ("", "a"),
        ("a", ""),
        ("ab", "a"),
        ("a", "ab"),
        ("abab", "ab"),
    ] {
        assert!(!same(a.as_bytes(), b.as_bytes()), "{a} {b}");
    }
}
