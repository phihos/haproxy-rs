use super::store::{number_files, parse_file};
use super::*;

const PARSER: Parser<'static> = Parser {
    bufsize: 16384,
    resolve: &|_| None,
};

fn kind(method: Match, ignore_case: bool) -> IndexKind {
    IndexKind {
        method,
        flags: MatchFlags {
            ignore_case,
            no_dns: true,
            ..MatchFlags::default()
        },
        values: None,
    }
}

fn index(method: Match, ignore_case: bool, patterns: &[&str]) -> (Arc<File>, Arc<Index>) {
    let file = PatternStore::default().inline();
    let index = file
        .index(kind(method, ignore_case), PARSER)
        .expect("index");
    for p in patterns {
        file.add(p.as_bytes(), None, PARSER).expect("pattern");
    }
    (file, index)
}

fn found(index: &Index, value: &str) -> Option<String> {
    let mut value = Data::Str(value.as_bytes().to_vec());
    value.convert(index.method().expects()).then_some(())?;
    index
        .find(&value)
        .map(|e| String::from_utf8_lossy(&e.key).into_owned())
}

#[test]
fn entries_are_found_by_their_key() {
    let file = PatternStore::default().inline();
    for key in [&b"a"[..], b"b", b"a"] {
        file.add(key, Some(b"1"), PARSER).expect("stored");
    }
    file.add_new(b"b", PARSER).expect("there already");
    file.set_key(b"a", b"2", PARSER).expect("stored");
    file.set_key(b"c", b"3", PARSER).expect("stored");
    assert!(file.delete_key(b"b"));
    assert!(!file.delete_key(b"none"));
    let entries = |file: &File| -> Vec<(Vec<u8>, Vec<u8>)> {
        file.entries()
            .into_iter()
            .map(|(_, line)| {
                (
                    line.key.to_vec(),
                    line.value.map(|v| v.to_vec()).unwrap_or_default(),
                )
            })
            .collect()
    };
    let entry = |key: &str, value: &str| (key.into(), value.into());
    assert_eq!(
        entries(&file),
        [entry("a", "2"), entry("a", "2"), entry("c", "3")]
    );
    // all of those with the key go
    assert!(file.delete_key(b"a"));
    assert_eq!(entries(&file), [entry("c", "3")]);
}

#[test]
fn strings() {
    let (_, s) = index(Match::Beg, false, &["/a", "/a/b", "/"]);
    assert_eq!(found(&s, "/a/b/c"), Some("/a/b".to_string()));
    assert_eq!(found(&s, "x"), None);
    let (_, s) = index(Match::Str, true, &["Abc", "abc"]);
    assert_eq!(found(&s, "ABC"), Some("Abc".to_string()));
    let (_, s) = index(Match::Dom, false, &[".example."]);
    assert!(found(&s, "www.example.com").is_some());
    assert!(found(&s, "wwwexample.com").is_none());
    let (_, s) = index(Match::Dir, false, &["b"]);
    assert!(found(&s, "/a/b").is_some());
    assert!(found(&s, "/a.b").is_none());
}

#[test]
fn numbers_and_addresses() {
    let (_, s) = index(Match::Int, false, &["1:3", "7", "-2", "10:"]);
    let hits: Vec<&str> = ["-5", "2", "7", "8", "11"]
        .into_iter()
        .filter(|v| found(&s, v).is_some())
        .collect();
    assert_eq!(hits, ["-5", "2", "7", "11"]);
    let (_, s) = index(
        Match::Ip,
        false,
        &["10.0.0.0/8", "10.1.0.0/16", "::1", "1.0.0.2/255.0.0.255"],
    );
    assert_eq!(found(&s, "10.1.2.3"), Some("10.1.0.0/16".to_string()));
    assert_eq!(found(&s, "::ffff:10.9.9.9"), Some("10.0.0.0/8".to_string()));
    assert_eq!(found(&s, "::1"), Some("::1".to_string()));
    assert!(found(&s, "1.5.5.2").is_some());
    assert!(found(&s, "1.5.5.3").is_none());
}

#[test]
fn updates_reach_every_index() {
    let (file, beg) = index(Match::Beg, false, &["ab", "a"]);
    let end = file.index(kind(Match::End, false), PARSER).expect("index");
    let again = file.index(kind(Match::Beg, false), PARSER).expect("index");
    assert!(Arc::ptr_eq(&beg, &again));
    assert_eq!(found(&end, "ab"), Some("ab".to_string()));
    let first = file.entries()[0].0;
    assert!(file.delete(first));
    assert!(!file.delete(first));
    assert_eq!(found(&beg, "abc"), Some("a".to_string()));
    assert_eq!(found(&end, "ab"), None);
    file.add(b"abc", None, PARSER).expect("pattern");
    assert_eq!(found(&beg, "abc"), Some("abc".to_string()));
    assert_eq!(found(&end, "xabc"), Some("abc".to_string()));
    // a pattern one index refuses is added to none
    let int = PatternStore::default().inline();
    let ranges = int.index(kind(Match::Int, false), PARSER).expect("index");
    let text = int.index(kind(Match::Str, false), PARSER).expect("index");
    assert!(int.add(b"x", None, PARSER).is_err());
    assert_eq!(found(&text, "x"), None);
    int.add(b"5", None, PARSER).expect("number");
    assert_eq!(found(&ranges, "5"), Some("5".to_string()));
}

#[test]
fn files() {
    let lines = parse_file(b"# c\n  # k\n\n a  b c \r\nd\n", true);
    let got: Vec<(&[u8], &[u8], u32)> = lines
        .iter()
        .map(|l| (&l.key[..], l.value.as_deref().unwrap_or_default(), l.number))
        .collect();
    assert_eq!(
        got,
        [(&b"#"[..], &b"k"[..], 2), (b"a", b"b c", 4), (b"d", b"", 5)]
    );
}

#[test]
fn a_failed_load_is_kept_only_on_request() {
    let missing: Reader = &|_| Err(std::io::ErrorKind::NotFound.into());
    let mut store = PatternStore::default();
    assert!(store.load(b"m", true, missing).is_err());
    assert!(store.load(b"m", true, missing).is_err());
    assert!(store.load_keeping(b"file@m", missing).is_err());
    assert!(store.load_keeping(b"m", missing).is_ok());
    assert!(store.load(b"m", true, missing).is_ok());
    let one_column = store.load(b"m", false, missing).unwrap_err();
    assert!(hap_core::text::contains(
        &one_column,
        b"already used as two column"
    ));
    assert!(store.load_keeping(b"virt@v", missing).is_err());
    assert!(store.load_keeping(b"virt@v", missing).is_ok());
}

#[test]
fn a_directory_cannot_be_read_even_when_the_file_may_be_missing() {
    let directory: Reader = &|_| Err(std::io::ErrorKind::IsADirectory.into());
    let mut store = PatternStore::default();
    for name in [b"d".as_slice(), b"opt@d"] {
        assert_eq!(
            store.load(name, false, directory).unwrap_err(),
            b"error encountered while reading  <d> : Is a directory"
        );
    }
}

#[test]
fn a_new_generation_is_used_once_committed() {
    let (file, s) = index(Match::Str, false, &["old"]);
    let generation = file.prepare();
    file.add_to(generation, b"new", None, PARSER)
        .expect("stored");
    assert_eq!(found(&s, "old"), Some("old".to_string()));
    assert_eq!(found(&s, "new"), None);
    assert!(file.commit(generation + 1).is_none());
    let mut retired = file.commit(generation).expect("committed");
    while retired.free(1) {}
    assert_eq!(found(&s, "old"), None);
    assert_eq!(found(&s, "new"), Some("new".to_string()));
    assert!(file.commit(generation).is_none());
    assert_eq!(file.versions(), (1, 1));
    assert_eq!(file.entry_count(), 1);
    assert_eq!(file.changes(), (2, 1));
}

#[test]
fn a_script_commits_the_generation_in_use_again() {
    let (file, s) = index(Match::Str, false, &["old"]);
    let first = file.prepare();
    drop(file.give_up(first));
    // A given-up generation can still be committed, and its number comes again.
    assert!(file.commit_newer(first).is_some());
    assert_eq!(file.prepare(), first);
    file.add_to(first, b"new", None, PARSER).expect("stored");
    assert!(file.commit_newer(first).is_some());
    assert_eq!(found(&s, "new"), Some("new".to_string()));
    assert!(file.commit_newer(first - 1).is_none());
}

#[test]
fn a_generation_is_cleared_whatever_older_ones_hold() {
    let file = PatternStore::default().inline();
    file.add(b"a", None, PARSER).expect("stored");
    let generation = file.prepare();
    file.add_to(generation, b"b", None, PARSER).expect("stored");
    drop(file.clear(generation));
    assert_eq!(file.changes(), (2, 1));
    assert_eq!(file.find_in(0, b"a"), Some(None));
    assert_eq!(file.find_in(generation, b"b"), None);
    // A range from the older one leaves a newer one.
    file.add_to(generation, b"b", None, PARSER).expect("stored");
    drop(file.clear(0));
    assert_eq!(file.find_in(0, b"a"), None);
    assert_eq!(file.find_in(generation, b"b"), Some(None));
}

#[test]
fn every_entry_of_a_key_is_deleted_and_one_change_told() {
    use super::file::change::DEL;
    for method in [Match::Str, Match::Beg, Match::End] {
        let (file, s) = index(method, false, &["aa", "b", "aa", "A", "aa"]);
        let told = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = told.clone();
        file.watch(move |kind| seen.lock().unwrap().push(kind));
        // Enough entries for the results to be remembered.
        for n in 0..30 {
            let key = format!("other{n}.");
            file.add(key.as_bytes(), None, PARSER).expect("stored");
        }
        told.lock().unwrap().clear();
        assert_eq!(found(&s, "aa"), Some("aa".to_string()));
        assert!(file.delete_key(b"aa"));
        assert_eq!(found(&s, "aa"), None);
        assert_eq!(found(&s, "b"), Some("b".to_string()));
        assert_eq!(found(&s, "A"), Some("A".to_string()));
        assert_eq!(file.entry_count(), 32);
        assert_eq!(file.changes(), (35, 3));
        assert!(!file.delete_key(b"aa"));
        assert_eq!(*told.lock().unwrap(), [DEL]);
    }
    // Networks, and the generation that is prepared.
    let file = PatternStore::default().inline();
    let kept = file.index(kind(Match::Ip, false), PARSER).expect("index");
    let next = file.prepare();
    for key in [&b"10.0.0.0/8"[..], b"10.0.0.0/8"] {
        file.add(key, None, PARSER).expect("stored");
        file.add_to(next, key, None, PARSER).expect("stored");
    }
    assert!(file.delete_key_in(next, b"10.0.0.0/8"));
    assert_eq!(file.changes(), (4, 2));
    assert_eq!(found(&kept, "10.1.2.3"), Some("10.0.0.0/8".to_string()));
    assert!(file.delete_key(b"10.0.0.0/8"));
    assert_eq!(found(&kept, "10.1.2.3"), None);
    assert_eq!(file.changes(), (4, 4));
}

#[test]
fn a_refused_entry_is_counted_as_added_and_removed() {
    let file = PatternStore::default().inline();
    file.index(kind(Match::Int, false), PARSER).expect("index");
    assert!(file.add(b"x", None, PARSER).is_err());
    assert_eq!(file.entry_count(), u64::MAX);
    assert_eq!(file.changes(), (1, 1));
}

#[test]
fn a_dump_continues_where_it_stopped() {
    let file = PatternStore::default().inline();
    for key in [&b"a"[..], b"b", b"c"] {
        file.add(key, None, PARSER).expect("stored");
    }
    let mut listing = Listing::new(0);
    let mut seen = Vec::new();
    let mut one = |listing: &mut Listing| {
        let mut left = 1;
        file.list(listing, |_, line| {
            if left == 0 {
                return false;
            }
            left -= 1;
            seen.push(line.key.to_vec());
            true
        })
    };
    assert!(one(&mut listing));
    file.delete_key(b"b");
    file.add(b"d", None, PARSER).expect("stored");
    while one(&mut listing) {}
    assert_eq!(seen, [b"a".to_vec(), b"c".to_vec(), b"d".to_vec()]);
}

#[test]
fn entries_are_named_like_addresses() {
    assert_eq!(reference_id(0x7f00_0000_0040), Some(1));
    assert_eq!(reference_text(1), "0x7f0000000040");
    assert_eq!(reference_id(0x7f00_0000_0041), None);
    assert_eq!(reference_id(1), None);
}

#[test]
fn files_are_named_by_number_or_path() {
    let missing: Reader = &|_| Ok(Vec::new());
    let mut store = PatternStore::default();
    let first = store.load(b"a", false, missing).expect("loaded");
    let second = store.inline();
    store.use_id(&second, 0);
    number_files(store.files());
    assert_eq!((first.id(), second.id()), (1, 0));
    let named = |name: &[u8]| lookup(store.files(), name).map(|f| f.id());
    assert_eq!(named(b"#0"), Some(0));
    assert_eq!(named(b"#"), Some(0));
    assert_eq!(named(b"file@a"), Some(1));
    assert_eq!(named(b"#1x"), None);
    assert_eq!(named(b""), None);
}

#[test]
fn versions() {
    let file = PatternStore::default().inline();
    let mut kind = kind(Match::Int, false);
    kind.flags.versions = true;
    file.index(kind, PARSER).expect("index");
    for text in ["3.1", "3.1:", ":3", "1-2.5", ":-1.65535"] {
        file.add(text.as_bytes(), None, PARSER).expect(text);
    }
    for (text, message) in [
        ("+3", "'+3' is not a dotted number"),
        ("3.", "'3.' is not a dotted number"),
        ("65536:", "'65536:' is not a valid dotted number range"),
        ("2:1", "'2:1' is not a valid dotted number range"),
    ] {
        let refused = file.add(text.as_bytes(), None, PARSER);
        assert_eq!(refused, Err(message.into()));
    }
}

#[test]
fn a_result_is_remembered_until_the_file_changes() {
    std::thread::spawn(|| {
        start_cache(100);
        let fillers: Vec<String> = (0..20).map(|n| format!("filler{n}-")).collect();
        let fillers: Vec<&str> = fillers.iter().map(String::as_str).collect();
        let (file, sub) = index(Match::Sub, false, &fillers);
        let value = "xx-needle";
        for _ in 0..2 {
            assert_eq!(found(&sub, value), None);
        }
        file.add(b"needle", None, PARSER).expect("pattern");
        for _ in 0..2 {
            assert_eq!(found(&sub, value).as_deref(), Some("needle"));
        }
        file.delete_key(b"needle");
        assert_eq!(found(&sub, value), None);
        let next = file.prepare();
        file.add_to(next, b"-need", None, PARSER).expect("pattern");
        assert_eq!(found(&sub, value), None);
        drop(file.commit(next).expect("committed"));
        assert_eq!(found(&sub, value).as_deref(), Some("-need"));
        drop(file.clear(next));
        assert_eq!(found(&sub, value), None);
        start_cache(0);
    })
    .join()
    .expect("thread");
}

#[test]
fn threads_never_see_the_result_of_a_file_that_has_changed() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let fillers: Vec<String> = (0..25).map(|n| format!("filler{n}-")).collect();
    let file = PatternStore::default().inline();
    let indexes = [Match::Sub, Match::End]
        .map(|method| file.index(kind(method, false), PARSER).expect("index"));
    let fill = |generation: u32| {
        for f in &fillers {
            file.add_to(generation, f.as_bytes(), None, PARSER)
                .expect("pattern");
        }
    };
    fill(0);
    let value = "a needle";
    // Odd while the file changes; the answer of each even one is known.
    let phase = AtomicUsize::new(0);
    let done = AtomicBool::new(false);
    // What the value finds: the needle once it is there, else nothing.
    let wanted = |phase: usize| (phase / 2 % 2 == 1).then_some("needle");
    std::thread::scope(|scope| {
        for reader in 0..3 {
            let (indexes, phase, done) = (&indexes, &phase, &done);
            scope.spawn(move || {
                start_cache(if reader == 0 { 2 } else { 100 });
                let mut checked = 0;
                let mut turn = reader;
                while !done.load(Ordering::Acquire) || checked == 0 {
                    turn += 1;
                    let index = &indexes[turn % 2];
                    let other = format!("other{}", turn % 5);
                    assert_eq!(found(index, &other), None);
                    let got = found(index, "x filler3-");
                    assert!(got.is_none_or(|key| key == "filler3-"));
                    let before = phase.load(Ordering::SeqCst);
                    let got = found(index, value);
                    let after = phase.load(Ordering::SeqCst);
                    if before == after && before % 2 == 0 {
                        assert_eq!(got.as_deref(), wanted(before), "phase {before}");
                        checked += 1;
                    }
                }
            });
        }
        let step = |change: &dyn Fn()| {
            phase.fetch_add(1, Ordering::SeqCst);
            change();
            phase.fetch_add(1, Ordering::SeqCst);
            std::thread::yield_now();
        };
        for round in 0..600 {
            let current = file.versions().0;
            match round % 3 {
                0 => {
                    step(&|| {
                        file.add(b"needle", None, PARSER).expect("pattern");
                    });
                    step(&|| assert!(file.delete_key(b"needle")));
                }
                1 => {
                    step(&|| {
                        let next = file.prepare();
                        fill(next);
                        file.add_to(next, b"needle", None, PARSER).expect("pattern");
                        drop(file.commit(next).expect("committed"));
                    });
                    step(&|| {
                        let next = file.prepare();
                        fill(next);
                        drop(file.commit(next).expect("committed"));
                    });
                }
                _ => {
                    step(&|| {
                        file.add(b"needle", None, PARSER).expect("pattern");
                    });
                    step(&|| {
                        drop(file.clear(current));
                        fill(current);
                    });
                }
            }
        }
        done.store(true, Ordering::Release);
    });
}

#[test]
fn a_watcher_hears_what_c_publishes() {
    use super::file::change::{ADD, CLEAR, COMMIT, DEL, SET};
    let file = PatternStore::default().inline();
    let told = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = told.clone();
    file.watch(move |kind| seen.lock().unwrap().push(kind));
    let id = file.add(b"a", Some(b"1"), PARSER).expect("stored");
    file.set_value(b"a", b"2").expect("set");
    // By its id nothing is told.
    file.set_value_of(id, b"3").expect("set");
    assert!(file.delete(id));
    assert!(!file.delete_key(b"a"));
    let next = file.prepare();
    file.add_to(next, b"b", None, PARSER).expect("stored");
    drop(file.commit(next).expect("committed"));
    drop(file.purge_all());
    let empty = file.prepare();
    drop(file.give_up(empty));
    assert_eq!(*told.lock().unwrap(), [ADD, SET, DEL, COMMIT, CLEAR]);
}

#[test]
fn lines_of_a_file_end_where_c_ends_them() {
    let content = b"# c\n a 1 \r\n\n\tb\t2\0x\nc\r 3\n  \nd  e f\t\n#\ng";
    let read: Vec<_> = super::store::parse_file(content, true)
        .into_iter()
        .map(|l| (l.key.to_vec(), l.value.map(|v| v.to_vec()), l.number))
        .collect();
    let line = |key: &str, value: &str, number| {
        (
            key.as_bytes().to_vec(),
            Some(value.as_bytes().to_vec()),
            number,
        )
    };
    let wanted = [
        line("a", "1", 2),
        line("b", "2", 4),
        line("c", "", 5),
        line("d", "e f", 7),
        line("g", "", 9),
    ];
    assert_eq!(read, wanted);
}

/// A long list of expressions is searched with a pass which leaves out most
/// of them: the first which matches is the same, also after changes.
#[test]
fn a_long_list_of_expressions() {
    let words = ["abc", "bcd", "cab", "dab", "AbD", "ddd", "b.c", "c[ab]d"];
    let shapes = ["", "^", "x(?=y)|"];
    let mut patterns = Vec::new();
    for shape in shapes {
        for (i, a) in words.iter().enumerate() {
            patterns.push(format!("{shape}{a}{}", words[(i * 3 + shape.len()) % 8]));
            patterns.push(format!("{shape}{a}$"));
        }
    }
    let mut seed = 1u64;
    let mut draw = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    for ignore_case in [false, true] {
        let (file, regs) = index(Match::Reg, ignore_case, &[]);
        let mut there: Vec<String> = Vec::new();
        for round in 0..600 {
            // Grow, then shrink and grow in turns.
            if round < 30 || draw(3) == 0 {
                let p = &patterns[draw(patterns.len())];
                file.add(p.as_bytes(), None, PARSER).expect("pattern");
                there.push(p.clone());
            } else if draw(8) == 0 && !there.is_empty() {
                let p = there[draw(there.len())].clone();
                assert!(file.delete_key(p.as_bytes()));
                there.retain(|q| *q != p);
            }
            let text: String = (0..draw(12))
                .map(|_| ['a', 'b', 'c', 'd', 'x', 'y', 'A', 'B'][draw(8)])
                .collect();
            let first = there.iter().find(|p| {
                let r = crate::regex::Regex::new(p.as_bytes(), ignore_case).expect("regex");
                !text.is_empty() && r.is_match(text.as_bytes())
            });
            assert_eq!(found(&regs, &text).as_ref(), first, "{text} in {there:?}");
        }
        assert!(there.len() > 16, "{}", there.len());
    }
}

/// A search never builds the screen of a list: it is there once the list is
/// loaded, follows it as it changes, and comes with a committed version.
#[test]
fn a_list_gets_its_screen_from_who_changes_it() {
    let (file, regs) = index(Match::Reg, false, &[]);
    let add = |n: u32| {
        let pattern = format!("ab{n}cd");
        file.add(pattern.as_bytes(), None, PARSER).expect("pattern");
    };
    (0..7).for_each(add);
    assert_eq!(regs.screened(), (false, 0));
    add(7);
    assert_eq!(regs.screened(), (true, 0));
    (8..40).for_each(add);
    assert_eq!(regs.screened(), (true, 32));
    add(40);
    assert_eq!(regs.screened(), (true, 0));
    add(41);
    number_files(std::slice::from_ref(&file));
    assert_eq!(regs.screened(), (true, 0));
    let next = file.prepare();
    for n in 0..20 {
        let pattern = format!("ef{n}gh");
        file.add_to(next, pattern.as_bytes(), None, PARSER)
            .expect("pattern");
    }
    drop(file.commit(next).expect("committed"));
    assert_eq!(regs.screened(), (true, 0));
    assert!(found(&regs, "ef19gh").is_some() && found(&regs, "ab1cd").is_none());
    drop(file.clear(file.versions().0));
    assert_eq!(regs.screened(), (false, 0));
}
