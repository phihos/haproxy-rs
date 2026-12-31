use super::*;
use crate::key::KeyValue;
use crate::settings::{KeyType, Store};
use crate::{Counter, Event};

fn table(size: u32, expire: u32) -> Arc<Table> {
    let mut settings = Settings::new(b"t".to_vec(), KeyType::Str, size);
    settings.expire = expire;
    settings.stores = vec![
        Store::one(DataType::Gpc0),
        Store::one(DataType::ConnCur),
        Store::one(DataType::BytesInCnt),
    ];
    Table::new(settings)
}

fn key<'a>(table: &Table, text: &'a str) -> Key<'a> {
    table.key(KeyValue::Str(text.as_bytes())).expect("a string")
}

/// Keys of the bucket of "k0", where the random start of eviction cannot
/// change what happens.
fn same_bucket(table: &Table, count: usize) -> Vec<String> {
    let wanted = table.bucket_of(b"k0");
    (0..)
        .map(|i| format!("k{i}"))
        .filter(|k| table.bucket_of(k.as_bytes()) == wanted)
        .take(count)
        .collect()
}

/// `clear table` without a filter.
fn clear(table: &Table) {
    let mut at = Cursor::default();
    while !table.clear_some(&mut at, |_| true) {}
}

/// The next entry a filtered walk stops at.
fn walk_where(
    table: &Arc<Table>,
    after: Option<&EntryRef>,
    now: u32,
    wanted: bool,
) -> Option<EntryRef> {
    let mut at = after.map(Cursor::after).unwrap_or_default();
    loop {
        match table.walk_some(&mut at, now, |_| wanted) {
            Walked::Found(entry) => return Some(entry),
            Walked::NotYet => {}
            Walked::End => return None,
        }
    }
}

fn keys(table: &Arc<Table>) -> Vec<String> {
    let mut found = Vec::new();
    let mut at = table.walk(None);
    while let Some(entry) = at {
        found.push(String::from_utf8_lossy(entry.key()).into_owned());
        at = table.walk(Some(&entry));
    }
    found.sort();
    found
}

#[test]
fn a_full_table_drops_the_two_oldest() {
    let table = table(4, 0);
    let names = same_bucket(&table, 6);
    for (i, name) in names[..4].iter().enumerate() {
        drop(table.entry(&key(&table, name), 100 + i as u32));
    }
    // touched: it is now the youngest
    table
        .entry(&key(&table, &names[0]), 200)
        .expect("there")
        .touch(200);
    drop(table.entry(&key(&table, &names[4]), 300));
    let mut expected = vec![names[0].clone(), names[3].clone(), names[4].clone()];
    expected.sort();
    assert_eq!(keys(&table), expected);
    assert_eq!(table.used(), 3);
}

#[test]
fn an_entry_takes_its_room_before_it_is_stored() {
    let table = table(3, 0);
    let names = same_bucket(&table, 4);
    drop(table.entry(&key(&table, &names[0]), 1));
    // Also a key which has an entry takes room until it is stored.
    let again = table.new_entry(&key(&table, &names[0]), 1).expect("room");
    let new = table.new_entry(&key(&table, &names[1]), 1).expect("room");
    assert_eq!(table.used(), 3);
    assert!(table.lookup(&key(&table, &names[1])).is_none());
    // The full table drops what it has; what is being made stays counted.
    let other = table.new_entry(&key(&table, &names[2]), 1).expect("room");
    assert_eq!(table.used(), 3);
    assert_eq!(keys(&table), Vec::<String>::new());
    drop(other);
    assert_eq!(table.used(), 2);
    let held = new.store();
    drop(again.store());
    assert_eq!(table.used(), 2);
    assert_eq!(held.holders(), 1);
}

#[test]
fn held_entries_stay() {
    let table = table(3, 0);
    let names = same_bucket(&table, 4);
    drop(table.entry(&key(&table, &names[1]), 1));
    let held = table.entry(&key(&table, &names[0]), 2).expect("room");
    drop(table.entry(&key(&table, &names[2]), 3));
    drop(table.entry(&key(&table, &names[3]), 4).expect("room"));
    assert!(table.lookup(&key(&table, &names[0])).is_some());
    drop(held);
}

#[test]
fn nopurge_refuses_new_keys() {
    let mut settings = table(1, 0).settings().clone();
    settings.no_purge = true;
    let table = Table::new(settings);
    drop(table.entry(&key(&table, "a"), 1).expect("room"));
    assert!(table.entry(&key(&table, "b"), 2).is_none());
    assert!(table.entry(&key(&table, "a"), 3).is_some());
    assert_eq!(table.used(), 1);
}

#[test]
fn the_oldest_are_trashed_also_with_nopurge() {
    let mut settings = table(3, 0).settings().clone();
    settings.no_purge = true;
    let table = Table::new(settings);
    // In one bucket: one held in another may end a round before it gets there.
    let names = same_bucket(&table, 2);
    drop(table.entry(&key(&table, &names[0]), 1).expect("room"));
    let held = table.entry(&key(&table, &names[1]), 2).expect("room");
    while table.trash_oldest(3) != 0 {}
    assert_eq!(keys(&table), [names[1].as_str()]);
    drop(held);
}

#[test]
fn entries_expire_unless_touched_or_held() {
    let table = table(10, 1000);
    let start = u32::MAX - 500;
    let touched = table.entry(&key(&table, "touched"), start).expect("room");
    drop(table.entry(&key(&table, "idle"), start));
    let held = table.entry(&key(&table, "held"), start).expect("room");
    touched.touch(start.wrapping_add(600));
    drop(touched);
    assert_eq!(
        table.expire(start.wrapping_add(999)),
        Some(start.wrapping_add(1000))
    );
    assert_eq!(keys(&table), ["held", "idle", "touched"]);
    let now = start.wrapping_add(1000);
    assert_eq!(table.expire(now), Some(start.wrapping_add(1600)));
    assert_eq!(keys(&table), ["held", "touched"]);
    // a held entry which is due lives another period
    assert_eq!(held.remaining(now), 1000);
    drop(held);
    assert_eq!(
        table.expire(now.wrapping_add(2000)),
        Some(now.wrapping_add(3000))
    );
    assert_eq!(table.used(), 0);
}

#[test]
fn releasing_an_expired_entry_removes_it() {
    let table = table(10, 100);
    let first = table.entry(&key(&table, "a"), 1).expect("room");
    let second = first.clone();
    assert_eq!(first.holders(), 2);
    first.release(500);
    assert_eq!(table.used(), 1);
    second.release(500);
    assert_eq!(table.used(), 0);
    let kept = table.entry(&key(&table, "a"), 1).expect("room");
    kept.release(50);
    assert_eq!(table.used(), 1);
    assert!(table.lookup(&key(&table, "a")).expect("there").kill());
    assert_eq!(table.used(), 0);
}

#[test]
fn keys_are_cut_and_filled() {
    let mut settings = Settings::new(b"t".to_vec(), KeyType::Str, 10);
    settings.key_size = 4;
    let strings = Table::new(settings);
    let cut = |text| strings.key(KeyValue::Str(text)).map(|k| k.bytes().to_vec());
    assert_eq!(cut(b"abcdef").as_deref(), Some(&b"abc"[..]));
    assert_eq!(cut(b"a\0c").as_deref(), Some(&b"a"[..]));
    assert!(strings.key(KeyValue::Integer(1)).is_none());
    let one = strings.entry(&strings.key(KeyValue::Str(b"abcX")).expect("cut"), 1);
    let other = strings.lookup(&strings.key(KeyValue::Str(b"abcY")).expect("cut"));
    assert_eq!((one.is_some(), other.is_some()), (true, true));

    let mut settings = Settings::new(b"t".to_vec(), KeyType::Binary, 10);
    (settings.key_size, settings.bufsize) = (4, 8);
    let binary = Table::new(settings.clone());
    let cut = |b| binary.key(KeyValue::Binary(b)).map(|k| k.bytes().to_vec());
    assert_eq!(cut(b"ab").as_deref(), Some(&b"ab\0\0"[..]));
    assert_eq!(cut(b"abcdef").as_deref(), Some(&b"abcd"[..]));
    settings.key_size = 9;
    let long = Table::new(settings);
    assert!(long.key(KeyValue::Binary(b"ab")).is_none());
    assert!(long.key(KeyValue::Binary(b"abcdefghi")).is_some());
}

#[test]
fn keys_kept_in_place_and_outside_are_found_alike() {
    let mut settings = Settings::new(b"t".to_vec(), KeyType::Str, 100);
    (settings.key_size, settings.bufsize, settings.message_size) = (101, 16384, 24);
    let table = Table::new(settings);
    let texts: Vec<String> = [0, 1, 21, 22, 23, 90].map(|n| "x".repeat(n)).into();
    for text in &texts {
        drop(table.entry(&key(&table, text), 1).expect("room"));
    }
    assert_eq!(keys(&table), texts);
    for text in &texts {
        let found = table.lookup(&key(&table, text)).expect("there");
        assert_eq!(found.key(), text.as_bytes());
    }
}

/// A string longer than a whole update can carry is stored cut, so that looking
/// for it does not find what asking for it gave.
#[test]
fn a_long_string_is_stored_cut() {
    let mut settings = Settings::new(b"t".to_vec(), KeyType::Str, 10);
    (settings.key_size, settings.bufsize, settings.message_size) = (101, 64, 24);
    let table = Table::new(settings);
    let long = "x".repeat(90);
    let entry = table.entry(&key(&table, &long), 1).expect("room");
    assert_eq!(entry.key().len(), 40);
    let again = table.entry(&key(&table, &long), 2).expect("found");
    assert_eq!((again.holders(), table.used()), (2, 1));
    assert!(table.lookup(&key(&table, &long)).is_none());
}

#[test]
fn events_count_what_is_stored() {
    let mut settings = table(10, 0).settings().clone();
    settings.bytes_rate_factor = 1000;
    settings.stores.push(Store {
        data: DataType::BytesInRate,
        elements: 1,
        period: 1000,
    });
    settings.stores.push(Store {
        data: DataType::Gpc,
        elements: 3,
        period: 0,
    });
    let table = Table::new(settings);
    let entry = table.entry(&key(&table, "a"), 5000).expect("room");
    entry.count(Event::Connection, 5000);
    entry.count(Event::BytesIn(1001), 5000);
    entry.count(Event::BytesOut(7), 5000);
    let values = entry.values();
    assert_eq!(values.uint(DataType::ConnCur, 0), Some(1));
    assert_eq!(values.uint(DataType::ConnCnt, 0), None);
    assert_eq!(values.ull(DataType::BytesInCnt), Some(1001));
    assert_eq!(values.rate(DataType::BytesInRate, 0, 5000), Some(2));
    drop(values);
    entry.count(Event::ConnectionEnd, 5000);
    entry.count(Event::ConnectionEnd, 5000);
    assert_eq!(entry.values().uint(DataType::ConnCur, 0), Some(0));
    // `gpc0` is stored by name, element 1 only in the array
    assert_eq!(entry.increment(Counter::Zero, 1), Some(1));
    assert_eq!(entry.increment(Counter::One, 1), Some(1));
    assert_eq!(entry.gpc(Counter::Element(0)), Some(0));
    assert_eq!(entry.gpc(Counter::Element(1)), Some(1));
    assert_eq!(entry.increment(Counter::Element(3), 1), None);
    entry.add(2, u32::MAX, 1);
    entry.add(2, 3, 1);
    assert_eq!(entry.clear(Counter::Element(2), 1), Some(2));
}

/// Four threads count on 100 000 keys while the table drops entries, expires
/// them and is walked: nothing is lost of what is held, no hold is left.
#[test]
fn many_threads_keys_and_evictions() {
    const THREADS: u32 = 4;
    const KEYS: u32 = 100_000;
    // exact counts: room for every key, and for what the other threads count
    // as used while they lose the race to make the same one
    let exact = table(KEYS + THREADS, 1 << 30);
    // and a table which holds a tenth of them
    let small = table(KEYS / 10, 50);
    let pinned: Vec<EntryRef> = (0..100)
        .map(|i| {
            let name = format!("pinned{i}");
            small.entry(&key(&small, &name), 1).expect("room")
        })
        .collect();
    std::thread::scope(|scope| {
        for thread in 0..THREADS {
            let (exact, small, pinned) = (&exact, &small, &pinned);
            scope.spawn(move || {
                for i in 0..KEYS {
                    let name = format!("{}", (i + thread * KEYS / THREADS) % KEYS);
                    let now = 10 + i / 100;
                    let entry = exact.entry(&key(exact, &name), now).expect("room");
                    entry.increment(Counter::Zero, now);
                    entry.count(Event::Connection, now);
                    entry.count(Event::ConnectionEnd, now);
                    drop(entry);
                    if let Some(entry) = small.entry(&key(small, &name), now) {
                        entry.count(Event::Connection, now);
                        entry.count(Event::ConnectionEnd, now);
                        entry.release(now + 100);
                    }
                    pinned[(i % 100) as usize].increment(Counter::Zero, now);
                    if i % 1000 == 999 {
                        small.expire(now);
                        let mut at = small.walk(None);
                        for _ in 0..100 {
                            at = at.and_then(|e| small.walk(Some(&e)));
                        }
                    }
                }
            });
        }
    });
    let count = |table: &Arc<Table>| {
        let (mut entries, mut sum, mut holders, mut current) = (0, 0u64, 0, 0);
        let mut at = table.walk(None);
        while let Some(entry) = at {
            entries += 1;
            sum += u64::from(entry.gpc(Counter::Zero).expect("stored"));
            holders += entry.holders() - 1;
            current += entry.values().uint(DataType::ConnCur, 0).expect("stored");
            at = table.walk(Some(&entry));
        }
        (entries, sum, holders, current)
    };
    let all = u64::from(THREADS * KEYS);
    assert_eq!(count(&exact), (KEYS, all, 0, 0));
    assert_eq!(exact.used(), KEYS);
    let (entries, sum, holders, current) = count(&small);
    assert_eq!((entries, holders, current), (small.used(), 100, 0));
    assert!(entries <= KEYS / 10, "{entries}");
    assert_eq!(sum, all, "only the held entries counted");
    drop(pinned);
    small.expire(u32::MAX / 4);
    while small.used() > 0 {
        small.expire(u32::MAX / 4);
    }
}

#[test]
fn clear_spares_what_is_held_and_what_comes_before_it() {
    let table = table(8, 0);
    let names = same_bucket(&table, 4);
    let mut sorted = names.clone();
    sorted.sort();
    for name in &names {
        drop(table.entry(&key(&table, name), 100));
    }
    let held = table.lookup(&key(&table, &sorted[2])).expect("there");
    clear(&table);
    assert_eq!(keys(&table), [sorted[1].clone(), sorted[2].clone()]);
    assert_eq!(table.used(), 2);
    drop(held);
    clear(&table);
    assert_eq!(table.used(), 0);
}

#[test]
fn a_picking_walk_stops_at_what_it_is_asked_for_and_at_what_expired() {
    let table = table(8, 1000);
    drop(table.entry(&key(&table, "old"), 100));
    drop(table.entry(&key(&table, "new"), 5000));
    let first = walk_where(&table, None, 2000, false).expect("expired");
    assert_eq!(first.key(), b"old");
    assert!(walk_where(&table, Some(&first), 2000, false).is_none());
    first.release(2000);
    assert_eq!(keys(&table), ["new"]);
    assert!(walk_where(&table, None, 5000, false).is_none());
    assert!(walk_where(&table, None, 5000, true).is_some());
}

#[test]
fn a_key_has_one_entry_however_it_is_looked_for() {
    let table = table(8, 1000);
    let asked = |text: &str| {
        let made = table.entry_from_peer::<()>(1, 500, || Ok(text.as_bytes()));
        made.expect("a key").expect("room")
    };
    // New, there, there again, new, new: what is thought of each turns with it.
    let first = asked("a");
    for text in ["a", "a", "b", "c"] {
        let again = asked(text);
        assert_eq!(again.address() == first.address(), text == "a");
    }
    assert_eq!(table.used(), 3);
    assert_eq!(keys(&table), ["a", "b", "c"]);
}

/// `clear table` goes through a bucket some entries at a time: a held entry
/// saves the one before it, also where the two are in different turns, and
/// walks see the whole of a bucket which is put in order as they go.
#[test]
fn clearing_and_walking_go_across_turns() {
    let table = table(100_000, 0);
    let mut names = same_bucket(&table, 3 * HOLD);
    for name in &names {
        drop(table.entry(&key(&table, name), 1));
    }
    names.sort();
    assert_eq!(keys(&table), names);
    let holding: Vec<_> = [HOLD, 2 * HOLD + 1]
        .map(|at| table.lookup(&key(&table, &names[at])).expect("there"))
        .into();
    assert!(walk_where(&table, None, 1, false).is_none());
    clear(&table);
    let left = [HOLD - 1, HOLD, 2 * HOLD, 2 * HOLD + 1].map(|at| names[at].clone());
    assert_eq!(keys(&table), left);
    assert_eq!(table.used(), 4);
    drop(holding);
}
