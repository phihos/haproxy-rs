use std::collections::BTreeMap;
use std::ops::Bound;

use super::*;
use crate::settings::{KeyType, Settings};
use crate::table::Table;

/// A table of one huge size, to make entries with.
fn entry(table: &Arc<Table>, key: &[u8]) -> Arc<Entry> {
    let key = crate::key::Key::from_bytes(key);
    table.entry(&key, 1).expect("room").entry.clone()
}

/// Puts in, takes out and orders at random, and holds it against a map.
#[test]
fn does_as_a_btree_map_does() {
    let table = Table::new(Settings::new(b"t".to_vec(), KeyType::Str, u32::MAX));
    let mut keys = Keys {
        // Its positions go round early in the test.
        base: u32::MAX - 100,
        ..Keys::default()
    };
    let mut map = BTreeMap::<Vec<u8>, Arc<Entry>>::new();
    let mut x = 1u32;
    let mut random = move |below: u32| {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x % below
    };
    // Enough of them for several sets and many chunks.
    let name = |n: u32| format!("a key with a long start {n:05}").into_bytes();
    for step in 0..300_000u32 {
        let key = name(random(6000));
        // Rounds of filling and emptying, the last one to nothing.
        let removing = (step / 30_000) % 2 == 1;
        if random(10) < if removing { 8 } else { 3 } {
            let key = map
                .range(key.clone()..)
                .next()
                .map_or_else(|| key.clone(), |(k, _)| k.clone());
            // Often the oldest, as expiry takes them.
            let oldest = keys.fresh.front().map(|e| e.key.to_vec());
            let key = match oldest {
                Some(oldest) if random(3) == 0 => oldest,
                _ => key,
            };
            if let Some(entry) = map.remove(&key) {
                keys.remove(&entry);
            }
        } else if !map.contains_key(&key) {
            // Another entry each time: the table gives the same one again.
            let made = entry(&table, &key);
            made.ordered.store(false, Ordering::Relaxed);
            made.gone.store(false, Ordering::Relaxed);
            map.insert(key.clone(), made.clone());
            keys.insert(made);
        }
        assert_eq!(keys.get(&key).is_some(), map.contains_key(&key));
        if random(100) == 0 {
            keys.order_some(random(40) as usize);
        }
        if random(900) == 0 {
            // As `clear table` takes some of a run in the order out.
            keys.order_some(usize::MAX);
            let from = name(random(6000));
            let run: Vec<_> = keys.behind(Some(&from)).take(300).cloned().collect();
            let mut taken = false;
            for entry in &run {
                if random(3) != 0 {
                    keys.remove_but_place(entry);
                    entry.gone.store(true, Ordering::Relaxed);
                    map.remove(&entry.key[..]);
                    taken = true;
                }
            }
            if let (true, Some(first), Some(last)) = (taken, run.first(), run.last()) {
                keys.sweep(&first.key, &last.key);
            }
            assert!(
                keys.behind(None)
                    .map(|e| &e.key[..])
                    .eq(map.keys().map(|k| &k[..]))
            );
        }
        if random(700) == 0 {
            keys.order_some(usize::MAX);
            let after = name(random(6000));
            let found = keys.behind(Some(&after)).map(|e| &e.key[..]).take(300);
            let from = (Bound::Excluded(&after[..]), Bound::Unbounded);
            let wanted = map.range::<[u8], _>(from).map(|(k, _)| &k[..]).take(300);
            assert!(found.eq(wanted));
        }
        for (index, entry) in keys.fresh.iter().enumerate().step_by(97) {
            let at = entry.fresh_at.load(Ordering::Relaxed);
            assert_eq!(at.wrapping_sub(keys.base) as usize, index);
        }
    }
    keys.order_some(usize::MAX);
    assert_eq!(keys.iter().count(), map.len());
    let found = keys.behind(None).map(|e| &e.key[..]);
    assert!(found.eq(map.keys().map(Vec::as_slice)));
    for entry in map.values() {
        keys.remove(entry);
    }
    assert_eq!(keys.iter().count(), 0);
    assert_eq!(keys.behind(None).count(), 0);
}
