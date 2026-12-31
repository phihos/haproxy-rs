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
    for step in 0..200_000u32 {
        // Keys which share more than the start which sorts them.
        let key = format!("a key with a long start {:03}", random(3000)).into_bytes();
        let removing = (step / 20_000) % 2 == 1;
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
            map.insert(key.clone(), made.clone());
            keys.insert(made);
        }
        assert_eq!(keys.get(&key).is_some(), map.contains_key(&key));
        if random(700) == 0 {
            keys.order();
            let after = map.keys().nth(random(2000) as usize).map(Vec::as_slice);
            let found = keys.behind(after).map(|e| &e.key[..]);
            let from = after.map_or(Bound::Unbounded, Bound::Excluded);
            let wanted = map.range::<[u8], _>((from, Bound::Unbounded));
            assert!(found.eq(wanted.map(|(k, _)| &k[..])));
        }
        for (index, entry) in keys.fresh.iter().enumerate().step_by(97) {
            let at = entry.fresh_at.load(Ordering::Relaxed);
            assert_eq!(at.wrapping_sub(keys.base) as usize, index);
        }
    }
    keys.order();
    for end in [&b"0"[..], b"00"] {
        keys.retain(|entry| entry.key.ends_with(end));
        map.retain(|key, _| key.ends_with(end));
        assert_eq!(keys.iter().count(), map.len());
        let found = keys.behind(None).map(|e| &e.key[..]);
        assert!(found.eq(map.keys().map(Vec::as_slice)));
    }
}
