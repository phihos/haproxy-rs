use std::sync::Arc;

use hap_http::message::{LineFlags, Message, StatusLine};

use super::*;

const NOW: u32 = 1000;

fn settings(blocks: u32) -> Settings {
    Settings {
        blocks,
        max_object_size: blocks * 1024 / 2,
        max_secondary_entries: 2,
        early_hints: false,
        early_hints_ratio: 25,
        hint_room: 16384,
        data_block: 15320,
    }
}

fn key(n: u8) -> [u8; 20] {
    let mut key = [n; 20];
    key[19] = 1;
    key
}

fn stored() -> Stored {
    Stored::new(StatusLine {
        flags: LineFlags(LineFlags::IS_RESP),
        status: 200,
        version: b"HTTP/1.1".into(),
        code: b"200".into(),
        reason: b"OK".into(),
    })
}

fn meta() -> Meta {
    Meta {
        age: 3,
        last_modified: 0,
        lifetime: 10,
    }
}

fn start(cache: &Arc<Cache>, n: u8, now: u32) -> Option<Writer> {
    let mut writer = cache.begin(&key(n), 0, &[0; 20], now)?;
    assert!(writer.head(stored(), 100, meta(), now));
    Some(writer)
}

fn put(cache: &Arc<Cache>, n: u8, size: usize) -> bool {
    let Some(mut writer) = start(cache, n, NOW) else {
        return false;
    };
    if !writer.data(&vec![b'x'; size]) {
        return false;
    }
    writer.complete();
    true
}

fn get(cache: &Arc<Cache>, n: u8, now: u32) -> Option<Hit> {
    match cache.lookup(&key(n), now, &mut || None, true) {
        Found::Hit(hit) => Some(hit),
        Found::Miss(_) => None,
    }
}

#[test]
fn a_stored_response_is_served_until_it_expires() {
    let cache = Cache::new(b"c".to_vec(), settings(16));
    assert!(get(&cache, 1, NOW).is_none());
    let writer = start(&cache, 1, NOW).unwrap();
    assert!(get(&cache, 1, NOW).is_none(), "incomplete");
    assert!(start(&cache, 1, NOW).is_none(), "one store at a time");
    writer.complete();
    let hit = get(&cache, 1, NOW + 5).unwrap();
    assert_eq!(hit.age(NOW + 5), 8);
    assert_eq!(cache.available(), 15, "a row being read is not available");
    drop(hit);
    assert_eq!(cache.available(), 16);
    assert!(get(&cache, 1, NOW + 10).is_none());
}

#[test]
fn an_abandoned_store_leaves_nothing() {
    let cache = Cache::new(b"c".to_vec(), settings(16));
    let mut writer = start(&cache, 1, NOW).unwrap();
    assert!(writer.data(b"part"));
    drop(writer);
    assert!(get(&cache, 1, NOW).is_none());
    assert!(cache.show(Position::default(), 10, NOW).0.is_empty());
    assert_eq!(cache.available(), 16);
}

#[test]
fn the_oldest_unused_make_room() {
    let cache = Cache::new(b"c".to_vec(), settings(8));
    for n in 1..=4 {
        assert!(put(&cache, n, 1500));
    }
    assert_eq!(cache.available(), 8);
    drop(get(&cache, 1, NOW).unwrap());
    assert!(put(&cache, 5, 1500));
    assert!(get(&cache, 2, NOW).is_none(), "the oldest");
    for n in [1, 3, 4, 5] {
        assert!(get(&cache, n, NOW).is_some(), "{n}");
    }
}

#[test]
fn what_is_read_is_not_evicted() {
    let cache = Cache::new(b"c".to_vec(), settings(8));
    for n in 1..=4 {
        assert!(put(&cache, n, 1500));
    }
    let held: Vec<Hit> = (1..=4).filter_map(|n| get(&cache, n, NOW)).collect();
    assert!(!put(&cache, 5, 1500));
    assert!(held.iter().all(|hit| hit.stored.body().len() == 1500));
}

#[test]
fn a_replaced_response_stays_with_its_readers() {
    let cache = Cache::new(b"c".to_vec(), settings(16));
    assert!(put(&cache, 1, 10));
    let first = get(&cache, 1, NOW).unwrap();
    // While it is read the entry cannot be replaced, as in C.
    assert!(!put(&cache, 1, 20));
    // The second attempt takes the last reference of the index.
    assert!(put(&cache, 1, 20));
    assert_eq!(first.stored.body().len(), 10);
    assert_eq!(get(&cache, 1, NOW).unwrap().stored.body().len(), 20);
    drop(first);
}

#[test]
fn objects_and_totals_are_bounded() {
    let cache = Cache::new(b"c".to_vec(), settings(8));
    assert!(!put(&cache, 1, 4096), "beyond max-object-size");
    for n in 0..100 {
        put(&cache, n + 2, 3000);
        let (shown, _) = cache.show(Position::default(), 100, NOW);
        assert!(shown.iter().map(|s| s.blocks).sum::<u32>() <= 8);
    }
}

#[test]
fn variants_are_counted() {
    let cache = Cache::new(b"c".to_vec(), settings(16));
    let variant = |referer: u8| {
        let mut secondary = [0; 20];
        secondary[4] = referer;
        secondary
    };
    let put = |referer: u8, now: u32| {
        let Some(mut writer) = cache.begin(&key(1), 2, &variant(referer), now) else {
            return false;
        };
        assert!(writer.head(stored(), 100, meta(), now));
        writer.complete();
        true
    };
    assert!(put(1, NOW));
    assert!(put(2, NOW));
    assert!(!put(3, NOW), "max-secondary-entries");
    let get = |referer: u8| {
        let found = cache.lookup(&key(1), NOW, &mut || Some(variant(referer)), true);
        matches!(found, Found::Hit(_))
    };
    assert!(get(1) && get(2) && !get(3));
    assert!(put(3, NOW + 10), "the expired make room");
}

#[test]
fn an_expiry_beyond_an_int_leaves_the_cache_lifetime() {
    let mut response = Message::new(16384);
    response
        .add_header(b"expires", b"Fri, 01 Jan 2100 00:00:00 GMT", false)
        .unwrap();
    response.add_header(b"age", b"5000", false).unwrap();
    // 2100 is more than `i32::MAX` seconds after this.
    let mut life = lifetime(&response, 60, 1_700_000_000);
    assert_eq!((life.effective, life.announced), (60, 60));
    assert!(life.age_relative);
    assert_eq!(stored_age(&response, &mut life), None);
    // Nearer, the date gives the lifetime and the age is within it.
    let mut life = lifetime(&response, 60, 4_000_000_000);
    assert!(!life.age_relative);
    assert_eq!(stored_age(&response, &mut life), Some(5000));
}

#[test]
fn an_expired_variant_on_the_way_to_the_wanted_one_is_dropped() {
    let cache = Cache::new(
        b"c".to_vec(),
        Settings {
            max_secondary_entries: 4,
            ..settings(16)
        },
    );
    let variant = |referer: u8| {
        let mut secondary = [0; 20];
        secondary[4] = referer;
        secondary
    };
    let put = |referer: u8, now: u32| {
        let mut writer = cache.begin(&key(1), 2, &variant(referer), now).unwrap();
        assert!(writer.head(stored(), 100, meta(), now));
        writer.complete();
    };
    put(1, NOW + 10);
    put(2, NOW);
    put(3, NOW + 10);
    // Replacing the third walks past the second, which has expired and leaves
    // the index under the walk.
    let later = NOW + 15;
    put(3, later);
    let get = |referer: u8| {
        let found = cache.lookup(&key(1), later, &mut || Some(variant(referer)), true);
        matches!(found, Found::Hit(_))
    };
    assert!(get(1) && !get(2) && get(3));
    let (shown, _) = cache.show(Position::default(), 10, later);
    assert_eq!(shown.len(), 1);
}

#[test]
fn a_body_in_pieces_reads_as_one() {
    let piece = crate::store::PIECE;
    let total = 2 * piece + 100_000;
    let data: Vec<u8> = (0..total as u32).map(|i| (i % 251) as u8).collect();
    for step in [1, 1000, 16 * 1024, piece + 1, data.len()] {
        let mut body = crate::store::Body::default();
        if step != 1000 {
            body.expect(data.len());
        }
        data.chunks(step).for_each(|part| body.push(part));
        body.shrink();
        assert_eq!(body.len(), data.len());
        for from in [
            0,
            1,
            piece - 1,
            piece,
            piece + 1,
            2 * piece,
            total - 1,
            total,
        ] {
            let read: Vec<u8> = body.from(from).flatten().copied().collect();
            assert_eq!(read, data[from..], "step {step}, from {from}");
        }
    }
}

/// The pieces of a body which is gone make the next, as long as the cache has room for them.
#[test]
fn whole_pieces_are_used_again() {
    let piece = crate::store::PIECE;
    let pool = crate::store::Pool::new(8 * piece);
    let data: Vec<u8> = (0..4 * piece as u32).map(|i| (i % 251) as u8).collect();
    let filled = |length: usize, told: bool| {
        let mut body = crate::store::Body::of(pool.clone());
        if told {
            body.expect(length);
        }
        data[..length].chunks(3000).for_each(|part| body.push(part));
        body.shrink();
        let read: Vec<u8> = body.from(0).flatten().copied().collect();
        assert_eq!(read, data[..length]);
        body
    };
    // A last piece whose length was told is taken as long as it is.
    let first = filled(3 * piece + 100, true);
    assert_eq!(pool.spare(), 0);
    drop(first);
    assert_eq!(pool.spare(), 3);
    // One which was not is cut, and the whole one it came in is spare again.
    let second = filled(piece + 100, false);
    assert_eq!(pool.spare(), 3);
    // Among them the one which was cut, whose bytes are gone.
    drop((filled(piece + piece / 4, false), filled(piece, true)));
    // What other bodies take is given up.
    let small: Vec<_> = (0..8 * piece / 600).map(|_| filled(600, true)).collect();
    assert_eq!(pool.spare(), 0);
    drop((second, small));
}

/// Bodies of many lengths, in pieces of many sizes, told or not, out of one pool.
#[test]
fn bodies_from_a_pool_hold_what_was_put_in() {
    let piece = crate::store::PIECE;
    let pool = crate::store::Pool::new(32 * piece);
    let mut held = std::collections::VecDeque::new();
    let mut seed = 1u32;
    let mut random = |most: usize| {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (seed >> 8) as usize % most
    };
    for n in 0..200 {
        let length = match random(4) {
            0 => random(100),
            1 => piece * (1 + random(3)) + random(3) - 1,
            _ => random(4 * piece + 5000),
        };
        let data: Vec<u8> = (0..length).map(|i| (i + n) as u8).collect();
        let mut body = crate::store::Body::of(pool.clone());
        if random(2) == 0 {
            body.expect(length);
        }
        let step = 1 + random(piece / 2);
        data.chunks(step).for_each(|part| body.push(part));
        body.shrink();
        held.push_back((body, data));
        while held.len() > 1 + random(12) {
            held.pop_front();
        }
        for (body, data) in &held {
            assert_eq!(body.len(), data.len());
            assert!(body.from(0).flatten().eq(data.iter()), "case {n}");
        }
    }
}
