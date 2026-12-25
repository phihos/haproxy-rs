//! Replays what the reference's C functions did (see record.py).

use std::sync::Arc;

use hap_stick::{DataType, EntryRef, KeyType, KeyValue, Settings, Store, Table};

struct State {
    table: Arc<Table>,
    held: [Option<EntryRef>; 16],
    now: u32,
}

impl State {
    fn new(now: u32, size: u32, expire: u32, no_purge: bool) -> State {
        let mut settings = Settings::new(b"t".to_vec(), KeyType::Str, size);
        (settings.expire, settings.no_purge) = (expire, no_purge);
        settings.stores = vec![Store::one(DataType::Gpc0)];
        State {
            table: Table::new(settings),
            held: Default::default(),
            now,
        }
    }

    fn apply(&mut self, operation: &str) {
        let mut words = operation.split(' ');
        let name = words.next().expect("operation");
        if name == "C" {
            self.now = words.next().expect("time").parse().expect("number");
            return;
        }
        if name == "X" {
            self.table.expire(self.now);
            return;
        }
        let what = words.next().expect("key or slot");
        if name == "D" {
            let slot: usize = what.parse().expect("number");
            if let Some(entry) = self.held[slot].take() {
                entry.release(self.now);
            }
            return;
        }
        let key = self.table.key(KeyValue::Str(what.as_bytes())).expect("key");
        let entry = match name {
            "G" | "H" => self.table.entry(&key, self.now),
            _ => self.table.lookup(&key),
        };
        let Some(entry) = entry else {
            return;
        };
        if name == "T" {
            entry.touch(self.now);
        }
        if name != "L" {
            entry.values_mut().add_uint(DataType::Gpc0, 0, 1);
        }
        if name == "H" {
            let slot: usize = words.next().expect("slot").parse().expect("number");
            if self.held[slot].is_none() {
                self.held[slot] = Some(entry);
            }
        }
    }

    fn dump(&self) -> String {
        let mut text = format!("used={}", self.table.used());
        let mut at = self.table.walk(None);
        while let Some(entry) = at {
            let key = String::from_utf8_lossy(entry.key());
            let (holders, left) = (entry.holders() - 1, entry.remaining(self.now));
            let count = entry.values().uint(DataType::Gpc0, 0).expect("stored");
            text.push_str(&format!(" {key}:{holders}:{left}:{count}"));
            at = self.table.walk(Some(&entry));
        }
        text
    }
}

#[test]
fn as_the_reference() {
    let recorded = match std::env::var("HAP_STICK_CASES") {
        Ok(path) => std::fs::read_to_string(path).expect("cases"),
        Err(_) => include_str!("results.txt").to_string(),
    };
    let mut state = State::new(1, 1, 0, false);
    let (mut skip, mut differences) = (false, Vec::new());
    let mut history = Vec::new();
    let mut cases = 0;
    for line in recorded.lines() {
        let (operation, expected) = line.split_once(" -> ").expect("answer");
        if let Some(table) = operation.strip_prefix("N ") {
            let n: Vec<u32> = table
                .split(' ')
                .map(|w| w.parse().expect("number"))
                .collect();
            state = State::new(n[0], n[1], n[2], n[3] != 0);
            (skip, cases) = (false, cases + 1);
            history.clear();
        } else if !skip {
            state.apply(operation);
        }
        history.push(operation.to_string());
        if skip {
            continue;
        }
        let got = state.dump();
        if got != expected {
            differences.push(format!("{history:?}\n got {got}\n C   {expected}"));
            skip = true;
        }
    }
    assert!(cases > 0);
    assert!(
        differences.is_empty(),
        "{} of {cases} differ:\n{}",
        differences.len(),
        differences
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
