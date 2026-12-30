// Reads `valgrind --tool=lackey --trace-mem=yes` for footprint.py `stalls`: loads which the processor cannot serve from
// the store before them, because the youngest store to any of their bytes does not cover them all.
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader};

// Stores which may still wait in the store buffer: the last so many, at most so many instructions old.
const STORES: usize = 40;
const AGE: u64 = 150;
const APART: u64 = 30;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (flag, out) = (&a[1], &a[2]);
    let mut r = BufReader::with_capacity(1 << 20, std::io::stdin());
    let mut s = Vec::new();
    let (mut on, mut seen, mut ip, mut instr) = (false, 0u64, 0u64, 0u64);
    let mut stores: VecDeque<(u64, u64, u64, u64)> = VecDeque::new(); // address, size, instruction, when
    // Waits which lie apart: the pieces of one copy wait together.
    let (mut waits, mut last) = (0u64, 0u64);
    let mut found: HashMap<(u64, u64, u64, u64), u64> = HashMap::new();
    loop {
        s.clear();
        if r.read_until(b'\n', &mut s).unwrap() == 0 {
            break;
        }
        seen += 1;
        if !on && seen % 4096 == 0 && std::path::Path::new(flag).exists() {
            on = true;
        }
        if !on || s.len() < 4 {
            continue;
        }
        let number = |from: &[u8]| std::str::from_utf8(from).unwrap().trim_end().split_once(',').map(|(a, n)| (u64::from_str_radix(a, 16).unwrap(), n.parse::<u64>().unwrap()));
        if s[0] == b'I' {
            instr += 1;
            ip = number(&s[3..]).unwrap().0;
            continue;
        }
        let kind = s[1];
        if s[0] != b' ' || !matches!(kind, b'L' | b'S' | b'M') {
            continue;
        }
        let Some((at, size)) = number(&s[3..]) else { continue };
        if kind != b'S' {
            let hit = stores.iter().rev().take_while(|st| instr - st.3 <= AGE).find(|st| at < st.0 + st.1 && st.0 < at + size);
            if let Some(&(from, len, by, _)) = hit {
                if from > at || from + len < at + size {
                    *found.entry((ip, by, size, len)).or_insert(0) += 1;
                    if waits == 0 || instr - last > APART {
                        waits += 1;
                    }
                    last = instr;
                }
            }
        }
        if kind != b'L' {
            if stores.len() == STORES {
                stores.pop_front();
            }
            stores.push_back((at, size, ip, instr));
        }
    }
    let mut o = format!("waits {waits}\n");
    for ((load, store, size, len), n) in &found {
        o += &format!("{load:x} {store:x} {size} {len} {n}\n");
    }
    std::fs::write(out, o).unwrap();
}
