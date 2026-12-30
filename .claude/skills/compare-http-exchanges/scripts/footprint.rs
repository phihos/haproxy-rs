// Reads `valgrind --tool=lackey --trace-mem=yes` for footprint.py and counts what is touched after the flag file appears.
use std::io::{BufRead, BufReader};
use std::collections::{HashMap, HashSet};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (flag, req, out) = (&a[1], a[2].parse::<u64>().unwrap(), &a[3]);
    let mut r = BufReader::with_capacity(1 << 20, std::io::stdin());
    let mut s = Vec::new();
    let (mut on, mut seen) = (false, 0u64);
    let mut lines: HashMap<u64, u8> = HashMap::new();
    let mut win: HashSet<u64> = HashSet::new();
    let mut wwin: HashSet<u64> = HashSet::new();
    let mut pwin: HashSet<u64> = HashSet::new();
    let mut first: HashMap<(u64, u64), u32> = HashMap::new();
    let mut ip = 0u64;
    let (mut instr, mut wi, mut nwin, mut sl, mut sw, mut sp) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    loop {
        s.clear();
        if r.read_until(b'\n', &mut s).unwrap() == 0 { break; }
        seen += 1;
        if !on && seen % 4096 == 0 && std::path::Path::new(flag).exists() { on = true; }
        if !on || s.len() < 4 { continue; }
        if s[0] == b'I' { instr += 1; wi += 1;
            ip = u64::from_str_radix(std::str::from_utf8(&s[3..]).unwrap().split(',').next().unwrap(), 16).unwrap();
            if wi == req { nwin += 1; sl += win.len() as u64; sw += wwin.len() as u64; sp += pwin.len() as u64; win.clear(); wwin.clear(); pwin.clear(); wi = 0; }
            continue; }
        let k = s[1];
        if s[0] != b' ' || !matches!(k, b'L' | b'S' | b'M') { continue; }
        let t = std::str::from_utf8(&s[3..]).unwrap().trim_end();
        let (addr, size) = t.split_once(',').unwrap();
        let addr = u64::from_str_radix(addr, 16).unwrap(); let size: u64 = size.parse().unwrap();
        for l in (addr >> 6)..=((addr + size - 1) >> 6) {
            *lines.entry(l).or_insert(0) |= if k == b'L' { 1 } else { 2 };
            if win.insert(l) { *first.entry((ip, l << 6)).or_insert(0) += 1; } pwin.insert(l >> 6); if k != b'L' { wwin.insert(l); }
        }
    }
    let pages: HashSet<u64> = lines.keys().map(|l| l >> 6).collect();
    let mut o = format!("instr {instr} windows {nwin}\nper request window: data lines {} written {} pages {}\nwhole run: lines {} written {} pages {}\n",
        sl / nwin.max(1), sw / nwin.max(1), sp / nwin.max(1), lines.len(), lines.values().filter(|&&v| v & 2 != 0).count(), pages.len());
    for (l, v) in &lines { o += &format!("L {:x} {}\n", l << 6, v); }
    for ((ip, l), n) in &first { o += &format!("T {:x} {:x} {}\n", ip, l, n); }
    std::fs::write(out, o).unwrap();
}
