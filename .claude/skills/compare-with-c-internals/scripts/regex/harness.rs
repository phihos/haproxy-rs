use std::io::{BufRead, Write};
use hap_sample::regex::Regex;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn main() {
    let out = std::io::stdout();
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut w = line.split(' ');
        let pattern = hex(w.next().unwrap());
        let flags = w.next().unwrap();
        // As an expression of a list, which keeps its literals.
        let re = Regex::in_list(&pattern, flags.contains('i'), !flags.contains('n'));
        if flags.contains('a') {
            let r = re.unwrap();
            let mut out = Vec::new();
            {
                let utf = pattern.starts_with(b"(*UTF)");
                for c in 0..if utf { 0x110000 } else { 256 } {
                    let text = if utf {
                        match char::from_u32(c) {
                            Some(c) => c.to_string().into_bytes(),
                            None => continue,
                        }
                    } else {
                        vec![c as u8]
                    };
                    if r.is_match(&text) {
                        out.push(c.to_string());
                    }
                }
                println!("{}", out.join(" "));
            }
            std::io::stdout().flush().unwrap();
            continue;
        }
        let answer = match re {
            Err(_) => "invalid".to_string(),
            Ok(r) => {
                // A pattern searched often has its linear program built,
                // which then says where a match is, or that there is none.
                if std::env::var_os("WARMED").is_some() {
                    for _ in 0..20 {
                        r.captures(b"");
                        r.captures_inside(b"");
                    }
                }
                // A list leaves out a pattern none of whose literals is in the
                // text, so each match has to have one.
                let literals: Vec<Vec<u8>> = r.required_literals().map(<[u8]>::to_vec).collect();
                w.map(|s| {
                    let (inside, s) = match s.strip_prefix('^') {
                        Some(s) => (true, s),
                        None => (false, s),
                    };
                    let text = hex(s);
                    let found = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| if inside { r.captures_inside(&text) } else { r.captures(&text) })) { Ok(f) => f, Err(_) => return "PANIC".to_string() };
                    // `regsub`'s searches after the first do not ask the linear library first.
                    if inside && r.captures_next(&text) != found {
                        return "NEXT".to_string();
                    }
                    // `is_match` has a way of its own through the matchers.
                    if !inside && r.is_match(&text) != found.is_some() {
                        return "ISMATCH".to_string();
                    }
                    let lower = text.to_ascii_lowercase();
                    let has = |l: &Vec<u8>| lower.windows(l.len()).any(|w| w == l);
                    if found.is_some() && !literals.is_empty() && !literals.iter().any(has) {
                        return "SCREEN".to_string();
                    }
                    match found {
                        None => "-".to_string(),
                        Some(c) => c
                            .iter()
                            .map(|m| match m {
                                None => "u".to_string(),
                                // A match may start behind its end, which is taken
                                // as empty, as diff.py writes it.
                                Some((a, b)) => format!("{a}:{}", b.max(a)),
                            })
                            .collect::<Vec<_>>()
                            .join(","),
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
            }
        };
        let mut o = out.lock();
        writeln!(o, "{answer}").unwrap();
        o.flush().unwrap();
    }
}
