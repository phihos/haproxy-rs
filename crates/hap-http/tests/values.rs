//! Edits of messages, and value helpers, against results recorded from the C
//! functions by `data/record_values.py`.

#[path = "support/values.rs"]
mod values;

/// Writes runs of a byte in hex text as `xx*count`, as the recording does.
fn pack(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut at = 0;
    while at < bytes.len() {
        let pair = &bytes[at..(at + 2).min(bytes.len())];
        let mut n = 1;
        if pair.len() == 2 && pair.iter().all(u8::is_ascii_hexdigit) {
            while bytes[at + 2 * n..].starts_with(pair) {
                n += 1;
            }
        }
        if n >= 12 {
            out.push_str(&format!("{}*{n};", &text[at..at + 2]));
            at += 2 * n;
        } else {
            out.push(bytes[at].into());
            at += 1;
        }
    }
    out
}

fn unpack(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(star) = rest.find('*') {
        let (before, after) = rest.split_at(star);
        let (count, more) = after[1..].split_once(';').expect("end of a run");
        let (before, pair) = before.split_at(before.len() - 2);
        out.push_str(before);
        out.push_str(&pair.repeat(count.parse().expect("count")));
        rest = more;
    }
    out.push_str(rest);
    out
}

#[test]
fn results_match_c() {
    let data = include_str!("data/values.txt");
    let mut cases = 0;
    for (number, line) in data.lines().enumerate() {
        let (case, expected) = line.split_once('\t').expect("case and result");
        let got = pack(&values::run(&unpack(case)).replace('\n', "|"));
        assert_eq!(got, expected, "line {}: {case}", number + 1);
        cases += 1;
    }
    assert!(cases > 300);
}
