use super::*;

/// What `record.py` got from the reference.
#[test]
fn as_the_reference() {
    let recorded = match std::env::var("HAP_FREQ_CASES") {
        Ok(path) => std::fs::read_to_string(path).expect("cases"),
        Err(_) => include_str!("results.txt").to_string(),
    };
    let mut counter = FreqCtr::default();
    let mut checked = 0;
    for line in recorded.lines() {
        let (case, expected) = line.split_once(" -> ").expect("answer");
        let mut words = case.split(' ');
        let op = words.next().expect("operation");
        let mut number = || -> u32 { words.next().expect("word").parse().expect("number") };
        let (now, period, value, pending) = (number(), number(), number(), number());
        let result = match op {
            "N" => {
                counter = FreqCtr::default();
                0
            }
            "U" => counter.update(now, period, value),
            "R" => counter.read(now, period),
            "M" => counter.remain(now, period, value, pending),
            "D" => counter.next_event_delay(now, period, value, pending),
            "O" => counter.overshoot(now, period, value),
            _ => panic!("operation {op}"),
        };
        let got = format!(
            "{result} {} {} {}",
            counter.tick, counter.curr, counter.prev
        );
        assert_eq!(got, expected, "{line} after {checked} lines");
        checked += 1;
    }
    assert!(checked > 0);
}

#[test]
fn ticks() {
    assert_eq!(tick::add(u32::MAX, 1), 1);
    assert!(tick::is_before(u32::MAX, 5));
    assert!(!tick::is_expired(0, 100));
    assert!(tick::is_expired(100, 100));
    assert!(tick::is_expired(u32::MAX - 1, 3));
    assert_eq!(tick::remain(u32::MAX, 9), 10);
    assert_eq!(tick::remain(5, 0), -5);
}
