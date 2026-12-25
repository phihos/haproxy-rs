//! What the C functions gave for HTTP/3 and QPACK cases (`data/record_h3.py`).

#[path = "support/h3.rs"]
mod support;

#[test]
fn matches_the_c_functions() {
    let data = include_str!("data/h3.txt");
    let mut cases = 0;
    for case in data.split("== ").skip(1) {
        let (line, want) = case.split_once('\n').expect("dump");
        assert_eq!(support::run(line), want, "{line}");
        cases += 1;
    }
    assert!(cases > 500, "{cases}");
}
