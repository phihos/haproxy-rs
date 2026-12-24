//! The PROXY protocol and NetScaler CIP code against answers recorded from the
//! C functions (`tests/data/record.py`).

mod support;

#[test]
fn recorded_answers() {
    let data = include_str!("data/c_results.tsv");
    let mut cases = 0;
    for row in data.lines() {
        let (case, expected) = row.rsplit_once('\t').expect("row");
        assert_eq!(support::answer(case), expected, "{case:?}");
        cases += 1;
    }
    assert!(cases > 500, "{cases}");
}
