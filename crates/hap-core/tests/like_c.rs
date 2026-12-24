//! Results recorded from the C functions of the reference, through a harness
//! linked with its objects (skill compare-with-c-internals). The operations
//! are those of `support`.

mod support;

#[test]
fn same_results_as_c() {
    let mut count = 0;
    for line in include_str!("data/c_results.tsv").lines() {
        let (case, expected) = line.split_once("\t=\t").expect("a case and its result");
        assert_eq!(support::run(case), expected, "{case:?}");
        count += 1;
    }
    assert!(count > 500);
}
