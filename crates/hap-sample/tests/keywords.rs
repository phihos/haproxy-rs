//! The keyword tables against C's, as read out of the reference binary by
//! `keyword_tables.py` (see the record-reference-samples skill).

use std::collections::BTreeSet;

use hap_sample::acl;
use hap_sample::args::ArgType;
use hap_sample::pattern::Match;
use hap_sample::registry::{converters, fetches};

const C: &str = include_str!("data/keywords.tsv");

fn types(list: &[ArgType]) -> String {
    if list.is_empty() {
        return "-".to_string();
    }
    let names: Vec<String> = list.iter().map(|t| format!("{t:?}")).collect();
    names.join(",")
}

fn checked(yes: bool) -> &'static str {
    if yes { "checked" } else { "-" }
}

#[test]
fn tables_are_those_of_c() {
    let mut ours = BTreeSet::new();
    for f in fetches() {
        ours.insert(format!(
            "fetch\t{}\t{}\t{}\t{:?}\t{}\t{}",
            f.name,
            f.args.min,
            types(f.args.types),
            f.output,
            f.use_bits,
            checked(f.check.is_some())
        ));
    }
    for c in converters() {
        ours.insert(format!(
            "conv\t{}\t{}\t{}\t{:?}\t{:?}\t{}",
            c.name,
            c.args.min,
            types(c.args.types),
            c.input,
            c.output,
            checked(c.check.is_some())
        ));
    }
    for k in acl::keywords() {
        // C's `method` is a string keyword with functions of its own
        let method = match k.method {
            Match::Meth => Match::Str,
            other => other,
        };
        ours.insert(format!("acl\t{}\t{}\t{method:?}", k.name, k.fetch));
    }
    let c: BTreeSet<String> = C.lines().map(str::to_string).collect();
    let missing: Vec<_> = c.difference(&ours).collect();
    let extra: Vec<_> = ours.difference(&c).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "only in C: {missing:#?}\nonly here: {extra:#?}"
    );
}
