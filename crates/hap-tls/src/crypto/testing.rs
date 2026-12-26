//! Reading the known answers under `testdata/`: a name and hex in each line.

pub fn hex(digits: &str) -> Vec<u8> {
    (0..digits.len() / 2)
        .map(|at| u8::from_str_radix(&digits[2 * at..2 * at + 2], 16).expect("hex"))
        .collect()
}

/// The value of a name.
pub fn case(file: &'static str) -> impl Fn(&str) -> Vec<u8> {
    move |name| {
        let found = file
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '));
        hex(found.expect(name))
    }
}
