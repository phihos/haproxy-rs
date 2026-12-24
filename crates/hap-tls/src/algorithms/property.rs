//! The syntax of `ssl-propquery`: `EVP_set_default_properties()`.
//! C: property_parse.c, ossl_parse_query()

use super::list::is_space;

/// The names OpenSSL knows from the start. Others without a dot are all the
/// same to it, so that two of them are a duplicate.
const NAMES: [&[u8]; 6] = [
    b"provider",
    b"version",
    b"fips",
    b"output",
    b"input",
    b"structure",
];

#[derive(PartialEq, Eq)]
enum Value {
    Text(Vec<u8>),
    Number,
    Missing,
}

struct Query<'a>(&'a [u8]);

impl<'a> Query<'a> {
    fn skip_space(&mut self) {
        while let Some((&c, rest)) = self.0.split_first()
            && is_space(c)
        {
            self.0 = rest;
        }
    }

    fn take(&mut self, word: &[u8]) -> bool {
        let Some(rest) = self.0.strip_prefix(word) else {
            return false;
        };
        self.0 = rest;
        self.skip_space();
        true
    }

    fn name(&mut self) -> Option<Vec<u8>> {
        let mut name = Vec::new();
        let mut at = 0;
        loop {
            self.0.get(at).filter(|c| c.is_ascii_alphabetic())?;
            while let Some(&c) = self.0.get(at)
                && (c == b'_' || c.is_ascii_alphanumeric())
            {
                name.push(c.to_ascii_lowercase());
                at += 1;
            }
            if self.0.get(at) != Some(&b'.') {
                break;
            }
            name.push(b'.');
            at += 1;
        }
        self.0 = &self.0[at..];
        self.skip_space();
        (name.len() < 100).then_some(name)
    }

    /// Digits of a base up to the end of the value; the query is only moved
    /// on success.
    fn number(&mut self, text: &'a [u8], radix: u32) -> Value {
        let length = text
            .iter()
            .take_while(|&&c| char::from(c).is_digit(radix))
            .count();
        let ends = text.get(length).is_none_or(|&c| is_space(c) || c == b',');
        let digits = std::str::from_utf8(&text[..length]).unwrap_or_default();
        if !ends || i64::from_str_radix(digits, radix).is_err() {
            return Value::Missing;
        }
        self.0 = &text[length..];
        self.skip_space();
        Value::Number
    }

    fn value(&mut self) -> Value {
        let text = self.0;
        match text {
            [quote @ (b'"' | b'\''), rest @ ..] => {
                let Some(end) = rest.iter().position(|c| c == quote) else {
                    return Value::Missing;
                };
                if end >= 1000 {
                    return Value::Missing;
                }
                self.0 = &rest[end + 1..];
                self.skip_space();
                Value::Text(rest[..end].to_vec())
            }
            [b'+' | b'-', rest @ ..] => self.number(rest, 10),
            [b'0', b'x', rest @ ..] => self.number(rest, 16),
            [b'0', rest @ ..] if rest.first().is_some_and(u8::is_ascii_digit) => {
                self.number(rest, 8)
            }
            [c, ..] if c.is_ascii_digit() => self.number(text, 10),
            [c, ..] if c.is_ascii_alphabetic() => {
                let length = text
                    .iter()
                    .take_while(|&&c| c.is_ascii_graphic() && c != b',')
                    .count();
                let ends = text.get(length).is_none_or(|&c| is_space(c) || c == b',');
                if !ends || length >= 1000 {
                    return Value::Missing;
                }
                self.0 = &text[length..];
                self.skip_space();
                Value::Text(text[..length].to_ascii_lowercase())
            }
            _ => Value::Missing,
        }
    }
}

/// Whether the query leaves none of the default provider's algorithms, which
/// it does with a condition they do not meet. `None` for bad syntax.
pub fn parse(query: &[u8]) -> Option<bool> {
    let mut query = Query(query);
    query.skip_space();
    let mut names = Vec::new();
    let mut excluded = false;
    let mut more = !query.0.is_empty();
    while more {
        if query.take(b"-") {
            names.push(query.name()?);
        } else {
            let optional = query.take(b"?");
            let name = query.name()?;
            let (equal, value) = if query.take(b"=") {
                (true, query.value())
            } else if query.take(b"!=") {
                (false, query.value())
            } else {
                (true, Value::Text(b"yes".to_vec()))
            };
            // What no algorithm defines counts as "no".
            let has: &[u8] = if name == b"provider" {
                b"default"
            } else {
                b"no"
            };
            let same = value == Value::Text(has.to_vec());
            excluded |= !optional && same != equal;
            names.push(name);
        }
        more = query.take(b",");
    }
    if !query.0.is_empty() {
        return None;
    }
    for name in &mut names {
        if !name.contains(&b'.') && !NAMES.contains(&name.as_slice()) {
            name.clear();
        }
    }
    let count = names.len();
    names.sort();
    names.dedup();
    (names.len() == count).then_some(excluded)
}
