//! `CONF_parse_list()`, as OpenSSL splits its lists.

/// C's `isspace()`.
pub(super) fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t'..=b'\r')
}

fn trim(mut word: &[u8]) -> &[u8] {
    while let Some((&c, rest)) = word.split_first()
        && is_space(c)
    {
        word = rest;
    }
    while let Some((&c, rest)) = word.split_last()
        && is_space(c)
    {
        word = rest;
    }
    word
}

/// The elements between separators, without the space around them. `None`
/// stands for an element with nothing at all in it.
pub(super) fn elements(list: &[u8], separator: u8) -> impl Iterator<Item = Option<&[u8]>> {
    list.split(move |&c| c == separator).map(|element| {
        let element = trim(element);
        (!element.is_empty()).then_some(element)
    })
}
