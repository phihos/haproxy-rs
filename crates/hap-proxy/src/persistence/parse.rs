//! The pieces the two cookie scanners share: they edit a header value in place
//! as C does in its buffer, so positions are indices which move with the bytes.
//! C: http.c: http_find_cookie_value_end, http_ana.c: http_del_hdr_value

/// `HTTP_IS_SPHT`
pub(super) fn is_blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t')
}

/// The first position from `at` which is no blank, `end` at most.
fn skip_blanks(text: &[u8], mut at: usize, end: usize) -> usize {
    while at < end && is_blank(text[at]) {
        at += 1;
    }
    at
}

/// The first `,` or `;` from `at` which is not within quotes, or `end`.
fn value_end(text: &[u8], mut at: usize, end: usize) -> usize {
    let (mut quoted, mut escaped) = (false, false);
    while at < end {
        let c = text[at];
        if escaped {
            escaped = false;
        } else if quoted {
            match c {
                b'\\' => escaped = true,
                b'"' => quoted = false,
                _ => {}
            }
        } else if c == b'"' {
            quoted = true;
        } else if matches!(c, b',' | b';') {
            break;
        }
        at += 1;
    }
    at
}

/// One `name=value` of a header: where the parts are.
#[derive(Debug, Clone, Copy)]
pub(super) struct Pair {
    /// The name, which ends where its last byte other than a blank does.
    pub att_beg: usize,
    pub att_end: usize,
    /// The `=`, or what ends a name without one.
    pub equal: usize,
    pub val_beg: usize,
    /// Without trailing blanks.
    pub val_end: usize,
    /// The delimiter after the value, or the end.
    pub next: usize,
}

impl Pair {
    /// The pair whose delimiter, or whose start if it is the `first`, is at
    /// `prev`. `stops` end a name without a value.
    pub fn scan(text: &[u8], prev: usize, end: usize, first: bool, stops: &[u8]) -> Pair {
        let att_beg = skip_blanks(text, prev + usize::from(!first), end);
        let (mut equal, mut att_end) = (att_beg, att_beg);
        while equal < end {
            let c = text[equal];
            if c == b'=' || stops.contains(&c) {
                break;
            }
            equal += 1;
            if !is_blank(c) {
                att_end = equal;
            }
        }
        if equal < end && text[equal] == b'=' {
            let val_beg = skip_blanks(text, equal + 1, end);
            let next = value_end(text, val_beg, end);
            let mut val_end = next;
            while val_end > val_beg && is_blank(text[val_end - 1]) {
                val_end -= 1;
            }
            Pair {
                att_beg,
                att_end,
                equal,
                val_beg,
                val_end,
                next,
            }
        } else {
            Pair {
                att_beg,
                att_end,
                equal,
                val_beg: equal,
                val_end: equal,
                next: equal,
            }
        }
    }

    /// Takes the blanks around the `=` out of `text`. Returns how many bytes
    /// went, by which `end` is to be moved back too.
    pub fn strip(&mut self, text: &mut Vec<u8>) -> usize {
        let mut gone = 0;
        if self.att_end != self.equal {
            gone = self.equal - self.att_end;
            text.drain(self.att_end..self.equal);
            self.equal -= gone;
            self.val_beg -= gone;
        }
        if self.val_beg > self.equal + 1 {
            let after = self.val_beg - (self.equal + 1);
            text.drain(self.equal + 1..self.val_beg);
            self.val_beg -= after;
            gone += after;
        }
        self.val_end -= gone;
        self.next -= gone;
        gone
    }
}

/// Deletes the values between the delimiter at `from` and the one at `next`,
/// which takes its place, from a header between `start` and `end`. Moves
/// `from` to where the delimiter is then and returns how many bytes went.
pub(super) fn delete_values(
    text: &mut Vec<u8>,
    start: usize,
    end: usize,
    from: &mut usize,
    mut next: usize,
) -> usize {
    let mut prev = *from;
    if prev == start {
        // The first value: its delimiter goes too.
        if next < end {
            next += 1;
        }
        next = skip_blanks(text, next, end);
    } else {
        while prev > start && is_blank(text[prev - 1]) {
            prev -= 1;
        }
        *from = prev;
        if next < end {
            text[prev] = text[next];
            prev += 1;
            next += 1;
            if prev + 1 < next {
                text[prev] = b' ';
                prev += 1;
            }
            next = skip_blanks(text, next, end);
        }
    }
    text.drain(prev..next);
    next - prev
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pair_and_its_blanks() {
        let mut text = b"a = \"x;,y\" ; b".to_vec();
        let mut pair = Pair::scan(&text, 0, text.len(), true, b",;");
        assert_eq!((pair.att_end, pair.equal, pair.next), (1, 2, 11));
        assert_eq!(pair.strip(&mut text), 2);
        assert_eq!(text, b"a=\"x;,y\" ; b");
        assert_eq!(&text[pair.val_beg..pair.val_end], b"\"x;,y\"");
        assert_eq!(text[pair.next], b';');
    }

    #[test]
    fn deleting_the_first_and_a_later_value() {
        let mut text = b"a=1; b=2".to_vec();
        let mut from = 0;
        assert_eq!(delete_values(&mut text, 0, 8, &mut from, 3), 5);
        assert_eq!(text, b"b=2");
        let mut text = b"x=0 ;a=1;  b=2".to_vec();
        let mut from = 4;
        assert_eq!(delete_values(&mut text, 0, 14, &mut from, 8), 6);
        assert_eq!((from, text.as_slice()), (3, &b"x=0; b=2"[..]));
    }
}
