//! The DNS messages: names in label form, the queries sent and the reading of
//! names in what comes back.
//! C: resolvers.c

/// `DNS_MAX_NAME_SIZE`
pub const MAX_NAME: usize = 255;
/// `DNS_MAX_MSG_SIZE`
pub const MAX_MESSAGE: usize = 65535;
/// `DNS_HEADER_SIZE`
pub const HEADER: usize = 12;
/// `DNS_MIN_RECORD_SIZE`
pub const MIN_RECORD: usize = 6;

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
const TYPE_OPT: u16 = 41;
pub const CLASS_IN: u16 = 1;

/// Turns `www.example.org` into labels, in lower case and without the zero
/// which ends them. `limit` is the room C has for it (`tune.bufsize`).
/// C: resolv_str_to_dn_label()
pub fn to_labels(name: &[u8], limit: usize) -> Option<Vec<u8>> {
    if limit < name.len() + 2 {
        return None;
    }
    let mut labels = vec![0; name.len() + 2];
    let mut offset = 0;
    let mut end = name.len();
    for (i, &c) in name.iter().enumerate() {
        if c == b'.' {
            // Two dots in a row, or one in front.
            if i == offset {
                return None;
            }
            // A dot at the very end is ignored.
            if i + 1 == name.len() {
                end = i;
                break;
            }
            labels[offset] = (i - offset) as u8;
            offset = i + 1;
            continue;
        }
        if i - offset >= 63 || c == 0 {
            return None;
        }
        labels[i + 1] = c.to_ascii_lowercase();
    }
    labels[offset] = (end - offset) as u8;
    labels.truncate(end + 1);
    Some(labels)
}

/// The dotted name of the labels, in lower case. `None` if it does not fit
/// into a host name. C: resolv_dn_label_to_str()
pub fn from_labels(labels: &[u8]) -> Option<Vec<u8>> {
    const ROOM: usize = MAX_NAME + 1;
    if ROOM < labels.len() {
        return None;
    }
    let mut name = Vec::new();
    let mut i = 0;
    while i < labels.len() {
        let size = usize::from(labels[i]);
        if size == 0 {
            break;
        }
        if ROOM < size + i + usize::from(i != 0) + 1 {
            return None;
        }
        if i != 0 {
            name.push(b'.');
        }
        let label = labels.get(i + 1..i + 1 + size)?;
        name.extend(label.iter().map(u8::to_ascii_lowercase));
        i += size + 1;
    }
    // A C string.
    if let Some(end) = name.iter().position(|&c| c == 0) {
        name.truncate(end);
    }
    Some(name)
}

/// A query for `labels` with the EDNS record which says how much may be
/// answered. `None` if it does not fit into `bufsize`.
/// C: resolv_build_query()
pub fn query(id: u16, kind: u16, payload: u32, labels: &[u8], bufsize: usize) -> Option<Vec<u8>> {
    if HEADER + 4 + 11 + labels.len() >= bufsize {
        return None;
    }
    let mut out = Vec::with_capacity(HEADER + 4 + 12 + labels.len());
    out.extend_from_slice(&id.to_be_bytes());
    // Recursion desired, one question and one additional record.
    out.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
    out.extend_from_slice(labels);
    out.push(0);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.push(0);
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&(payload as u16).to_be_bytes());
    out.extend_from_slice(&[0; 6]);
    Some(out)
}

/// The name read at `at` of a message.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Name {
    /// Bytes of labels written; 0 is a broken name, or the root.
    pub length: usize,
    /// Bytes the name takes where it stands.
    pub taken: usize,
}

/// Reads the name at `at`, its labels lowered, into `into`, following
/// compression pointers backwards. What was written before a mistake stays
/// there. C: resolv_read_name()
pub fn read_name(message: &[u8], at: usize, into: &mut [u8]) -> Name {
    let mut name = Name::default();
    name.length = read(message, at, into, &mut name.taken, 0);
    name
}

fn read(message: &[u8], at: usize, into: &mut [u8], taken: &mut usize, depth: u32) -> usize {
    let mut reader = at;
    let mut written = 0;
    loop {
        let Some(&first) = message.get(reader) else {
            return 0;
        };
        if first & 0xc0 == 0xc0 {
            let Some(&second) = message.get(reader + 1) else {
                return 0;
            };
            let target = usize::from(first & 0x3f) * 256 + usize::from(second);
            // It must point before where it stands.
            if target >= reader || depth > 100 {
                return 0;
            }
            let rest = &mut into[written..];
            let more = read(message, target, rest, taken, depth + 1);
            if more == 0 {
                return 0;
            }
            written += more;
            break;
        }
        let length = usize::from(first);
        if length == 0 {
            break;
        }
        // A label is followed by something, and fits.
        if reader + length >= message.len() || written + length >= into.len() {
            return 0;
        }
        let label = &message[reader + 1..=reader + length];
        into[written] = first;
        for (to, &from) in into[written + 1..].iter_mut().zip(label) {
            *to = from.to_ascii_lowercase();
        }
        written += length + 1;
        reader += length + 1;
    }
    // Up to the zero or the first pointer.
    let mut reader = at;
    *taken = 0;
    while let Some(&first) = message.get(reader) {
        if first & 0xc0 == 0xc0 {
            *taken += 2;
            break;
        }
        if first == 0 {
            *taken += 1;
            break;
        }
        *taken += usize::from(first) + 1;
        reader += usize::from(first) + 1;
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels() {
        assert_eq!(to_labels(b"Ab.c", 100), Some(b"\x02ab\x01c".to_vec()));
        assert_eq!(to_labels(b"ab.c.", 100), Some(b"\x02ab\x01c".to_vec()));
        assert_eq!(to_labels(b"", 100), Some(vec![0]));
        assert_eq!(to_labels(b".", 100), None);
        assert_eq!(to_labels(b"a..b", 100), None);
        assert_eq!(to_labels(&[b'a'; 64], 100), None);
        assert!(to_labels(&[b'a'; 63], 100).is_some());
        assert_eq!(to_labels(b"ab", 3), None);
        assert_eq!(from_labels(b"\x02ab\x01C"), Some(b"ab.c".to_vec()));
    }

    #[test]
    fn a_query_is_what_c_sends() {
        let q = query(0x1234, TYPE_A, 512, b"\x01a", 16384).unwrap();
        assert_eq!(
            q,
            b"\x12\x34\x01\0\0\x01\0\0\0\0\0\x01\x01a\0\0\x01\0\x01\0\0\x29\x02\0\0\0\0\0\0\0"
        );
    }

    #[test]
    fn names_with_pointers() {
        // "a.b" at 0, "c" and a pointer to it at 5.
        let message = b"\x01a\x01b\0\x01C\xc0\0";
        let mut into = [0; MAX_NAME];
        let name = read_name(message, 5, &mut into);
        assert_eq!((name.length, name.taken), (6, 4));
        assert_eq!(&into[..6], b"\x01c\x01a\x01b");
        // A pointer to itself or ahead is refused.
        assert_eq!(read_name(b"\xc0\0", 0, &mut into).length, 0);
        assert_eq!(read_name(b"\0\xc0\x05", 1, &mut into).length, 0);
        // A label must be followed by something.
        assert_eq!(read_name(b"\x01a", 0, &mut into).length, 0);
        // A chain of pointers ends.
        let mut long = vec![1, b'a', 0];
        for i in 0..200u16 {
            let to = if i == 0 { 0 } else { 3 + 2 * (i - 1) };
            long.extend_from_slice(&(0xc000 | to).to_be_bytes());
        }
        assert_eq!(read_name(&long, long.len() - 2, &mut into).length, 0);
        assert_eq!(read_name(&long, 3 + 2 * 100, &mut into).length, 2);
    }
}
