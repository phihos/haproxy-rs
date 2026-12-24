//! The HAProxy version this build mirrors, and version comparison.

use crate::number::strtol;

const FILE: &str = include_str!("../VERSION");

/// Upstream's version string, such as `3.6-dev2`.
pub fn version() -> &'static str {
    FILE.lines().next().unwrap_or_default()
}

/// Upstream's release date, `YYYY/MM/DD`.
pub fn date() -> &'static str {
    FILE.lines().nth(1).unwrap_or_default()
}

/// The stable branch, `major.minor`.
pub fn branch() -> &'static str {
    let v = version();
    let mut dots = 0;
    let end = v.find(|c| {
        dots += usize::from(c == '.');
        dots == 2 || c == '-'
    });
    &v[..end.unwrap_or(v.len())]
}

/// The digits and dots the version starts with.
pub fn short() -> &'static str {
    let v = version();
    let end = v.find(|c: char| !c.is_ascii_digit() && c != '.');
    &v[..end.unwrap_or(v.len())]
}

pub const PRODUCT_STATUS: &str = "Status: development branch - not safe for use in production.";

/// Where known bugs of this version are listed.
pub fn bugs_url() -> String {
    let base = short();
    if base.matches('.').count() < 2 {
        "https://github.com/haproxy/haproxy/issues?q=is:issue+is:open".to_string()
    } else {
        format!("http://www.haproxy.org/bugs/bugs-{base}.html")
    }
}

/// `a.b.c.d-tag e-commit` as seven comparable numbers. `None` if unparsable.
fn split(version: &[u8]) -> Option<[u32; 7]> {
    let mut value = [0u32; 7];
    value[4] = 3;
    if version.is_empty() {
        return None;
    }
    // Reads one number at `pos`: the value and the byte that stopped it.
    let number = |pos: &mut usize| {
        let rest = version.get(*pos..).unwrap_or_default();
        let (n, used) = strtol(rest, 10);
        let stop = rest.get(used).copied().unwrap_or(0);
        *pos += used + 1;
        (n as u32, stop)
    };
    let mut pos = 0;
    let mut tagged = false;
    for (i, slot) in value.iter_mut().take(4).enumerate() {
        let (n, stop) = number(&mut pos);
        *slot = n;
        match stop {
            0 => return Some(value),
            b'-' => {
                tagged = true;
                break;
            }
            b'.' if i < 3 => {}
            _ => return None,
        }
    }
    if !tagged {
        return None;
    }
    let mut rest = version.get(pos..).unwrap_or_default();
    if !rest.first().is_some_and(u8::is_ascii_digit) {
        let tag = [(&b"dev"[..], 1), (b"rc", 2), (b"pre", 2)]
            .into_iter()
            .find(|(name, _)| rest.starts_with(name));
        if let Some((name, rank)) = tag {
            value[4] = rank;
            pos += name.len();
            let (n, stop) = number(&mut pos);
            value[5] = n;
            match stop {
                0 => return Some(value),
                b'-' => {}
                _ => return None,
            }
            rest = version.get(pos..).unwrap_or_default();
        }
    }
    let commits = match rest.iter().rposition(|&c| c == b'-') {
        Some(dash) if dash + 1 == rest.len() => return None,
        Some(dash) => &rest[dash + 1..],
        None => rest,
    };
    let (n, used) = strtol(commits, 10);
    value[6] = if used == commits.len() { n as u32 } else { 0 };
    Some(value)
}

/// Whether `other` is older (`Less`), the same or newer than `current`.
/// `None` when either cannot be parsed.
pub fn compare(current: &str, other: &[u8]) -> Option<std::cmp::Ordering> {
    Some(split(other)?.cmp(&split(current.as_bytes())?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering::*;

    #[test]
    fn splitting() {
        assert_eq!(split(b"1.2.1-pre2"), Some([1, 2, 1, 0, 2, 2, 0]));
        assert_eq!(split(b"1.2.1"), Some([1, 2, 1, 0, 3, 0, 0]));
        assert_eq!(split(b"1.3.16-rc1"), Some([1, 3, 16, 0, 2, 1, 0]));
        assert_eq!(split(b"1.5-dev18-43"), Some([1, 5, 0, 0, 1, 18, 43]));
        assert_eq!(split(b"2.4-dev18-f6818d-20"), Some([2, 4, 0, 0, 1, 18, 20]));
        assert_eq!(split(b"abc"), None);
        assert_eq!(split(b"1-"), Some([1, 0, 0, 0, 3, 0, 0]));
    }

    #[test]
    fn comparing() {
        assert_eq!(compare("3.6-dev2", b"3.6-dev1"), Some(Less));
        assert_eq!(compare("3.6-dev2", b"3.6-dev2"), Some(Equal));
        assert_eq!(compare("3.6-dev2", b"3.6"), Some(Greater));
        assert_eq!(compare("3.6-dev2", b""), None);
    }

    #[test]
    fn parts_of_the_version() {
        assert!(version().starts_with(branch()));
        assert!(branch().starts_with(|c: char| c.is_ascii_digit()));
        assert!(!date().is_empty());
    }
}
