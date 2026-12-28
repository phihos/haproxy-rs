//! What the URI of a request asks of its answer (`hstream_parse_uri()`).

use hap_core::number::strtol;
use hap_core::units::parse_size_u64;

/// Response time multipliers, in 1024ths, of `d=1` (`hs_exp_tab`).
const EXPONENTIAL: [u16; 256] = [
    2, 6, 10, 14, 18, 22, 26, 30, 35, 39, 43, 47, 51, 55, 60, 64, 68, 73, 77, 81, 85, 90, 94, 99,
    103, 107, 112, 116, 121, 125, 130, 134, 139, 144, 148, 153, 158, 162, 167, 172, 176, 181, 186,
    191, 196, 200, 205, 210, 215, 220, 225, 230, 235, 240, 245, 250, 255, 260, 266, 271, 276, 281,
    287, 292, 297, 303, 308, 313, 319, 324, 330, 335, 341, 347, 352, 358, 364, 369, 375, 381, 387,
    392, 398, 404, 410, 416, 422, 428, 434, 441, 447, 453, 459, 465, 472, 478, 484, 491, 497, 504,
    510, 517, 524, 530, 537, 544, 551, 558, 565, 572, 579, 586, 593, 600, 607, 614, 622, 629, 636,
    644, 651, 659, 667, 674, 682, 690, 698, 706, 714, 722, 730, 738, 746, 755, 763, 772, 780, 789,
    797, 806, 815, 824, 833, 842, 851, 860, 870, 879, 889, 898, 908, 917, 927, 937, 947, 957, 968,
    978, 988, 999, 1010, 1020, 1031, 1042, 1054, 1065, 1076, 1088, 1099, 1111, 1123, 1135, 1147,
    1160, 1172, 1185, 1197, 1210, 1224, 1237, 1250, 1264, 1278, 1292, 1306, 1321, 1335, 1350, 1365,
    1380, 1396, 1412, 1428, 1444, 1460, 1477, 1494, 1512, 1529, 1547, 1565, 1584, 1603, 1622, 1642,
    1662, 1683, 1704, 1725, 1747, 1769, 1792, 1815, 1839, 1863, 1888, 1914, 1940, 1967, 1995, 2023,
    2052, 2082, 2113, 2145, 2179, 2213, 2248, 2285, 2322, 2362, 2403, 2445, 2490, 2537, 2585, 2637,
    2690, 2747, 2808, 2872, 2940, 3013, 3092, 3177, 3270, 3373, 3487, 3615, 3762, 3933, 4138, 4395,
    4740, 5263, 6388,
];

/// Those of `d=2` (`hs_lognormal_tab`).
const LOGNORMAL: [u16; 256] = [
    35, 50, 60, 68, 76, 82, 88, 94, 99, 104, 109, 114, 119, 123, 127, 132, 136, 140, 144, 148, 152,
    156, 160, 164, 168, 172, 176, 180, 183, 187, 191, 195, 198, 202, 206, 210, 213, 217, 221, 224,
    228, 232, 235, 239, 243, 247, 250, 254, 258, 261, 265, 269, 273, 276, 280, 284, 288, 291, 295,
    299, 303, 307, 311, 314, 318, 322, 326, 330, 334, 338, 342, 346, 350, 354, 358, 362, 366, 371,
    375, 379, 383, 387, 392, 396, 400, 404, 409, 413, 418, 422, 427, 431, 436, 440, 445, 449, 454,
    459, 463, 468, 473, 478, 483, 487, 492, 497, 502, 507, 513, 518, 523, 528, 533, 539, 544, 549,
    555, 560, 566, 571, 577, 583, 589, 594, 600, 606, 612, 618, 624, 630, 636, 643, 649, 655, 662,
    668, 675, 682, 688, 695, 702, 709, 716, 723, 731, 738, 745, 753, 760, 768, 776, 783, 791, 799,
    807, 816, 824, 833, 841, 850, 859, 867, 877, 886, 895, 904, 914, 924, 934, 944, 954, 964, 975,
    985, 996, 1007, 1018, 1030, 1041, 1053, 1065, 1077, 1089, 1102, 1115, 1128, 1141, 1155, 1169,
    1183, 1197, 1212, 1227, 1242, 1258, 1274, 1290, 1307, 1324, 1341, 1359, 1377, 1396, 1415, 1435,
    1455, 1476, 1497, 1519, 1542, 1565, 1589, 1613, 1638, 1665, 1691, 1719, 1748, 1778, 1809, 1840,
    1874, 1908, 1944, 1981, 2020, 2060, 2103, 2147, 2193, 2242, 2294, 2348, 2405, 2466, 2530, 2599,
    2672, 2751, 2835, 2927, 3026, 3135, 3255, 3387, 3535, 3702, 3894, 4116, 4380, 4701, 5105, 5642,
    6417, 7723, 11127,
];

/// Highest weight of an entry of a list.
const MAX_WEIGHT: u64 = 1_000_000;

/// The answer a request has asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Params {
    /// The help page.
    pub help: bool,
    /// The size the headers tell of; `?b=` may announce another.
    pub size: u64,
    pub status: i32,
    /// Milliseconds to wait before answering, 0 none; C keeps it in an
    /// `int`, so that it may be negative.
    pub wait: i32,
    /// `ka` of C: bit 0 keep-alive, bit 1 forced, bit 2 HTTP/1.1.
    pub keep_alive: u8,
    pub chunked: bool,
    pub random: bool,
    /// `?S=0`, which only the trace lines of C show.
    pub no_splicing: bool,
    pub no_cache: bool,
    pub quiet: bool,
    pub etag: Option<u64>,
    /// The request's body is read after the response.
    pub drain_after: bool,
    /// That many bytes of body before the response, -1 all of it.
    pub max_body: i64,
    /// Payload bytes per piece, 0 no limit.
    pub piece: u32,
    /// Milliseconds to stay after the response.
    pub pause: u32,
    /// `content-length`: below 0 the size, 0 none, else this.
    pub announced: i64,
    /// Payload bytes to send.
    pub to_write: u64,
    /// The response ends without its end after `to_write` bytes.
    pub abort: bool,
    /// And the connection goes with it.
    pub abort_connection: bool,
}

impl Params {
    fn new(version_11: bool) -> Params {
        Params {
            help: false,
            size: 0,
            status: 200,
            wait: 0,
            keep_alive: if version_11 { 5 } else { 0 },
            chunked: false,
            random: false,
            no_splicing: false,
            no_cache: false,
            quiet: false,
            etag: None,
            drain_after: false,
            max_body: -1,
            piece: 0,
            pause: 0,
            announced: -1,
            to_write: 0,
            abort: false,
            abort_connection: false,
        }
    }
}

/// The byte at `at`: what follows the URI in C's message is the version,
/// which is no digit, suffix or delimiter.
fn byte(uri: &[u8], at: usize) -> u8 {
    uri.get(at).copied().unwrap_or(b'H')
}

fn delimiter(c: u8) -> bool {
    matches!(c, b'&' | b';' | b'/' | b'?' | b',')
}

/// `hstream_read_uint()`
fn read_uint(uri: &[u8], at: &mut usize) -> Option<u64> {
    let text = &uri[(*at).min(uri.len())..];
    let len = text
        .iter()
        .take_while(|c| c.is_ascii_digit() || b"kKmMgG".contains(c))
        .count();
    if len == 0 || len >= 24 {
        return None;
    }
    let value = parse_size_u64(&text[..len]).ok()?;
    *at += len;
    Some(value)
}

/// `hstream_read_wpair()`: one `<value>:<weight>`.
fn read_pair(uri: &[u8], at: &mut usize) -> Option<(u64, u64)> {
    let value = read_uint(uri, at)?;
    if uri.get(*at) != Some(&b':') {
        return None;
    }
    *at += 1;
    let weight = read_uint(uri, at)?.min(MAX_WEIGHT);
    if uri.get(*at) == Some(&b':') {
        *at += 1;
    }
    Some((value, weight))
}

/// `hstream_weighted_pick()`: a value of the list at `from`, if it has one,
/// and where the next argument may start.
fn pick(uri: &[u8], from: usize, random: &mut dyn FnMut() -> u32) -> (Option<i32>, usize) {
    let mut at = from;
    let mut total: u64 = 0;
    while let Some((_, weight)) = read_pair(uri, &mut at) {
        total = total.wrapping_add(weight);
    }
    while at < uri.len() && !delimiter(uri[at]) && uri[at] != b' ' {
        at += 1;
    }
    if total == 0 || total > u64::from(u32::MAX) {
        return (None, at);
    }
    let draw = (u64::from(random()) * total) >> 32;
    let (mut again, mut sum) = (from, 0);
    while let Some((value, weight)) = read_pair(uri, &mut again) {
        sum += weight;
        if draw < sum {
            return (Some(value.min(i32::MAX as u64) as i32), at);
        }
    }
    (None, at)
}

/// `statistical_prng_range()`
fn below(random: &mut dyn FnMut() -> u32, range: u64) -> i64 {
    ((u64::from(random()) * range) >> 32) as i64
}

/// `hstream_spread_wait()`
fn spread(wait: i32, form: i64, random: &mut dyn FnMut() -> u32) -> i32 {
    let table = match form {
        1 => &EXPONENTIAL,
        2 => &LOGNORMAL,
        _ => return wait,
    };
    let factor = table[(random() >> 24) as usize];
    let spread = (wait as u64 * u64::from(factor) + 512) >> 10;
    spread.min(i32::MAX as u64) as i32
}

/// What the request's URI asks for. `others` are the other streams in
/// progress (`?l=`), `head` says that the method is `HEAD`.
pub(super) fn parse(
    uri: &[u8],
    head: bool,
    version_11: bool,
    others: u32,
    random: &mut dyn FnMut() -> u32,
) -> Params {
    let mut p = Params::new(version_11);
    let (mut slow_wait, mut slow_share, mut form, mut etag_seed, mut load) = (0, 0i64, 0, 0, 0i64);
    let (mut close_share, mut abort_share) = (0i64, -1i64);
    let mut abort_at: i64 = -1;
    let mut abort_connection = false;

    if let Some(question) = uri.iter().position(|&c| c == b'?') {
        let mut arg = question + 1;
        if arg == uri.len() || matches!(uri[arg], b' ' | b'h') {
            p.help = true;
            return p;
        }
        while arg + 2 <= uri.len() && uri[arg + 1] == b'=' {
            let key = uri[arg];
            let number = &uri[(arg + 2).min(uri.len())..];
            let (mut result, digits) = strtol(number, 0);
            let mut next = arg + 2 + digits;
            if digits > 0 || matches!(key, b'W' | b'Q') {
                let mut shift = 0u32;
                let mut use_random = false;
                loop {
                    match byte(uri, next) {
                        b'k' | b'K' => shift = shift.saturating_add(10),
                        b'm' | b'M' => shift = shift.saturating_add(20),
                        b'g' | b'G' => shift = shift.saturating_add(30),
                        b'r' | b'R' => use_random = true,
                        _ => break,
                    }
                    next += 1;
                }
                let shift = shift.min(30);
                if use_random {
                    result = i64::from(random()).wrapping_mul(result) / i64::from(u32::MAX);
                }
                let shifted = result.wrapping_shl(shift);
                match key {
                    b's' => {
                        if !head {
                            p.size = shifted as u64;
                        }
                    }
                    b'r' => p.status = shifted as i32,
                    b't' => p.wait = shifted as i32,
                    b'T' => slow_wait = shifted,
                    b'X' => slow_share = shifted,
                    b'd' => form = shifted,
                    b'c' => p.no_cache = result < 1,
                    b'A' => p.drain_after = result > 0,
                    b'C' => p.keep_alive = (p.keep_alive & 4) | 2 | u8::from(result == 0),
                    b'K' => p.keep_alive = (p.keep_alive & 4) | 2 | u8::from(result != 0),
                    b'k' => p.chunked = result > 0,
                    // `?S=` chooses whether C may splice, which only its
                    // trace lines show.
                    b'S' => p.no_splicing = result < 1,
                    b'R' => p.random = result > 0,
                    b'e' => {
                        etag_seed = shifted;
                        p.etag = (etag_seed > 0).then_some(0);
                    }
                    b'v' => p.quiet = result < 1,
                    b'B' => p.max_body = shifted,
                    b'W' => {
                        let (ms, stop) = pick(uri, arg + 2, random);
                        if let Some(ms) = ms {
                            p.wait = ms;
                        }
                        next = stop;
                    }
                    b'l' => load = shifted,
                    b'Q' => {
                        let (code, stop) = pick(uri, arg + 2, random);
                        if let Some(code) = code {
                            p.status = code;
                        }
                        next = stop;
                    }
                    b'Y' => close_share = shifted,
                    b'a' => abort_at = shifted,
                    b'F' => abort_share = if result > 0 { shifted } else { 0 },
                    b'G' => abort_connection = result > 0,
                    b'p' => {
                        p.piece = if result <= 0 {
                            0
                        } else if result as u64 > u64::from(u32::MAX >> shift) {
                            u32::MAX
                        } else {
                            (result as u32) << shift
                        };
                    }
                    b'P' => {
                        let pause = shifted;
                        p.pause = if pause > 0 && pause < i64::from(i32::MAX) {
                            pause as u32
                        } else {
                            0
                        };
                    }
                    b'b' => p.announced = shifted,
                    _ => {}
                }
                arg = next;
            }
            if arg < uri.len() && delimiter(uri[arg]) {
                arg += 1;
            } else {
                break;
            }
        }
    }

    if slow_share > 0 && below(random, 1000) < slow_share {
        p.wait = slow_wait as i32;
    }
    if close_share > 0 && below(random, 1000) < close_share {
        p.keep_alive = (p.keep_alive & 4) | 2;
    }
    if load > 0 {
        let more = (load as u64)
            .wrapping_mul(u64::from(others))
            .wrapping_add(500)
            / 1000;
        let ms = (p.wait as u64).wrapping_add(more);
        p.wait = ms.min(i32::MAX as u64) as i32;
    }
    if p.wait > 0 {
        p.wait = spread(p.wait, form, random);
    }
    if p.etag.is_some() {
        p.etag = Some(hap_core::hash::xxh3(uri, etag_seed as u64));
    }
    p.to_write = p.size;
    if abort_at >= 0
        && (abort_at as u64) < p.size
        && (abort_share < 0 || below(random, 1000) < abort_share)
    {
        p.abort = true;
        p.abort_connection = abort_connection;
        p.to_write = abort_at as u64;
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(uri: &str) -> Params {
        parse(uri.as_bytes(), false, true, 0, &mut || 0)
    }

    #[test]
    fn arguments_follow_each_other_after_any_delimiter() {
        let p = get("/x?s=2k&r=404;t=0x10/c=0,A=1?k=1&v=0");
        assert_eq!((p.size, p.status, p.wait), (2048, 404, 16));
        assert!(p.no_cache && p.drain_after && p.chunked && p.quiet);
        assert_eq!(get("/?s=010").size, 8);
        assert_eq!(get("/?s=5kk").size, 5 << 20);
        assert_eq!(get("/?s=5kkkk").size, 5 << 30);
    }

    #[test]
    fn a_value_which_is_none_ends_the_arguments() {
        assert_eq!(get("/?s=x&r=404").status, 200);
        assert_eq!(get("/?s=&r=404").status, 200);
        assert_eq!(get("/?y=1&r=404").status, 404);
        assert_eq!(get("/?s=1x&r=404").status, 200);
        assert_eq!(get("/?s=").size, 0);
        assert_eq!(get("/?s=-1").size, u64::MAX);
        assert_eq!(get("/?r=-1").status, -1);
    }

    #[test]
    fn help_and_no_query() {
        assert!(get("/?").help);
        assert!(get("/?help").help);
        assert!(!get("/?s=1").help);
        assert!(!get("/s=1").help);
        assert_eq!(get("/s=1").size, 0);
    }

    #[test]
    fn weighted_lists() {
        assert_eq!(get("/?Q=503:1:200:0&s=3").status, 503);
        assert_eq!(get("/?Q=503:1:200:0&s=3").size, 3);
        assert_eq!(get("/?W=7:2x&s=3").wait, 7);
        assert_eq!(get("/?W=7:0&s=3").size, 3);
        assert_eq!(get("/?W=&s=3").size, 3);
    }

    #[test]
    fn abort_only_inside_the_payload() {
        let p = get("/?s=10&a=4&G=1");
        assert!(p.abort && p.abort_connection);
        assert_eq!((p.size, p.to_write), (10, 4));
        assert!(!get("/?s=10&a=10").abort);
        assert!(!get("/?s=10&a=-1").abort);
        assert!(!get("/?s=10&a=1&F=0").abort);
    }

    #[test]
    fn keep_alive_bits() {
        assert_eq!(get("/").keep_alive, 5);
        assert_eq!(get("/?C=1").keep_alive, 6);
        assert_eq!(get("/?K=1").keep_alive, 7);
        assert_eq!(get("/?Y=1000").keep_alive, 6);
    }

    #[test]
    fn a_head_request_has_no_size() {
        assert_eq!(parse(b"/?s=9", true, true, 0, &mut || 0).size, 0);
    }
}
