//! Map-based load balancing: a table with each server as often as its weight
//! says, spread out, in which a hash of the request is looked up. The same
//! request reaches the same server as long as the table stands.
//! C: lb_map.c: recalc_server_map, map_get_server_hash; backend.c:
//! get_server_uh, gen_hash

use hap_core::hash::sdbm;
use hap_http::uri;

/// The arguments of `balance uri`.
#[derive(Debug, Clone, Copy, Default)]
pub struct UriOptions {
    /// The query string counts too.
    pub whole: bool,
    pub path_only: bool,
    /// 0 for all of it.
    pub len: u32,
    /// The `depth` argument plus one, 0 without one.
    pub depth: u32,
}

/// The part of `uri` that is hashed.
fn hashed<'a>(target: &'a [u8], options: &UriOptions) -> &'a [u8] {
    let mut target = if options.path_only {
        uri::path(target).unwrap_or_default()
    } else {
        target
    };
    if options.len != 0 {
        target = &target[..target.len().min(options.len as usize)];
    }
    let mut slashes = 0;
    let end = target.iter().position(|&c| match c {
        b'/' => {
            slashes += 1;
            slashes == options.depth
        }
        b'?' => !options.whole,
        _ => false,
    });
    &target[..end.unwrap_or(target.len())]
}

/// The greatest common divisor of the configured weights, by which all of them
/// are divided so that the table stays small (`init_server_map`).
pub fn divisor(weights: impl IntoIterator<Item = u32>) -> u32 {
    let mut weights = weights.into_iter().skip_while(|&w| w == 0);
    let Some(mut divisor) = weights.next() else {
        return 1;
    };
    for mut weight in weights {
        while weight != 0 {
            (divisor, weight) = (weight, divisor % weight);
        }
    }
    divisor
}

#[derive(Debug, Default)]
pub struct Map {
    table: Vec<usize>,
    /// How many servers it chooses among.
    used: usize,
}

impl Map {
    /// `servers` has the weight of each, 0 for one that may not be chosen, and
    /// whether it is a backup.
    pub fn new(servers: &[(u32, bool)], divisor: u32) -> Map {
        let units = |weight: u32| i64::from(weight.div_ceil(divisor.max(1)));
        let active = servers.iter().any(|&(w, backup)| w != 0 && !backup);
        // Without an active server, the first backup alone says how many
        // places there are.
        let of_class = || {
            servers
                .iter()
                .enumerate()
                .filter(move |&(_, &(w, backup))| w != 0 && backup != active)
                .map(|(at, &(w, _))| (at, units(w)))
        };
        let (total, used) = if active {
            (of_class().map(|(_, w)| w).sum(), of_class().count())
        } else {
            of_class().next().map_or((0, 0), |(_, w)| (w, 1))
        };
        let mut scores = vec![0i64; servers.len()];
        let table = (0..total)
            .filter_map(|_| {
                let mut best: Option<(usize, i64)> = None;
                for (at, weight) in of_class() {
                    if total == 1 {
                        return Some(at);
                    }
                    scores[at] += weight;
                    let score = (scores[at] + total) / total;
                    if best.is_none_or(|(_, max)| score > max) {
                        best = Some((at, score));
                    }
                }
                let (at, _) = best?;
                scores[at] -= total;
                Some(at)
            })
            .collect();
        Map { table, used }
    }

    /// The server for the request target `target`.
    pub fn by_uri(&self, target: &[u8], options: &UriOptions) -> Option<usize> {
        // One server left needs no hash.
        let hash = match self.used {
            1 => 0,
            _ => sdbm(hashed(target, options)),
        };
        let at = (hash as usize).checked_rem(self.table.len())?;
        self.table.get(at).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_of_the_balance_uri_test_reach_its_servers() {
        let map = Map::new(&[(1, false); 4], 1);
        let server = |uri: &[u8]| map.by_uri(uri, &UriOptions::default());
        assert_eq!(server(b"/url1"), Some(1));
        assert_eq!(server(b"/url1?ignore=this-arg"), Some(1));
        assert_eq!(server(b"/url2"), Some(2));
        assert_eq!(server(b"/url3"), Some(3));
        assert_eq!(server(b"/url4"), Some(0));
    }

    #[test]
    fn weights_are_spread_over_the_table() {
        assert_eq!(divisor([0, 10, 0, 5]), 5);
        assert_eq!(divisor([0, 0]), 1);
        assert_eq!(Map::new(&[(10, false), (5, false)], 5).table, [0, 0, 1]);
        // Backups serve only without active servers.
        assert_eq!(Map::new(&[(1, true), (1, false)], 1).table, [1]);
        assert_eq!(Map::new(&[(1, true), (1, true)], 1).table, [0]);
        assert!(Map::new(&[(0, false)], 1).table.is_empty());
    }

    #[test]
    fn len_depth_and_whole_cut_what_is_hashed() {
        let of = |whole, path_only, len, depth| UriOptions {
            whole,
            path_only,
            len,
            depth,
        };
        let uri = b"http://h/a/b?c";
        assert_eq!(hashed(uri, &of(false, false, 0, 0)), b"http://h/a/b");
        assert_eq!(hashed(uri, &of(true, true, 0, 0)), b"/a/b?c");
        assert_eq!(hashed(uri, &of(false, true, 3, 0)), b"/a/");
        assert_eq!(hashed(uri, &of(false, true, 0, 2)), b"/a");
    }
}
