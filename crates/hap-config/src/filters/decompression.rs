//! The `decompression` keyword and the filters `decomp-req` and `decomp-res`.
//! C: flt_decomp.c
//!
//! Only reading and checking: what runs later takes over [`Decompression`], and
//! until then a start refuses these settings.

use super::{Filter, FilterClass, FilterConfig, Filters};
use crate::proxy::keywords::{Line, Outcome, Table, alert};
use crate::proxy::{Caps, Mode, Proxy};
use hap_core::msg;

pub(crate) const KEYWORDS: Table = &[("decompression", keyword)];

/// An algorithm of `decompression algo-req|algo-res` (`decomp_algos`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// gzip, zlib or raw deflate, whatever the data looks like; TCP only.
    Auto,
    Deflate,
    RawDeflate,
    Gzip,
}

impl Algorithm {
    const ALL: [Algorithm; 4] = [
        Algorithm::Auto,
        Algorithm::Deflate,
        Algorithm::RawDeflate,
        Algorithm::Gzip,
    ];

    /// The name in the configuration.
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Auto => "uslz-auto",
            Algorithm::Deflate => "deflate",
            Algorithm::RawDeflate => "raw-deflate",
            Algorithm::Gzip => "gzip",
        }
    }

    /// The name in `Content-Encoding`.
    pub fn token(self) -> &'static str {
        match self {
            Algorithm::RawDeflate => "deflate",
            other => other.name(),
        }
    }

    fn parse(word: &[u8]) -> Option<Algorithm> {
        Algorithm::ALL
            .into_iter()
            .find(|a| a.name().as_bytes() == word)
    }
}

/// `decompression mode-req|mode-res`
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DecompressionMode {
    #[default]
    None,
    Auto,
    Always,
}

/// What is decompressed in one direction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Direction {
    /// The one written last first, as C's list has them; duplicates stay.
    pub algorithms: Vec<Algorithm>,
    pub mode: DecompressionMode,
}

/// What the `decompression` lines of a proxy say (`struct decomp`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Decompression {
    pub request: Direction,
    pub response: Direction,
}

/// `decompression algo-req|algo-res|mode-req|mode-res`
fn keyword(line: &mut Line) -> Outcome {
    line.context.not_served(b"decompression");
    let (name, what) = (line.statement.arg(0), line.statement.arg(1));
    let both = [b"'", name, b" ", what, b"'"].concat();
    let request = matches!(what, b"algo-req" | b"mode-req");
    let needed = if request { Caps::FE } else { Caps::BE };
    // `failifnotcap()`
    let without_cap = !line.proxy.caps.intersects(needed);
    let kind = line.proxy.type_name();
    let id = line.proxy.name.clone();
    let tcp = line.proxy.mode == Mode::Tcp;
    let refused = || {
        let side = if request { "frontend" } else { "backend" };
        let head = msg!("' has no {} capability.", side);
        alert(&[
            b"'",
            what,
            b"' not allowed because ",
            kind.as_bytes(),
            b" '",
            &id,
            head.as_slice(),
        ])
    };
    let decompression = line.proxy.decompression.get_or_insert_default();
    let direction = if request {
        &mut decompression.request
    } else {
        &mut decompression.response
    };
    match what {
        b"algo-req" | b"algo-res" => {
            if without_cap {
                return Err(refused());
            }
            if line.statement.arg(2).is_empty() {
                return Err(alert(&[&both, b" expects <algorithm>."]));
            }
            for word in line.statement.args_from(2) {
                if !tcp && word == b"uslz-auto" {
                    let tail = b"' algorithm only allowed for TCP proxies.";
                    return Err(alert(&[&both, b" : '", word, tail]));
                }
                let Some(algorithm) = Algorithm::parse(word) else {
                    let tail = b"' is not a supported algorithm.";
                    return Err(alert(&[&both, b" : '", word, tail]));
                };
                direction.algorithms.insert(0, algorithm);
            }
        }
        b"mode-req" | b"mode-res" => {
            if line.statement.arg(2).is_empty() {
                return Err(alert(&[&both, b" : expects 'none', 'auto' or 'always'."]));
            }
            let extra = line.statement.arg(3);
            if !extra.is_empty() {
                let tail = b"' cannot handle unexpected argument '";
                return Err(alert(&[b"'", name, b" ", what, tail, extra, b"'."]));
            }
            if without_cap {
                return Err(refused());
            }
            direction.mode = match line.statement.arg(2) {
                b"none" => DecompressionMode::None,
                b"auto" => DecompressionMode::Auto,
                b"always" => DecompressionMode::Always,
                other => {
                    let tail = b" : expects 'none', 'auto' or 'always' (got '";
                    return Err(alert(&[&both, tail, other, b"')."]));
                }
            };
        }
        _ => {
            let middle = b"' : expects 'algo-req', 'algo-res', 'mode-req' or 'mode-res' (got '";
            // The closing quote is missing in the reference.
            return Err(alert(&[b"'", name, middle, what, b")."]));
        }
    }
    let wanted = [
        (
            !decompression.request.algorithms.is_empty(),
            FilterClass::DecompRequest,
        ),
        (
            !decompression.response.algorithms.is_empty(),
            FilterClass::DecompResponse,
        ),
    ];
    for (implied, class) in wanted {
        if implied {
            let (file, number) = (line.context.file, line.context.line);
            line.proxy.filters.add_implicit(class, b"", file, number);
        }
    }
    Ok(())
}

/// `filter decomp-req` and `filter decomp-res`
pub(super) fn filter_line(proxy: &mut Proxy, class: FilterClass) -> Result<FilterConfig, Vec<u8>> {
    let request = class == FilterClass::DecompRequest;
    let (needed, side) = if request {
        (Caps::FE, "frontend")
    } else {
        (Caps::BE, "backend")
    };
    let name = class.name();
    if !proxy.caps.intersects(needed) {
        let head = msg!(
            "'{}' filter not allowed because {} '",
            name,
            proxy.type_name()
        );
        let tail = msg!("' has no {} capability\n", side);
        return Err([head.as_slice(), &proxy.name, tail.as_slice()].concat());
    }
    let config = if request {
        FilterConfig::DecompRequest
    } else {
        FilterConfig::DecompResponse
    };
    let declared =
        |f: &Filter| std::mem::discriminant(&f.config) == std::mem::discriminant(&config);
    if proxy.filters.all.iter().any(declared) {
        // The reference names the request's filter for both.
        let tail = b": Proxy supports only one decomp-req filter\n";
        return Err([&proxy.name[..], tail].concat());
    }
    proxy.decompression.get_or_insert_default();
    Ok(config)
}

/// The instance of `filter-config decomp-req` or `decomp-res`. An inherited
/// one may be of a proxy without the capability, where it does nothing.
pub(super) fn instance(
    proxy: &mut Proxy,
    class: FilterClass,
    inherited: bool,
    args: &[Vec<u8>],
) -> Result<FilterConfig, Vec<u8>> {
    let request = class == FilterClass::DecompRequest;
    let (needed, side) = if request {
        (Caps::FE, "frontend")
    } else {
        (Caps::BE, "backend")
    };
    let name = class.name();
    if !proxy.caps.intersects(needed) && !inherited {
        let head = msg!(
            "'{}' filter not allowed because {} '",
            name,
            proxy.type_name()
        );
        let tail = msg!("' has no {} capability\n", side);
        return Err([head.as_slice(), &proxy.name, tail.as_slice()].concat());
    }
    if let Some(word) = args.first().filter(|w| !w.is_empty()) {
        let head = msg!("'filter-config {}' : unexpected argument '", name);
        return Err([head.as_slice(), word, b"'"].concat());
    }
    proxy.decompression.get_or_insert_default();
    Ok(if request {
        FilterConfig::DecompRequest
    } else {
        FilterConfig::DecompResponse
    })
}

/// The alert about an explicit cache filter declared before `decomp-res`, of a
/// proxy with `filter` lines (`decomp_check_order()`).
pub(crate) fn check_order(proxy: &Proxy) -> Option<Vec<u8>> {
    proxy.decompression.as_ref()?;
    let mut cached = false;
    for filter in &proxy.filters.all {
        cached |= filter.explicit && matches!(filter.config, FilterConfig::Cache(_));
        if cached
            && proxy.caps.intersects(Caps::BE)
            && matches!(filter.config, FilterConfig::DecompResponse)
        {
            let head = msg!("config: {} '", proxy.type_name());
            let tail = b"': cache filter declared before a decompression filter on the response \
                         is invalid.";
            return Some([head.as_slice(), &proxy.name, tail].concat());
        }
    }
    None
}

/// Adds the filters the `decompression` lines imply to a proxy with `filter`
/// lines, before all others (`check_implicit_decomp_flt()`,
/// `flt_reorder_implicit_conf()`). The caller has added those of compression.
pub(super) fn add_to_filter_lines(proxy: &mut Proxy) {
    let Some(decompression) = &proxy.decompression else {
        return;
    };
    let declared =
        |wanted: fn(&FilterConfig) -> bool| proxy.filters.all.iter().any(|f| wanted(&f.config));
    let request = proxy.caps.intersects(Caps::FE)
        && !decompression.request.algorithms.is_empty()
        && !declared(|c| matches!(c, FilterConfig::DecompRequest));
    let response = proxy.caps.intersects(Caps::BE)
        && !decompression.response.algorithms.is_empty()
        && !declared(|c| matches!(c, FilterConfig::DecompResponse));
    let file = proxy.file.clone();
    let line = proxy.line;
    let filters = &mut proxy.filters;
    if request {
        let at = insert(filters, FilterConfig::DecompRequest, &file, line);
        // Requests pass it first.
        filters.request.insert(0, at);
        let response = before(filters, &filters.response, FilterConfig::is_comp_response);
        filters.response.insert(response, at);
    }
    if response {
        let at = insert(filters, FilterConfig::DecompResponse, &file, line);
        // Responses pass it first; requests before the compression of them.
        filters.response.insert(0, at);
        let request = before(filters, &filters.request, FilterConfig::is_comp_request);
        filters.request.insert(request, at);
    }
}

/// Puts an implied filter first in the global order; the orders of the two
/// directions do not have it yet.
fn insert(filters: &mut Filters, config: FilterConfig, file: &[u8], line: u32) -> usize {
    for position in filters.request.iter_mut().chain(&mut filters.response) {
        *position += 1;
    }
    let filter = Filter {
        config,
        enabled: true,
        explicit: false,
        file: file.to_vec(),
        line,
        instance: None,
    };
    filters.all.insert(0, filter);
    0
}

/// Where in `order` the implied filter that `wanted` picks is, or its end.
fn before(filters: &Filters, order: &[usize], wanted: fn(&FilterConfig) -> bool) -> usize {
    let found = |&at: &usize| {
        filters
            .all
            .get(at)
            .is_some_and(|f| !f.explicit && wanted(&f.config))
    };
    order.iter().position(found).unwrap_or(order.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::tests::{accepted, messages};

    const HEAD: &str = "defaults\n mode http\n timeout client 1s\n timeout server 2s\n \
                        timeout connect 3s\n";

    #[test]
    fn lines_are_collected_and_inherited() {
        let proxies = accepted(&format!(
            "{HEAD} decompression algo-req gzip deflate\nlisten l\n bind :1\n \
             decompression mode-res always\n"
        ));
        let proxy = &proxies.list[0];
        let decompression = proxy.decompression.as_ref().unwrap();
        assert_eq!(
            decompression.request.algorithms,
            [Algorithm::Deflate, Algorithm::Gzip]
        );
        assert_eq!(decompression.response.mode, DecompressionMode::Always);
        assert!(matches!(
            proxy.filters.all[..],
            [Filter {
                config: FilterConfig::DecompRequest,
                ..
            }]
        ));
    }

    #[test]
    fn implied_filters_of_filter_lines_take_their_places() {
        let proxies = accepted(&format!(
            "{HEAD}listen l\n bind :1\n filter trace\n compression algo gzip\n \
             compression direction both\n decompression algo-req gzip\n \
             decompression algo-res gzip\n"
        ));
        let filters = &proxies.list[0].filters;
        let names = |order: &[usize]| {
            let name = |&at: &usize| match filters.all[at].config {
                FilterConfig::Trace(_) => "trace",
                FilterConfig::CompRequest => "comp-req",
                FilterConfig::CompResponse => "comp-res",
                FilterConfig::DecompRequest => "decomp-req",
                FilterConfig::DecompResponse => "decomp-res",
                _ => "other",
            };
            order.iter().map(name).collect::<Vec<_>>()
        };
        assert_eq!(
            names(&filters.request),
            ["decomp-req", "trace", "comp-res", "decomp-res", "comp-req"]
        );
        assert_eq!(
            names(&filters.response),
            ["decomp-res", "trace", "comp-req", "decomp-req", "comp-res"]
        );
    }

    #[test]
    fn auto_needs_http() {
        let text = messages(
            "defaults\n mode tcp\n timeout client 1s\n timeout server 1s\n timeout connect 1s\n\
             listen l\n bind :1\n decompression mode-req auto\n",
        );
        assert!(
            text[0].contains("proxy 'l': cannot use 'auto' decompression mode"),
            "{text:?}"
        );
    }
}
