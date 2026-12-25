//! The `compression` keyword, the options it collects per proxy and the
//! filters it implies. C: flt_http_comp.c, compression.c

use hap_core::msg;
use hap_core::units::parse_size_u32;

use super::{FilterClass, FilterConfig, Filters};
use crate::proxy::keywords::{Failure, Line, Outcome, alert};
use crate::proxy::{Caps, Proxy};

/// An algorithm of `compression algo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Identity,
    /// The zlib format (RFC 1950), which is what `deflate` says.
    Deflate,
    /// A bare deflate stream (RFC 1951), also announced as `deflate`.
    RawDeflate,
    Gzip,
}

impl Algorithm {
    const ALL: [Algorithm; 4] = [
        Algorithm::Identity,
        Algorithm::Deflate,
        Algorithm::RawDeflate,
        Algorithm::Gzip,
    ];

    /// The name in the configuration and in `res.comp_algo`.
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Identity => "identity",
            Algorithm::Deflate => "deflate",
            Algorithm::RawDeflate => "raw-deflate",
            Algorithm::Gzip => "gzip",
        }
    }

    /// The name in `Accept-Encoding` and `Content-Encoding`.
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

/// What the `compression` lines of a proxy say (`struct comp`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Compression {
    /// `algo`, the one written last first: the order in which they are tried.
    pub algorithms: Vec<Algorithm>,
    /// `algo-req`
    pub request_algorithm: Option<Algorithm>,
    /// `type`: prefixes of `Content-Type`.
    pub types: Vec<Vec<u8>>,
    /// `type-req`
    pub request_types: Vec<Vec<u8>>,
    /// `minsize-res` and `minsize-req`, 0 for none.
    pub min_size: u32,
    pub request_min_size: u32,
    /// `offload`: the server does not see `Accept-Encoding`.
    pub offload: bool,
    /// Requests and responses are compressed.
    pub requests: bool,
    pub responses: bool,
    /// `direction` has been written, which algorithms no longer change.
    pub forced: bool,
}

/// `compression algo|algo-res|algo-req|offload|type|type-res|type-req|
/// minsize-req|minsize-res|direction`
pub(super) fn keyword(line: &mut Line) -> Outcome {
    let (name, what) = (line.statement.arg(0), line.statement.arg(1));
    let quoted = [b"'", name, b"'"].concat();
    let in_defaults = line.proxy.caps.contains(Caps::DEF);
    let comp = line.proxy.compression.get_or_insert_default();
    let unsupported =
        |word: &[u8]| alert(&[&quoted, b" : '", word, b"' is not a supported algorithm."]);
    let mut warning = None;
    match what {
        b"algo" | b"algo-res" => {
            if line.statement.arg(2).is_empty() {
                let head = line.context.located(&[b" : "]);
                return Err(alert(&[&head, &quoted, b" expects <algorithm>."]));
            }
            // An empty word ends the list.
            let words = line.statement.args_from(2).take_while(|w| !w.is_empty());
            for word in words {
                let algorithm = Algorithm::parse(word).ok_or_else(|| unsupported(word))?;
                comp.algorithms.insert(0, algorithm);
            }
            comp.responses |= !comp.forced;
        }
        b"algo-req" => {
            let word = line.statement.arg(2);
            let algorithm = Algorithm::parse(word).ok_or_else(|| unsupported(word))?;
            comp.request_algorithm = Some(algorithm);
            comp.requests |= !comp.forced;
        }
        b"offload" => {
            if in_defaults {
                warning = Some(alert(&[
                    &quoted,
                    b" : '",
                    what,
                    b"' ignored in 'defaults' section.",
                ]));
            }
            comp.offload = true;
        }
        b"type" | b"type-res" | b"type-req" => {
            if line.statement.arg(2).is_empty() {
                return Err(alert(&[&quoted, b" expects <type>."]));
            }
            let list = if what == b"type-req" {
                &mut comp.request_types
            } else {
                &mut comp.types
            };
            let words = line.statement.args_from(2).take_while(|w| !w.is_empty());
            list.extend(words.map(<[u8]>::to_vec));
        }
        b"minsize-req" | b"minsize-res" => {
            let value = line.statement.arg(2);
            if value.is_empty() {
                return Err(alert(&[b"'", what, b"' expects an integer argument."]));
            }
            let size = parse_size_u32(value).map_err(|at| {
                alert(&[
                    b"unexpected '",
                    value.get(at..).unwrap_or_default(),
                    b"' after size passed to '",
                    what,
                    b"'",
                ])
            })?;
            if what == b"minsize-req" {
                comp.request_min_size = size;
            } else {
                comp.min_size = size;
            }
        }
        b"direction" => {
            let (requests, responses) = match line.statement.arg(2) {
                b"request" => (true, false),
                b"response" => (false, true),
                b"both" => (true, true),
                _ => {
                    let tail = b" expects 'request', 'response', or 'both'.";
                    return Err(alert(&[&quoted, tail]));
                }
            };
            (comp.requests, comp.responses, comp.forced) = (requests, responses, true);
        }
        _ => {
            return Err(alert(&[
                &quoted,
                b" expects 'algo', 'type', 'direction', 'offload', 'minsize-req' or 'minsize-res'.",
            ]));
        }
    }
    let (requests, responses) = (comp.requests, comp.responses);
    let (file, number) = (line.context.file.to_vec(), line.context.line);
    for (wanted, class) in [
        (requests, FilterClass::CompRequest),
        (responses, FilterClass::CompResponse),
    ] {
        if wanted {
            line.proxy.filters.add_implicit(class, b"", &file, number);
        }
    }
    warning.map_or(Ok(()), |w: Failure| match w {
        Failure::Alert(message) => Err(Failure::Warning(message)),
        other => Err(other),
    })
}

/// Which compression filter a `filter` line names.
#[derive(Debug, Clone, Copy)]
pub(super) enum Declared {
    Both,
    Request,
    Response,
}

/// `filter compression|comp-req|comp-res`
pub(super) fn filter_line(proxy: &mut Proxy, which: Declared) -> Result<(), Vec<u8>> {
    let has =
        |wanted: fn(&FilterConfig) -> bool| proxy.filters.all.iter().any(|f| wanted(&f.config));
    let request = has(|c| matches!(c, FilterConfig::CompRequest));
    let response = has(|c| matches!(c, FilterConfig::CompResponse));
    let (taken, what) = match which {
        Declared::Both => (request || response, "compression"),
        Declared::Request => (request, "comp-req"),
        Declared::Response => (response, "comp-res"),
    };
    if taken {
        let tail = msg!(": Proxy supports only one {} filter\n", what);
        return Err([&proxy.name[..], tail.as_slice()].concat());
    }
    let comp = proxy.compression.get_or_insert_default();
    match which {
        Declared::Both => {}
        Declared::Request => comp.requests = true,
        Declared::Response => comp.responses = true,
    }
    Ok(())
}

/// The instance of `filter-config http-comp-req` or `http-comp-res`; an
/// implicit one only mirrors the `compression` lines, which may have taken its
/// direction back since.
pub(super) fn instance(
    proxy: &mut Proxy,
    class: FilterClass,
    implicit: bool,
    args: &[Vec<u8>],
) -> Result<FilterConfig, Vec<u8>> {
    if let Some(word) = args.first().filter(|w| !w.is_empty()) {
        let head = msg!("'filter-config {}' : unexpected argument '", class.name());
        return Err([head.as_slice(), word, b"'"].concat());
    }
    let comp = proxy.compression.get_or_insert_default();
    let request = class == FilterClass::CompRequest;
    if !implicit {
        if request {
            comp.requests = true;
        } else {
            comp.responses = true;
        }
    }
    Ok(if request {
        FilterConfig::CompRequest
    } else {
        FilterConfig::CompResponse
    })
}

/// Adds the filters the `compression` lines imply to a proxy with `filter`
/// lines, after all of those, and puts the response's last of all on the side
/// it works on (`check_implicit_http_comp_flt()`,
/// `flt_reorder_implicit_conf()`).
pub(super) fn add_to_filter_lines(proxy: &mut Proxy) {
    let Some(comp) = &proxy.compression else {
        return;
    };
    let (requests, responses) = (comp.requests, comp.responses);
    let filters: &mut Filters = &mut proxy.filters;
    let declared = |filters: &Filters, wanted: fn(&FilterConfig) -> bool| {
        filters.all.iter().any(|f| wanted(&f.config))
    };
    let request = requests && !declared(filters, |c| matches!(c, FilterConfig::CompRequest));
    let response = responses && !declared(filters, |c| matches!(c, FilterConfig::CompResponse));
    let file = proxy.file.clone();
    let mut request_at = None;
    if request {
        request_at = Some(filters.all.len());
        filters.push(FilterConfig::CompRequest, &file, proxy.line);
    }
    if response {
        filters.push(FilterConfig::CompResponse, &file, proxy.line);
    }
    // On requests the response's filter comes first.
    if response && let Some(at) = request_at {
        filters.request.retain(|&i| i != at);
        filters.request.push(at);
    }
    let added = usize::from(request) + usize::from(response);
    for filter in filters.all.iter_mut().rev().take(added) {
        filter.explicit = false;
    }
}
