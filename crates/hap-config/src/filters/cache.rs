//! The `cache-store` filter, declared by `filter cache`, `filter-config
//! cache-store` or implied by the `cache-use` and `cache-store` rules.
//! C: cache.c: parse_cache_flt, cache_store_flt_parse_instance,
//! check_cache_rule, cache_store_check

use super::{Filter, FilterClass, FilterConfig, Instance};
use crate::proxy::Proxy;
use crate::proxy::http_rules::Action;
use crate::proxy::keywords::Line;
use crate::sections::cache::Caches;
use hap_core::msg;

/// `filter cache <name>`: `words` begin with `cache`. How many were taken.
pub(super) fn filter_line(line: &mut Line, words: &[&[u8]]) -> Result<usize, Vec<u8>> {
    let Some(&name) = words.get(1).filter(|n| !n.is_empty()) else {
        let keyword = words.first().copied().unwrap_or_default();
        return Err([keyword, b" : expects a <name> argument"].concat());
    };
    let filters = &line.proxy.filters;
    let declared = |f: &Filter| matches!(&f.config, FilterConfig::Cache(n) if n == name);
    if filters.all.iter().any(declared) {
        return Err([
            &line.proxy.name[..],
            b": multiple explicit declarations of the cache filter '",
            name,
            b"'",
        ]
        .concat());
    }
    let (file, number) = (line.context.file.to_vec(), line.context.line);
    let config = FilterConfig::Cache(name.to_vec());
    line.proxy.filters.push(config, &file, number);
    Ok(2)
}

/// The instance of `filter-config cache-store`, or the one a rule implies.
pub(super) fn instance(instance: &Instance) -> Result<FilterConfig, Vec<u8>> {
    if let Some(word) = instance.args.first().filter(|w| !w.is_empty()) {
        let head = b"'filter-config cache-store' : unexpected argument '";
        return Err([&head[..], word, b"'"].concat());
    }
    Ok(FilterConfig::Cache(instance.id.clone()))
}

/// What a `cache-use` or `cache-store` rule declares at its line.
pub(crate) fn declare(proxy: &mut Proxy, name: &[u8], file: &[u8], line: u32) {
    proxy
        .filters
        .add_implicit(FilterClass::CacheStore, name, file, line);
}

/// Adds the filters the rules of a proxy with `filter` lines imply, before all
/// declared ones, in the order in which C checks the rules
/// (`flt_reorder_implicit_conf()`).
pub(super) fn add_to_filter_lines(proxy: &mut Proxy) {
    let mut names: Vec<Vec<u8>> = Vec::new();
    for rule in proxy.http_request.iter().chain(&proxy.http_response) {
        let (Action::CacheUse { cache, .. } | Action::CacheStore(cache)) = &rule.action else {
            continue;
        };
        let declared = |f: &Filter| matches!(&f.config, FilterConfig::Cache(n) if n == cache);
        if !names.contains(cache) && !proxy.filters.all.iter().any(declared) {
            names.push(cache.clone());
        }
    }
    if names.is_empty() {
        return;
    }
    let filters = &mut proxy.filters;
    let added = names.len();
    for position in filters.request.iter_mut().chain(&mut filters.response) {
        *position += added;
    }
    // Responses pass the implied ones first; they do not look at requests.
    filters.response.splice(0..0, 0..added);
    let implied: Vec<Filter> = names
        .into_iter()
        .map(|name| Filter {
            config: FilterConfig::Cache(name),
            enabled: true,
            explicit: false,
            file: proxy.file.clone(),
            line: proxy.line,
            instance: None,
        })
        .collect();
    filters.all.splice(0..0, implied);
}

/// The alert about compression declared before an explicit cache filter, of a
/// proxy with `filter` lines (`check_implicit_http_comp_flt()`).
pub(crate) fn check_compression(proxy: &Proxy) -> Option<Vec<u8>> {
    proxy.compression.as_ref()?;
    let mut compressed = false;
    for filter in &proxy.filters.all {
        compressed |= matches!(filter.config, FilterConfig::CompResponse);
        if compressed && filter.explicit && matches!(filter.config, FilterConfig::Cache(_)) {
            let head = msg!("config: {} '", proxy.type_name());
            let tail = b"': unable to enable the compression filter on response before any cache \
                         filter.";
            return Some([head.as_slice(), &proxy.name, tail].concat());
        }
    }
    None
}

/// The alert about the filter at `at`, which uses the cache `name`, if it
/// cannot work (`cache_store_check()`).
pub(crate) fn check(proxy: &Proxy, caches: &Caches, at: usize, name: &[u8]) -> Result<(), Vec<u8>> {
    let head = msg!("config: {} '", proxy.type_name());
    if caches.index(name).is_none() {
        return Err([
            head.as_slice(),
            &proxy.name,
            b"': unable to find the cache '",
            name,
            b"' referenced by the filter 'cache'.",
        ]
        .concat());
    }
    if !proxy.filters.legacy {
        return Ok(());
    }
    let filters = &proxy.filters;
    let before = filters.response.iter().take_while(|&&other| other != at);
    let compressed = before
        .filter_map(|&other| filters.all.get(other))
        .any(|f| f.explicit && matches!(f.config, FilterConfig::CompResponse));
    if compressed {
        return Err([
            head.as_slice(),
            &proxy.name,
            b"': unable to enable the compression filter before the cache '",
            name,
            b"'.",
        ]
        .concat());
    }
    // An explicit `decomp-res` may not come after an explicit cache either.
    let explicit = |other: &usize| filters.all.get(*other).filter(|f| f.explicit);
    let decompressed = explicit(&at).is_some()
        && filters
            .response
            .iter()
            .skip_while(|&&other| other != at)
            .filter_map(explicit)
            .any(|f| matches!(f.config, FilterConfig::DecompResponse));
    if decompressed {
        return Err([
            head.as_slice(),
            &proxy.name,
            b"': unable to enable the decomp-res filter after the cache '",
            name,
            b"'.",
        ]
        .concat());
    }
    Ok(())
}
