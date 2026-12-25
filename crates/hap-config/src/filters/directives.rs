//! `filter`, `filter-config`, `filter-enable`, `filter-disable` and
//! `filter-sequence`. C: filters.c: parse_filter() and its siblings

use hap_core::text::invalid_prefix_char;
use hap_sample::expr::{ArgContext, Expr};

use super::bwlim::{self, Direction, Sharing};
use super::cache;
use super::compression::{self, Declared};
use super::decompression;
use super::spoe;
use hap_lua::api::FilterClassInfo;

use super::{FilterClass, FilterConfig, Instance, Sequence, Side, Toggle, lua, trace};
use crate::proxy::Caps;
use crate::proxy::keywords::{Failure, Line, Outcome, Table, alert};
use crate::proxy::sample::with_env;
use crate::sections::fcgi_app::FcgiFilter;

/// The keywords of this module.
pub(crate) const KEYWORDS: Table = &[
    ("compression", compression::keyword),
    ("filter", filter),
    ("filter-config", config),
    ("filter-disable", toggle),
    ("filter-enable", toggle),
    ("filter-sequence", sequence),
];

/// What the reference lists for an unknown filter (`flt_dump_kws()`).
const REGISTERED: &str = "\n    [BWLIM] bwlim-in\n    [BWLIM] bwlim-out\n    [CACHE] cache\n    \
     [COMP] comp-req\n    [COMP] comp-res\n    [COMP] compression\n    [DECOMP] decomp-req\n    \
     [DECOMP] decomp-res\n    [FCGI] fcgi-app\n    [SPOE] spoe\n    [TRACE] trace";

/// The keywords of `filter`, with those of the scripts in their place (`flt_dump_kws`).
fn registered(scripts: &[(Vec<u8>, FilterClassInfo)]) -> Vec<u8> {
    let mut names: Vec<&[u8]> = scripts.iter().map(|(name, _)| name.as_slice()).collect();
    names.sort_unstable();
    let split = REGISTERED.find("\n    [SPOE]").unwrap_or(REGISTERED.len());
    let (before, after) = REGISTERED.split_at(split);
    let mut list = before.as_bytes().to_vec();
    for name in names {
        list.extend([b"\n    [HLUA] lua.", name].concat());
    }
    list.extend_from_slice(after.as_bytes());
    list
}

/// An alert whose text names the line again, as some of the reference's do.
fn located(line: &Line, parts: &[&[u8]]) -> Failure {
    let mut rest = vec![&b" : "[..]];
    rest.extend_from_slice(parts);
    Failure::Alert(line.context.located(&rest))
}

/// The two ways of declaring filters do not mix (`flt_check_config_mode()`).
fn check_mode(line: &Line, legacy: bool) -> Outcome {
    let filters = &line.proxy.filters;
    let mixed = if legacy {
        filters.has_directives()
    } else {
        filters.legacy
    };
    if mixed {
        return Err(alert(&[
            b"'filter' and 'filter-*' directives cannot be used together in the same proxy \
              (including inherited directives).",
        ]));
    }
    Ok(())
}

/// The `filter-*` lines need a name to hang on in `defaults`.
fn not_anonymous(line: &Line) -> Outcome {
    if line.proxy.caps.contains(Caps::DEF) && line.proxy.name.is_empty() {
        let tail = b"' not allowed in anonymous 'defaults' section.";
        return Err(located(line, &[b"'", line.arg(0), tail]));
    }
    Ok(())
}

fn missing_argument(line: &Line) -> Failure {
    let kind = line.proxy.type_name().as_bytes();
    let parts = [
        b"missing argument for '",
        line.arg(0),
        b"' in ",
        kind,
        b" '",
        &line.proxy.name,
        b"'.",
    ];
    located(line, &parts)
}

/// `filter <name> [<args>...]`
fn filter(line: &mut Line) -> Outcome {
    if line.proxy.caps.contains(Caps::DEF) {
        let tail = b" is not allowed in a 'default' section.";
        return Err(located(line, &[line.arg(0), tail]));
    }
    check_mode(line, true)?;
    line.proxy.filters.legacy = true;
    let name = line.statement.arg(1);
    if name.is_empty() {
        return Err(missing_argument(line));
    }
    let words: Vec<&[u8]> = line.statement.args_from(1).collect();
    let registered = registered(&line.context.proxies.sample.lua_filters);
    let unknown = || {
        alert(&[
            b"'filter' : unknown keyword '",
            name,
            b"'. Registered keywords :",
            &registered,
        ])
    };
    // What follows a parenthesis is not looked at.
    let keyword = name.split(|&c| c == b'(').next().unwrap_or_default();
    let failed = |error: Vec<u8>| alert(&[b"'filter' : ", &error]);
    let declared = match keyword {
        b"compression" => Some(Declared::Both),
        b"comp-req" => Some(Declared::Request),
        b"comp-res" => Some(Declared::Response),
        _ => None,
    };
    if let Some(which) = declared {
        compression::filter_line(line.proxy, which).map_err(failed)?;
        // What follows the name is not for them to take.
        if let Some(&extra) = words.get(1) {
            return Err(leftover(name, extra));
        }
        let (file, number) = (line.context.file.to_vec(), line.context.line);
        let configs: &[FilterConfig] = match which {
            // The response's filter is registered first.
            Declared::Both => &[FilterConfig::CompResponse, FilterConfig::CompRequest],
            Declared::Request => &[FilterConfig::CompRequest],
            Declared::Response => &[FilterConfig::CompResponse],
        };
        for config in configs {
            line.proxy.filters.push(config.clone(), &file, number);
        }
        return Ok(());
    }
    if let Some(class) = match keyword {
        b"decomp-req" => Some(FilterClass::DecompRequest),
        b"decomp-res" => Some(FilterClass::DecompResponse),
        _ => None,
    } {
        let config = decompression::filter_line(line.proxy, class).map_err(failed)?;
        if let Some(&extra) = words.get(1) {
            return Err(leftover(name, extra));
        }
        line.context.not_served(&[b"filter ", keyword].concat());
        let (file, number) = (line.context.file.to_vec(), line.context.line);
        line.proxy.filters.push(config, &file, number);
        return Ok(());
    }
    if keyword == b"fcgi-app" {
        return fcgi_filter(line, &words);
    }
    if keyword == b"spoe" {
        return spoe_filter(line, &words);
    }
    if keyword == b"cache" {
        let used = cache::filter_line(line, &words).map_err(failed)?;
        return match words.get(used) {
            Some(&extra) => Err(leftover(name, extra)),
            None => Ok(()),
        };
    }
    // A script's filter takes all the words there are (`hlua_filter_parse_fct`).
    if let Some(script) = keyword.strip_prefix(b"lua.")
        && let Some(filter) = lua::filter_line(
            script,
            &words[1..],
            &line.context.proxies.sample.lua_filters,
        )
    {
        let (file, number) = (line.context.file.to_vec(), line.context.line);
        line.proxy.filters.push(filter.0, &file, number);
        return match words.get(filter.1 + 1) {
            Some(&extra) => Err(leftover(name, extra)),
            None => Ok(()),
        };
    }
    let (config, used) = match keyword {
        b"trace" => {
            // `trace(x)` is found but takes nothing, and so is unknown.
            if name != keyword {
                return Err(leftover(name, name));
            }
            let (filter, used) = trace::parse(&words[1..]).map_err(failed)?;
            (FilterConfig::Trace(filter), used + 1)
        }
        b"bwlim-in" | b"bwlim-out" => {
            let direction = if keyword == b"bwlim-in" {
                Direction::In
            } else {
                Direction::Out
            };
            let taken: Vec<Vec<u8>> = line
                .proxy
                .filters
                .all
                .iter()
                .filter_map(bwlim_name)
                .collect();
            let proxy_name = line.proxy.name.clone();
            let (context, proxy) = (&mut *line.context, &mut *line.proxy);
            let mut expression = |words: &[&[u8]], at: &mut usize| {
                with_env(context, proxy, ArgContext::Acl, |env| {
                    Expr::parse(words, at, env)
                })
                .map(Box::new)
                .map_err(String::into_bytes)
            };
            let mut warnings = Vec::new();
            let parsed = bwlim::parse_filter(
                direction,
                &words,
                &|wanted| taken.iter().any(|t| t == wanted),
                &proxy_name,
                &mut expression,
                &mut warnings,
            );
            for warning in warnings {
                line.context.diag.warning(warning);
            }
            let (filter, used) = parsed.map_err(failed)?;
            (FilterConfig::Bwlim(Box::new(filter)), used)
        }
        _ => return Err(unknown()),
    };
    if let Some(&extra) = words.get(used) {
        return Err(leftover(name, extra));
    }
    // Limits shared through a stick table wait for stick tables to count rates.
    if let FilterConfig::Bwlim(bwlim) = &config
        && matches!(bwlim.sharing, Sharing::Shared { .. })
    {
        let what = [b"filter ", keyword].concat();
        line.context.not_served(&what);
    }
    let (file, number) = (line.context.file.to_vec(), line.context.line);
    line.proxy.filters.push(config, &file, number);
    Ok(())
}

/// `filter spoe [engine <name>] config <file>`
fn spoe_filter(line: &mut Line, words: &[&[u8]]) -> Outcome {
    let (file, number) = (line.context.file.to_vec(), line.context.line);
    let config = spoe::filter_line(line.context, line.proxy, words);
    if let Some(name) = &mut line.context.state.sections_lost {
        name.get_or_insert(line.section);
    }
    let config = config.map_err(|error| {
        let failed = |text: &[u8]| alert(&[b"'filter' : ", text]);
        match error {
            Some(error) => failed(&error),
            None => {
                let name = words.first().copied().unwrap_or_default();
                failed(&[b"error encountered while processing '", name, b"'"].concat())
            }
        }
    })?;
    line.context.not_served(b"filter spoe");
    line.proxy.filters.push(config, &file, number);
    Ok(())
}

/// `filter fcgi-app <name>`, which takes the place of what `use-fcgi-app`
/// implies for the same application.
fn fcgi_filter(line: &mut Line, words: &[&[u8]]) -> Outcome {
    let keyword = words.first().copied().unwrap_or_default();
    let Some(&app) = words.get(1) else {
        let tail = b" : expects a <name> argument";
        return Err(alert(&[b"'filter' : ", keyword, tail]));
    };
    let declared = |f: &super::Filter| matches!(&f.config, FilterConfig::Fcgi(c) if c.app == app);
    if let Some(at) = line.proxy.filters.all.iter().position(declared) {
        if line.proxy.filters.all[at].explicit {
            let parts = [
                b"'filter' : ",
                &line.proxy.name[..],
                b": multiple explicit declarations of the fcgi-app filter '",
                app,
                b"'",
            ];
            return Err(alert(&parts));
        }
        line.proxy.filters.remove(at);
    }
    line.context.not_served(b"filter fcgi-app");
    let (file, number) = (line.context.file.to_vec(), line.context.line);
    let config = FilterConfig::Fcgi(Box::new(FcgiFilter::new(app)));
    line.proxy.filters.push(config, &file, number);
    match words.get(2) {
        Some(&extra) => Err(leftover(keyword, extra)),
        None => Ok(()),
    }
}

fn leftover(name: &[u8], extra: &[u8]) -> Failure {
    alert(&[b"'filter ", name, b"' : unknown keyword '", extra, b"'."])
}

fn bwlim_name(filter: &super::Filter) -> Option<Vec<u8>> {
    match &filter.config {
        FilterConfig::Bwlim(bwlim) => Some(bwlim.name.clone()),
        FilterConfig::Trace(_)
        | FilterConfig::CompRequest
        | FilterConfig::CompResponse
        | FilterConfig::DecompRequest
        | FilterConfig::DecompResponse
        | FilterConfig::Cache(_)
        | FilterConfig::Fcgi(_)
        | FilterConfig::Spoe(_)
        | FilterConfig::Lua(_) => None,
    }
}

/// `filter-config <class> [id <id>] [enabled] [<args>...]`
fn config(line: &mut Line) -> Outcome {
    not_anonymous(line)?;
    check_mode(line, false)?;
    let (keyword, class_name) = (line.statement.arg(0), line.statement.arg(1));
    if class_name.is_empty() {
        return Err(missing_argument(line));
    }
    let both = [b"'", keyword, b" ", class_name, b"' : "].concat();
    let Some(class) = FilterClass::find(class_name).filter(|c| c.is_implemented()) else {
        let parts = [
            b"'",
            keyword,
            b"' : unknown filter class '",
            class_name,
            b"'.",
        ];
        return Err(located(line, &parts));
    };
    let mut at = 2;
    let mut id = None;
    if line.arg(at) == b"id" {
        let given = line.statement.arg(at + 1);
        if given.is_empty() {
            return Err(located(line, &[&both, b"missing filter instance id."]));
        }
        if let Some(bad) = invalid_prefix_char(given) {
            let parts = [
                &both[..],
                b"invalid character '",
                &given[bad..=bad],
                b"' in filter instance id '",
                given,
                b"'.",
            ];
            return Err(located(line, &parts));
        }
        id = Some(given.to_vec());
        at += 2;
    }
    let enabled = line.arg(at) == b"enabled";
    at += usize::from(enabled);
    if id.is_none() && class.has_several() {
        let tail =
            b"missing filter instance id, several instances are allowed for this filter class.";
        return Err(located(line, &[&both, tail]));
    }
    let given = id;
    let id = given.clone().unwrap_or_default();
    let args: Vec<Vec<u8>> = line.statement.args_from(at).map(<[u8]>::to_vec).collect();
    let filters = &mut line.proxy.filters;
    // Without an id the first of the class is meant.
    let existing = filters
        .instances
        .iter()
        .position(|i| i.class == class && given.as_ref().is_none_or(|g| *g == i.id));
    if let Some(existing) = existing {
        let old = &filters.instances[existing];
        if !old.inherited && !old.implicit {
            let declared = format!(":{}.", old.line);
            let parts = [
                &b"'"[..],
                keyword,
                b" ",
                class_name,
                if given.is_some() { &b" id "[..] } else { &[] },
                &id,
                if enabled { &b" enabled"[..] } else { &[] },
                b"' : duplicate filter instance, already declared at ",
                &old.file,
                declared.as_bytes(),
            ];
            return Err(alert(&parts));
        }
        filters.instances.remove(existing);
    }
    filters.instances.push(Instance {
        class,
        id,
        enabled,
        inherited: false,
        implicit: false,
        args,
        file: line.context.file.to_vec(),
        line: line.context.line,
    });
    let shared = |arg: &Vec<u8>| matches!(&arg[..], b"key" | b"table" | b"limit");
    let served = match class {
        FilterClass::CompRequest
        | FilterClass::CompResponse
        | FilterClass::CacheStore
        | FilterClass::Trace
        | FilterClass::Lua => true,
        // Those with a limit of each stream only.
        FilterClass::BwlimIn | FilterClass::BwlimOut => !line
            .statement
            .args_from(at)
            .map(<[u8]>::to_vec)
            .any(|a| shared(&a)),
        _ => false,
    };
    if !served {
        let what = [b"filter-config ", class_name].concat();
        line.context.not_served(&what);
    }
    Ok(())
}

/// `filter-enable <class>[/<id>]...` and `filter-disable ...`
fn toggle(line: &mut Line) -> Outcome {
    not_anonymous(line)?;
    let keyword = line.statement.arg(0);
    if line.arg(1).is_empty() {
        return Err(missing_argument(line));
    }
    check_mode(line, false)?;
    let enable = keyword == b"filter-enable";
    let entries: Vec<&[u8]> = line.statement.args_from(1).collect();
    for entry in entries {
        let quoted = [b"'", keyword, b"' : "].concat();
        let (class_name, id) = split_entity(entry);
        if class_name.is_empty() || id.is_some_and(<[u8]>::is_empty) {
            let parts = [
                &quoted[..],
                b"invalid entry '",
                entry,
                b"'. The syntax is: ",
                keyword,
                b" <class>[/<id>] [<class>[/<id>] ...].",
            ];
            return Err(located(line, &parts));
        }
        let Some(class) = FilterClass::find(class_name) else {
            let parts = [&quoted[..], b"unknown filter class '", class_name, b"'."];
            return Err(located(line, &parts));
        };
        if let Some(id) = id
            && let Some(bad) = invalid_prefix_char(id)
        {
            let parts = [
                &quoted[..],
                b"invalid character '",
                &id[bad..=bad],
                b"' in filter instance id '",
                id,
                b"'.",
            ];
            return Err(located(line, &parts));
        }
        line.proxy.filters.toggles.push(Toggle {
            class,
            id: id.map(<[u8]>::to_vec),
            enable,
            file: line.context.file.to_vec(),
            line: line.context.line,
        });
    }
    Ok(())
}

/// `<class>[/<id>]`
fn split_entity(text: &[u8]) -> (&[u8], Option<&[u8]>) {
    match text.iter().position(|&c| c == b'/') {
        Some(at) => (&text[..at], Some(&text[at + 1..])),
        None => (text, None),
    }
}

/// The class and the id of an entity.
type Entity = (Vec<u8>, Option<Vec<u8>>);

/// `flt_parse_entity()`
fn parse_entity(text: &[u8]) -> Result<Entity, Vec<u8>> {
    let (class, id) = split_entity(text);
    if class.is_empty() || id.is_some_and(<[u8]>::is_empty) {
        return Err([b"invalid entity '", text, b"', expecting <class>[/<id>]"].concat());
    }
    if let Some(id) = id
        && let Some(bad) = invalid_prefix_char(id)
    {
        let parts = [
            b"invalid character '",
            &id[bad..=bad],
            b"' in filter instance id '",
            id,
            b"'",
        ];
        return Err(parts.concat());
    }
    Ok((class.to_vec(), id.map(<[u8]>::to_vec)))
}

/// `filter-sequence {global|request|response} <inst>:<pos>(<entity>)...`
fn sequence(line: &mut Line) -> Outcome {
    not_anonymous(line)?;
    check_mode(line, false)?;
    let words: Vec<&[u8]> = line.statement.args_from(1).collect();
    sequences(line, &words).map_err(|error| {
        let parts = [b"'", line.arg(0), b"' : ", &error, b"."];
        located(line, &parts)
    })
}

fn sequences(line: &mut Line, words: &[&[u8]]) -> Result<(), Vec<u8>> {
    let Some(&side) = words.first() else {
        let kind = line.proxy.type_name().as_bytes();
        let parts = [
            b"missing argument for '",
            line.arg(0),
            b"' in ",
            kind,
            b" '",
            &line.proxy.name,
            b"'.",
        ];
        return Err(parts.concat());
    };
    let Some(side) = Side::parse(side) else {
        return Err(b"'global', 'request' or 'response' expected.".to_vec());
    };
    if words.len() < 2 {
        return Err(
            b"missing sequence. The syntax is: filter-sequence {global|request|response} \
                     <inst>:<pos>(<entity>) [<inst>:<pos>(<entity>) ...], with <pos> being \
                     'before' or 'after'."
                .to_vec(),
        );
    }
    for &word in &words[1..] {
        let invalid = || {
            let tail = b"', expecting <inst>:before(<entity>) or <inst>:after(<entity>).";
            [b"invalid sequence '", word, tail].concat()
        };
        let colon = word.iter().position(|&c| c == b':').filter(|&at| at > 0);
        let colon = colon.ok_or_else(invalid)?;
        let rest = &word[colon + 1..];
        let (before, entity) = if let Some(entity) = rest.strip_prefix(b"before(") {
            (true, entity)
        } else if let Some(entity) = rest.strip_prefix(b"after(") {
            (false, entity)
        } else {
            return Err(invalid());
        };
        let entity = entity.strip_suffix(b")").filter(|e| !e.is_empty());
        let entity = entity.ok_or_else(invalid)?;
        let (class, id) = parse_entity(&word[..colon])?;
        let (anchor, anchor_id) = parse_entity(entity)?;
        line.proxy.filters.sequences.push(Sequence {
            side,
            before,
            class,
            id,
            anchor,
            anchor_id,
            file: line.context.file.to_vec(),
            line: line.context.line,
        });
    }
    Ok(())
}
