//! The filters scripts register (`core.register_filter`), declared by `filter lua.<name>` or by
//! `filter-config lua id <name>`.
//! C: hlua.c: hlua_filter_parse_fct, hlua_flt_parse_instance

use hap_lua::api::{Callbacks, FilterClassInfo};

use super::FilterConfig;
use super::instances::Instance;

/// One declaration of a script's filter.
#[derive(Debug, Clone)]
pub struct LuaFilter {
    /// Without `lua.`.
    pub name: Vec<u8>,
    /// What the script's parsing function is given.
    pub args: Vec<Vec<u8>>,
    /// Whether it works on streams of HTTP messages.
    pub htx: bool,
    /// The callbacks its class has.
    pub callbacks: Callbacks,
}

fn config(
    name: &[u8],
    args: Vec<Vec<u8>>,
    scripts: &[(Vec<u8>, FilterClassInfo)],
) -> Option<FilterConfig> {
    let (_, info) = scripts.iter().find(|(n, _)| n == name)?;
    Some(FilterConfig::Lua(Box::new(LuaFilter {
        name: name.to_vec(),
        args,
        htx: info.htx,
        callbacks: info.callbacks,
    })))
}

/// The filter of a `filter lua.<name>` line, and how many of `words` it takes: those up to the first empty
/// one.
pub(super) fn filter_line(
    name: &[u8],
    words: &[&[u8]],
    scripts: &[(Vec<u8>, FilterClassInfo)],
) -> Option<(FilterConfig, usize)> {
    let used = words.iter().take_while(|w| !w.is_empty()).count();
    let args = words[..used].iter().map(|w| w.to_vec()).collect();
    Some((config(name, args, scripts)?, used))
}

/// A `filter-config lua` instance, whose id names the filter.
pub(super) fn instance(
    instance: &Instance,
    scripts: &[(Vec<u8>, FilterClassInfo)],
) -> Result<FilterConfig, Vec<u8>> {
    let args = instance
        .args
        .iter()
        .take_while(|w| !w.is_empty())
        .cloned()
        .collect();
    config(&instance.id, args, scripts)
        .ok_or_else(|| [b"unknown lua filter '", &instance.id[..], b"'"].concat())
}
