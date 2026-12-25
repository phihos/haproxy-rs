//! `cache <name>` sections.
//! C: cache.c: cfg_parse_cache, cfg_post_parse_section_cache

use hap_core::msg;
use hap_core::number::{atol, strtol};

use crate::diag::ErrorCode;
use crate::parse::{Context, Section, Statement};

pub const SECTION: Section = Section {
    name: "cache",
    parse,
    post: Some(close),
};

/// The block size of the store (`CACHE_BLOCKSIZE`).
pub const BLOCK_SIZE: u32 = 1024;

/// The longest name kept.
const MAX_NAME: usize = 32;

/// `early-hints`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EarlyHints {
    #[default]
    Off,
    On,
    /// Only the hints are stored, no bodies.
    Only,
}

/// What one `cache` section says.
#[derive(Debug, Clone)]
pub struct CacheSection {
    pub name: Vec<u8>,
    /// Seconds; C keeps it unsigned.
    pub max_age: u32,
    /// `total-max-size` in blocks.
    pub max_blocks: u32,
    /// Bytes of the largest object with what the store adds to it.
    pub max_object_size: u32,
    pub process_vary: bool,
    pub early_hints: EarlyHints,
    /// Percentage of the store which hints may take.
    pub early_hints_ratio: u8,
    pub max_secondary_entries: u32,
}

/// The `cache` sections.
#[derive(Debug, Default)]
pub struct Caches {
    /// In order of declaration.
    pub list: Vec<CacheSection>,
    /// The one being read.
    open: Option<CacheSection>,
}

impl Caches {
    pub fn index(&self, name: &[u8]) -> Option<usize> {
        self.list.iter().position(|c| c.name == name)
    }
}

/// `strtoul()` of the whole word, `None` where anything is left over or there
/// are no digits.
fn whole_number(text: &[u8]) -> Option<u64> {
    let (value, used) = strtol(text, 10);
    if used == 0 || used != text.len() {
        return None;
    }
    // A minus sign negates the unsigned value.
    Some(value as u64)
}

/// `atoi()`
fn atoi(text: &[u8]) -> u32 {
    atol(text) as u32
}

fn too_many(context: &mut Context, statement: &Statement, max: usize) -> Option<ErrorCode> {
    super::too_many_args(context, statement, max, 0).map(|code| code | ErrorCode::ABORT)
}

fn warn(context: &mut Context, parts: &[&[u8]]) -> ErrorCode {
    context.warning(parts);
    ErrorCode::WARN
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    let keyword = statement.arg(0);
    if keyword == b"cache" {
        return header(context, statement);
    }
    if context.sections.caches.open.is_none() {
        return ErrorCode::empty();
    }
    let value = statement.arg(1);
    let max_args = if keyword == b"early-hints" { 3 } else { 1 };
    let known = [
        &b"total-max-size"[..],
        b"max-age",
        b"max-object-size",
        b"process-vary",
        b"early-hints",
        b"max-secondary-entries",
    ];
    if !known.contains(&keyword) {
        if keyword.is_empty() {
            return ErrorCode::empty();
        }
        context.alert(&[b" : unknown keyword '", keyword, b"' in 'cache' section"]);
        return ErrorCode::ALERT_FATAL;
    }
    if let Some(code) = too_many(context, statement, max_args) {
        return code;
    }
    match keyword {
        b"total-max-size" => total_max_size(context, value),
        b"max-age" => {
            let mut code = ErrorCode::empty();
            if value.is_empty() {
                code = warn(
                    context,
                    &[b": '", keyword, b"' expects an age parameter in seconds."],
                );
            }
            set(context, |c| c.max_age = atoi(value));
            code
        }
        b"max-object-size" => max_object_size(context, value),
        b"process-vary" => process_vary(context, value),
        b"early-hints" => early_hints(context, statement),
        _ => max_secondary_entries(context, value),
    }
}

fn set(context: &mut Context, change: impl FnOnce(&mut CacheSection)) {
    if let Some(cache) = &mut context.sections.caches.open {
        change(cache);
    }
}

fn header(context: &mut Context, statement: &Statement) -> ErrorCode {
    let fail = ErrorCode::ALERT | ErrorCode::ABORT;
    let given = statement.arg(1);
    if given.is_empty() {
        context.alert(&[b" : '", statement.arg(0), b"' expects a <name> argument"]);
        return fail;
    }
    if let Some(code) = too_many(context, statement, 1) {
        return code;
    }
    if context.sections.caches.open.is_some() {
        return ErrorCode::empty();
    }
    let name = given[..given.len().min(MAX_NAME)].to_vec();
    let mut code = ErrorCode::empty();
    if given.len() > MAX_NAME {
        code = warn(
            context,
            &[
                b": cache name is limited to 32 characters, truncate to '",
                &name,
                b"'.",
            ],
        );
    }
    if context.sections.caches.index(&name).is_some() {
        context.alert(&[b": Duplicate cache name '", &name, b"'."]);
        return code | fail;
    }
    context.sections.caches.open = Some(CacheSection {
        name,
        max_age: 60,
        max_blocks: 0,
        max_object_size: 0,
        process_vary: false,
        early_hints: EarlyHints::Off,
        early_hints_ratio: 25,
        max_secondary_entries: 10,
    });
    code
}

fn total_max_size(context: &mut Context, value: &[u8]) -> ErrorCode {
    let Some(size) = whole_number(value) else {
        context.warning(&[b": total-max-size wrong value '", value, b"'"]);
        return ErrorCode::ABORT;
    };
    let most = u32::MAX >> 20;
    if size > u64::from(most) {
        let tail = msg!(") must not be greater than {}", most);
        context.warning(&[b": \"total-max-size\" (", value, tail.as_slice()]);
        return ErrorCode::ABORT;
    }
    // Megabytes.
    set(context, |c| {
        c.max_blocks = size as u32 * (1024 * 1024 / BLOCK_SIZE);
    });
    ErrorCode::empty()
}

fn max_object_size(context: &mut Context, value: &[u8]) -> ErrorCode {
    let mut code = ErrorCode::empty();
    if value.is_empty() {
        code = warn(
            context,
            &[b": 'max-object-size' expects a maximum file size parameter in bytes."],
        );
    }
    let Some(size) = whole_number(value) else {
        context.warning(&[b": max-object-size wrong value '", value, b"'"]);
        return code | ErrorCode::ABORT;
    };
    set(context, |c| c.max_object_size = size as u32);
    code
}

fn process_vary(context: &mut Context, value: &[u8]) -> ErrorCode {
    let message: &[u8] =
        b": 'process-vary' expects \"on\" or \"off\" (enable or disable vary processing).";
    let mut code = ErrorCode::empty();
    if value.is_empty() {
        code = warn(context, &[message]);
    }
    match value {
        b"on" => set(context, |c| c.process_vary = true),
        b"off" => set(context, |c| c.process_vary = false),
        _ => code |= warn(context, &[message]),
    }
    code
}

fn early_hints(context: &mut Context, statement: &Statement) -> ErrorCode {
    let mut code = ErrorCode::empty();
    let mode = match statement.arg(1) {
        b"on" => Some(EarlyHints::On),
        b"off" => Some(EarlyHints::Off),
        b"only" => Some(EarlyHints::Only),
        _ => None,
    };
    match mode {
        Some(mode) => set(context, |c| c.early_hints = mode),
        None => {
            code = warn(
                context,
                &[
                    b": 'early-hints' expects \"on\", \"off\" or \"only\" (enable or disable HTTP \
                      103 Early Hints support, or store only hints).",
                ],
            );
        }
    }
    let extra = statement.arg(2);
    if extra.is_empty() {
        return code;
    }
    let fatal = code | ErrorCode::ALERT_FATAL;
    if extra != b"ratio" {
        context.alert(&[
            b": 'early-hints' unexpected argument '",
            extra,
            b"', expected 'ratio'.",
        ]);
        return fatal;
    }
    let given = statement.arg(3);
    if given.is_empty() {
        context.alert(&[b": 'early-hints ratio' expects an integer argument between 1 and 99."]);
        return fatal;
    }
    match whole_number(given).map(|ratio| ratio as u32) {
        Some(ratio @ 1..=99) => set(context, |c| c.early_hints_ratio = ratio as u8),
        _ => {
            context.alert(&[
                b": 'early-hints ratio' expects an integer argument between 1 and 99, got '",
                given,
                b"'.",
            ]);
            return fatal;
        }
    }
    code
}

fn max_secondary_entries(context: &mut Context, value: &[u8]) -> ErrorCode {
    let mut code = ErrorCode::empty();
    if value.is_empty() {
        code = warn(
            context,
            &[b": 'max-secondary-entries' expects a strictly positive number."],
        );
    }
    match whole_number(value).map(|n| n as u32) {
        Some(entries) if entries != 0 => set(context, |c| c.max_secondary_entries = entries),
        _ => {
            context.warning(&[b": max-secondary-entries wrong value '", value, b"'"]);
            code |= ErrorCode::ABORT;
        }
    }
    code
}

/// The checks of a section as a whole.
fn close(context: &mut Context) -> ErrorCode {
    let Some(mut cache) = context.sections.caches.open.take() else {
        return ErrorCode::empty();
    };
    if cache.max_blocks == 0 {
        let message = [b"Size not specified for cache '", &cache.name[..], b"'"].concat();
        context.diag.alert(message);
        return ErrorCode::ALERT_FATAL;
    }
    let bytes = cache.max_blocks.wrapping_mul(BLOCK_SIZE);
    if cache.max_object_size == 0 {
        // A 256th of the store.
        cache.max_object_size = bytes >> 8;
    } else if cache.max_object_size > bytes / 2 {
        let message = msg!(
            "\"max-object-size\" is limited to an half of \"total-max-size\" => {}",
            bytes / 2
        );
        context.diag.alert(message);
        return ErrorCode::ALERT_FATAL;
    }
    context.sections.caches.list.push(cache);
    ErrorCode::empty()
}
