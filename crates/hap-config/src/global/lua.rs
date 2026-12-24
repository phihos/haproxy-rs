//! `tune.lua.*`: the limits and switches of the Lua interpreter.

use hap_core::number::strtol;
use hap_core::units::TimeError;

use super::internals::switch;
use super::tune::time;
use super::{KeywordError, KeywordResult, alert, too_many};
use crate::parse::{Context, Statement};

/// `tune.lua.log.stderr`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum LuaStderr {
    On,
    /// Only if no logger takes the message.
    #[default]
    Auto,
    Off,
}

/// `tune.lua.bool-sample-conversion`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LuaBoolConversion {
    Normal,
    /// Booleans become integers, as before 3.1.
    Pre31Bug,
}

/// The standard libraries `tune.lua.openlibs` can choose from, in the order of
/// their bits; `base` and `coroutine` are always there.
pub const LUA_LIBRARIES: [&str; 8] = [
    "table", "io", "os", "string", "math", "utf8", "package", "debug",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LuaTune {
    /// CPU time of one run without yielding; 0 is no limit.
    pub burst_timeout_ms: u32,
    /// CPU time of a stream's coroutine; 0 is no limit.
    pub session_timeout_ms: u32,
    /// The same for tasks.
    pub task_timeout_ms: u32,
    /// The same for applets.
    pub service_timeout_ms: u32,
    /// Instructions between two forced yields; 0 chooses.
    pub forced_yield: u32,
    /// Bytes; 0 is no limit.
    pub max_memory: u64,
    pub log_to_loggers: bool,
    pub log_to_stderr: LuaStderr,
    pub bool_conversion: Option<LuaBoolConversion>,
    /// One bit for each of [`LUA_LIBRARIES`].
    pub libraries: u8,
}

impl Default for LuaTune {
    fn default() -> Self {
        Self {
            burst_timeout_ms: 1000,
            session_timeout_ms: 4000,
            task_timeout_ms: 0,
            service_timeout_ms: 4000,
            forced_yield: 0,
            max_memory: 0,
            log_to_loggers: true,
            log_to_stderr: LuaStderr::default(),
            bool_conversion: None,
            libraries: u8::MAX,
        }
    }
}

/// The four timeouts. C: hlua_read_timeout: further words are ignored.
pub(super) fn timeout(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    let millis = time(context, value).map_err(|error| {
        let (kind, limit) = match error {
            TimeError::Overflow => ("overflow", "maximum value is 2147483647 ms or ~24.8 days"),
            TimeError::Underflow => ("underflow", "minimum non-null value is 1 ms"),
            TimeError::Invalid(_) => return alert(&[keyword, b": invalid timeout"]),
        };
        alert(&[
            format!("timer {kind} in argument <").as_bytes(),
            value,
            b"> to <",
            keyword,
            format!("> ({limit})").as_bytes(),
        ])
    })?;
    let lua = &mut context.global.lua;
    match keyword {
        b"tune.lua.session-timeout" => lua.session_timeout_ms = millis,
        b"tune.lua.task-timeout" => lua.task_timeout_ms = millis,
        b"tune.lua.service-timeout" => lua.service_timeout_ms = millis,
        _ => lua.burst_timeout_ms = millis,
    }
    Ok(())
}

/// `strtoll()` which must consume the whole word; the offset of what is left
/// otherwise. An empty word is 0.
fn integer(text: &[u8]) -> (i64, Option<usize>) {
    let (value, used) = strtol(text, 10);
    (value, (used != text.len()).then_some(used))
}

pub(super) fn forced_yield(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (number, left) = integer(statement.arg(1));
    context.global.lua.forced_yield = number as u32;
    match left {
        None => Ok(()),
        Some(_) => Err(alert(&[statement.arg(0), b": invalid number"])),
    }
}

pub(super) fn max_memory(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects an integer argument (Lua memory size in MB).",
        ]));
    }
    let (megabytes, left) = integer(value);
    context.global.lua.max_memory = megabytes.wrapping_mul(1024 * 1024) as u64;
    match left {
        None => Ok(()),
        Some(at) => Err(alert(&[
            keyword,
            b": invalid number ",
            value,
            b" (error at '",
            &value[at..=at],
            b"')",
        ])),
    }
}

fn expects_either(statement: &Statement, choices: &str) -> KeywordError {
    alert(&[
        b"'",
        statement.arg(0),
        b"' expects either ",
        choices.as_bytes(),
        b" but got '",
        statement.arg(1),
        b"'.",
    ])
}

pub(super) fn log_loggers(context: &mut Context, statement: &Statement) -> KeywordResult {
    context.global.lua.log_to_loggers = switch(statement, true)?;
    Ok(())
}

pub(super) fn log_stderr(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.lua.log_to_stderr = match statement.arg(1) {
        b"on" => LuaStderr::On,
        b"auto" => LuaStderr::Auto,
        b"off" => LuaStderr::Off,
        _ => return Err(expects_either(statement, "'on', 'auto', or 'off'")),
    };
    Ok(())
}

pub(super) fn bool_conversion(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.lua.bool_conversion = Some(match statement.arg(1) {
        b"normal" => LuaBoolConversion::Normal,
        b"pre-3.1-bug" => LuaBoolConversion::Pre31Bug,
        _ => return Err(expects_either(statement, "'normal' or 'pre-3.1-bug'")),
    });
    Ok(())
}

pub(super) fn openlibs(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects 'all', 'none', or a comma-separated list of libraries: ",
            LUA_LIBRARIES.join(",").as_bytes(),
        ]));
    }
    let mut libraries = 0u8;
    let mut none = false;
    for word in value.split(|&c| c == b',').filter(|word| !word.is_empty()) {
        match word {
            // It replaces what was named before, rather than adding to it.
            b"all" => libraries = u8::MAX,
            b"none" => none = true,
            _ => {
                let Some(at) = LUA_LIBRARIES.iter().position(|n| n.as_bytes() == word) else {
                    return Err(alert(&[
                        b"'",
                        keyword,
                        b"': unknown library '",
                        word,
                        b"', expected one of: all,none,",
                        LUA_LIBRARIES.join(",").as_bytes(),
                    ]));
                };
                libraries |= 1 << at;
            }
        }
    }
    if none && libraries != 0 {
        return Err(alert(&[
            b"'",
            keyword,
            b"': 'none' cannot be combined with other libraries.",
        ]));
    }
    context.global.lua.libraries = libraries;
    Ok(())
}
