//! The files the process preloads its state from: `server-state-base`,
//! `server-state-file`, `stats-file` and `shm-stats-file`.
//! C: cfgparse-global.c: cfg_parse_global_state_files()

use hap_core::number::atol;

use super::{KeywordResult, alert, repeated};
use crate::parse::{Context, Statement};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateFiles {
    pub server_state_base: Option<Vec<u8>>,
    pub server_state_file: Option<Vec<u8>>,
    pub stats_file: Option<Vec<u8>>,
    pub shm_stats_file: Option<Vec<u8>>,
    /// `shm-stats-file-max-objects`, -1 while not given.
    pub shm_max_objects: i32,
}

impl Default for StateFiles {
    fn default() -> Self {
        Self {
            server_state_base: None,
            server_state_file: None,
            stats_file: None,
            shm_stats_file: None,
            shm_max_objects: -1,
        }
    }
}

/// `server-state-base`, `server-state-file` and `stats-file`.
pub(super) fn state_file(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    let files = &mut context.global.state_files;
    let slot = match keyword {
        b"server-state-base" => &mut files.server_state_base,
        b"server-state-file" => &mut files.server_state_file,
        _ => &mut files.stats_file,
    };
    if slot.is_some() {
        return repeated(context, statement);
    }
    let path = statement.arg(1);
    if path.is_empty() {
        let what: &[u8] = if keyword == b"server-state-base" {
            b"directory"
        } else {
            b"file"
        };
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects one argument: a ",
            what,
            b" path.",
        ]));
    }
    *slot = Some(path.to_vec());
    // The base directory alone does nothing.
    if keyword != b"server-state-base" {
        context.not_served(keyword);
    }
    Ok(())
}

pub(super) fn shm_stats_file(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    let files = &mut context.global.state_files;
    if files.shm_stats_file.is_some() {
        return Err(alert(&[b"'", keyword, b"' already specified.\n"]));
    }
    let path = statement.arg(1);
    if path.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expect one argument: a file path.\n",
        ]));
    }
    files.shm_stats_file = Some(path.to_vec());
    context.not_served(keyword);
    Ok(())
}

pub(super) fn shm_stats_file_max_objects(
    context: &mut Context,
    statement: &Statement,
) -> KeywordResult {
    let keyword = statement.arg(0);
    let files = &mut context.global.state_files;
    if files.shm_max_objects != -1 {
        return Err(alert(&[b"'", keyword, b"' already specified.\n"]));
    }
    let number = statement.arg(1);
    if number.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expect one argument: max objects number.\n",
        ]));
    }
    files.shm_max_objects = atol(number) as i32;
    Ok(())
}
