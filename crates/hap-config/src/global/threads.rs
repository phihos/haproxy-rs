//! How many threads and thread groups are wanted. They are created by the
//! binary; here the lines are only checked and recorded.
//! C: thread.c

use hap_core::msg;
use hap_core::number::strtol;

use super::{KeywordResult, alert, too_many};
use crate::parse::{Context, Statement};

pub const MAX_THREADS: u32 = 1024;
pub const MAX_GROUPS: u32 = 32;
pub const MAX_THREADS_PER_GROUP: u32 = 64;

/// The threads of one `thread-group`, contiguous and numbered from 0.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GroupRange {
    pub base: u32,
    pub count: u32,
}

/// What the `thread-group` lines assigned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignments {
    pub groups: [GroupRange; MAX_GROUPS as usize],
    /// The group of each thread, numbered from 1.
    pub thread_group: Vec<Option<u8>>,
}

impl Default for Assignments {
    fn default() -> Self {
        Self {
            groups: Default::default(),
            thread_group: vec![None; MAX_THREADS as usize],
        }
    }
}

/// The thread settings. `None` leaves the choice to the CPU topology.
#[derive(Debug, Default, Clone)]
pub struct Threads {
    /// `nbthread`
    pub count: Option<u32>,
    /// `thread-groups`
    pub groups: Option<u32>,
    pub max_per_group: Option<u32>,
    /// `thread-hard-limit`
    pub hard_limit: Option<u32>,
    pub assignments: Assignments,
}

/// The whole of `text` as a number.
fn integer(text: &[u8]) -> Option<i64> {
    let (number, used) = strtol(text, 10);
    (!text.is_empty() && used == text.len()).then_some(number)
}

fn unparsable(statement: &Statement) -> super::KeywordError {
    alert(&[
        b"'",
        statement.arg(0),
        b"' passed a missing or unparsable integer value in '",
        statement.arg(1),
        b"'",
    ])
}

/// The settings that size things as they are parsed cannot come late.
fn first_section_only(context: &Context, keyword: &[u8]) -> KeywordResult {
    if !context.after_other_section {
        return Ok(());
    }
    Err(alert(&[
        b"'",
        keyword,
        b"' not allowed if a non-global section was previously defined. This parameter must be \
          declared in the first global section",
    ]))
}

fn overridden(context: &mut Context, keyword: &[u8]) {
    let message = context.located(&[
        b" : '",
        keyword,
        b"' is already defined and will be overridden.",
    ]);
    context.diag.diag_warning(message);
}

/// `value` within 1 and `max`.
fn in_range(keyword: &[u8], value: i64, max: u32) -> Result<u32, super::KeywordError> {
    u32::try_from(value)
        .ok()
        .filter(|v| (1..=max).contains(v))
        .ok_or_else(|| {
            let range = msg!("' value must be between 1 and {} (was {})", max, value);
            alert(&[b"'", keyword, range.as_slice()])
        })
}

pub(super) fn nbthread(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    too_many(statement, 1)?;
    first_section_only(context, keyword)?;
    let value = integer(statement.arg(1)).ok_or_else(|| unparsable(statement))?;
    let value = in_range(keyword, value, MAX_THREADS)?;
    if context.global.threads.count.is_some() {
        overridden(context, keyword);
    }
    context.global.threads.count = Some(value);
    Ok(())
}

pub(super) fn thread_groups(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    too_many(statement, 1)?;
    first_section_only(context, keyword)?;
    let value = integer(statement.arg(1)).ok_or_else(|| unparsable(statement))?;
    let value = in_range(keyword, value, MAX_GROUPS)?;
    if context.global.threads.groups.is_some() {
        overridden(context, keyword);
    }
    context.global.threads.groups = Some(value);
    Ok(())
}

pub(super) fn max_threads_per_group(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let value = integer(statement.arg(1))
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v <= MAX_THREADS_PER_GROUP);
    let Some(value) = value else {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' value must be an integer between 1 and 64,  got '",
            statement.arg(1),
            b"'",
        ]));
    };
    // 0 means the default.
    context.global.threads.max_per_group = (value != 0).then_some(value);
    Ok(())
}

pub(super) fn thread_hard_limit(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let value = integer(statement.arg(1)).ok_or_else(|| unparsable(statement))?;
    let Some(limit) = u32::try_from(value)
        .ok()
        .filter(|v| (1..=MAX_THREADS).contains(v))
    else {
        let was = msg!("' value must be at least 1 (was {})", value);
        return Err(alert(&[b"'", statement.arg(0), was.as_slice()]));
    };
    context.global.threads.hard_limit = Some(limit);
    Ok(())
}

/// A thread number or a range of them.
fn thread_range(text: &[u8]) -> Option<(u32, u32)> {
    let (first, used) = strtol(text, 10);
    let mut rest = &text[used..];
    let mut last = first;
    if let [b'-', after @ ..] = rest {
        let (number, used) = strtol(after, 10);
        last = number;
        rest = &after[used..];
    }
    let valid = |n: i64| {
        u32::try_from(n)
            .ok()
            .filter(|n| (1..=MAX_THREADS).contains(n))
    };
    match (rest, valid(first), valid(last)) {
        ([], Some(first), Some(last)) => Some((first, last)),
        _ => None,
    }
}

/// `thread-group <group> [<thread>[-<thread>]]...`
pub(super) fn thread_group(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    first_section_only(context, keyword)?;
    let group = integer(statement.arg(1)).ok_or_else(|| unparsable(statement))?;
    let Some(group) = u8::try_from(group)
        .ok()
        .filter(|&g| (1..=MAX_GROUPS).contains(&u32::from(g)))
    else {
        let was = msg!(
            "' thread-group number must be between 1 and 32 (was {})",
            group
        );
        return Err(alert(&[b"'", keyword, was.as_slice()]));
    };
    let named = |keyword: &[u8]| [keyword, b" ", group.to_string().as_bytes()].concat();
    let index = usize::from(group) - 1;
    let assignments = &mut context.global.threads.assignments;

    let previous = assignments.groups[index];
    if previous.count != 0 {
        // C clears from the thread before the first one to the one before the
        // last one.
        let start = previous.base.saturating_sub(1);
        let end = (previous.base + previous.count).saturating_sub(1);
        for thread in &mut assignments.thread_group[start as usize..end as usize] {
            if *thread == Some(group) {
                *thread = None;
            }
        }
        assignments.groups[index] = GroupRange::default();
        context.warning(&[
            b" : '",
            &named(keyword),
            b"' was already defined and will be overridden.",
        ]);
    }

    let mut total = 0;
    for word in statement.args_from(2) {
        let Some((first, last)) = thread_range(word) else {
            return Err(alert(&[
                b"'",
                &named(keyword),
                b"' passed an unparsable or invalid thread number '",
                word,
                b"' (valid range is 1 to 1024)",
            ]));
        };
        for thread in first..=last {
            let assignments = &mut context.global.threads.assignments;
            let slot = &mut assignments.thread_group[thread as usize - 1];
            let before = slot.replace(group);
            let range = &mut assignments.groups[index];
            // The arithmetic is C's, which mixes numbers from 0 and from 1.
            if range.count == 0 {
                (range.base, range.count) = (thread - 1, 1);
            } else if thread >= range.base + range.count {
                range.count = thread - range.base;
            } else if thread < range.base {
                range.count = (range.count + range.base).wrapping_sub(thread + 1);
                range.base = thread - 1;
            }
            total += 1;
            let what = match before {
                Some(before) if before == group => {
                    "assigned more than once on the same line.".into()
                }
                Some(before) => msg!(
                    "was previously assigned to thread group {} and will be overridden.",
                    u32::from(before)
                ),
                None => continue,
            };
            let text = msg!("': thread {} {}", thread, what);
            context.warning(&[b" : '", &named(keyword), text.as_slice()]);
        }
    }

    if context.global.threads.assignments.groups[index].count > total {
        return Err(alert(&[
            b"'",
            &named(keyword),
            b"' assigned sparse threads, only contiguous supported",
        ]));
    }
    Ok(())
}
