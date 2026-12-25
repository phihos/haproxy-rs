//! How the process runs: modes, identity and files.

use hap_core::msg;
use std::ffi::OsStr;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;

use hap_core::number::{atol, parse_i32};

use super::{KeywordResult, alert, too_many, warning};
use crate::parse::{Context, Statement};
use crate::text::{cat, os_error};

/// `daemon`, `quiet` and `zero-warning`.
pub(super) fn mode(context: &mut Context, statement: &Statement) -> KeywordResult {
    if !context.discovery {
        return Ok(());
    }
    too_many(statement, 0)?;
    match statement.arg(0) {
        b"daemon" if context.global.startup.systemd => {
            let message = "'daemon' is not compatible with -Ws (master-worker mode for systemd), \
                           ignoring.";
            context.diag.warning(message);
        }
        b"daemon" => context.global.daemon = true,
        b"quiet" => {
            context.global.quiet = true;
            context.diag.quiet = true;
        }
        _ => {
            context.global.zero_warning = true;
            context.diag.zero_warning = true;
        }
    }
    Ok(())
}

pub(super) fn disable_ktls(context: &mut Context, statement: &Statement) -> KeywordResult {
    if !context.discovery {
        return Ok(());
    }
    too_many(statement, 0)?;
    context.global.tune.ktls = false;
    Ok(())
}

pub(super) fn disable_poller(context: &mut Context, statement: &Statement) -> KeywordResult {
    if !context.discovery {
        return Ok(());
    }
    too_many(statement, 0)?;
    let poller = match statement.arg(0) {
        b"noepoll" => "EPOLL",
        b"nokqueue" => "KQUEUE",
        b"noevports" => "EVPORTS",
        _ => "POLL",
    };
    context.global.no_effect.disabled_pollers.push(poller);
    context.facts.switches.disabled.push(poller);
    Ok(())
}

pub(super) fn pid_file(context: &mut Context, statement: &Statement) -> KeywordResult {
    if !context.discovery {
        return Ok(());
    }
    too_many(statement, 1)?;
    let (keyword, file) = (statement.arg(0), statement.arg(1));
    if context.global.pid_file.is_some() {
        return Err(warning(&[
            b"'",
            keyword,
            b"' already specified. Continuing.",
        ]));
    }
    if file.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects a file name as an argument.",
        ]));
    }
    context.global.pid_file = Some(file.to_vec());
    Ok(())
}

pub(super) fn expose(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 0)?;
    if statement.arg(0) == b"expose-deprecated-directives" {
        context.global.deprecated_allowed = true;
    } else {
        context.global.experimental_allowed = true;
    }
    Ok(())
}

pub(super) fn master_worker(context: &mut Context, statement: &Statement) -> KeywordResult {
    if !context.discovery {
        return Ok(());
    }
    too_many(statement, 1)?;
    let (keyword, option) = (statement.arg(0), statement.arg(1));
    if option.is_empty() {
        return Err(alert(&[
            b"support for '",
            keyword,
            b"' was removed in version 3.5. Use -W or -Ws in the startup script instead.\n",
        ]));
    }
    let startup = context.global.startup;
    if !startup.master_worker && !startup.check {
        return Err(alert(&[
            b"'",
            keyword,
            b" ",
            option,
            b"' is only supported in master-worker mode. Use -W or -Ws in the startup script.\n",
        ]));
    }
    if option != b"no-exit-on-failure" {
        return Err(alert(&[
            b"'",
            keyword,
            b"' only supports 'no-exit-on-failure' option",
        ]));
    }
    context.global.master_worker_no_exit_on_failure = true;
    Ok(())
}

pub(super) fn chroot(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, directory) = (statement.arg(0), statement.arg(1));
    if context.global.chroot.is_some() {
        return Err(warning(&[
            b"'",
            keyword,
            b"' is already specified. Continuing.\n",
        ]));
    }
    if directory.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects a directory as an argument.\n",
        ]));
    }
    context.global.chroot = Some(directory.to_vec());

    // Only with -dD: hints at a directory that will not work.
    let problem = match std::fs::metadata(OsStr::from_bytes(directory)) {
        Ok(metadata) if metadata.is_dir() => return Ok(()),
        Ok(_) => cat(&[b"'", directory, b"' is not a directory."]),
        Err(error) => {
            let text = os_error(&error);
            let detail = match error.kind() {
                ErrorKind::NotFound => msg!("{}.", text),
                ErrorKind::PermissionDenied => msg!(
                    "{} (process is need to be started with root privileges to be able to \
                     chroot).",
                    text
                ),
                _ => msg!("stat() is failed: {}.", text),
            };
            cat(&[b"'", directory, b"': ", detail.as_slice()])
        }
    };
    let message = context.located(&[b": '", keyword, b"': ", &problem]);
    context.diag.diag_warning(message);
    Ok(())
}

pub(super) fn local_peer(context: &mut Context, statement: &Statement) -> KeywordResult {
    if !context.discovery {
        return Ok(());
    }
    too_many(statement, 1)?;
    let (keyword, name) = (statement.arg(0), statement.arg(1));
    if name.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects a name as an argument.\n",
        ]));
    }
    if context.global.startup.local_peer_on_command_line {
        return Err(warning(&[
            b"'",
            keyword,
            b"' ignored since it is already set by using the '-L' command line argument.\n",
        ]));
    }
    context.global.local_peer = name.to_vec();
    Ok(())
}

/// `guid_is_valid_fmt()`
fn check_id(id: &[u8]) -> Result<(), Vec<u8>> {
    if id.is_empty() || id.len() > 127 {
        return Err(b"invalid length".to_vec());
    }
    match id
        .iter()
        .find(|&&c| !c.is_ascii_alphanumeric() && !b".:_-".contains(&c))
    {
        Some(&c) => Err(cat(&[b"invalid character '", &[c], b"'"])),
        None => Ok(()),
    }
}

pub(super) fn worker_id(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, id) = (statement.arg(0), statement.arg(1));
    if id.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects an identifier as an argument.",
        ]));
    }
    check_id(id).map_err(|error| alert(&[b"'", keyword, b"': ", &error, b"."]))?;
    // Later lines of the configuration may refer to it.
    if context.env.set(b"HAPROXY_WORKER_ID", id, true).is_ok() {
        context.global.worker_id = Some(id.to_vec());
    }
    Ok(())
}

/// `uid`, `gid`, `user` and `group`.
pub(super) fn uid_gid(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    let user = matches!(keyword, b"uid" | b"user");
    let slot = if user {
        context.global.uid
    } else {
        context.global.gid
    };
    if slot.is_some() {
        let already: &[u8] = match keyword {
            b"uid" | b"user" => b" : user/uid already specified. Continuing.",
            b"gid" => b" : group/gid already specified. Continuing.",
            _ => b" : gid/group was already specified. Continuing.",
        };
        context.alert(&[already]);
        return Ok(());
    }
    let id = match keyword {
        b"uid" | b"gid" => {
            if value.is_empty() {
                return Err(alert(&[b"'", keyword, b"' expects an integer argument."]));
            }
            let Some(number) = parse_i32(value) else {
                let (kind, instead) = if user {
                    ("user", "system user name")
                } else {
                    ("group", "system group name")
                };
                return Err(warning(&[
                    keyword,
                    b": string '",
                    value,
                    &msg!(
                        "' is not a number.\n   | You might want to use the '{}' parameter to \
                         use a {}.",
                        kind,
                        instead
                    ),
                ]));
            };
            // A negative number leaves the id unset.
            u32::try_from(number).ok()
        }
        _ => {
            context.global.tune.looked_up_names = true;
            let found = if user {
                context.system.user_id(value)
            } else {
                context.system.group_id(value)
            };
            let id = found.map_err(|errno| {
                let kind = if user { "user" } else { "group" };
                let error = os_error(&std::io::Error::from_raw_os_error(errno));
                alert(&[
                    &msg!("cannot find {} id for '", kind),
                    value,
                    &msg!("' ({}:{})", errno, error),
                ])
            })?;
            Some(id)
        }
    };
    if user {
        context.global.uid = id;
    } else {
        context.global.gid = id;
    }
    Ok(())
}

/// `mworker-max-reloads <number>`, which only the discovery pass looks at.
pub(super) fn max_reloads(context: &mut Context, statement: &Statement) -> KeywordResult {
    if !context.discovery {
        return Ok(());
    }
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[b"'", keyword, b"' expects an integer argument."]));
    }
    let Ok(reloads) = u32::try_from(atol(value) as i32) else {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects a positive value or zero.",
        ]));
    };
    context.global.max_reloads = reloads;
    Ok(())
}
