//! Switches, names, paths and other plain values.

use hap_core::number::{atol, strtol};

use super::path::Mode;
use super::settings::{ExternalCheck, ServerVerify, UnreliableRules};
use super::tune::{time, time_error};
use super::{KeywordResult, alert, repeated, too_many};
use crate::parse::{Context, Modifier, Statement};
use crate::proxy::logging::parse_logger;

/// The switches without argument. Some accept `no` in front.
pub(super) fn boolean(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 0)?;
    let set = statement.modifier != Modifier::No;
    let global = &mut context.global;
    let disabled = &mut context.facts.switches.disabled;
    match statement.arg(0) {
        b"busy-polling" => global.no_effect.busy_polling = set,
        b"h2-workaround-bogus-websocket-clients" => global.h2_bogus_websocket_workaround = set,
        b"insecure-fork-wanted" => global.insecure_fork = set,
        b"insecure-setuid-wanted" => global.insecure_setuid = set,
        b"limited-quic" => global.limited_quic = true,
        b"nogetaddrinfo" => {
            global.getaddrinfo = false;
            disabled.push("GETADDRINFO");
        }
        b"noreuseport" => {
            global.reuseport = false;
            disabled.push("REUSEPORT");
        }
        b"nosplice" => {
            global.splice = false;
            disabled.push("SPLICE");
        }
        b"numa-cpu-mapping" => global.no_effect.numa_cpu_mapping = Some(set),
        b"quick-exit" => global.quick_exit = true,
        // `strict-limits` is the default; only `no` changes it.
        _ => global.strict_limits &= set,
    }
    Ok(())
}

pub(super) fn prealloc_fd(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 0)?;
    context.global.no_effect.prealloc_fd = true;
    Ok(())
}

pub(super) fn set_dumpable(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let global = &mut context.global;
    if statement.modifier == Modifier::No {
        global.set_dumpable = false;
        return Ok(());
    }
    match statement.arg(1) {
        b"" | b"on" => global.set_dumpable = true,
        b"libs" => (global.set_dumpable, global.collect_libs) = (true, true),
        b"off" => global.set_dumpable = false,
        value => {
            return Err(alert(&[
                b"'",
                statement.arg(0),
                b"' only supports 'on' and 'off' as an argument, found '",
                value,
                b"'.",
            ]));
        }
    }
    Ok(())
}

pub(super) fn external_check(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.external_check = Some(ExternalCheck::Enabled);
    match statement.arg(1) {
        b"" => {}
        b"preserve-env" => context.global.external_check = Some(ExternalCheck::PreserveEnv),
        value => {
            return Err(alert(&[
                b"'",
                statement.arg(0),
                b"' only supports 'preserve-env' as an argument, found '",
                value,
                b"'.",
            ]));
        }
    }
    Ok(())
}

pub(super) fn cluster_secret(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let secret = statement.arg(1);
    if secret.is_empty() {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' expects an ASCII string argument.",
        ]));
    }
    if context.global.cluster_secret.is_some() {
        return repeated(context, statement);
    }
    context.global.cluster_secret = Some(secret.to_vec());
    Ok(())
}

pub(super) fn anonkey(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[b"a key is expected after '", keyword, b"'."]));
    }
    if context.global.anon_key != 0 {
        return Ok(());
    }
    context.global.anon_key = u32::try_from(atol(value)).map_err(|_| {
        alert(&[
            b"'",
            keyword,
            b"' value must be within range 0-4294967295 (was '",
            value,
            b"').",
        ])
    })?;
    Ok(())
}

pub(super) fn unsupported(_: &mut Context, statement: &Statement) -> KeywordResult {
    Err(match statement.arg(0) {
        b"nbproc" => alert(&[
            b"nbproc is not supported any more since HAProxy 2.5. Threads will automatically be \
              used on multi-processor machines if available.",
        ]),
        keyword => alert(&[
            b"option '",
            keyword,
            b"' is not supported any more (tune.bufsize is used instead).",
        ]),
    })
}

pub(super) fn ssl_server_verify(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let keyword = statement.arg(0);
    context.global.ssl_server_verify = match statement.arg(1) {
        b"" => return Err(alert(&[b"'", keyword, b"' expects an integer argument."])),
        b"none" => ServerVerify::None,
        b"required" => ServerVerify::Required,
        _ => {
            return Err(alert(&[
                b"'",
                keyword,
                b"' expects 'none' or 'required' as argument.",
            ]));
        }
    };
    context.facts.switches.ssl_verify_none = context.global.ssl_server_verify == ServerVerify::None;
    Ok(())
}

pub(super) fn description(context: &mut Context, statement: &Statement) -> KeywordResult {
    if statement.arg(1).is_empty() {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' expects a string argument.",
        ]));
    }
    let words: Vec<&[u8]> = statement.args_from(1).collect();
    context.global.description = Some(words.join(&b' '));
    Ok(())
}

pub(super) fn node(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let name = statement.arg(1);
    let valid = |c: &u8| c.is_ascii_alphanumeric() || b"_-.".contains(c);
    if name.is_empty() || !name.iter().all(valid) {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' requires valid node name - non-empty string with digits(0-9), letters(A-Z, a-z), \
              dot(.), hyphen(-) or underscode(_).",
        ]));
    }
    context.global.node = Some(name.to_vec());
    Ok(())
}

/// `log` and `no log`
pub(super) fn log(context: &mut Context, statement: &Statement) -> KeywordResult {
    let words: Vec<&[u8]> = statement.args_from(0).collect();
    let delete = statement.modifier == Modifier::No;
    let mut loggers = std::mem::take(&mut context.global.loggers);
    let parsed = parse_logger(context, &words, &mut loggers, delete, None);
    context.global.loggers = loggers;
    parsed.map_err(|error| alert(&[words[0], b" : ", &error]))
}

pub(super) fn log_send_hostname(context: &mut Context, statement: &Statement) -> KeywordResult {
    if context.global.log_send_hostname.is_some() {
        return repeated(context, statement);
    }
    let name = match statement.arg(1) {
        [] => context.system.host_name(),
        name => name.to_vec(),
    };
    context.global.log_send_hostname = Some(name);
    Ok(())
}

pub(super) fn log_tag(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let tag = statement.arg(1);
    if tag.is_empty() {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' expects a tag for use in syslog.",
        ]));
    }
    context.global.log_tag = Some(tag.to_vec());
    Ok(())
}

pub(super) fn parser_pause(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    let range = || {
        alert(&[
            b"'",
            keyword,
            b"' expects a timer value between 0 and 65535 ms.",
        ])
    };
    if value.is_empty() {
        return Err(range());
    }
    too_many(statement, 1)?;
    let pause = time(context, value).map_err(|error| time_error(error, keyword, value))?;
    if pause > 65535 {
        return Err(range());
    }
    std::thread::sleep(std::time::Duration::from_millis(u64::from(pause)));
    Ok(())
}

pub(super) fn stress_level(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects a level as an argument.",
        ]));
    }
    let (level, used) = strtol(value, 10);
    match u8::try_from(level as i32).ok().filter(|&l| l <= 9) {
        Some(level) if used == value.len() => context.global.stress_level = level,
        _ => {
            return Err(alert(&[
                b"'",
                keyword,
                b"' level must be between 0 and 9 inclusive.",
            ]));
        }
    }
    Ok(())
}

/// `unix-bind [prefix p] [mode m] [uid n] [gid n] [user u] [group g]`
pub(super) fn unix_bind(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    let mut at = 1;
    while !statement.arg(at).is_empty() {
        let (option, value) = (statement.arg(at), statement.arg(at + 1));
        // -1 is C's "not set".
        let number = || Some(atol(value) as u32).filter(|&v| v != u32::MAX);
        match option {
            b"prefix" => {
                if context.global.unix_bind.prefix.is_some() {
                    context.warning(&[b" : unix-bind 'prefix' already specified. Continuing."]);
                } else if value.is_empty() {
                    return Err(alert(&[
                        b"unix_bind 'prefix' expects a path as an argument.",
                    ]));
                } else {
                    context.global.unix_bind.prefix = Some(value.to_vec());
                }
            }
            b"mode" => context.global.unix_bind.mode = strtol(value, 8).0 as u32,
            b"uid" => context.global.unix_bind.uid = number(),
            b"gid" => context.global.unix_bind.gid = number(),
            b"user" => {
                context.global.tune.looked_up_names = true;
                let uid = context
                    .system
                    .user_id(value)
                    .map_err(|_| alert(&[b"'", keyword, b"' : '", value, b"' unknown user."]))?;
                context.global.unix_bind.uid = Some(uid);
            }
            b"group" => {
                context.global.tune.looked_up_names = true;
                let gid = context
                    .system
                    .group_id(value)
                    .map_err(|_| alert(&[b"'", keyword, b"' : '", value, b"' unknown group."]))?;
                context.global.unix_bind.gid = Some(gid);
            }
            _ => {
                return Err(alert(&[
                    b"'",
                    keyword,
                    b"' only supports the 'prefix', 'mode', 'uid', 'gid', 'user' and 'group' \
                      options.",
                ]));
            }
        }
        at += 2;
    }
    Ok(())
}

pub(super) fn default_path(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (keyword, mode, directory) = (statement.arg(0), statement.arg(1), statement.arg(2));
    let state = &mut context.global.default_path;
    state.mode = match mode {
        b"current" => Mode::Current,
        b"config" => Mode::Config,
        b"parent" => Mode::Parent,
        b"origin" => Mode::Origin,
        _ => {
            let kind: &[u8] = if mode.is_empty() {
                b"missing"
            } else {
                b"unsupported"
            };
            return Err(alert(&[
                kind,
                b" default-path mode '",
                mode,
                b"' for '",
                keyword,
                b"', supported modes include 'current', 'config', 'parent', and 'origin'.",
            ]));
        }
    };
    let origin = if state.mode == Mode::Origin {
        if directory.is_empty() {
            return Err(alert(&[
                b"'",
                keyword,
                b" ",
                mode,
                b"' expects a directory as an argument.",
            ]));
        }
        Some(directory)
    } else {
        None
    };
    let applied = state.apply(context.system, context.file, origin);
    applied.map_err(|error| match origin {
        Some(origin) => alert(&[
            b"couldn't set '",
            keyword,
            b"' to origin '",
            origin,
            b"': ",
            &error,
            b".",
        ]),
        None => alert(&[
            b"couldn't set '",
            keyword,
            b"' to '",
            mode,
            b"': ",
            &error,
            b".",
        ]),
    })
}

pub(super) fn unresolvable_fqdn(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.unresolvable_server_warns = match statement.arg(1) {
        b"warn" => true,
        b"fail" => false,
        _ => {
            return Err(alert(&[
                b"'",
                statement.arg(0),
                b"' expects either 'warn' or 'fail'",
            ]));
        }
    };
    Ok(())
}

/// `filter-api default|downgrade-to-legacy`
pub(super) fn filter_api(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.filter_api_downgraded = match statement.arg(1) {
        b"" => {
            return Err(alert(&[
                b"'",
                statement.arg(0),
                b"' : expects 'default' or 'downgrade-to-legacy' as argument.\n",
            ]));
        }
        b"default" => false,
        b"downgrade-to-legacy" => true,
        other => {
            return Err(alert(&[
                b"'",
                statement.arg(0),
                b"' : unknown argument '",
                other,
                b"' (expects 'default' or 'downgrade-to-legacy')",
            ]));
        }
    };
    Ok(())
}

pub(super) fn unreliable_rules(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.on_unreliable_rules = match statement.arg(1) {
        b"warn" => UnreliableRules::Warn,
        b"notice" => UnreliableRules::Notice,
        b"ignore" => UnreliableRules::Ignore,
        _ => {
            return Err(alert(&[
                b"'",
                statement.arg(0),
                b"' expects either 'warn', 'notice' or 'ignore' as argument.",
            ]));
        }
    };
    Ok(())
}
