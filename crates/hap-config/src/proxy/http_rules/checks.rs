//! What can only be checked of rules once the proxy is complete.
//! C: action.c: check_action_rules() and the `check_ptr` of the actions

use hap_core::msg;
use std::sync::Arc;

use hap_core::number::atol;
use hap_http::error_file::{ErrorsSection, resolve_errorfiles};
use hap_sample::Expr;

use super::{Action, Body, CaptureSlot, HttpRule, Reply};
use hap_sample::logformat::LogProxy;

use crate::diag::Diagnostics;
use crate::filters::{bwlim, spoe};
use crate::global::Global;
use crate::proxy::stick::{StickTable, accepts, find_table};
use crate::proxy::{Caps, Mode, Proxy};
use crate::sections::log_profile::LogProfiles;
use crate::sections::loggers::LoggerSections;
use crate::sections::resolvers::ResolversSections;

/// The message about a rule that cannot work in `proxy`, which can do `caps`.
/// The sections whose names rules give.
#[derive(Clone, Copy)]
pub(crate) struct Sections<'a> {
    pub http_errors: &'a [ErrorsSection<Arc<Reply>>],
    pub log_profiles: &'a LogProfiles,
    pub loggers: &'a LoggerSections,
    pub resolvers: &'a ResolversSections,
    /// The tables of the `peers` sections.
    pub tables: &'a [StickTable],
}

/// `named` holds the sections rules refer to and `list` all frontends and
/// backends.
pub(crate) fn check(
    global: &Global,
    named: Sections,
    diag: &mut Diagnostics,
    list: &[Proxy],
    proxy: &Proxy,
    caps: Caps,
    rule: &HttpRule,
) -> Result<(), Vec<u8>> {
    match &rule.action {
        Action::CacheUse { .. } | Action::CacheStore(_) if proxy.caps.contains(Caps::DEF) => {
            let keyword = match rule.action {
                Action::CacheUse { .. } => "cache-use",
                _ => "cache-store",
            };
            let message = msg!(
                "'{}' rules are not supported in a defaults section",
                keyword
            );
            return Err(message);
        }
        Action::SetBandwidthLimit(rule) => bwlim::check_rule(diag, proxy, caps, rule)?,
        Action::SendSpoeGroup {
            engine,
            group,
            places,
        } => spoe::check_rule(proxy, engine, group, *places)?,
        Action::AttachSrv { server, name } => attach_server(list, proxy, server, name.is_some())?,
        Action::TrackSc {
            counter,
            key,
            table,
        } => track(list, named.tables, proxy, *counter, key, table.as_deref())?,
        Action::DoResolve { resolvers, .. } if named.resolvers.find(resolvers).is_none() => {
            return Err([
                b"Can't find resolvers section '",
                &resolvers[..],
                b"' for do-resolve action",
            ]
            .concat());
        }
        Action::SwitchToHttp { proto: Some(proto) } => {
            // The frontend side must have it for HTTP over a byte stream.
            if !matches!(proto.as_slice(), b"h1" | b"h2" | b"qmux") {
                return Err([
                    b"MUX protocol '",
                    &proto[..],
                    b"' is not compatible with the selected mode",
                ]
                .concat());
            }
        }
        Action::Deny(reply) | Action::Return(reply) | Action::Tarpit(reply) => {
            // C: http_htx.c: http_check_http_reply()
            if let Body::ErrorFiles(name) = &reply.body {
                let found = resolve_errorfiles(named.http_errors, name, reply.status, &proxy.name)?;
                if let Some(warning) = found.warning {
                    diag.warning(warning);
                }
            }
        }
        Action::Capture {
            slot: CaptureSlot::Id(id),
            ..
        } => {
            // Only frontends declare the slots.
            let response = proxy.http_request.iter().all(|r| !std::ptr::eq(r, rule));
            let (declared, set) = if response {
                (proxy.response_captures, "http-response")
            } else {
                (proxy.request_captures, "http-request")
            };
            if caps.contains(Caps::FE) && *id >= declared {
                let message = msg!(
                    "unable to find capture id '{}' referenced by {} capture rule",
                    id,
                    set
                );
                return Err(message);
            }
        }
        Action::WaitForBody {
            large_buffer: true, ..
        } if global.tune.bufsize_large == 0 => {
            let line = msg!(
                ":{}, 'tune.bufsize.large' global parameter must be set",
                rule.line
            );
            return Err([
                b"unable to use large buffers at ",
                &rule.file[..],
                line.as_slice(),
            ]
            .concat());
        }
        Action::DoLog {
            profile, loggers, ..
        } => {
            if let Some(profile) = profile {
                let Some(found) = named.log_profiles.find(profile) else {
                    return Err(
                        [b"do-log action: profile '", &profile[..], b"' is invalid"].concat()
                    );
                };
                // Nothing of a profile can be wrong before the proxy is
                // complete; this is for what diagnostic mode says.
                let id = &proxy.name;
                let about = LogProxy {
                    without_transaction: false,
                    http: proxy.mode == Mode::Http || proxy.http_upgrade,
                    defaults: caps.contains(Caps::DEF),
                    kind: proxy.type_name(),
                    id,
                };
                found.check(about, false, diag)?;
            }
            let mut names = loggers.as_deref().unwrap_or_default();
            while !names.is_empty() {
                let end = names.iter().position(|&c| c == b',').unwrap_or(names.len());
                if named.loggers.find(&names[..end]).is_none() {
                    let head = msg!(
                        "error while parsing loggers for do-log action on {} ",
                        proxy.type_name()
                    );
                    return Err([
                        head.as_slice(),
                        &proxy.name,
                        b" : no valid loggers section with '",
                        &names[..end],
                        b"' name found.\n",
                    ]
                    .concat());
                }
                names = names.get(end + 1..).unwrap_or_default();
            }
        }
        _ => {}
    }
    Ok(())
}

/// `check_trk_action()`
fn track(
    list: &[Proxy],
    shared: &[StickTable],
    proxy: &Proxy,
    counter: u32,
    key: &Expr,
    table: Option<&[u8]>,
) -> Result<(), Vec<u8>> {
    let name = table.unwrap_or(&proxy.name);
    let Some(target) = find_table(list, shared, proxy, table) else {
        let tail = msg!("' referenced by track-sc{}", counter);
        return Err([b"unable to find table '", name, tail.as_slice()].concat());
    };
    if !accepts(target.key_type, key) {
        let tail = msg!(
            "' uses a type incompatible with the 'track-sc{}' rule",
            counter
        );
        return Err([b"stick-table '", name, tail.as_slice()].concat());
    }
    Ok(())
}

/// `tcp_check_attach_srv()`
fn attach_server(list: &[Proxy], proxy: &Proxy, path: &[u8], named: bool) -> Result<(), Vec<u8>> {
    if proxy.mode != Mode::Http {
        return Err(b"attach-srv rule requires HTTP proxy mode".to_vec());
    }
    let mut parts = path.splitn(2, |&c| c == b'/');
    let backend = parts.next().unwrap_or_default();
    let server = parts.next().unwrap_or_default();
    if server.is_empty() {
        return Err([b"attach-srv rule: invalid server name '", path, b"'"].concat());
    }
    let missing = |what: &str| {
        let head = msg!("attach-srv rule: no such {} '", what);
        [head.as_slice(), backend, b"/", server, b"'"].concat()
    };
    let by_number = |name: &[u8]| name.strip_prefix(b"#").map(atol);
    let found = list.iter().find(|p| {
        p.caps.contains(Caps::BE)
            && by_number(backend).map_or(p.name == backend, |n| i64::from(p.uuid) == n)
    });
    let Some(found) = found else {
        return Err(missing("backend"));
    };
    let known = found
        .servers
        .iter()
        .find(|s| by_number(server).map_or(s.name == server, |n| i64::from(s.id) == n));
    let Some(known) = known else {
        return Err(missing("server"));
    };
    let wrong = match (named, known.pool_conn_name.is_some()) {
        (true, false) => [
            "attach-srv rule has a name argument while server '",
            "' does not use pool-conn-name; either reconfigure the server or remove the name \
             argument from this attach-srv rule",
        ],
        (false, true) => [
            "attach-srv rule has no name argument while server '",
            "' uses pool-conn-name; either add a name argument to the attach-srv rule or \
             reconfigure the server",
        ],
        _ => return Ok(()),
    };
    let [head, tail] = wrong.map(str::as_bytes);
    Err([head, backend, b"/", server, tail].concat())
}

/// Alerts about the rules of `proxy` which cannot work and returns how many.
pub(crate) fn report(diag: &mut Diagnostics, proxy: &Proxy, error: &[u8]) {
    diag.alert([b"Proxy '", &proxy.name[..], b"': ", error, b"."].concat());
}
