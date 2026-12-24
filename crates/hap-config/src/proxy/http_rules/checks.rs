//! What can only be checked of rules once the proxy is complete.
//! C: action.c: check_action_rules() and the `check_ptr` of the actions

use std::sync::Arc;

use hap_http::error_file::{ErrorsSection, resolve_errorfiles};

use super::{Action, Body, CaptureSlot, HttpRule, Reply};
use crate::diag::Diagnostics;
use crate::global::Global;
use crate::proxy::{Caps, Proxy};

/// The message about a rule that cannot work in `proxy`.
pub(crate) fn check(
    global: &Global,
    sections: &[ErrorsSection<Arc<Reply>>],
    diag: &mut Diagnostics,
    proxy: &Proxy,
    rule: &HttpRule,
) -> Result<(), Vec<u8>> {
    match &rule.action {
        Action::Deny(reply) | Action::Return(reply) | Action::Tarpit(reply) => {
            // C: http_htx.c: http_check_http_reply()
            if let Body::ErrorFiles(name) = &reply.body {
                let found = resolve_errorfiles(sections, name, reply.status, &proxy.name)?;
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
            if proxy.caps.contains(Caps::FE) && *id >= declared {
                let message =
                    format!("unable to find capture id '{id}' referenced by {set} capture rule");
                return Err(message.into_bytes());
            }
        }
        Action::WaitForBody {
            large_buffer: true, ..
        } if global.tune.bufsize_large == 0 => {
            let line = format!(
                ":{}, 'tune.bufsize.large' global parameter must be set",
                rule.line
            );
            return Err([
                b"unable to use large buffers at ",
                &rule.file[..],
                line.as_bytes(),
            ]
            .concat());
        }
        // There are no `log-profile` and `loggers` sections yet.
        Action::DoLog {
            profile: Some(profile),
            ..
        } => {
            return Err([b"do-log action: profile '", &profile[..], b"' is invalid"].concat());
        }
        Action::DoLog {
            loggers: Some(loggers),
            ..
        } if !loggers.is_empty() => {
            let first = loggers.split(|&c| c == b',').next().unwrap_or_default();
            let head = format!(
                "error while parsing loggers for do-log action on {} ",
                proxy.type_name()
            );
            return Err([
                head.as_bytes(),
                &proxy.name,
                b" : no valid loggers section with '",
                first,
                b"' name found.\n",
            ]
            .concat());
        }
        _ => {}
    }
    Ok(())
}

/// Alerts about the rules of `proxy` which cannot work and returns how many.
pub(crate) fn report(diag: &mut Diagnostics, proxy: &Proxy, error: &[u8]) {
    diag.alert([b"Proxy '", &proxy.name[..], b"': ", error, b"."].concat());
}
