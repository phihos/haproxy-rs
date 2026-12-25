//! The line that opens a section, and the dispatch of the lines in it.
//! C: cfgparse-listen.c: cfg_parse_listen()

use hap_core::text::invalid_name_char;

use super::checks::Protocol;
use super::{Caps, Current, Proxy, Timeouts, keywords};
use crate::diag::ErrorCode;
use crate::parse::{Context, Statement};

pub(super) fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    let (section, caps) = match statement.arg(0) {
        b"listen" => ("listen", Caps::LISTEN),
        b"frontend" => ("frontend", Caps::FE),
        b"backend" => ("backend", Caps::BE),
        b"defaults" => ("defaults", Caps::LISTEN | Caps::DEF),
        _ => return keywords::dispatch(context, statement),
    };
    open(context, statement, section, caps)
}

fn lossy(text: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(text)
}

/// `file:line` of a section, as messages name it.
fn place(file: &[u8], line: u32) -> String {
    format!("{}:{line}", lossy(file))
}

pub(super) fn open(
    context: &mut Context,
    statement: &Statement,
    section: &'static str,
    caps: Caps,
) -> ErrorCode {
    context.proxies.close();
    let mut status = ErrorCode::empty();
    let (first, second, third) = (statement.arg(1), statement.arg(2), statement.arg(3));
    let is_defaults = caps.contains(Caps::DEF);

    if !is_defaults {
        if first.is_empty() {
            context.alert(&[b" : '", section.as_bytes(), b"' expects an <id> argument"]);
            return ErrorCode::ALERT | ErrorCode::ABORT;
        }
        if let Some(at) = invalid_name_char(first) {
            context.alert(&[
                b" : character '",
                &first[at..=at],
                b"' is not permitted in '",
                section.as_bytes(),
                b"' name '",
                first,
                b"'.",
            ]);
            status |= ErrorCode::ALERT_FATAL;
        }
        let proxies = &context.proxies;
        let found = caps
            .contains(Caps::FE)
            .then(|| proxies.find(first, Caps::FE))
            .flatten()
            .or_else(|| {
                caps.contains(Caps::BE)
                    .then(|| proxies.find(first, Caps::BE))
                    .flatten()
            });
        let found = found.map(|at| &proxies.list[at]).or_else(|| {
            let forward = context.sections.log_forwards.find(first);
            forward
                .filter(|_| caps.contains(Caps::FE))
                .map(|f| &*f.proxy)
        });
        if let Some(other) = found {
            let other = format!(
                "{} '{}' declared at {}.",
                other.type_name(),
                lossy(&other.name),
                place(&other.file, other.line)
            );
            collision(context, caps, first, &other);
            status |= ErrorCode::ALERT_FATAL;
        }
        if !second.is_empty() && (third.is_empty() || second != b"from") {
            if caps.contains(Caps::FE) {
                context.alert(&[b" : please use the 'bind' keyword for listening addresses."]);
            } else {
                context.alert(&[
                    b" : '",
                    section.as_bytes(),
                    b"' cannot handle unexpected argument '",
                    second,
                    b"'.",
                ]);
            }
            return status | ErrorCode::ALERT_FATAL;
        }
        if too_many(context, statement, 3) {
            return status | ErrorCode::ALERT_FATAL;
        }
    }

    if let Some(forward) = context.sections.log_forwards.find(first) {
        let other = format!(
            "log forward section '{}' declared at {}.",
            lossy(first),
            place(&forward.proxy.file, forward.proxy.line)
        );
        collision(context, caps, first, &other);
        status |= ErrorCode::ALERT_FATAL;
    }

    // A named `defaults` hides an earlier one of the same name.
    let mut previous = None;
    if is_defaults {
        context.proxies.last_defaults = None;
        if !first.is_empty()
            && let Some(at) = find_defaults(context, first)
        {
            let existing = &mut context.proxies.defaults[at];
            let declared = place(&existing.proxy.file, existing.proxy.line);
            if existing.explicit {
                let message = format!(
                    "Parsing [{}:{}]: defaults '{}' has the same name as another defaults section \
                     declared at {declared} which was explicitly referenced hence cannot be \
                     replaced. Please remove or rename one of the offending defaults section.",
                    lossy(context.file),
                    context.line,
                    lossy(first),
                );
                context.diag.alert(message);
                return status | ErrorCode::ALERT | ErrorCode::ABORT;
            }
            previous = Some((existing.proxy.file.clone(), existing.proxy.line));
            existing.hidden = true;
        }
    }

    // Names are shared between proxies and defaults sections.
    let other = context
        .proxies
        .find(first, Caps::empty())
        .map(|at| &context.proxies.list[at])
        .or_else(|| context.sections.log_forwards.find(first).map(|f| &*f.proxy))
        .or_else(|| {
            (!is_defaults)
                .then(|| find_defaults(context, first))
                .flatten()
                .map(|at| &*context.proxies.defaults[at].proxy)
        })
        .filter(|_| !first.is_empty())
        .map(|other| {
            format!(
                "{} '{}' declared at {}. This is no longer supported as of 3.3. Please rename one \
                 or the other.",
                other.type_name(),
                lossy(&other.name),
                place(&other.file, other.line)
            )
        });
    if let Some(other) = other {
        collision(context, caps, first, &other);
        return status | ErrorCode::ALERT | ErrorCode::ABORT;
    }

    // `defaults from x` has no name.
    let (name, from_at) =
        if is_defaults && first == b"from" && !second.is_empty() && third.is_empty() {
            (&b""[..], 1)
        } else {
            (first, 2)
        };

    let defaults = if statement.arg(from_at) == b"from" {
        let wanted = statement.arg(from_at + 1);
        let Some(at) = find_defaults(context, wanted) else {
            context.alert(&[
                b" : defaults section '",
                wanted,
                b"' not found for ",
                caps.type_name().as_bytes(),
                b" '",
                name,
                b"'.",
            ]);
            return status | ErrorCode::ALERT | ErrorCode::ABORT;
        };
        let entry = &context.proxies.defaults[at];
        let (file, line) = (entry.proxy.file.clone(), entry.proxy.line);
        if let Some((previous_file, previous_line)) = entry.previous.clone() {
            let found = format!(
                "' referenced by {} '{}' exists at least at {} and {}.",
                caps.type_name(),
                lossy(name),
                place(&file, line),
                place(&previous_file, previous_line)
            );
            context.alert(&[
                b" : ambiguous defaults section name '",
                wanted,
                found.as_bytes(),
            ]);
            status |= ErrorCode::ALERT_FATAL;
        }
        if let Some(bad) = invalid_name_char(wanted) {
            let found = format!(" (section found at {}).", place(&file, line));
            context.alert(&[
                b" : character '",
                wanted.get(bad..=bad).unwrap_or_default(),
                b"' is not permitted in defaults section name '",
                wanted,
                b"' when designated by its name",
                found.as_bytes(),
            ]);
            status |= ErrorCode::ALERT_FATAL;
        }
        context.proxies.defaults[at].explicit = true;
        Some(at)
    } else if is_defaults {
        None
    } else {
        let last = context.proxies.last_defaults;
        if let Some(at) = last {
            context.proxies.defaults[at].implicit = true;
        }
        last
    };

    if let Some(at) = defaults {
        let entry = &context.proxies.defaults[at];
        if entry.explicit && entry.implicit {
            let text = format!(
                "' (declared at {}) is explicitly referenced by another proxy and implicitly used \
                 here. To avoid any ambiguity don't mix both usage. Add a last defaults section \
                 not explicitly used or always use explicit references.",
                place(&entry.proxy.file, entry.proxy.line)
            );
            let other = entry.proxy.name.clone();
            context.warning(&[b" : defaults section '", &other, text.as_bytes()]);
            status |= ErrorCode::WARN;
        }
    }

    let mut proxy = Proxy::new(name, caps, context.global.startup.max_per_proxy);
    proxy.file = context.file.to_vec();
    proxy.line = context.line;
    let mut inherited = (!is_defaults).then(Timeouts::default);
    if let Some(at) = defaults {
        let from = context.proxies.defaults[at].proxy.clone();
        inherited = inherited.map(|_| from.timeouts);
        proxy.inherit(&from);
        let shared = share_rules(context, &mut proxy, at)
            .and_then(|()| share_filters(context, &mut proxy, at));
        if let Err(message) = shared {
            context.alert(&[b": ", message.as_bytes(), b"."]);
            status |= ErrorCode::ALERT | ErrorCode::ABORT;
        }
    }
    context.proxies.current = Some(Current {
        proxy,
        section,
        inherited,
        previous,
    });
    status
}

fn collision(context: &mut Context, caps: Caps, name: &[u8], other: &str) {
    let head = format!(
        "Parsing [{}:{}]: {} '",
        lossy(context.file),
        context.line,
        caps.type_name()
    );
    let message = [
        head.as_bytes(),
        name,
        b"' has the same name as ",
        other.as_bytes(),
    ]
    .concat();
    context.diag.alert(message);
}

fn find_defaults(context: &Context, name: &[u8]) -> Option<usize> {
    if name.is_empty() {
        return None;
    }
    context
        .proxies
        .defaults
        .iter()
        .position(|d| !d.hidden && d.proxy.name == name)
}

/// The rules of a defaults section are not copied: the proxy refers to them
/// (`proxy_ref_defaults()`).
fn share_rules(context: &mut Context, proxy: &mut Proxy, at: usize) -> Result<(), String> {
    let entry = &mut context.proxies.defaults[at];
    let from = &entry.proxy;
    let captures = from.request_captures > 0 || from.response_captures > 0;
    if proxy.caps.contains(Caps::BE) && captures {
        return Err(format!(
            "backend or defaults sections cannot inherit from a defaults section defining \
             captures (defaults section at {})",
            place(&from.file, from.line)
        ));
    }
    // C: proxy_ref_defaults(): checks with rules of their own keep it too.
    let checks = context.proxies.rulesets.protocol(from.checks.rules) != Protocol::None;
    entry.referenced |= checks && proxy.caps == Caps::BE;
    if !from.has_rules() {
        return Ok(());
    }
    let declared = place(&from.file, from.line);
    if proxy.caps.contains(Caps::DEF) {
        return Err(format!(
            "a defaults section cannot inherit from a defaults section defining TCP/HTTP rules \
             (defaults section at {declared})"
        ));
    }
    if proxy.caps.contains(Caps::LISTEN) {
        return Err(
            "a listen section cannot inherit from a defaults section defining TCP/HTTP rules"
                .to_string(),
        );
    }
    if entry.shared_with != Caps::LISTEN && entry.shared_with != proxy.caps {
        return Err(format!(
            "frontends and backends cannot inherit from the same defaults section if it defines \
             TCP/HTTP rules (defaults section at {declared})"
        ));
    }
    let on_connections = !from.tcp.connection.is_empty() || !from.tcp.session.is_empty();
    if !proxy.caps.contains(Caps::FE) && on_connections {
        return Err(format!(
            "a backend section cannot inherit from a defaults section defining \
             'tcp-request connection' or 'tcp-request session' rules (defaults section at \
             {declared})"
        ));
    }
    if !proxy.caps.contains(Caps::BE) && !from.tcp.response.is_empty() {
        return Err(format!(
            "a frontend section cannot inherit from a defaults section defining \
             'tcp-response content' rules (defaults section at {declared})"
        ));
    }
    entry.shared_with = proxy.caps;
    entry.referenced = true;
    proxy.rules_from = Some(entry.proxy.clone());
    Ok(())
}

/// Proxies take over the filter instances of their defaults section, which
/// binds it to their kind as rules do (`proxy_ref_defaults()`).
fn share_filters(context: &mut Context, proxy: &mut Proxy, at: usize) -> Result<(), String> {
    let entry = &mut context.proxies.defaults[at];
    let from = &entry.proxy;
    if from.filters.has_directives() {
        let declared = place(&from.file, from.line);
        let refused = |what: &str| {
            Err(format!(
                "{what} from a defaults section defining filter directives (defaults section \
                 at {declared})"
            ))
        };
        if proxy.caps.contains(Caps::DEF) {
            return refused("a defaults section cannot inherit");
        }
        if proxy.caps.contains(Caps::LISTEN) {
            return refused("a listen section cannot inherit");
        }
        if entry.shared_with != Caps::LISTEN && entry.shared_with != proxy.caps {
            return Err(format!(
                "frontends and backends cannot inherit from the same defaults section if it \
                 defines filter directives (defaults section at {declared})"
            ));
        }
        entry.shared_with = proxy.caps;
    }
    proxy.filters.inherit(&from.filters);
    proxy.compression.clone_from(&from.compression);
    proxy.decompression.clone_from(&from.decompression);
    Ok(())
}

/// `alertif_too_many_args()`
pub(super) fn too_many(context: &mut Context, statement: &Statement, max: usize) -> bool {
    let extra = statement.arg(max + 1);
    if extra.is_empty() {
        return false;
    }
    context.alert(&[
        b" : '",
        statement.arg(0),
        b"' cannot handle unexpected argument '",
        extra,
        b"'.",
    ]);
    true
}
