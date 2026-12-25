//! Converters that act on what else is going on.
//! C: sample.c: sample_conv_debug, sample_conv_when

use crate::args::{Arg, ArgType, Args, Spec};
use crate::context::{Condition, Context};
use crate::expr::ParseEnv;
use crate::registry::{Conv, new_conv as conv};
use crate::sample::{Sample, SmpType as T};

pub(super) const TABLE: &[Conv] = &[
    conv(
        "debug",
        Spec {
            min: 0,
            types: &[ArgType::Str, ArgType::Str],
        },
        Some(check_debug),
        T::Any,
        T::Same,
        debug,
    ),
    conv(
        "when",
        Spec {
            min: 1,
            types: &[ArgType::Str, ArgType::Str, ArgType::Str],
        },
        Some(check_when),
        T::Any,
        T::Any,
        when,
    ),
];

/// Leaves the prefix and the name of the sink.
fn check_debug(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    let prefix = args.str_at(0).unwrap_or_default().to_vec();
    let sink = args.str_at(1).unwrap_or(b"buf0").to_vec();
    env.sinks.push((sink.clone(), env.line));
    *args = vec![Arg::Str(prefix), Arg::Str(sink)];
    Ok(())
}

/// Shows the value in a sink and passes it on.
fn debug(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let prefix = args.str_at(0).unwrap_or_default();
    let mut line = b"[debug] ".to_vec();
    line.extend(prefix.iter().take_while(|&&c| c != 0));
    line.extend_from_slice(format!(": type={} ", smp.data.kind().name()).as_bytes());
    let mut shown = smp.data.clone();
    if shown.convert(T::Str) {
        line.push(b'<');
        let printable = |&c: &u8| {
            if c.is_ascii_graphic() || c == b' ' {
                c
            } else {
                b'.'
            }
        };
        line.extend(shown.bytes().iter().map(printable));
        line.push(b'>');
    } else {
        line.extend_from_slice(b"(undisplayable)");
    }
    line.truncate(ctx.bufsize());
    ctx.debug_event(args.str_at(1).unwrap_or(b"buf0"), &line);
    true
}

const CONDITIONS: [&str; 7] = [
    "stopping",
    "normal",
    "error",
    "forwarded",
    "toapplet",
    "processed",
    "acl",
];

/// Turns `([!]<condition>[,<acl>])` into the negation, the number of the
/// condition and the ACL.
fn check_when(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    let word = args.str_at(0).unwrap_or_default();
    let (negated, word) = match word.strip_prefix(b"!") {
        Some(rest) => (true, rest),
        None => (false, word),
    };
    let Some(which) = CONDITIONS.iter().position(|c| c.as_bytes() == word) else {
        return Err(format!(
            "expects a supported keyword among {{{}}} but got '{}'",
            CONDITIONS.join(","),
            String::from_utf8_lossy(word)
        ));
    };
    let mut out = vec![Arg::Sint(negated.into()), Arg::Sint(which as i64)];
    if CONDITIONS[which] == "acl" {
        let Some(name) = args.str_at(1).filter(|n| !n.is_empty()) else {
            return Err("'acl' selector requires an extra argument with the ACL name".to_string());
        };
        let acl = crate::acl::find_or_default(name, env)
            .map_err(|_| format!("ACL '{}' not found", String::from_utf8_lossy(name)))?;
        let condition = crate::acl::Condition {
            use_bits: acl.use_bits(),
            places: acl.places(),
            suites: vec![vec![crate::acl::Term {
                acl,
                negated: false,
            }]],
            ..crate::acl::Condition::default()
        };
        out.push(Arg::Acls(std::sync::Arc::new(condition)));
    }
    *args = out;
    Ok(())
}

/// The state of the stream a `when` asks about, from its checked arguments.
/// `stopping` and `acl` are not states of the stream.
pub(crate) fn condition_of(conv: &Conv, args: &[Arg]) -> Option<&'static str> {
    if conv.name != "when" {
        return None;
    }
    let which = usize::try_from(args.sint_at(1)?).ok()?;
    CONDITIONS
        .get(which)
        .copied()
        .filter(|&c| c != "stopping" && c != "acl")
}

/// Passes the value only if the condition holds.
fn when(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let mut negated = args.sint_at(0) == Some(1);
    let which = args
        .sint_at(1)
        .and_then(|i| CONDITIONS.get(usize::try_from(i).ok()?));
    let holds = match which.copied() {
        Some("stopping") => ctx.stopping(),
        Some("normal") => {
            negated = !negated;
            ctx.condition(Condition::Error)
        }
        Some("error") => ctx.condition(Condition::Error),
        Some("forwarded") => ctx.condition(Condition::Forwarded),
        Some("toapplet") => ctx.condition(Condition::Applet),
        Some("processed") => {
            ctx.condition(Condition::Forwarded) || ctx.condition(Condition::Applet)
        }
        Some("acl") => match args.get(2) {
            Some(Arg::Acls(condition)) => condition.test(smp.opt, ctx) == crate::acl::Test::Pass,
            _ => false,
        },
        _ => false,
    };
    holds != negated
}
