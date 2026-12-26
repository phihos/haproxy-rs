//! `-dK`: what the registries hold, in C's format. Every list comes from the tables the parsers use; a keyword
//! with which nothing starts is left out.

use std::fmt::Write as _;

use hap_config::diag::Diagnostics;
use hap_config::registry;
use hap_lua::api::States;
use hap_sample::args::Spec;
use hap_sample::pattern::Match;
use hap_sample::{acl, registry as samples};

use crate::master;

/// Where samples may be used, for the header of the fetch list.
const CHECKPOINTS: &[&str] = &[
    "frontend tcp-request connection rule",
    "frontend tcp-request session rule",
    "frontend tcp-request content rule",
    "frontend http-request header rule",
    "frontend http-request body rule",
    "frontend use-backend rule",
    "backend tcp-request content rule",
    "backend http-request header rule",
    "backend http-request body rule",
    "backend use-server, balance or stick-match rule",
    "server source selection",
    "backend tcp-response content rule",
    "backend http-response header rule",
    "backend http-response body rule",
    "backend stick-store rule",
    "frontend tcp-response content rule",
    "frontend http-response header rule",
    "frontend http-response body rule",
    "logs",
    "backend tcp-check rule",
    "configuration parser",
    "CLI parser",
];

const HELP: &str = "# List of supported keyword classes:
all: list all keywords
acl: ACL keywords
cfg: configuration keywords
cli: CLI keywords
cnv: sample converter keywords
flt: filter names
smp: sample fetch functions
svc: service names
";

/// The column header of the fetch list: one slanted line per checkpoint.
fn checkpoint_header() -> String {
    let count = CHECKPOINTS.len();
    let mut text = String::new();
    for bit in 0..=count + 1 {
        text.push('#');
        text.push_str(&" ".repeat((count + 1).saturating_sub(bit)));
        let columns = if bit <= count { "/ " } else { " |" };
        text.push_str(&columns.repeat(bit.min(count)));
        if bit < count {
            for index in bit..count + 2 {
                text.push(match index - bit {
                    0 => '_',
                    1 => '.',
                    _ => '-',
                });
            }
        }
        text.push(' ');
        text.push_str(CHECKPOINTS.get(bit).unwrap_or(&""));
        text.push('\n');
    }
    text
}

/// ACL keywords, with the fetch and the matching method each stands for.
fn acl_keywords() -> String {
    let mut keywords: Vec<_> = acl::keywords()
        .map(|k| (k.name, k.fetch, method_name(k.method)))
        .collect();
    keywords.sort_unstable_by_key(|k| k.0);
    let line = |(name, fetch, method)| format!("{name} = {fetch} -m {method}\n");
    keywords.into_iter().map(line).collect()
}

/// `pat_match_names`. The method of `method` is called `str` there.
fn method_name(method: Match) -> &'static str {
    match method {
        Match::Found => "found",
        Match::Bool => "bool",
        Match::Int => "int",
        Match::Ip => "ip",
        Match::Bin => "bin",
        Match::Len => "len",
        Match::Str | Match::Meth => "str",
        Match::Beg => "beg",
        Match::Sub => "sub",
        Match::Dir => "dir",
        Match::Dom => "dom",
        Match::End => "end",
        Match::Reg => "reg",
        Match::Regm => "regm",
    }
}

fn configuration(lua: Option<&States>) -> String {
    let mut text = String::new();
    for list in registry::configuration_keywords(lua) {
        text.push_str(list.heading);
        text.push('\n');
        for name in list.names {
            let _ = writeln!(text, "\t{name}");
        }
    }
    text
}

/// One command of either command line.
struct CliCommand {
    /// What C sorts by: the line in `help`, or the first word.
    order: &'static str,
    words: &'static [&'static str],
    master: bool,
    worker: bool,
    expert: bool,
    experimental: bool,
}

/// The commands of the master and of the workers (`cli_list_keywords`).
fn cli_keywords() -> String {
    let order = |usage: &'static str, words: &'static [&'static str]| match usage {
        "" => words.first().copied().unwrap_or_default(),
        usage => usage,
    };
    let mut commands: Vec<CliCommand> = hap_proxy::command_line::listed()
        .map(|c| CliCommand {
            order: order(c.usage, c.words),
            words: c.words,
            master: false,
            worker: true,
            expert: c.expert,
            experimental: c.experimental,
        })
        .collect();
    for &(words, usage) in master::applet::COMMANDS {
        match commands.iter_mut().find(|c| c.words == words) {
            Some(command) => command.master = true,
            None => commands.push(CliCommand {
                order: order(usage, words),
                words,
                master: true,
                worker: false,
                expert: false,
                experimental: false,
            }),
        }
    }
    commands.sort_by_key(|c| c.order);
    commands.dedup_by_key(|c| c.order);
    let mut text = String::new();
    for command in commands {
        for word in command.words {
            let _ = write!(text, "{word} ");
        }
        for (has, mark) in [
            (command.master, "[MASTER] "),
            (command.worker, "[WORKER] "),
            (command.expert, "[EXPERT] "),
            (command.experimental, "[EXPERIM] "),
        ] {
            if has {
                text.push_str(mark);
            }
        }
        text.push('\n');
    }
    text
}

/// `(string[,integer])`, or nothing for a keyword without arguments.
fn arguments(spec: Spec) -> String {
    let mut text = String::new();
    for (at, kind) in spec.types.iter().enumerate() {
        if at == spec.min {
            text.push('[');
        }
        if at > 0 {
            text.push(',');
        }
        text.push_str(kind.name());
    }
    if spec.types.len() > spec.min {
        text.push(']');
    }
    match text.is_empty() {
        true => text,
        false => format!("({text})"),
    }
}

/// The converters, with what each gives and what it takes.
fn converters(lua: Option<&States>) -> String {
    let scripts = lua.map_or(&[][..], |states| states.keywords().converters());
    let mut converters: Vec<_> = samples::converters()
        .filter(|c| samples::unanswered(c.name).is_none())
        .chain(scripts.iter().copied())
        .collect();
    converters.sort_unstable_by_key(|c| c.name);
    let line = |c: &samples::Conv| {
        let args = arguments(c.args);
        let (name, out, takes) = (c.name, c.output.name(), c.input.name());
        format!("{name}{args}: {out} => {takes}\n")
    };
    converters.into_iter().map(line).collect()
}

/// The fetches, each with the places it may be used at.
fn fetches(lua: Option<&States>) -> String {
    let scripts = lua.map_or(&[][..], |states| states.keywords().fetches());
    let mut fetches: Vec<_> = samples::fetches()
        .filter(|f| samples::unanswered(f.name).is_none())
        .chain(scripts.iter().copied())
        .collect();
    fetches.sort_unstable_by_key(|f| f.name);
    let mut text = checkpoint_header();
    for fetch in fetches {
        text.push_str("[ ");
        let places = fetch.places();
        for bit in 0..CHECKPOINTS.len() {
            text.push_str(if places & 1 << bit != 0 { "Y " } else { ". " });
        }
        let args = arguments(fetch.args);
        let _ = writeln!(text, "] {}{args}: {}", fetch.name, fetch.output.name());
    }
    text
}

fn filters(lua: Option<&States>) -> String {
    let filters = registry::filter_keywords(lua).into_iter();
    let line = |(scope, name): (&str, String)| format!("{name} [{scope}]\n");
    filters.map(line).collect()
}

fn services(lua: Option<&States>) -> String {
    let services = registry::service_names(lua).into_iter();
    services.map(|name| name + "\n").collect()
}

/// Prints the comma-separated `classes`. Unknown ones are ignored.
pub fn dump(classes: &[u8], lua: Option<&States>, diag: &mut Diagnostics) {
    let mut all = false;
    for class in classes.split(|&c| c == b',') {
        if class == b"help" {
            diag.print_out(HELP);
            continue;
        }
        all |= class == b"all";
        let wanted = |name: &str| all || class == name.as_bytes();
        let mut list = |name: &str, what: &str, body: &dyn Fn() -> String| {
            if wanted(name) {
                diag.print_out(format!("# List of registered {what}:\n{}", body()));
            }
        };
        list("acl", "ACL keywords", &acl_keywords);
        list("cfg", "configuration keywords", &|| configuration(lua));
        list("cli", "CLI keywords", &cli_keywords);
        list("cnv", "sample converter functions", &|| converters(lua));
        list("flt", "filter names", &|| filters(lua));
        list("smp", "sample fetch functions", &|| fetches(lua));
        list("svc", "service names", &|| services(lua));
    }
}
