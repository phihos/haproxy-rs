//! `-dK`: what the registries hold, in C's format.

use hap_config::diag::Diagnostics;
use hap_config::registry;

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

fn configuration() -> String {
    let mut text = String::new();
    for list in registry::configuration_keywords() {
        text.push_str(list.heading);
        text.push('\n');
        for name in list.names {
            text.push_str(&format!("\t{name}\n"));
        }
    }
    text
}

/// Prints the comma-separated `classes`. Unknown ones are ignored.
pub fn dump(classes: &[u8], diag: &mut Diagnostics) {
    let mut all = false;
    for class in classes.split(|&c| c == b',') {
        if class == b"help" {
            diag.print_out(HELP);
            continue;
        }
        all |= class == b"all";
        let wanted = |name: &str| all || class == name.as_bytes();
        let mut list = |name: &str, what: &str, body: fn() -> String| {
            if wanted(name) {
                diag.print_out(format!("# List of registered {what}:\n{}", body()));
            }
        };
        // Only configuration keywords are registered so far.
        list("acl", "ACL keywords", String::new);
        list("cfg", "configuration keywords", configuration);
        list("cli", "CLI keywords", String::new);
        list("cnv", "sample converter functions", String::new);
        list("flt", "filter names", String::new);
        list("smp", "sample fetch functions", checkpoint_header);
        list("svc", "service names", String::new);
    }
}
