//! Version, usage and build information, laid out as C prints them.

use hap_config::global::{MAX_GROUPS, MAX_THREADS};
use hap_core::{features, version};

use crate::process;

/// Default settings of C that `-vv` shows.
const BUFSIZE: u32 = 16384;
const MAXREWRITE: u32 = 1024;
const MAXPOLLEVENTS: u32 = 200;

/// `-v`
pub fn version_text() -> String {
    let mut text = format!(
        "HAProxy version {} {} - https://haproxy.org/\n{}\nKnown bugs: {}\n",
        version::version(),
        version::date(),
        version::PRODUCT_STATUS,
        version::bugs_url(),
    );
    if let Some(system) = process::system() {
        text.push_str(&format!("Running on: {system}\n"));
    }
    text
}

fn target() -> &'static str {
    if cfg!(target_env = "musl") {
        "linux-musl"
    } else {
        "linux-glibc"
    }
}

/// The lines of `-vv` about how the program was built, which `show dev` has
/// too.
pub fn build_options() -> Vec<std::borrow::Cow<'static, str>> {
    let threads = format!(
        "Built with multi-threading support (MAX_TGROUPS={MAX_GROUPS}, MAX_THREADS={MAX_THREADS}, \
         default={}).",
        process::cpus_at_boot()
    );
    let fixed = [
        concat!("Built with Rust compiler version ", env!("BUILD_RUSTC")),
        "Built with the Prometheus exporter as a service",
        "Built with libslz for stateless compression.",
        "Compression algorithms supported : identity(\"identity\"), deflate(\"deflate\"), \
         raw-deflate(\"deflate\"), gzip(\"gzip\")",
        "Built with PCRE2 version : 10.42 2022-12-11",
        "PCRE2 library supports JIT : no (USE_PCRE2_JIT not set)",
    ];
    let fixed = fixed.into_iter().map(Into::into);
    [threads.into()].into_iter().chain(fixed).collect()
}

/// What `-vv` adds to `-v`. Only what works is listed.
pub fn build_text(detected: &[&str]) -> String {
    let features = features::list();
    let detected: String = detected.iter().map(|name| format!(" +{name}")).collect();
    let compiler = env!("BUILD_RUSTC");
    format!(
        "Build options : \n  TARGET  = {}\n  CC      = {compiler}\n  CFLAGS  = \n  OPTIONS = \n  \
         DEBUG   = \n\n\
         Feature list : {features}\n\
         Detected feature list :{detected}\n\n\
         Default settings :\n  \
         bufsize = {BUFSIZE}, maxrewrite = {MAXREWRITE}, maxpollevents = {MAXPOLLEVENTS}\n\n\
         {options}\n\n\
         {pollers}\n\
         Available multiplexer protocols :\n\
         (protocols marked as <default> cannot be specified using 'proto' keyword)\n\n\
         Available services : prometheus-exporter\n\n\
         Available filter classes :\n\thttp-comp-req, http-comp-res\n\n",
        target(),
        options = build_options().join("\n"),
        pollers = poller_text(features::has),
    )
}

/// `list_pollers()`: the pollers `has` says work, best first.
pub fn poller_text(has: fn(&str) -> bool) -> String {
    const POLLERS: [(&str, &str, u32); 2] = [("EPOLL", "epoll", 300), ("POLL", "poll", 200)];
    let working: Vec<_> = POLLERS.iter().filter(|p| has(p.0)).collect();
    let mut text = String::from("Available polling systems :\n");
    for (_, name, pref) in &working {
        text.push_str(&format!(" {name:>10} : pref={pref:3},  test result OK\n"));
    }
    let count = working.len();
    let best = working.first().map_or("none", |p| p.1);
    text.push_str(&format!(
        "Total: {count} ({count} usable), will use {best}.\n"
    ));
    text
}

/// The usage text, printed to standard error after the version.
pub fn usage_text(program: &[u8], maxpconn: i64) -> Vec<u8> {
    let options = format!(
        " [-f <cfgfile|cfgdir>]* [ -vdVD ] [ -n <maxconn> ] [ -N <maxpconn> ]
        [ -p <pidfile> ] [ -m <max megs> ] [ -C <dir> ] [-- <cfgfile>*]
        -v displays version ; -vv shows known build options.
        -vq/-vqs/-vqb only displays version, short version, branch.
        -d sets debug mode ; -dd dumpable mode ; -db disables background mode.
        -dM[<byte>,help,...] debug memory (default: poison with <byte>/0x50)
        -dt activate traces on stderr; see '-dt help'
        -V enters verbose mode (disables quiet mode)
        -D goes daemon ; -C changes to <dir> before loading files.
        -W master-worker mode.
        -Ws master-worker mode with systemd notify support.
        -q quiet mode : don't display messages
        -c check mode : only check config files and exit
        -cc check condition : evaluate a condition and exit
        -4 force resolvers to consider IPv4 responses only
        -n sets the maximum total # of connections (uses ulimit -n)
        -m limits the usable amount of memory (in MB)
        -N sets the default, per-proxy maximum # of connections ({maxpconn})
        -L set local peer name (default to hostname)
        -p writes pids of all children to this file
        -dC[[key],line] display the configuration file, if there is a key, the file will be anonymised
        -de disables epoll() usage even when available
        -dp disables poll() usage even when available
        -dS disables splice usage (broken on old kernels)
        -dG disables getaddrinfo() usage
        -dR disables SO_REUSEPORT usage
        -dL dumps loaded object files after config checks
        -dA[file] collects libs into a tar file at <file>
        -dc dumps the list of selected and evicted CPUs
        -dH{{class[,...]}} dump HTTP settings
        -dK{{class[,...]}} dump registered keywords (use 'help' for list)
        -dr ignores server address resolution failures
        -dV disables SSL verify on servers side
        -dW fails if any warning is emitted
        -dD diagnostic mode : warn about suspicious configuration statements
        -dF disable fast-forward
        -dI enable insecure fork
        -dZ disable zero-copy forwarding
        -dT disable kTLS
        -sf/-st [pid ]* finishes/terminates old pids.
        -x <unix_socket> get listening sockets from a unix socket
        -S <bind>[,<bind options>...] new master CLI

"
    );
    [&b"Usage : "[..], program, options.as_bytes()].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_working_pollers_are_listed() {
        assert_eq!(
            poller_text(|_| false),
            "Available polling systems :\nTotal: 0 (0 usable), will use none.\n"
        );
        assert!(poller_text(|name| name == "EPOLL").contains("      epoll : pref=300,  test"));
    }
}
