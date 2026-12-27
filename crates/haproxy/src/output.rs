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
    let tls = concat!("rustls ", env!("BUILD_RUSTLS"));
    let libraries =
        ["Built with", "Running on"].map(|how| format!("{how} SSL library version : {tls}"));
    let fixed = [
        "SSL library supports TLS extensions : yes",
        "SSL library supports SNI : yes",
        "SSL library FIPS mode : no",
        "SSL library default verify directory : /usr/lib/ssl/certs",
        "SSL library supports : TLSv1.2 TLSv1.3",
        "QUIC: connection sock-per-conn mode support : yes",
        "QUIC: GSO emission support : yes",
        "Built with Lua version : Lua 5.4.6",
        "Built with the Prometheus exporter as a service",
        "Built with network namespace support.",
        "Built with libslz for stateless compression.",
        "Compression algorithms supported : identity(\"identity\"), deflate(\"deflate\"), \
         raw-deflate(\"deflate\"), gzip(\"gzip\")",
        "Built with transparent proxy support using: IP_TRANSPARENT IPV6_TRANSPARENT IP_FREEBIND",
        "Built with PCRE2 version : 10.42 2022-12-11",
        "PCRE2 library supports JIT : no (USE_PCRE2_JIT not set)",
        "Encrypted password support via crypt(3): yes",
        concat!("Built with Rust compiler version ", env!("BUILD_RUSTC")),
    ];
    let fixed = fixed.into_iter().map(Into::into);
    [threads]
        .into_iter()
        .chain(libraries)
        .map(Into::into)
        .chain(fixed)
        .collect()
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
         {MUX_PROTOCOLS}\n\
         Available services : prometheus-exporter\n\
         {FILTER_CLASSES}\n",
        target(),
        options = build_options().join("\n"),
        pollers = poller_text(|_| false, 0),
    )
}

/// `list_mux_proto()`: every protocol of a `proto` keyword.
const MUX_PROTOCOLS: &str = "\
Available multiplexer protocols :
(protocols marked as <default> cannot be specified using 'proto' keyword)
         h2 : mode=HTTP  side=FE|BE  mux=H2    flags=HTX|HOL_RISK|NO_UPG
       fcgi : mode=HTTP  side=BE     mux=FCGI  flags=HTX|HOL_RISK|NO_UPG
  <default> : mode=SPOP  side=BE     mux=SPOP  flags=HOL_RISK|NO_UPG
       spop : mode=SPOP  side=BE     mux=SPOP  flags=HOL_RISK|NO_UPG
       qmux : mode=HTTP  side=FE|BE  mux=QMUX  flags=HTX|NO_UPG
       quic : mode=HTTP  side=FE|BE  mux=QUIC  flags=HTX|NO_UPG|FRAMED
  <default> : mode=HTTP  side=FE|BE  mux=H1    flags=HTX
         h1 : mode=HTTP  side=FE|BE  mux=H1    flags=HTX|NO_UPG
  <default> : mode=TCP   side=FE|BE  mux=PASS  flags=
       none : mode=TCP   side=FE|BE  mux=PASS  flags=NO_UPG
";

/// `list_filter_classes()`
pub const FILTER_CLASSES: &str = "\
Available filter classes :
\ttrace, cache-store, decomp-req, decomp-res, spoe, lua, http-comp-req, http-comp-res, \
bwlim-in, bwlim-out, fcgi
";

/// `FD_SETSIZE`, up to which `select()` works.
const FD_SETSIZE: u64 = 1024;

/// `list_pollers()`: the pollers best first, those turned `off` last. `maxsock`
/// is 0 while it is not known.
pub fn poller_text(off: impl Fn(&str) -> bool, maxsock: u64) -> String {
    // In the order in which C registers them.
    const POLLERS: [(&str, &str, u32); 3] = [
        ("SELECT", "select", 150),
        ("POLL", "poll", 200),
        ("EPOLL", "epoll", 300),
    ];
    let mut pollers = POLLERS.map(|(switch, name, pref)| {
        let pref = if off(switch) { 0 } else { pref };
        let ok = switch != "SELECT" || maxsock <= FD_SETSIZE;
        (name, pref, ok)
    });
    pollers.sort_by_key(|&(_, pref, _)| std::cmp::Reverse(pref));
    let mut text = String::from("Available polling systems :\n");
    for (name, pref, ok) in pollers {
        let pref = match pref {
            0 => "disabled, ".to_string(),
            _ => format!("pref={pref:3}, "),
        };
        let result = if ok { "OK" } else { "FAILED" };
        text.push_str(&format!(" {name:>10} : {pref} test result {result}\n"));
    }
    let usable = pollers.iter().filter(|p| p.1 > 0 && p.2).count();
    let best = pollers.iter().find(|p| p.2).map_or("none", |p| p.0);
    let count = pollers.len();
    text.push_str(&format!(
        "Total: {count} ({usable} usable), will use {best}.\n"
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
    fn pollers_as_c_lists_them() {
        let all = poller_text(|_| false, 0);
        assert!(all.contains("      epoll : pref=300,  test result OK\n       poll"));
        assert!(all.ends_with("Total: 3 (3 usable), will use epoll.\n"));
        let off = |name: &str| name == "EPOLL" || name == "POLL";
        assert_eq!(
            poller_text(off, 20000),
            "Available polling systems :\n     select : pref=150,  test result FAILED\n       \
             poll : disabled,  test result OK\n      epoll : disabled,  test result OK\n\
             Total: 3 (0 usable), will use poll.\n"
        );
    }
}
