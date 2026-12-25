//! One pass over all configuration files, with the variables C defines for it
//! (C's `read_cfg()`).

use crate::diag::{Diagnostics, ErrorCode};
use crate::env::Environment;
use crate::load::{ConfigFile, Reported};
use crate::parse::Parser;

/// Variables that exist while files are read, and whether they are removed
/// afterwards.
const DEFINED: &[(&str, &str, bool)] = &[
    (
        "HAPROXY_HTTP_LOG_FMT",
        "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc \
         %sq/%bq %hr %hs %{+Q}r",
        true,
    ),
    (
        "HAPROXY_HTTP_CLF_LOG_FMT",
        "%{+Q}o %{-Q}ci - - [%trg] %r %ST %B \"\" \"\" %cp %ms %ft %b %s %TR %Tw %Tc %Tr %Ta %tsc \
         %ac %fc %bc %sc %rc %sq %bq %CC %CS %hrl %hsl",
        true,
    ),
    (
        "HAPROXY_HTTPS_LOG_FMT",
        "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc \
         %sq/%bq %hr %hs %{+Q}r %[fc_err]/%[ssl_fc_err,hex]/%[ssl_c_err]/%[ssl_c_ca_err]/\
         %[ssl_fc_is_resumed] %[ssl_fc_sni]/%sslv/%sslc",
        true,
    ),
    (
        "HAPROXY_TCP_LOG_FMT",
        "%ci:%cp [%t] %ft %b/%s %Tw/%Tc/%Tt %B %ts %ac/%fc/%bc/%sc/%rc %sq/%bq",
        true,
    ),
    (
        "HAPROXY_TCP_CLF_LOG_FMT",
        "%{+Q}o %{-Q}ci - - [%T] \"TCP \" 000 %B \"\" \"\" %cp %ms %ft %b %s %Th %Tw %Tc %Tt %U \
         %ts-- %ac %fc %bc %sc %rc %sq %bq \"\" \"\" ",
        true,
    ),
    (
        "HAPROXY_KEYLOG_FC_LOG_FMT",
        "CLIENT_RANDOM %[ssl_fc_client_random,hex] %[ssl_fc_session_key,hex]\n\
         CLIENT_EARLY_TRAFFIC_SECRET %[ssl_fc_client_random,hex] %[ssl_fc_client_early_traffic_secret]\n\
         CLIENT_HANDSHAKE_TRAFFIC_SECRET %[ssl_fc_client_random,hex] %[ssl_fc_client_handshake_traffic_secret]\n\
         SERVER_HANDSHAKE_TRAFFIC_SECRET %[ssl_fc_client_random,hex] %[ssl_fc_server_handshake_traffic_secret]\n\
         CLIENT_TRAFFIC_SECRET_0 %[ssl_fc_client_random,hex] %[ssl_fc_client_traffic_secret_0]\n\
         SERVER_TRAFFIC_SECRET_0 %[ssl_fc_client_random,hex] %[ssl_fc_server_traffic_secret_0]\n\
         EXPORTER_SECRET %[ssl_fc_client_random,hex] %[ssl_fc_exporter_secret]\n\
         EARLY_EXPORTER_SECRET %[ssl_fc_client_random,hex] %[ssl_fc_early_exporter_secret]",
        false,
    ),
    (
        "HAPROXY_KEYLOG_BC_LOG_FMT",
        "CLIENT_RANDOM %[ssl_bc_client_random,hex]  %[ssl_bc_session_key,hex]\n\
         CLIENT_EARLY_TRAFFIC_SECRET %[ssl_bc_client_random,hex] %[ssl_bc_client_early_traffic_secret]\n\
         CLIENT_HANDSHAKE_TRAFFIC_SECRET %[ssl_bc_client_random,hex] %[ssl_bc_client_handshake_traffic_secret]\n\
         SERVER_HANDSHAKE_TRAFFIC_SECRET %[ssl_bc_client_random,hex] %[ssl_bc_server_handshake_traffic_secret]\n\
         CLIENT_TRAFFIC_SECRET_0 %[ssl_bc_client_random,hex] %[ssl_bc_client_traffic_secret_0]\n\
         SERVER_TRAFFIC_SECRET_0 %[ssl_bc_client_random,hex] %[ssl_bc_server_traffic_secret_0]\n\
         EXPORTER_SECRET %[ssl_bc_client_random,hex] %[ssl_bc_exporter_secret]\n\
         EARLY_EXPORTER_SECRET %[ssl_bc_client_random,hex] %[ssl_bc_early_exporter_secret]",
        false,
    ),
];

/// Parses all files. An error that keeps the process from starting has been
/// reported when `Err` is returned.
pub fn read(
    files: &[ConfigFile],
    parser: &mut Parser,
    env: &mut Environment,
    diag: &mut Diagnostics,
    discovery: bool,
) -> Result<(), Reported> {
    for &(name, value, _) in DEFINED {
        let _ = env.set(name.as_bytes(), value.as_bytes(), true);
    }
    let _ = env.set(
        b"HAPROXY_BRANCH",
        hap_core::version::branch().as_bytes(),
        true,
    );

    let mut errors = ErrorCode::empty();
    for file in files {
        let status = parser
            .parse(&file.name, &file.content, env, diag, discovery)
            .ok_or(Reported)?;
        if status.intersects(ErrorCode::ABORT | ErrorCode::FATAL) {
            diag.alert([&b"Error(s) found in configuration file : "[..], &file.name].concat());
        }
        errors |= status;
        if errors.contains(ErrorCode::ABORT) {
            return Err(Reported);
        }
    }

    for &(name, _, temporary) in DEFINED {
        if temporary {
            let _ = env.unset(name.as_bytes());
        }
    }
    if errors.contains(ErrorCode::FATAL) {
        diag.alert("Fatal errors found in configuration.");
        return Err(Reported);
    }
    let names: Vec<&[u8]> = files.iter().map(|f| f.name.as_slice()).collect();
    let _ = env.set(b"HAPROXY_CFGFILES", &names.join(&b';'), true);
    parser.state.env = env.clone();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cond::{Facts, Switches};

    fn run(content: &str, env: &mut Environment) -> (bool, String) {
        let (mut diag, _, err) = Diagnostics::captured();
        let facts = Facts::of_this_build(Switches::default());
        let mut parser = Parser::new(facts, Box::new(crate::global::FakeSystem::default()));
        let files = [ConfigFile {
            name: b"t.cfg".to_vec(),
            content: content.as_bytes().to_vec(),
        }];
        let ok = read(&files, &mut parser, env, &mut diag, false).is_ok();
        // Only the messages themselves, without labels and process ids.
        let text = err
            .text()
            .lines()
            .filter(|l| !l.contains("haproxy version"))
            .map(|l| l.split_once(") : ").map_or(l, |(_, m)| m))
            .collect::<Vec<_>>()
            .join("\n");
        (ok, text)
    }

    fn ok(content: &str) -> String {
        let (ok, text) = run(content, &mut Environment::default());
        assert!(ok, "{text}");
        text
    }

    fn bad(content: &str) -> String {
        let (ok, text) = run(content, &mut Environment::default());
        assert!(!ok, "{text}");
        text
    }

    #[test]
    fn environment_keywords_change_the_environment() {
        let mut env = Environment::default();
        env.set(b"KEEP", b"1", true).unwrap();
        env.set(b"DROP", b"1", true).unwrap();
        let config = "global\n resetenv KEEP\n setenv A \"a b\"\n presetenv A c\n \
                      presetenv B $A\n setenv C c\n unsetenv C KEEP\n";
        assert!(run(config, &mut env).0);
        assert_eq!(env.get(b"A"), Some(&b"a b"[..]));
        assert_eq!(env.get(b"B"), Some(&b"$A"[..]));
        assert_eq!(env.get(b"C"), None);
        assert_eq!(env.get(b"DROP"), None);
        assert_eq!(env.get(b"HAPROXY_CFGFILES"), Some(&b"t.cfg"[..]));
        assert_eq!(env.get(b"HAPROXY_TCP_LOG_FMT"), None);
        let mut env = Environment::default();
        assert!(run("", &mut env).0);
        assert!(env.get(b"HAPROXY_KEYLOG_FC_LOG_FMT").is_some());
        assert_eq!(env.get(b"HAPROXY_HTTP_LOG_FMT"), None);
    }

    // Messages as the reference prints them.
    #[test]
    fn conditions_and_directives() {
        let text = ok(".if 0\n.alert no\n.elif 1\n.notice ${.LINE}\n.else\n.alert no\n.endif\n");
        assert_eq!(text, "parsing [t.cfg:4]: '${.LINE}'.");
        let text = ok("global\n .notice \"${.LINE} ${.FILE} ${.SECTION}\"\n");
        assert_eq!(text, "parsing [t.cfg:2]: '2 t.cfg global'.");
        let text = bad(".if 1\n.else x\n.endif\n");
        assert_eq!(
            text,
            "parsing [t.cfg:2]: Unexpected argument 'x' for '.else'.\n\
             parsing [t.cfg:2]: non-terminated '.if' block.\n\
             Error(s) found in configuration file : t.cfg"
        );
    }

    #[test]
    fn a_default_in_the_first_line_is_reparsed() {
        let text = bad(".notice \"${NOPE-d}\"\n");
        assert!(
            text.starts_with(
                "parsing [t.cfg:1]: unmatched brace in environment variable name at position 11:\n  \
                 .notice \"${NOPE-d\n            ^"
            ),
            "{text}"
        );
    }

    #[test]
    fn empty_arguments_and_hints() {
        let mut env = Environment::default();
        env.set(b"SERVER", b"x", true).unwrap();
        let (_, text) = run("foo \"$SERVR\" b\n", &mut env);
        assert!(text.starts_with(
            "parsing [t.cfg:1]: argument number 1 at position 7 is empty and marks the end of the \
             argument list:\n  foo \"$SERVR\" b\n        ^\nAborting to prevent"
        ));
        assert!(
            text.contains("Hint: maybe you meant SERVER instead ?"),
            "{text}"
        );
    }

    #[test]
    fn unknown_keywords() {
        let text = bad("global\n setnv a b\n zzz\nsnake f\n");
        assert!(text.contains(
            "parsing [t.cfg:2] : unknown keyword 'setnv' in 'global' section; did you mean 'setenv' maybe ?"
        ));
        assert!(text.contains("parsing [t.cfg:3] : unknown keyword 'zzz' in 'global' section\n"));
        assert!(text.contains("parsing [t.cfg:4] : unknown keyword 'snake' in 'global' section"));
    }

    #[test]
    fn too_many_fatal_errors() {
        let text = bad(&"x\n".repeat(60));
        assert!(text.contains("parsing [t.cfg:51]: too many fatal errors (50), stopping now."));
    }

    #[test]
    fn long_lines_and_endings() {
        let long = "x".repeat(10_000);
        let text = ok(&format!(".notice {long}\n"));
        assert_eq!(text, format!("parsing [t.cfg:1]: '{long}'."));
        // A last line that exactly fills the buffer is silently ignored.
        assert_eq!(ok(&"x".repeat(2047)), "");
        assert!(bad(&"x".repeat(2046)).contains("Missing LF"));
        let text = bad("global\n # a\0b\n # c\n");
        assert!(text.contains("parsing [t.cfg:2]: Stray NUL character at position 5."));
    }
}
