//! The `ssl` commands of the runtime API: what is loaded, and changing it
//! while the process runs.
//! C: ssl_ckch.c, ssl_crtlist.c and ssl_sock.c: their `cli_kw_list`

pub(crate) mod acme;
mod build;
mod cafile;
mod certificate;
mod commit;
mod crtlist;
mod keys;
pub(super) mod ocsp;
mod show;
mod sni;
mod state;

pub(crate) use certificate::set_from_script;
pub(crate) use state::Certificates;

use hap_config::bind::AccessLevel;

use super::command::{Args, Client, Command, Reply, Severity, error};
use state::Lock;
pub(crate) use state::keep_locked;

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["show", "ssl", "sni"],
        "show ssl sni [-f <frontend>] [-A]       : display the list of SNI and their corresponding filename",
        sni::show,
    ),
    Command::new(
        &["new", "ssl", "cert"],
        "new ssl cert <certfile>                 : create a new certificate file to be used in a crt-list or a directory",
        certificate::new,
    ),
    Command::new(
        &["set", "ssl", "cert"],
        "set ssl cert <certfile> <payload>       : replace a certificate file",
        certificate::set,
    ),
    Command::new(
        &["commit", "ssl", "cert"],
        "commit ssl cert <certfile>              : commit a certificate file",
        certificate::commit,
    ),
    Command::new(
        &["abort", "ssl", "cert"],
        "abort ssl cert <certfile>               : abort a transaction for a certificate file",
        certificate::abort,
    ),
    Command::new(
        &["del", "ssl", "cert"],
        "del ssl cert <certfile>                 : delete an unused certificate file",
        certificate::delete,
    ),
    Command::new(
        &["show", "ssl", "cert"],
        "show ssl cert [<certfile>]              : display the SSL certificates used in memory, or the details of a file",
        certificate::show,
    ),
    Command::new(
        &["dump", "ssl", "cert"],
        "dump ssl cert <certfile>                : dump the SSL certificates in PEM format",
        certificate::dump,
    ),
    Command::new(
        &["add", "ssl", "jwt"],
        "add ssl jwt <certfile>                  : add certificate to list of certificates used for JWT validation",
        certificate::add_jwt,
    ),
    Command::new(
        &["del", "ssl", "jwt"],
        "del ssl jwt <certfile>                  : remove certificate from list of certificates used for JWT validation",
        certificate::del_jwt,
    ),
    Command::new(
        &["show", "ssl", "jwt"],
        "show ssl jwt                            : show list of certificates used for JWT validation",
        certificate::show_jwt,
    ),
    Command::new(
        &["new", "ssl", "ca-file"],
        "new ssl ca-file <cafile>                : create a new CA file to be used in a crt-list",
        cafile::new_ca,
    ),
    Command::new(
        &["add", "ssl", "ca-file"],
        "add ssl ca-file <cafile> <payload>      : add a certificate into the CA file",
        cafile::add_ca,
    ),
    Command::new(
        &["set", "ssl", "ca-file"],
        "set ssl ca-file <cafile> <payload>      : replace a CA file",
        cafile::set_ca,
    ),
    Command::new(
        &["commit", "ssl", "ca-file"],
        "commit ssl ca-file <cafile>             : commit a CA file",
        cafile::commit_ca,
    ),
    Command::new(
        &["abort", "ssl", "ca-file"],
        "abort ssl ca-file <cafile>              : abort a transaction for a CA file",
        cafile::abort_ca,
    ),
    Command::new(
        &["del", "ssl", "ca-file"],
        "del ssl ca-file <cafile>                : delete an unused CA file",
        cafile::delete_ca,
    ),
    Command::new(
        &["show", "ssl", "ca-file"],
        "show ssl ca-file [<cafile>[:<index>]]   : display the SSL CA files used in memory, or the details of a <cafile>, or a single certificate of index <index> of a CA file <cafile>",
        cafile::show_ca,
    ),
    Command::new(
        &["new", "ssl", "crl-file"],
        "new ssl crl-file <crlfile>               : create a new CRL file to be used in a crt-list",
        cafile::new_crl,
    ),
    Command::new(
        &["set", "ssl", "crl-file"],
        "set ssl crl-file <crlfile> <payload>    : replace a CRL file",
        cafile::set_crl,
    ),
    Command::new(
        &["commit", "ssl", "crl-file"],
        "commit ssl crl-file <crlfile>           : commit a CRL file",
        cafile::commit_crl,
    ),
    Command::new(
        &["abort", "ssl", "crl-file"],
        "abort ssl crl-file <crlfile>            : abort a transaction for a CRL file",
        cafile::abort_crl,
    ),
    Command::new(
        &["del", "ssl", "crl-file"],
        "del ssl crl-file <crlfile>              : delete an unused CRL file",
        cafile::delete_crl,
    ),
    Command::new(
        &["show", "ssl", "crl-file"],
        "show ssl crl-file [<crlfile[:<index>>]] : display the SSL CRL files used in memory, or the details of a <crlfile>, or a single CRL of index <index> of CRL file <crlfile>",
        cafile::show_crl,
    ),
    Command::new(
        &["add", "ssl", "crt-list"],
        "add ssl crt-list <list> <cert> [opts]*  : add to crt-list file <list> a line <cert> or a payload",
        crtlist::add,
    ),
    Command::new(
        &["del", "ssl", "crt-list"],
        "del ssl crt-list <list> <cert[:line]>   : delete a line <cert> from crt-list file <list>",
        crtlist::delete,
    ),
    Command::new(
        &["show", "ssl", "crt-list"],
        "show ssl crt-list [-n] [<list>]         : show the list of crt-lists or the content of a crt-list file <list>",
        crtlist::show,
    ),
    Command::new(
        &["set", "ssl", "ocsp-response"],
        "set ssl ocsp-response <resp|payload>       : update a certificate's OCSP Response from a base64-encode DER",
        ocsp::set,
    ),
    Command::new(
        &["show", "ssl", "ocsp-response"],
        "show ssl ocsp-response [[text|base64] id]  : display the IDs of the OCSP responses used in memory, or the details of a single OCSP response (in text or base64 format)",
        ocsp::show,
    ),
    Command::new(
        &["show", "ssl", "ocsp-updates"],
        "show ssl ocsp-updates                      : display information about the next 'nb' ocsp responses that will be updated automatically",
        ocsp::updates,
    ),
    Command::new(
        &["update", "ssl", "ocsp-response"],
        "update ssl ocsp-response <certfile>     : send ocsp request and update stored ocsp response",
        ocsp::update,
    ),
    Command::new(
        &["show", "tls-keys"],
        "show tls-keys [id|*]                    : show tls keys references or dump tls ticket keys when id specified",
        keys::show,
    ),
    Command::new(
        &["set", "ssl", "tls-key"],
        "set ssl tls-key [id|file] <key>         : set the next TLS key for the <id> or <file> listener to <key>",
        keys::set,
    ),
    Command::new(
        &["show", "ssl", "providers"],
        "show ssl providers                      : show loaded SSL providers",
        keys::providers,
    ),
];

fn notice(parts: &[&[u8]]) -> Reply {
    Reply::Message(Severity::Notice, parts.concat())
}

fn refused(parts: &[&[u8]]) -> Reply {
    error(parts.concat())
}

/// The lock, or what a command says when another holds it: "Can't `doing`!".
fn lock(client: &Client, doing: &str) -> Result<Lock, Reply> {
    Lock::take(&client.shared).ok_or_else(|| {
        let text = format!("Can't {doing}!\nOperations on certificates are currently locked!\n");
        error(text)
    })
}

/// `cli_has_level()` of a command which then answers that it lacks memory,
/// as those that show do.
fn level_or_memory(client: &Client, level: AccessLevel) -> Result<(), Reply> {
    client
        .require(level)
        .map_err(|_| error("Can't allocate memory!\n"))
}

/// The word with the file of a command, which must be given.
fn file<'a>(args: &'a Args<'_>, at: usize, expected: &str) -> Result<&'a [u8], Reply> {
    let name = args.get(at);
    if name.is_empty() {
        return Err(error(expected.to_string()));
    }
    Ok(name)
}
