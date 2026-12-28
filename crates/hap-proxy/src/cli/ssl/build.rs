//! What a commit makes anew: the contexts of the `bind` lines and the clients
//! of the `server` lines that use what changes. All is made first; only when
//! that has worked is any of it put in place, each line as a whole.
//! C: ckch_inst_rebuild(), ssl_sock_put_ckch_into_ctx(),
//! ssl_sock_prep_ctx_and_inst()

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hap_config::bind::{BindTls, ClientVerify};
use hap_tls::server::Instance as Served;
use hap_tls::store::{CaFile, CertificateData, Parts, SniNames, check_certificate};

use super::commit;
use super::state::{Bind, Instance, State, bind_line};
use crate::runtime::Shared;
use crate::server::tls::{Material, Remade};
use crate::tls::served_line;

/// What a commit changes, as the rebuilding sees it.
#[derive(Clone, Copy, Default)]
pub(super) struct Change<'a> {
    /// A certificate with what is to replace it.
    pub certificate: Option<(&'a [u8], &'a Parts, Option<&'a CertificateData>)>,
    pub ca: Option<(&'a [u8], &'a CaFile)>,
    /// The `ocsp-update` of a certificate which is only being described.
    pub update: Option<bool>,
}

/// The files of the state with a change applied.
struct Files<'a> {
    state: &'a State,
    change: Change<'a>,
}

impl<'a> Files<'a> {
    fn data(&self, path: &[u8]) -> Option<&'a CertificateData> {
        match self.change.certificate {
            Some((name, _, data)) if name == path => data,
            _ => self.state.certificates.get(path)?.data.as_deref(),
        }
    }
}

impl Material for Files<'_> {
    fn ca_file(&self, path: &[u8]) -> Option<&CaFile> {
        self.state.ca_file(self.change.ca, path)
    }

    fn certificate(&self, path: &[u8]) -> Option<&CertificateData> {
        self.data(path)
    }
}

fn unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn message(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn cannot_load(what: &str, path: &[u8], why: &str) -> Vec<u8> {
    let end = if why.is_empty() {
        Vec::new()
    } else {
        [b": ", why.as_bytes()].concat()
    };
    message(&[
        b"unable to load ",
        what.as_bytes(),
        b" into SSL Context '",
        path,
        b"'",
        &end,
        b".\n",
    ])
}

/// Makes what `instance` of the line `bind` is served with. `Ok(None)` for a
/// line that serves nothing, such as one without `ssl`, which is checked all
/// the same.
pub(super) fn instance(
    shared: &Shared,
    state: &State,
    change: Change,
    bind: &Bind,
    instance: &Instance,
) -> Result<Option<Arc<Served>>, Vec<u8>> {
    let files = Files { state, change };
    let path = &instance.certificate[..];
    let proxy = shared.proxies.get(bind.proxy);
    let (frontend, line) = bind_line(&shared.global, proxy, bind.bind);
    let Some(data) = files.data(path) else {
        let no_key = match change.certificate {
            Some((name, parts, _)) if name == path => parts.key.is_none(),
            _ => state
                .certificates
                .get(path)
                .is_none_or(|c| c.parts.key.is_none()),
        };
        let what = if no_key {
            "SSL private key"
        } else {
            "SSL certificate"
        };
        return Err(cannot_load(what, path, "passed a null parameter"));
    };
    let level = state.store.options.security_level;
    check_certificate(data, path, level)?;
    let entry: Option<&BindTls> = instance.settings.as_deref();
    let verify = entry
        .filter(|e| e.verify_given)
        .map_or(line.tls.verify, |e| e.verify);
    let ca = |t: &BindTls| t.ca_file.is_some() || t.ca_verify_file.is_some();
    if verify != ClientVerify::None && !ca(&line.tls) && !entry.is_some_and(ca) {
        let place = hap_core::msg!("' at [{}:{}].\n", &line.file, line.line);
        return Err(message(&[
            b"Proxy '",
            frontend,
            b"': verify is enabled but no CA file specified for bind '",
            &line.argument,
            &place,
        ]));
    }
    // `ckch_inst_add_cert_sni()`, which comes after the context is made.
    let size = shared.global.tls.store.options.buffer_size;
    let names = || {
        let long = SniNames::<usize>::too_long(&data.certificate, &instance.filters, size);
        match long {
            true => Err(b"unable to create a sni context.\n".to_vec()),
            false => Ok(()),
        }
    };
    let Some(served) = served_line(
        &shared.tls,
        &shared.global,
        &shared.proxies,
        bind.proxy,
        bind.bind,
    ) else {
        return names().map(|()| None);
    };
    // `ssl_sock_load_ocsp()`, for a `bind` line.
    let update = change.update.or_else(|| {
        let certificate = state.certificates.get(path)?;
        certificate.described.ocsp_update
    });
    let outcome = state.store.load_ocsp(path, data, update, unix_time());
    if let Some(why) = outcome.ignored {
        let warning = format!("Loading: {why}. Content will be ignored.\n");
        commit::warn(shared, warning.as_bytes());
    }
    let ca_file = |name: &[u8]| files.state.ca_file(change.ca, name);
    served
        .instance(data, path, entry, &instance.filters, &ca_file)
        .map_err(|why| cannot_load("SSL private key", path, &why.to_string()))
        .and_then(|made| names().map(|()| Some(made)))
}

/// Makes the clients of the server at `at` of [`State::servers`].
pub(super) fn server(
    shared: &Shared,
    state: &State,
    change: Change,
    at: usize,
) -> Result<Remade, Vec<u8>> {
    let used = &state.servers[at];
    let files = Files { state, change };
    if let Some(path) = &used.certificate {
        let parts = match change.certificate {
            Some((name, parts, _)) if name == path => Some(parts),
            _ => state.certificates.get(path).map(|c| &c.parts),
        };
        if parts.is_none_or(|p| p.key.is_none()) {
            return Err(cannot_load("SSL private key", path, ""));
        }
        if let Some(data) = files.data(path) {
            check_certificate(data, path, state.store.options.security_level)?;
            if !data.key.matches(&data.certificate.public_key) {
                return Err(message(&[
                    b"inconsistencies between private key and certificate loaded from PEM file '",
                    path,
                    b"'.\n",
                ]));
            }
        }
    }
    shared
        .tls
        .servers
        .remake(
            &shared.global,
            &shared.proxies,
            used.backend,
            used.server,
            &files,
        )
        .map_err(|why| {
            let path = used.certificate.as_deref().unwrap_or_default();
            cannot_load("SSL private key", path, &why)
        })
}
