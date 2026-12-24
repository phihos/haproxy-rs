//! The words of a `crt-list` line or a `crt-store` `load` line that say where
//! the parts of a certificate are, and loading a certificate by them.
//! C: ssl_ckch.c: ckch_conf_parse(), ckch_conf_cmp(), ckch_store_load_files()

use std::sync::Arc;

use super::certificate::CertificateData;
use super::{Environment, Report, Store, text};

/// The file keywords, in the order C loads and compares them.
const FILES: [&str; 4] = ["key", "ocsp", "issuer", "sctl"];

/// What a line says about its certificate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertificateOptions {
    /// `crt`, which replaces the path of the line.
    pub certificate: Option<Vec<u8>>,
    /// `key`, `ocsp`, `issuer` and `sctl`.
    pub files: [Option<Vec<u8>>; 4],
    /// `jwt on`
    pub jwt: bool,
    /// Some keyword was given: the certificate must be described the same way
    /// wherever it is named.
    pub used: bool,
}

/// Why a word was not taken.
pub(super) enum Refused {
    Unknown,
    Value(Vec<u8>),
}

impl CertificateOptions {
    /// Takes a keyword with its value; the result is a warning. `acme`,
    /// `generate-dummy` and `ocsp-update` are not implemented, so they are
    /// unknown.
    pub(super) fn keyword(
        &mut self,
        word: &[u8],
        value: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, Refused> {
        let value = value.unwrap_or_default();
        let slot = match word {
            b"crt" => &mut self.certificate,
            b"jwt" => {
                self.jwt = match value {
                    b"on" => true,
                    b"off" => false,
                    _ => {
                        return Err(Refused::Value(text(&[
                            b"cannot parse 'jwt' value '",
                            value,
                            b"', 'on' or 'off' is expected.\n",
                        ])));
                    }
                };
                self.used = true;
                return Ok(None);
            }
            _ => match FILES.iter().position(|f| f.as_bytes() == word) {
                Some(at) => &mut self.files[at],
                None => return Err(Refused::Unknown),
            },
        };
        let warning = slot
            .is_some()
            .then(|| text(&[b"'", word, b"' already specified, overwriting."]));
        *slot = Some(value.to_vec());
        self.used = true;
        Ok(warning)
    }
}

/// How a certificate in the store was described.
pub(super) type Stored = CertificateOptions;

impl CertificateOptions {
    fn differences(&self, new: &CertificateOptions) -> Vec<u8> {
        let shown = |v: &Option<Vec<u8>>| v.clone().unwrap_or_else(|| b"(null)".to_vec());
        let mut out = Vec::new();
        for (at, name) in FILES.iter().enumerate() {
            let (old, new) = (&self.files[at], &new.files[at]);
            if old != new {
                out.extend(text(&[
                    b"- different parameter '",
                    name.as_bytes(),
                    b"' : previously '",
                    &shown(old),
                    b"' vs '",
                    &shown(new),
                    b"'\n",
                ]));
            }
        }
        out
    }

    /// `ckch_conf_cmp()`: `self` is how the certificate was first described.
    pub(super) fn differs_from(&self, new: &CertificateOptions) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        if self.used && !new.used {
            out.extend_from_slice(
                b"Can't use the certificate previously defined with keywords without these keywords:\n",
            );
        } else if !self.used && new.used {
            out.extend_from_slice(
                b"Can't use the certificate previously defined without any keyword with these keywords:\n",
            );
        } else if !self.used {
            return None;
        }
        out.extend(self.differences(new));
        (!out.is_empty()).then_some(out)
    }

    pub(super) fn differs_from_plain(&self) -> Option<Vec<u8>> {
        self.differs_from(&CertificateOptions::default())
    }
}

impl Store {
    /// Loads a certificate as a line describes it,
    /// `ckch_store_new_load_files_conf()`, and keeps it under `path`. Without
    /// a file keyword the extra files are looked for; with one, only what is
    /// named is read.
    pub(super) fn load_with_options(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        options: &CertificateOptions,
        reports: &mut Vec<Report>,
    ) -> Result<Arc<CertificateData>, Vec<u8>> {
        let data = if options.files.iter().all(Option::is_none) {
            Arc::new(self.load_files(env, path, reports)?)
        } else {
            Arc::new(self.load_named(env, path, options, reports)?)
        };
        self.certificates.insert(path.to_vec(), data.clone());
        if options.used {
            self.stored.insert(path.to_vec(), options.clone());
        }
        Ok(data)
    }
}
