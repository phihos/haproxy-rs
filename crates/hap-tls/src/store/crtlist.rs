//! Lists of certificates: `crt-list` files with their TLS options and filters,
//! directories given to `crt`, and the multi-certificate bundles.
//!
//! The TLS options between the brackets are those of `bind` lines, which the
//! caller parses ([`BindOptions`]).
//! C: ssl_crtlist.c, ssl_sock.c: ssl_sock_load_cert(),
//! ssl_sock_load_cert_list_file()

use std::sync::Arc;

use super::certificate::CertificateData;
use super::options::{self, CertificateOptions};
use super::security::check as check_certificate;
use super::{Environment, Report, Store, text};

/// `CRT_LINESIZE`
const LINE_SIZE: usize = 65536;
/// `MAX_CRT_ARGS`
const MAX_ARGS: usize = 2048;
/// The extensions of a bundle, in the order they are tried.
const BUNDLE: [&[u8]; 3] = [b".dsa", b".ecdsa", b".rsa"];

/// What a keyword of the brackets did.
pub struct Keyword {
    /// The words it takes after its own.
    pub skip: usize,
    /// Its complaint; `fatal` when the line cannot be used.
    pub message: Option<Vec<u8>>,
    pub fatal: bool,
}

/// The `bind` keywords that a `crt-list` line may have, `ssl_crtlist_kws`.
pub trait BindOptions {
    type Settings: Default;
    /// Applies the keyword at `args[at]`, or `None` when it is not one. CA
    /// files it names go into `store`, what it has to say into `reports`.
    fn keyword(
        &mut self,
        store: &mut Store,
        reports: &mut Vec<Report>,
        args: &[&[u8]],
        at: usize,
        settings: &mut Self::Settings,
    ) -> Option<Keyword>;
}

/// One certificate of a list.
#[derive(Clone, Debug)]
pub struct Entry<S> {
    /// The line of the `crt-list`, 0 for a directory or a single file. C
    /// counts on for the further certificates of a bundle.
    pub line: u32,
    /// The path the certificate is known by.
    pub path: Vec<u8>,
    /// `None` for one that could not be loaded.
    pub certificate: Option<Arc<CertificateData>>,
    /// The options of the line, if it has any.
    pub settings: Option<Arc<S>>,
    /// The SNI filters.
    pub filters: Vec<Vec<u8>>,
    /// The keywords of the line that nothing acts on yet.
    pub unserved: Vec<&'static str>,
}

/// What makes a TLS context of a certificate as soon as it is loaded, from
/// the store that has it.
pub type Instantiate<'a, S> =
    dyn FnMut(&mut Store, Entry<S>, &mut Vec<Report>) -> Result<(), Failed> + 'a;

/// The entries of a `crt-list`, what was said along the way (a warning,
/// unless an entry without certificate turns it into the start of an error)
/// and how many lines the file has, which further entries count on from.
pub type List<S> = (Vec<Entry<S>>, Vec<u8>, u32);

/// A line of `add ssl crt-list`, `crtlist_parse_line()` with `from_cli`.
pub struct CliLine<S> {
    pub certificate: Vec<u8>,
    pub settings: Option<S>,
    pub options: CertificateOptions,
    pub filters: Vec<Vec<u8>>,
}

/// Takes a line of the command line apart; `None` for an empty one. The error
/// has the whole message.
pub fn parse_cli_line<B: BindOptions>(
    store: &mut Store,
    reports: &mut Vec<Report>,
    line: &[u8],
    bind: &mut B,
) -> Result<Option<CliLine<B::Settings>>, Vec<u8>> {
    let mut said = Vec::new();
    let parsed = parse_line(store, reports, line, b"CLI", 1, bind, &mut said)?;
    Ok(parsed.map(|line| CliLine {
        certificate: line.certificate.to_vec(),
        settings: line.settings,
        options: line.options,
        filters: line.filters,
    }))
}

impl<S> Entry<S> {
    /// What making a TLS context of the entry says.
    pub fn check(&self, security_level: u8) -> Result<&CertificateData, Failed> {
        let Some(data) = &self.certificate else {
            return Err(text(&[
                b"unable to load SSL private key into SSL Context '",
                &self.path,
                b"': passed a null parameter.\n",
            ]));
        };
        check_certificate(data, &self.path, security_level)?;
        Ok(data)
    }
}

/// What a path given to `crt` turned out to be.
#[derive(Debug, PartialEq, Eq)]
pub enum Named {
    /// A file or a bundle, which has been loaded.
    Certificates,
    /// To be had with [`Store::directory`].
    Directory,
    /// Loaded before in a way that this naming does not agree with. C says
    /// so without making it fatal (`ckch_conf_cmp()` returns 1).
    Incompatible(Vec<u8>),
}

/// A line taken apart.
struct Line<'a, S> {
    certificate: &'a [u8],
    settings: Option<S>,
    options: CertificateOptions,
    filters: Vec<Vec<u8>>,
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t'..=b'\r')
}

/// The words of a line and where `[` and `]` stand among them.
fn words(line: &[u8]) -> Result<(Vec<&[u8]>, usize, usize), &'static str> {
    let mut words: Vec<&[u8]> = Vec::new();
    let (mut open, mut close) = (0, 0);
    let mut start = None;
    for (at, &c) in line.iter().enumerate() {
        let separates = is_space(c) || c == b'[' || c == b']';
        if separates && let Some(start) = start.take() {
            words.push(&line[start..at]);
        }
        match c {
            b'[' if open > 0 => return Err("too many '['"),
            b'[' if words.is_empty() => return Err("file must start with a cert"),
            b'[' => open = words.len(),
            b']' if close > 0 => return Err("too many ']'"),
            b']' if open == 0 => return Err("missing '['"),
            b']' => close = words.len(),
            _ if !separates && start.is_none() => {
                if words.len() == MAX_ARGS {
                    return Err("too many args ");
                }
                start = Some(at);
            }
            _ => {}
        }
    }
    if let Some(start) = start {
        words.push(&line[start..]);
    }
    Ok((words, open, close))
}

/// `crtlist_parse_line()`. `None` for an empty line; the error has the whole
/// message. C keeps only the last of its complaints: a warning goes to
/// `said`, and after a keyword has failed the rest of the line is still read.
fn parse_line<'a, B: BindOptions>(
    store: &mut Store,
    reports: &mut Vec<Report>,
    line: &'a [u8],
    file: &[u8],
    number: u32,
    bind: &mut B,
    said: &mut Vec<u8>,
) -> Result<Option<Line<'a, B::Settings>>, Vec<u8>> {
    let place = |separator: &str, message: &[u8]| {
        let number = number.to_string();
        text(&[
            b"parsing [",
            file,
            b":",
            number.as_bytes(),
            b"]",
            separator.as_bytes(),
            message,
        ])
    };
    let (mut args, open, close) = words(line).map_err(|e| place(": ", e.as_bytes()))?;
    let Some(&certificate) = args.first() else {
        return Ok(None);
    };
    let count = args.len();
    // What a keyword reads past the last word.
    args.push(b"");
    let mut out = Line {
        certificate,
        settings: None,
        options: CertificateOptions::default(),
        filters: Vec::new(),
    };
    if open > 1 {
        *said = place(
            ": ",
            b"malformated line, filters can't be between filename and options!",
        );
    }
    let mut at = if open > 0 { open } else { 1 };
    let mut failed = None;
    while at < close {
        let mut settings = out.settings.take().unwrap_or_default();
        let known = bind.keyword(store, reports, &args, at, &mut settings);
        out.settings = (known.is_some() || at > open).then_some(settings);
        if let Some(keyword) = known {
            if keyword.fatal {
                failed = keyword.message;
            } else if let Some(message) = keyword.message {
                *said = message;
            }
            if at + 1 + keyword.skip > close {
                let message = text(&[b"ssl args out of '[]' for ", args[at]]);
                return Err(place(": ", &message));
            }
            at += 1 + keyword.skip;
            continue;
        }
        let taken = out.options.keyword(args[at], args.get(at + 1).copied());
        // After a keyword has failed, C stops at the first word that is not
        // one of `bind`, with that failure unless the word says more.
        match (taken, failed.take()) {
            (Err(options::Refused::Value(message)), _) => return Err(place(" : ", &message)),
            (Ok(Some(warning)), Some(_)) => return Err(warning),
            (_, Some(failed)) => return Err(failed),
            (Ok(Some(warning)), None) => *said = warning,
            (Ok(None), None) => {}
            (Err(options::Refused::Unknown), None) => {
                return Err(place(": ", &text(&[b"unknown ssl keyword ", args[at]])));
            }
        }
        at += 2;
    }
    if let Some(message) = failed {
        return Err(message);
    }
    out.filters = args
        .get(at..count)
        .unwrap_or_default()
        .iter()
        .map(|w| w.to_vec())
        .collect();
    Ok(Some(out))
}

/// `MAXPATHLEN`.
pub(super) const MAX_PATH: usize = 4096;

/// A line of a file as `fgets()` gives it, without its newline; `Err` has the
/// column where a line without one ends.
fn lines(content: &[u8]) -> impl Iterator<Item = (&[u8], bool)> {
    let mut rest = content;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let window = &rest[..rest.len().min(LINE_SIZE - 1)];
        let end = window.iter().position(|&b| b == b'\n');
        let (line, after) = rest.split_at(end.map_or(window.len(), |at| at + 1));
        rest = after;
        // The line is a C string.
        let line = line.split(|&c| c == 0).next().unwrap_or_default();
        Some(match line.strip_suffix(b"\n") {
            Some(line) => (line, true),
            None => (line, false),
        })
    })
}

/// Why a list could not be had; the text is what C puts into its alert.
pub type Failed = Vec<u8>;

impl Store {
    /// The certificate of a single path: from before, or loaded with its
    /// extra files.
    fn cached_or_loaded(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        reports: &mut Vec<Report>,
    ) -> Result<Option<Arc<CertificateData>>, Failed> {
        match self.certificates.get(path) {
            Some(data) => Ok(data.clone()),
            None => self.load_certificate(env, path, reports).map(Some),
        }
    }

    /// The certificates of `bind ... crt <path>`, a file or a bundle, each
    /// handed to `each` as soon as it is loaded: `ssl_sock_load_cert()`.
    pub fn bind_certificates<S>(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        reports: &mut Vec<Report>,
        each: &mut Instantiate<S>,
    ) -> Result<Named, Failed> {
        let entry = |path: &[u8], certificate| Entry {
            line: 0,
            path: path.to_vec(),
            certificate,
            settings: None,
            filters: Vec::new(),
            unserved: Vec::new(),
        };
        if let Some(data) = self.certificates.get(path).cloned() {
            let plain = CertificateOptions::default();
            if let Some(how) = self.stored.get(path).and_then(|s| s.differs_from(&plain)) {
                return Ok(Named::Incompatible(text(&[
                    b"Can't load '",
                    path,
                    b"', is already defined with incompatible parameters:\n ",
                    &how,
                ])));
            }
            each(self, entry(path, data), reports)?;
            return Ok(Named::Certificates);
        }
        let missing = match env.is_dir(path) {
            Ok(true) => return Ok(Named::Directory),
            Ok(false) => {
                let data = self.load_certificate(env, path, reports)?;
                each(self, entry(path, Some(data)), reports)?;
                return Ok(Named::Certificates);
            }
            Err(missing) => missing,
        };
        // C prints `errno`, which the last failed `stat()` left.
        let mut missing = missing;
        // Each of a bundle is tried, whatever became of the others.
        let mut found = false;
        let mut failed = Vec::new();
        if self.options.extra_files.bundle {
            for extension in BUNDLE {
                let Some(one) = bundle_name(path, extension) else {
                    continue;
                };
                if !self.certificates.contains_key(&one)
                    && let Err(e) = env.is_dir(&one)
                {
                    missing = e;
                    continue;
                }
                found = true;
                let done = self
                    .cached_or_loaded(env, &one, reports)
                    .and_then(|data| each(self, entry(&one, data), reports));
                if let Err(why) = done {
                    failed.extend(why);
                }
            }
        }
        if !found {
            Err(cannot_stat(env, path, &missing))
        } else if failed.is_empty() {
            Ok(Named::Certificates)
        } else {
            Err(failed)
        }
    }

    /// The certificates of a directory, `crtlist_load_cert_dir()`. Trailing
    /// slashes are no part of `path`.
    pub fn directory<S>(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        reports: &mut Vec<Report>,
    ) -> Result<Vec<Entry<S>>, Failed> {
        let mut names = env.read_dir(path).map_err(|e| {
            text(&[
                b"unable to scan directory '",
                path,
                b"' : ",
                env.error_text(&e).as_bytes(),
                b".\n",
            ])
        })?;
        names.sort();
        let mut found = Vec::new();
        let mut failed = Vec::new();
        for name in &names {
            let extension = name.iter().rposition(|&c| c == b'.').map(|at| &name[at..]);
            if let Some(extension) = extension
                && (name.starts_with(b".")
                    || [&b".issuer"[..], b".ocsp", b".sctl", b".key"].contains(&extension))
            {
                continue;
            }
            let file = text(&[path, b"/", name]);
            match env.is_dir(&file) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => {
                    failed.extend(cannot_stat(env, &file, &e));
                    continue;
                }
            }
            let certificate = match self.cached_or_loaded(env, &file, reports) {
                Ok(certificate) => certificate,
                Err(why) => {
                    failed.extend(why);
                    return Err(failed);
                }
            };
            found.push(Entry {
                line: 0,
                path: file,
                certificate,
                settings: None,
                filters: Vec::new(),
                unserved: Vec::new(),
            });
        }
        if failed.is_empty() {
            Ok(found)
        } else {
            Err(failed)
        }
    }

    /// The entries of a `crt-list` file, `crtlist_parse_file()`. `crt_base`
    /// completes relative certificate paths. The second result is the warning
    /// there is at the end, if any.
    pub fn crt_list<B: BindOptions>(
        &mut self,
        env: &dyn Environment,
        file: &[u8],
        crt_base: Option<&[u8]>,
        bind: &mut B,
        reports: &mut Vec<Report>,
    ) -> Result<List<B::Settings>, Failed> {
        // What cannot be read, such as a directory, is an empty list.
        let content = env
            .open(file)
            .and_then(crate::pem::read_file)
            .map_err(|e| {
                text(&[
                    b"cannot open file '",
                    file,
                    b"' : ",
                    env.error_text(&e).as_bytes(),
                ])
            })?;
        let mut found = Vec::new();
        let mut said = Vec::new();
        let mut unterminated: Option<(u32, usize)> = None;
        let mut number = 0;
        let stray = |(number, column): (u32, usize), what: &str| {
            let (number, column) = (number.to_string(), (column + 1).to_string());
            text(&[
                b"parsing [",
                file,
                b":",
                number.as_bytes(),
                b"]: ",
                what.as_bytes(),
                column.as_bytes(),
                b".\n",
            ])
        };
        for (line, terminated) in lines(&content) {
            if let Some(at) = unterminated {
                return Err(stray(at, "Stray NUL character at position "));
            }
            number += 1;
            if !terminated && line.len() == LINE_SIZE - 1 {
                let number = number.to_string();
                return Err(text(&[
                    b"parsing [",
                    file,
                    b":",
                    number.as_bytes(),
                    b"]: line too long, limit is 65535 characters",
                ]));
            }
            if line.starts_with(b"#") || line.starts_with(b"\r") || line.is_empty() && terminated {
                continue;
            }
            if !terminated {
                unterminated = Some((number, line.len()));
            }
            let parsed = parse_line(self, reports, line, file, number, bind, &mut said)?;
            let Some(parsed) = parsed else {
                continue;
            };
            self.list_line(
                env, file, number, parsed, crt_base, &mut said, &mut found, reports,
            )?;
        }
        if let Some(at) = unterminated {
            return Err(stray(
                at,
                "Missing LF on last line, file might have been truncated at position ",
            ));
        }
        Ok((found, said, number))
    }

    /// The certificate of an `ssl-f-use` line, whose path is complete:
    /// `crtlist_load_crt()`. What is said of one that could not be loaded is
    /// added to `said`, which leads any later error.
    #[expect(clippy::too_many_arguments)]
    pub fn crt_list_line<S>(
        &mut self,
        env: &dyn Environment,
        file: &[u8],
        number: u32,
        certificate: &[u8],
        settings: Option<S>,
        options: CertificateOptions,
        said: &mut Vec<u8>,
        reports: &mut Vec<Report>,
    ) -> Result<Vec<Entry<S>>, Failed> {
        let line = Line {
            certificate,
            settings,
            options,
            filters: Vec::new(),
        };
        let mut found = Vec::new();
        self.list_line(env, file, number, line, None, said, &mut found, reports)?;
        // The first entry of the line has no number.
        if let Some(first) = found.first_mut() {
            first.line = 0;
        }
        Ok(found)
    }

    /// `crtlist_load_crt()`: the certificate or bundle of one line.
    #[expect(clippy::too_many_arguments)]
    fn list_line<S>(
        &mut self,
        env: &dyn Environment,
        file: &[u8],
        number: u32,
        line: Line<S>,
        crt_base: Option<&[u8]>,
        said: &mut Vec<u8>,
        found: &mut Vec<Entry<S>>,
        reports: &mut Vec<Report>,
    ) -> Result<(), Failed> {
        let path = match crt_base {
            Some(base)
                if !line.certificate.starts_with(b"/") && !line.certificate.starts_with(b"@") =>
            {
                let mut path = text(&[base, b"/", line.certificate]);
                // C: `char path[MAXPATHLEN+1]`, whose check lets one byte
                // more than it holds pass, and cuts it.
                if path.len() > MAX_PATH + 1 {
                    return Err(text(&[
                        b"parsing [",
                        file,
                        b":",
                        number.to_string().as_bytes(),
                        b"]: '",
                        line.certificate,
                        b"' : path too long",
                    ]));
                }
                path.truncate(MAX_PATH);
                path
            }
            _ => line.certificate.to_vec(),
        };
        let settings = line.settings.map(Arc::new);
        let filters = line.filters;
        let unserved = line.options.unserved();
        let entry = |line: u32, path: &[u8], certificate| Entry {
            line,
            path: path.to_vec(),
            certificate,
            settings: settings.clone(),
            filters: filters.clone(),
            unserved: unserved.clone(),
        };
        if let Some(data) = self.certificates.get(&path) {
            let before = self
                .stored
                .get(&path)
                .cloned()
                .unwrap_or_else(|| CertificateOptions {
                    default_update: self.options.ocsp_update,
                    ..CertificateOptions::default()
                });
            if let Some(how) = before.differs_from(&line.options) {
                let number = number.to_string();
                return Err(text(&[
                    b"'",
                    &path,
                    b"' in crt-list '",
                    file,
                    b"' line ",
                    number.as_bytes(),
                    b", is already defined with incompatible parameters:\n ",
                    said,
                    &how,
                ]));
            }
            found.push(entry(number, &path, data.clone()));
            return Ok(());
        }
        let missing = match env.is_dir(&path) {
            Ok(_) => {
                let data = self.load_with_options(env, &path, &line.options, said, reports)?;
                if let Some(acme) = &line.options.acme {
                    let used = (acme.clone(), file.to_vec(), number);
                    self.acme_uses.push(used);
                }
                found.push(entry(number, &path, data));
                return Ok(());
            }
            Err(e) => e,
        };
        let mut missing = missing;
        let mut any = false;
        let mut refused = false;
        if self.options.extra_files.bundle {
            let mut number = number;
            for extension in BUNDLE {
                let Some(one) = bundle_name(&path, extension) else {
                    continue;
                };
                let known = self.certificates.contains_key(&one);
                if !known && let Err(e) = env.is_dir(&one) {
                    missing = e;
                    continue;
                }
                if !known && line.options.used {
                    said.extend(text(&[
                        b"Can't load '",
                        &path,
                        b"'. Using crt-store keyword is not compatible with multi certificates bundle.\n",
                    ]));
                    refused = true;
                }
                number += if any { 2 } else { 1 };
                let data = self
                    .cached_or_loaded(env, &one, reports)
                    .map_err(|why| [&said[..], &why].concat())?;
                let line = if any { number } else { number - 1 };
                found.push(entry(line, &one, data));
                any = true;
            }
        }
        if !any {
            said.extend(cannot_stat(env, &path, &missing));
            refused = true;
        }
        if refused {
            return Err(said.clone());
        }
        Ok(())
    }
}

/// The name of one certificate of a bundle, as `snprintf()` into
/// `MAXPATHLEN+1` bytes makes it; `None` for one C skips as too long.
fn bundle_name(path: &[u8], extension: &[u8]) -> Option<Vec<u8>> {
    let mut one = text(&[path, extension]);
    (one.len() <= MAX_PATH + 1).then(|| {
        one.truncate(MAX_PATH);
        one
    })
}

fn cannot_stat(env: &dyn Environment, path: &[u8], error: &std::io::Error) -> Vec<u8> {
    text(&[
        b"unable to stat SSL certificate from file '",
        path,
        b"' : ",
        env.error_text(error).as_bytes(),
        b".\n",
    ])
}
