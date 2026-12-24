//! Lists of certificates: `crt-list` files with their TLS options and filters,
//! directories given to `crt`, and the multi-certificate bundles.
//!
//! The TLS options between the brackets are those of `bind` lines, which the
//! caller parses ([`BindOptions`]).
//! C: ssl_crtlist.c, ssl_sock.c: ssl_sock_load_cert(),
//! ssl_sock_load_cert_list_file()

use std::io::Read;
use std::sync::Arc;

use super::certificate::CertificateData;
use super::options::{self, CertificateOptions, Stored};
use super::{Environment, Report, Store, security, text};

/// `CRT_LINESIZE`
const LINE_SIZE: usize = 65536;
/// `MAX_CRT_ARGS`
const MAX_ARGS: usize = 2048;
/// The extensions of a bundle, in the order they are tried.
const BUNDLE: [&[u8]; 3] = [b".dsa", b".ecdsa", b".rsa"];
/// The largest `crt-list` file.
const LIST_LIMIT: u64 = 16 << 20;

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
    /// Applies the keyword at `args[at]`, or `None` when it is not one.
    fn keyword(
        &mut self,
        args: &[&[u8]],
        at: usize,
        settings: &mut Self::Settings,
    ) -> Option<Keyword>;
}

/// One certificate of a list.
#[derive(Debug)]
pub struct Entry<S> {
    /// The line of the `crt-list`, 0 for a directory or a single file. C
    /// counts on for the further certificates of a bundle.
    pub line: u32,
    /// The path the certificate is known by.
    pub path: Vec<u8>,
    pub certificate: Arc<CertificateData>,
    /// The options of the line, if it has any.
    pub settings: Option<Arc<S>>,
    /// The SNI filters.
    pub filters: Vec<Vec<u8>>,
}

/// A line taken apart.
struct Line<'a, S> {
    certificate: &'a [u8],
    settings: Option<S>,
    options: CertificateOptions,
    filters: Vec<Vec<u8>>,
    /// Said without stopping.
    warning: Option<Vec<u8>>,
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
/// message.
fn parse_line<'a, B: BindOptions>(
    line: &'a [u8],
    file: &[u8],
    number: u32,
    bind: &mut B,
) -> Result<Option<Line<'a, B::Settings>>, Vec<u8>> {
    let place = |message: &[u8]| {
        let number = number.to_string();
        text(&[b"parsing [", file, b":", number.as_bytes(), b"]: ", message])
    };
    let (mut args, open, close) = words(line).map_err(|e| place(e.as_bytes()))?;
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
        warning: None,
    };
    if open > 1 {
        out.warning = Some(place(
            b"malformated line, filters can't be between filename and options!",
        ));
    }
    let mut at = if open > 0 { open } else { 1 };
    while at < close {
        let mut settings = out.settings.take().unwrap_or_default();
        if let Some(keyword) = bind.keyword(&args, at, &mut settings) {
            out.settings = Some(settings);
            if keyword.fatal {
                return Err(keyword.message.unwrap_or_default());
            }
            out.warning = keyword.message.or(out.warning);
            if at + 1 + keyword.skip > close {
                return Err(place(&text(&[b"ssl args out of '[]' for ", args[at]])));
            }
            at += 1 + keyword.skip;
            continue;
        }
        out.settings = (at > open).then_some(settings);
        match out.options.keyword(args[at], args.get(at + 1).copied()) {
            Ok(Some(warning)) => out.warning = Some(warning),
            Ok(None) => {}
            Err(options::Refused::Unknown) => {
                return Err(place(&text(&[b"unknown ssl keyword ", args[at]])));
            }
            Err(options::Refused::Value(message)) => return Err(place(&message)),
        }
        at += 2;
    }
    out.filters = args
        .get(at..count)
        .unwrap_or_default()
        .iter()
        .map(|w| w.to_vec())
        .collect();
    Ok(Some(out))
}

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
    ) -> Result<Arc<CertificateData>, Failed> {
        match self.certificates.get(path) {
            Some(data) => Ok(data.clone()),
            None => self.load_certificate(env, path, reports),
        }
    }

    /// The certificates of `bind ... crt <path>`, a file, a bundle or a
    /// directory: `ssl_sock_load_cert()`.
    pub fn bind_certificates<S>(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        reports: &mut Vec<Report>,
    ) -> Result<Vec<Entry<S>>, Failed> {
        let entry = |path: &[u8], certificate| Entry {
            line: 0,
            path: path.to_vec(),
            certificate,
            settings: None,
            filters: Vec::new(),
        };
        let found = if let Some(data) = self.certificates.get(path) {
            if let Some(how) = self.stored.get(path).and_then(Stored::differs_from_plain) {
                return Err(text(&[
                    b"Can't load '",
                    path,
                    b"', is already defined with incompatible parameters:\n ",
                    &how,
                ]));
            }
            vec![entry(path, data.clone())]
        } else {
            match env.is_dir(path) {
                Ok(true) => return self.directory(env, path, reports),
                Ok(false) => vec![entry(path, self.load_certificate(env, path, reports)?)],
                Err(missing) => {
                    let mut found = Vec::new();
                    if self.options.extra_files.bundle {
                        for extension in BUNDLE {
                            let one = text(&[path, extension]);
                            if self.certificates.contains_key(&one) || env.is_dir(&one).is_ok() {
                                found.push(entry(&one, self.cached_or_loaded(env, &one, reports)?));
                            }
                        }
                    }
                    if found.is_empty() {
                        return Err(cannot_stat(env, path, &missing));
                    }
                    found
                }
            }
        };
        for one in &found {
            security::check_server(&one.certificate, &one.path, self.options.security_level)?;
        }
        Ok(found)
    }

    /// `crtlist_load_cert_dir()`
    fn directory<S>(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        reports: &mut Vec<Report>,
    ) -> Result<Vec<Entry<S>>, Failed> {
        let mut path = path;
        while let Some(shorter) = path.strip_suffix(b"/") {
            path = shorter;
        }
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
            });
        }
        if !failed.is_empty() {
            return Err(failed);
        }
        for one in &found {
            security::check_server(&one.certificate, &one.path, self.options.security_level)?;
        }
        Ok(found)
    }

    /// The entries of a `crt-list` file, `crtlist_parse_file()` and the checks
    /// of `ssl_sock_load_cert_list_file()`. A path that is a directory is
    /// loaded as one. `crt_base` completes relative certificate paths.
    pub fn crt_list<B: BindOptions>(
        &mut self,
        env: &dyn Environment,
        file: &[u8],
        crt_base: Option<&[u8]>,
        bind: &mut B,
        reports: &mut Vec<Report>,
    ) -> Result<Vec<Entry<B::Settings>>, Failed> {
        let mut content = Vec::new();
        if let Err(e) = env
            .open(file)
            .and_then(|f| f.take(LIST_LIMIT).read_to_end(&mut content))
        {
            return Err(text(&[
                b"cannot open file '",
                file,
                b"' : ",
                env.error_text(&e).as_bytes(),
            ]));
        }
        let mut found = Vec::new();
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
            let Some(parsed) = parse_line(line, file, number, bind)? else {
                continue;
            };
            if let Some(warning) = &parsed.warning {
                reports.push(Report::warning(warning.clone()));
            }
            self.list_line(env, file, number, parsed, crt_base, &mut found, reports)?;
        }
        if let Some(at) = unterminated {
            return Err(stray(
                at,
                "Missing LF on last line, file might have been truncated at position ",
            ));
        }
        for one in &found {
            security::check_server(&one.certificate, &one.path, self.options.security_level)
                .map_err(|why| {
                    let line = one.line.to_string();
                    text(&[
                        b"error processing line ",
                        line.as_bytes(),
                        b" in file '",
                        file,
                        b"' : ",
                        &why,
                    ])
                })?;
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
        found: &mut Vec<Entry<S>>,
        reports: &mut Vec<Report>,
    ) -> Result<(), Failed> {
        let path = match crt_base {
            Some(base)
                if !line.certificate.starts_with(b"/") && !line.certificate.starts_with(b"@") =>
            {
                text(&[base, b"/", line.certificate])
            }
            _ => line.certificate.to_vec(),
        };
        let settings = line.settings.map(Arc::new);
        let filters = line.filters;
        let entry = |line: u32, path: &[u8], certificate| Entry {
            line,
            path: path.to_vec(),
            certificate,
            settings: settings.clone(),
            filters: filters.clone(),
        };
        if let Some(data) = self.certificates.get(&path) {
            let before = self.stored.get(&path).cloned().unwrap_or_default();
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
                    &how,
                ]));
            }
            found.push(entry(number, &path, data.clone()));
            return Ok(());
        }
        let missing = match env.is_dir(&path) {
            Ok(_) => {
                let data = self.load_with_options(env, &path, &line.options, reports)?;
                found.push(entry(number, &path, data));
                return Ok(());
            }
            Err(e) => e,
        };
        let mut any = false;
        if self.options.extra_files.bundle {
            let mut number = number;
            for extension in BUNDLE {
                let one = text(&[&path, extension]);
                let known = self.certificates.contains_key(&one);
                if !known && env.is_dir(&one).is_err() {
                    continue;
                }
                if !known && line.options.used {
                    return Err(text(&[
                        b"Can't load '",
                        &path,
                        b"'. Using crt-store keyword is not compatible with multi certificates bundle.\n",
                    ]));
                }
                number += if any { 2 } else { 1 };
                let data = self.cached_or_loaded(env, &one, reports)?;
                let line = if any { number } else { number - 1 };
                found.push(entry(line, &one, data));
                any = true;
            }
        }
        if !any {
            return Err(cannot_stat(env, &path, &missing));
        }
        Ok(())
    }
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
