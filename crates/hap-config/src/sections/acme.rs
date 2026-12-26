//! `acme <name>` sections. They are read and checked, and the account key is
//! loaded or made as C does. The runtime asks for certificates with `http-01`;
//! a start with a section it cannot do that for is refused.
//! C: acme.c: cfg_parse_acme(), cfg_postsection_acme(),
//! cfg_postparser_acme()

use hap_core::msg;
use std::ffi::OsStr;
use std::io::{self, ErrorKind, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use hap_core::base64;
use hap_core::fingerprint::best_match;
use hap_core::number::strtol;
use hap_core::units::{TimeError, TimeUnit, parse_time};
use hap_sample::pattern::{PatternStore, lookup_name};
use hap_tls::store::key::{self, PassPhrases, PrivateKey};
use hap_tls::store::{KeyKind, generate_private_key};

use crate::certificates::Files;
use crate::diag::{Diagnostics, ErrorCode};
use crate::parse::{Context, Section, Statement};
use crate::text::cat;

pub const SECTION: Section = Section {
    name: "acme",
    parse,
    post: Some(close),
};

/// The keywords of the section, in C's registration order.
const KEYWORDS: &[&str] = &[
    "directory",
    "contact",
    "account-key",
    "challenge",
    "keytype",
    "bits",
    "curves",
    "map",
    "profile",
    "reuse-key",
    "challenge-ready",
    "dns-delay",
    "dns-timeout",
    "eab-key-id",
    "eab-mac-key",
    "eab-mac-alg",
    "acme-vars",
    "provider-name",
];

/// `PATH_MAX`
const MAX_PATH: usize = 4096;

/// What `challenge-ready` waits for (`ACME_RDY_*`).
pub mod ready {
    pub const CLI: u8 = 1;
    pub const DNS: u8 = 2;
    pub const DELAY: u8 = 4;
    /// `none`
    pub const NONE: u8 = 0;
    /// Added for `dns-persist-01`.
    pub const INITIAL_DNS: u8 = 8;
}

/// The hash of the external account binding (`eab-mac-alg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MacAlgorithm {
    #[default]
    Hs256,
    Hs384,
    Hs512,
}

impl MacAlgorithm {
    fn key_length(self) -> usize {
        match self {
            Self::Hs256 => 32,
            Self::Hs384 => 48,
            Self::Hs512 => 64,
        }
    }
}

/// `keytype`, `bits` and `curves`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeySettings {
    pub rsa: bool,
    /// Used for RSA only.
    pub bits: i32,
    /// The group number of the curve, used for ECDSA only.
    pub curve: u16,
}

/// One `acme` section, or a name a `crt-store` line used before there was one.
#[derive(Debug, Clone)]
pub struct AcmeSection {
    pub name: Vec<u8>,
    /// Where it was declared, or first used.
    pub file: Vec<u8>,
    pub line: u32,
    pub declared: bool,
    pub directory: Option<Vec<u8>>,
    pub contact: Option<Vec<u8>>,
    pub account_key: Option<Vec<u8>>,
    pub eab_key_id_file: Option<Vec<u8>>,
    pub eab_mac_key_file: Option<Vec<u8>>,
    pub eab_mac_algorithm: MacAlgorithm,
    pub eab_key_id: Option<Vec<u8>>,
    pub eab_mac_key: Option<Vec<u8>>,
    /// `challenge`, as written.
    pub challenge: Vec<u8>,
    /// [`ready`] bits.
    pub challenge_ready: u8,
    pub map: Option<Vec<u8>>,
    pub profile: Option<Vec<u8>>,
    pub reuse_key: bool,
    /// Seconds.
    pub dns_delay: u32,
    pub dns_timeout: u32,
    pub key: KeySettings,
    /// The account key, once the section has been read without errors.
    pub account: Option<PrivateKey>,
    /// `acme-vars` and `provider-name`, with `"` escaped.
    pub vars: Option<Vec<u8>>,
    pub provider: Option<Vec<u8>>,
}

impl AcmeSection {
    fn new(name: &[u8]) -> Self {
        Self {
            name: name.to_vec(),
            file: Vec::new(),
            line: 0,
            declared: false,
            directory: None,
            contact: None,
            account_key: None,
            eab_key_id_file: None,
            eab_mac_key_file: None,
            eab_mac_algorithm: MacAlgorithm::default(),
            eab_key_id: None,
            eab_mac_key: None,
            challenge: b"http-01".to_vec(),
            challenge_ready: 0,
            map: None,
            profile: None,
            reuse_key: false,
            dns_delay: 30,
            dns_timeout: 600,
            // ECDSA on P-384, and 2048 bits for RSA.
            key: KeySettings {
                rsa: false,
                bits: 2048,
                curve: 24,
            },
            account: None,
            vars: None,
            provider: None,
        }
    }
}

/// The `acme` sections.
#[derive(Debug, Default)]
pub struct Acme {
    /// In the order the names appeared.
    pub list: Vec<AcmeSection>,
    /// The one being read.
    current: Option<usize>,
}

impl Acme {
    fn find(&mut self, name: &[u8]) -> (usize, &mut AcmeSection) {
        let at = self.list.iter().position(|s| s.name == name);
        let at = at.unwrap_or_else(|| {
            self.list.push(AcmeSection::new(name));
            self.list.len() - 1
        });
        (at, &mut self.list[at])
    }

    /// A `load` line of a `crt-store` named a section with `acme`, which may
    /// come later. C: `ckch_conf_acme_init()`
    pub fn used(&mut self, name: &[u8], file: &[u8], line: u32) {
        let (_, section) = self.find(name);
        if !section.declared && section.line == 0 {
            section.file = file.to_vec();
            section.line = line;
        }
    }

    /// Every name must have a section, and every `map` must exist.
    /// C: `cfg_postparser_acme()`
    pub(crate) fn check(&self, maps: &PatternStore, diag: &mut Diagnostics) -> ErrorCode {
        let mut status = ErrorCode::empty();
        // C puts each new one in front.
        for section in self.list.iter().rev() {
            let line = section.line.to_string();
            let place = cat(&[&section.file, b":", line.as_bytes()]);
            if !section.declared {
                diag.alert(cat(&[
                    b"acme '",
                    &section.name,
                    b"' was used on a crt line [",
                    &place,
                    b"], but no '",
                    &section.name,
                    b"' section exists!",
                ]));
                status |= ErrorCode::ALERT_FATAL;
            }
            if let Some(map) = &section.map
                && lookup_name(maps.files(), map).is_none()
            {
                diag.alert(cat(&[
                    b"acme section '",
                    &section.name,
                    b"' line [",
                    &place,
                    b"] has the map '",
                    map,
                    b"' configured, but this map doesn't exist",
                ]));
                status |= ErrorCode::ALERT_FATAL;
            }
        }
        status
    }
}

const FAILED: ErrorCode = ErrorCode::ALERT_FATAL.union(ErrorCode::ABORT);

/// An alert in the form of this file, without a space before the colon.
fn refuse(context: &mut Context, parts: &[&[u8]]) {
    let mut message = context.located(&[b": "]);
    message.extend(parts.concat());
    context.diag.alert(message);
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    let keyword = statement.arg(0);
    if !context.global.experimental_allowed {
        refuse(
            context,
            &[
                b"section 'acme' is experimental, must be allowed via a global \
               'expose-experimental-directives'",
            ],
        );
        return FAILED;
    }
    context.global.experimental_used = true;
    if keyword == b"acme" {
        return header(context, statement);
    }
    if !KEYWORDS.iter().any(|k| k.as_bytes() == keyword) {
        let keywords = KEYWORDS.iter().map(|k| k.as_bytes());
        let sections = crate::global::ALL_SECTIONS.iter().map(|s| s.as_bytes());
        match best_match(keyword, keywords.chain(sections)) {
            Some(best) => context.alert(&[
                b" : unknown keyword '",
                keyword,
                b"' in 'acme' section; did you mean '",
                best,
                b"' maybe ?",
            ]),
            None => context.alert(&[b" : unknown keyword '", keyword, b"' in 'acme' section"]),
        }
        return FAILED;
    }
    let Some(at) = context.sections.acme.current else {
        return ErrorCode::empty();
    };
    let mut section = context.sections.acme.list[at].clone();
    let done = line(context, statement, &mut section);
    context.sections.acme.list[at] = section;
    match done {
        Ok(()) => ErrorCode::empty(),
        Err(Said) => {
            // The caller adds an alert with the text there is none of.
            context.alert(&[b" : (null)"]);
            FAILED
        }
    }
}

fn header(context: &mut Context, statement: &Statement) -> ErrorCode {
    if let Some(status) = super::too_many_args(context, statement, 1, 0) {
        return status | ErrorCode::ABORT;
    }
    let name = statement.arg(1);
    if name.is_empty() {
        refuse(context, &[b"section 'acme' requires an ID argument."]);
        return FAILED;
    }
    let (file, line) = (context.file.to_vec(), context.line);
    let (at, section) = context.sections.acme.find(name);
    if section.declared {
        let before = section.line.to_string();
        let parts = [
            b"acme section '",
            name,
            b"' already exists (",
            &section.file,
            b":",
            before.as_bytes(),
            b").",
        ]
        .concat();
        refuse(context, &[&parts]);
        return FAILED;
    }
    section.declared = true;
    section.file = file;
    section.line = line;
    context.sections.acme.current = Some(at);
    ErrorCode::empty()
}

/// A line was refused, and why has been said.
struct Said;

fn line(
    context: &mut Context,
    statement: &Statement,
    section: &mut AcmeSection,
) -> Result<(), Said> {
    let keyword = statement.arg(0);
    let value = statement.arg(1);
    let about = |tail: &[u8]| cat(&[b"keyword '", keyword, tail]);
    let fail = |context: &mut Context, message: Vec<u8>| {
        refuse(context, &[&message]);
        Err(Said)
    };
    let at_most_one = |context: &mut Context| match super::too_many_args(context, statement, 1, 0) {
        Some(_) => Err(Said),
        None => Ok(()),
    };
    // `challenge` and `challenge-ready` check their words first.
    let required = |context: &mut Context, what: &str| {
        if !value.is_empty() {
            return Ok(());
        }
        let message = about(&msg!("' in 'acme' section requires {}", what));
        fail(context, message)
    };

    if keyword == b"challenge" {
        let known: [&[u8]; 3] = [b"http-01", b"dns-01", b"dns-persist-01"];
        if !known.iter().any(|k| value.eq_ignore_ascii_case(k)) {
            let message =
                about(b"' in 'acme' must be one of the following: http-01, dns-01, dns-persist-01");
            return fail(context, message);
        }
        at_most_one(context)?;
        section.challenge = value.to_vec();
        // Who answers DNS challenges has to say when.
        if value.eq_ignore_ascii_case(b"dns-01") && section.challenge_ready == 0 {
            section.challenge_ready = ready::CLI;
        }
        if value.eq_ignore_ascii_case(b"dns-persist-01") && section.challenge_ready == 0 {
            section.challenge_ready = ready::DNS | ready::DELAY;
        }
        return compatible(context, keyword, section);
    }
    if keyword == b"bits" {
        required(context, "an argument")?;
        let (bits, used) = strtol(value, 10);
        if used != value.len() {
            let message = cat(&[
                b"cannot parse 'bits' value '",
                value,
                b"', an integer is expected.",
            ]);
            context.alert(&[b" : ", &message]);
            return Err(Said);
        }
        section.key.bits = bits as i32;
        return at_most_one(context);
    }
    match keyword {
        b"account-key" => required(context, "a filename argument")?,
        _ => required(context, "an argument")?,
    }
    at_most_one(context)?;
    let text = Some(value.to_vec());
    match keyword {
        b"directory" => section.directory = text,
        b"contact" => section.contact = text,
        b"account-key" => section.account_key = text,
        b"eab-key-id" => section.eab_key_id_file = text,
        b"eab-mac-key" => section.eab_mac_key_file = text,
        b"map" => section.map = text,
        b"eab-mac-alg" => {
            section.eab_mac_algorithm = match value {
                b"HS256" => MacAlgorithm::Hs256,
                b"HS384" => MacAlgorithm::Hs384,
                b"HS512" => MacAlgorithm::Hs512,
                _ => {
                    let message =
                        about(b"' in 'acme' must be one of the following: HS256, HS384, HS512");
                    return fail(context, message);
                }
            };
        }
        b"profile" => {
            // Profile names go into a JSON string as they are.
            let allowed = |c: &&u8| !c.is_ascii_alphanumeric() && !b"-_".contains(c);
            if let Some(&bad) = value.iter().find(allowed) {
                let mut message = about(b"' in 'acme' section contains unauthorized character '");
                message.extend([bad, b'\'']);
                return fail(context, message);
            }
            section.profile = text;
        }
        b"challenge-ready" => {
            challenge_ready(context, keyword, value, section)?;
            return compatible(context, keyword, section);
        }
        b"dns-delay" => section.dns_delay = duration(context, keyword, value)?,
        b"dns-timeout" => section.dns_timeout = duration(context, keyword, value)?,
        b"reuse-key" => {
            section.reuse_key = match value {
                b"on" => true,
                b"off" => false,
                _ => {
                    let message =
                        about(b"' in 'acme' section requires either the 'on' or 'off' parameter");
                    return fail(context, message);
                }
            };
        }
        b"keytype" => {
            section.key.rsa = match value {
                b"RSA" => true,
                b"ECDSA" => false,
                _ => {
                    let message =
                        about(b"' in 'acme' section requires either 'RSA' or 'ECDSA' argument");
                    return fail(context, message);
                }
            };
        }
        b"curves" => {
            let Some(curve) = hap_tls::x509::curve_group(value) else {
                let message = cat(&[b"unsupported curves '", value, b"'"]);
                return fail(context, message);
            };
            section.key.curve = curve;
        }
        _ => {
            let mut escaped = Vec::with_capacity(value.len());
            for &c in value {
                if c == b'"' {
                    escaped.push(b'\\');
                }
                escaped.push(c);
            }
            if keyword == b"acme-vars" {
                section.vars = Some(escaped);
            } else {
                section.provider = Some(escaped);
            }
        }
    }
    Ok(())
}

/// `http-01` waits for nothing.
fn compatible(context: &mut Context, keyword: &[u8], section: &AcmeSection) -> Result<(), Said> {
    if section.challenge.eq_ignore_ascii_case(b"http-01") && section.challenge_ready != 0 {
        refuse(
            context,
            &[
                b"keyword '",
                keyword,
                b"' in 'acme' section, \"http-01\" is not compatible with the \
                  \"challenge-ready\" option",
            ],
        );
        return Err(Said);
    }
    Ok(())
}

fn challenge_ready(
    context: &mut Context,
    keyword: &[u8],
    value: &[u8],
    section: &mut AcmeSection,
) -> Result<(), Said> {
    section.challenge_ready = 0;
    let mut rest = value;
    loop {
        let start = rest.iter().position(|&c| c != b',').unwrap_or(rest.len());
        rest = &rest[start..];
        if rest.is_empty() {
            return Ok(());
        }
        let end = rest.iter().position(|&c| c == b',').unwrap_or(rest.len());
        let word = &rest[..end];
        rest = rest.get(end + 1..).unwrap_or_default();
        section.challenge_ready |= match word {
            b"cli" => ready::CLI,
            b"dns" => ready::DNS,
            b"delay" => ready::DELAY,
            b"none" => {
                if section.challenge_ready != 0 || !rest.is_empty() {
                    refuse(
                        context,
                        &[
                            b"keyword '",
                            keyword,
                            b"' in 'acme' can't combine 'none' with other keywords.",
                        ],
                    );
                    return Err(Said);
                }
                section.challenge_ready = ready::NONE;
                continue;
            }
            _ => {
                refuse(
                    context,
                    &[
                        b"keyword '",
                        keyword,
                        b"' in 'acme' section requires parameter separated by commas: 'cli', \
                          'dns' or 'none'",
                    ],
                );
                return Err(Said);
            }
        };
    }
}

fn duration(context: &mut Context, keyword: &[u8], value: &[u8]) -> Result<u32, Said> {
    let parsed = parse_time(value, TimeUnit::Seconds);
    parsed.value(|w| context.diag.warning(w)).map_err(|error| {
        let what = match error {
            TimeError::Overflow => "overflow",
            TimeError::Underflow => "underflow",
            TimeError::Invalid(at) => {
                let c = value.get(at..=at).unwrap_or_default();
                let parts: &[&[u8]] = &[
                    b"unexpected character '",
                    c,
                    b"' in argument to '",
                    keyword,
                    b"'",
                ];
                refuse(context, parts);
                return Said;
            }
        };
        let head = msg!("timer {} in argument <", what);
        refuse(context, &[head.as_slice(), value, b"> to '", keyword, b"'"]);
        Said
    })
}

/// Why `read_line_to_trash()` has no line, as its negative result.
fn first_line(context: &Context, name: &[u8]) -> Result<Vec<u8>, i32> {
    let size = context.global.tune.bufsize as usize;
    if name.len() >= size {
        return Err(-1);
    }
    let file = context.system.open(Path::new(OsStr::from_bytes(name)));
    let file = file.map_err(|e| {
        if e.kind() == ErrorKind::IsADirectory {
            -3
        } else {
            -2
        }
    })?;
    let mut line = read_line(file, size - 1).map_err(|_| -3)?;
    // A C string, without the ends of lines.
    line.truncate(line.iter().position(|&c| c == 0).unwrap_or(line.len()));
    while line.last().is_some_and(|c| b"\r\n".contains(c)) {
        line.pop();
    }
    Ok(line)
}

/// `fgets()` of the first line.
fn read_line(file: Box<dyn Read + '_>, most: usize) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    for byte in io::BufReader::new(file.take(most as u64)).bytes() {
        let byte = byte?;
        line.push(byte);
        if byte == b'\n' {
            break;
        }
    }
    Ok(line)
}

/// The key of an external account binding, which both files give or neither.
fn external_account(context: &mut Context, section: &mut AcmeSection) -> Result<(), ()> {
    let (kid_file, mac_file) = match (&section.eab_key_id_file, &section.eab_mac_key_file) {
        (None, None) => return Ok(()),
        (Some(kid), Some(mac)) => (kid.clone(), mac.clone()),
        _ => {
            context.diag.alert(cat(&[
                b"acme: section '",
                &section.name,
                b"': EAB MAC key and key id are mutually dependent, specify both or neither.",
            ]));
            return Err(());
        }
    };
    let cannot = |context: &mut Context, what: &str, file: &[u8], name: &[u8], code: i32| {
        let tail = msg!("', code {}.", code);
        context.diag.alert(cat(&[
            b"acme: section '",
            name,
            b"': couldn't load EAB ",
            what.as_bytes(),
            b" from '",
            file,
            tail.as_slice(),
        ]));
        Err(())
    };
    let empty = |context: &mut Context, what: &str, file: &[u8], name: &[u8]| {
        context.diag.notice(cat(&[
            b"acme: section '",
            name,
            b"': EAB ",
            what.as_bytes(),
            b" from '",
            file,
            b"' is empty.",
        ]));
    };
    match first_line(context, &kid_file) {
        Ok(id) if id.is_empty() => empty(context, "key id", &kid_file, &section.name),
        Ok(id) => {
            let strange = |c: &&u8| !c.is_ascii_alphanumeric() && !b"-_".contains(c);
            if let Some(&c) = id.iter().find(strange) {
                let mut message = cat(&[
                    b"acme: section '",
                    &section.name,
                    b"': EAB key id contains strange character '",
                ]);
                message.extend([c, b'\'', b'.']);
                context.diag.warning(message);
            }
            section.eab_key_id = Some(id);
        }
        Err(code) => return cannot(context, "key id", &kid_file, &section.name, code),
    }
    match first_line(context, &mac_file) {
        Ok(text) if text.is_empty() => empty(context, "MAC key", &mac_file, &section.name),
        Ok(text) => {
            let Ok(key) = base64::decode_url(&text) else {
                context.diag.alert(cat(&[
                    b"acme: section '",
                    &section.name,
                    b"': failed to base64url decode EAB MAC key.",
                ]));
                return Err(());
            };
            let wanted = section.eab_mac_algorithm.key_length();
            if key.len() < wanted {
                let tail = msg!(
                    "' is only {} bytes long, but at least {} bytes is required for the \
                     specified mac type.",
                    key.len(),
                    wanted
                );
                context.diag.alert(cat(&[
                    b"acme: section '",
                    &section.name,
                    b"': EAB mac key from '",
                    &mac_file,
                    tail.as_slice(),
                ]));
                return Err(());
            }
            section.eab_mac_key = Some(key);
        }
        Err(code) => return cannot(context, "MAC key", &mac_file, &section.name, code),
    }
    Ok(())
}

/// `ssl_gen_EVP_PKEY()` for a new account key: the file, `None` where there is
/// no code for the kind of key, or what OpenSSL cannot do.
fn new_key(key: KeySettings) -> Result<Option<Vec<u8>>, &'static str> {
    const NO_KEY: &str = "Can't generate a private key.";
    let kind = if key.rsa {
        match u32::try_from(key.bits) {
            Err(_) => return Err(NO_KEY),
            Ok(..512) => return Err("Can't set the bits on the new private key."),
            Ok(bits) => KeyKind::Rsa(bits),
        }
    } else {
        // The curves of no signature scheme.
        match key.curve {
            29..=40 | 256..=260 | 512..=514 => return Err(NO_KEY),
            curve => KeyKind::Ec(curve),
        }
    };
    Ok(generate_private_key(kind))
}

struct NoPhrase;

impl PassPhrases for NoPhrase {
    fn next(&mut self, _: usize) -> Option<Vec<u8>> {
        None
    }
}

/// The key a certificate of the section gets, where there is code to make it.
pub fn key_kind(key: KeySettings) -> Option<KeyKind> {
    if key.rsa {
        let bits = u32::try_from(key.bits).ok()?;
        [2048, 3072, 4096, 6144, 8192]
            .contains(&bits)
            .then_some(KeyKind::Rsa(bits))
    } else {
        matches!(key.curve, 23 | 24).then_some(KeyKind::Ec(key.curve))
    }
}

/// Loads the account key, or makes one where there is no file.
fn account_key(context: &mut Context, section: &mut AcmeSection, path: &[u8]) -> ErrorCode {
    let file = Path::new(OsStr::from_bytes(path));
    if context.system.is_dir(file).is_ok() {
        let files = Files {
            system: context.system,
            ca_dir: crate::certificates::CA_DIR,
            env: context.env,
        };
        let mut reports = Vec::new();
        let loaded = context
            .global
            .tls
            .store
            .check_private_key(&files, path, &mut reports);
        for report in reports {
            if report.alert {
                context.diag.alert(&report.message);
            } else {
                context.diag.warning(&report.message);
            }
        }
        let why = match loaded {
            Ok(key) => {
                section.account = key;
                return ErrorCode::empty();
            }
            Err(why) => why,
        };
        // `indent_msg()` of the two messages.
        let why = cat(&[
            &why,
            b"'",
            path,
            b"' is present but cannot be read or parsed.\n",
        ]);
        let lines = why.strip_suffix(b"\n").unwrap_or(&why);
        let mut message = b"acme: ".to_vec();
        if lines.contains(&b'\n') {
            for line in lines.split(|&c| c == b'\n') {
                message.extend([&b"\n        "[..], line].concat());
            }
        } else {
            message.extend_from_slice(lines);
        }
        context.diag.alert(message);
        return FAILED;
    }
    context.diag.notice(cat(&[
        b"acme: generate account key '",
        path,
        b"' for acme section '",
        &section.name,
        b"'.",
    ]));
    let pem = match new_key(section.key) {
        Ok(Some(pem)) => pem,
        // A key of a kind there is no code for is not written.
        Ok(None) => return ErrorCode::empty(),
        Err(why) => {
            // C goes on, without an error code.
            context.diag.alert(cat(&[b"acme: ", why.as_bytes(), b"\n"]));
            return ErrorCode::empty();
        }
    };
    let name = section.account_key.as_deref().unwrap_or_default();
    match context.system.create_key_file(file, &pem) {
        Ok(()) => {
            section.account = key::read(&pem, &mut NoPhrase).ok();
            ErrorCode::empty()
        }
        Err(_) => {
            context.diag.alert(cat(&[
                b"acme: cannot create the file '",
                name,
                b"', check your permissions.",
            ]));
            FAILED
        }
    }
}

/// `cfg_postsection_acme()`
fn close(context: &mut Context) -> ErrorCode {
    let Some(at) = context.sections.acme.current.take() else {
        return ErrorCode::empty();
    };
    let mut section = context.sections.acme.list[at].clone();
    let status = finish(context, &mut section);
    unserved(context, &section);
    context.sections.acme.list[at] = section;
    status
}

/// What the runtime cannot do for this section, which refuses the start.
fn unserved(context: &mut Context, section: &AcmeSection) {
    if !section.challenge.eq_ignore_ascii_case(b"http-01") {
        context.not_served(&cat(&[b"challenge ", &section.challenge]));
    }
    if !section.reuse_key && key_kind(section.key).is_none() {
        context.not_served(b"acme keytype, bits or curves");
    }
    if section.account.is_none() {
        context.not_served(b"acme account-key");
    }
}

fn finish(context: &mut Context, section: &mut AcmeSection) -> ErrorCode {
    if section.challenge.eq_ignore_ascii_case(b"dns-persist-01") {
        section.challenge_ready |= ready::INITIAL_DNS;
    }
    let account_key_name = section
        .account_key
        .get_or_insert_with(|| cat(&[&section.name, b".account.key"]))
        .clone();
    if external_account(context, section).is_err() {
        return FAILED;
    }
    let path = match &context.global.ssl.crt_base {
        Some(base) if !account_key_name.starts_with(b"/") => {
            let joined = cat(&[base, b"/", &account_key_name]);
            if joined.len() >= MAX_PATH {
                context
                    .diag
                    .alert_unterminated(cat(&[b"'", &joined, b"' : path too long"]));
                return ErrorCode::ALERT_FATAL;
            }
            joined
        }
        _ => account_key_name,
    };
    if section.directory.is_none() {
        context.diag.alert(cat(&[
            b"acme: No directory defined in ACME section '",
            &section.name,
            b"'.",
        ]));
        return FAILED;
    }
    account_key(context, section, &path)
}

#[cfg(test)]
mod tests;
