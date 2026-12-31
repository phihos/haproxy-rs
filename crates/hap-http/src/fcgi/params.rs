//! The parameters a request becomes: its headers, and what CGI wants to know
//! besides.
//! C: mux_fcgi.c: fcgi_strm_send_params, fcgi_set_default_param,
//! fcgi_encode_default_param

use std::borrow::Cow;
use std::ops::Range;

use super::{HEADER, MAX_CONTENT, param_size, put_pair};
use crate::message::{Block, Message, RequestLine};
use crate::uri;

/// The script name and the path info a `path-info` expression has captured.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Captures {
    pub script_name: Option<Range<usize>>,
    pub path_info: Option<Range<usize>>,
}

/// What the parameters are made of besides the message.
pub struct Request<'a> {
    /// The application's `docroot` and `index`.
    pub docroot: &'a [u8],
    pub index: &'a [u8],
    /// The application's `path-info`: `None` if it does not match.
    #[allow(clippy::type_complexity)]
    pub path_info: Option<&'a dyn Fn(&[u8]) -> Option<Captures>>,
    /// The header of `http-send-name-header`, in lower case, and the
    /// server's name.
    pub server_name: Option<(&'a [u8], &'a [u8])>,
    /// The client's address as text and its port.
    pub source: Option<(Vec<u8>, u16)>,
    /// The address and port the client connected to.
    pub destination: Option<(Vec<u8>, u16)>,
    pub https: bool,
    /// The value of `SERVER_SOFTWARE`.
    pub software: &'a [u8],
    /// `tune.bufsize`.
    pub bufsize: usize,
}

/// The request cannot be sent to a FastCGI application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsendable {
    /// It has no request line, or no path to make a script name of.
    NoPath,
    /// The path does not decode, or `path-info` cannot look at it.
    BadPath,
    /// The parameters take more than a buffer.
    TooLarge,
}

/// Which parameters the message has given already.
#[derive(Default)]
struct Given {
    gateway: bool,
    docroot: bool,
    script_name: bool,
    path_info: bool,
    uri: bool,
    method: bool,
    query: bool,
    server_name: bool,
    server_port: bool,
    protocol: bool,
    remote_addr: bool,
    remote_port: bool,
    script_file: bool,
    path_translated: bool,
    content_length: bool,
    https: bool,
    software: bool,
}

/// The record being filled, at the end of `content`.
struct Record<'a> {
    content: &'a mut Vec<u8>,
    /// Where the content may end.
    end: usize,
}

impl Record<'_> {
    fn add(&mut self, name: &[u8], value: &[u8]) -> Result<(), Unsendable> {
        self.header(b"", name, value)
    }

    /// The parameter named `prefix` and `name`.
    fn header(&mut self, prefix: &[u8], name: &[u8], value: &[u8]) -> Result<(), Unsendable> {
        if self.content.len() + param_size(prefix.len() + name.len(), value.len()) > self.end {
            return Err(Unsendable::TooLarge);
        }
        put_pair(self.content, prefix, name, value);
        Ok(())
    }

    /// A parameter of CGI's own, which is left out when empty.
    fn default(&mut self, given: bool, name: &str, value: &[u8]) -> Result<(), Unsendable> {
        if given || value.is_empty() {
            return Ok(());
        }
        self.add(name.as_bytes(), value)
    }
}

/// How much of C's scratch buffer is taken: what is kept there of the
/// parameters is limited by its size.
struct Scratch {
    used: usize,
    size: usize,
}

impl Scratch {
    fn keep(&mut self, len: usize) -> bool {
        let fits = self.used + len <= self.size;
        if fits {
            self.used += len;
        }
        fits
    }
}

/// Appends to `content` that of the PARAMS record of the request whose head
/// `message` has, and returns its length. On an error `content` ends in part of
/// it.
pub fn request_params(
    message: &Message,
    with: &Request,
    content: &mut Vec<u8>,
) -> Result<u16, Unsendable> {
    let before = content.len();
    // Room for what a request mostly has, so that it grows once or not.
    content.reserve(1024);
    // The header and one byte to spare in a buffer of at most one record.
    let limit = with
        .bufsize
        .min(HEADER + MAX_CONTENT)
        .saturating_sub(HEADER + 1);
    let mut record = Record {
        content,
        end: before + limit,
    };
    let mut given = Given::default();
    let mut line: Option<&RequestLine> = None;
    let mut host: &[u8] = b"";
    let (mut docroot, mut script_name, mut path_info, mut request_uri) = (None, None, None, None);
    for block in message.blocks() {
        match block {
            Block::Request(request) => line = Some(request),
            Block::Header(field) => {
                let (mut name, mut value) = (&field.name[..], &field.value[..]);
                let mut prefix: &[u8] = b"";
                if let Some(param) = name.strip_prefix(b":fcgi-") {
                    name = param;
                    match param {
                        b"gateway_interface" => given.gateway = true,
                        b"document_root" => {
                            given.docroot = true;
                            docroot = Some(value);
                        }
                        b"script_name" => {
                            given.script_name = true;
                            script_name = Some(value);
                        }
                        b"path_info" => {
                            given.path_info = true;
                            path_info = Some(value);
                        }
                        b"request_uri" => {
                            given.uri = true;
                            request_uri = Some(value);
                        }
                        // C looks for this name, which no rule gives.
                        b"request_meth" => given.method = true,
                        b"query_string" => given.query = true,
                        b"server_name" => given.server_name = true,
                        b"server_port" => given.server_port = true,
                        b"server_protocol" => given.protocol = true,
                        b"remote_addr" => given.remote_addr = true,
                        b"remote_port" => given.remote_port = true,
                        b"script_filename" => given.script_file = true,
                        b"path_translated" => given.path_translated = true,
                        b"https" => given.https = true,
                        b"server_software" => given.software = true,
                        _ => {}
                    }
                } else if name == b"content-length" {
                    name = b"CONTENT_LENGTH";
                    given.content_length = true;
                } else if name == b"content-type" {
                    name = b"CONTENT_TYPE";
                } else {
                    if name == b"host" {
                        host = value;
                    } else if name == b"te" {
                        // Only `trailers` may be passed on.
                        let Some(at) = value.windows(8).position(|w| w == b"trailers") else {
                            continue;
                        };
                        if value[at..].len() > 8 && value[at + 8] != b',' {
                            continue;
                        }
                        value = b"trailers";
                    }
                    if with.server_name.is_some_and(|(header, _)| header == name) {
                        continue;
                    }
                    prefix = b"http_";
                }
                record.header(prefix, name, value)?;
            }
            Block::EndOfHeaders => {
                if let Some((header, server)) = with.server_name {
                    record.header(b"http_", header, server)?;
                }
                break;
            }
            _ => {}
        }
    }
    let line = line.ok_or(Unsendable::NoPath)?;
    let mut scratch = Scratch {
        used: 0,
        size: with.bufsize,
    };
    let docroot = docroot.unwrap_or(with.docroot);
    let method: &[u8] = if given.method { b"" } else { &line.name };
    scratch.keep(method.len());
    let request_uri = match request_uri {
        Some(uri) => uri,
        None => {
            let uri = line.h1_target();
            scratch.keep(uri.len());
            uri
        }
    };
    let version: &[u8] = if given.protocol { b"" } else { &line.version };
    scratch.keep(version.len());
    let port = |end: &Option<(Vec<u8>, u16)>| end.as_ref().map_or(0, |e| e.1).to_string();
    let server_port = if given.server_port {
        String::new()
    } else {
        port(&with.destination)
    };
    scratch.keep(server_port.len());
    let mut server_name: &[u8] = host;
    if given.server_name {
        server_name = b"";
    } else if server_name.is_empty()
        && let Some((address, _)) = &with.destination
    {
        scratch.keep(address.len());
        server_name = address;
    }
    let mut remote_addr: &[u8] = b"";
    if !given.remote_addr
        && let Some((address, _)) = &with.source
    {
        scratch.keep(address.len());
        remote_addr = address;
    }
    let remote_port = if given.remote_port {
        String::new()
    } else {
        port(&with.source)
    };
    scratch.keep(remote_port.len());
    let content_length = if given.content_length {
        String::new()
    } else {
        message
            .blocks()
            .take_while(|b| !matches!(b, Block::Trailer(_) | Block::EndOfTrailers))
            .map(|b| match b {
                Block::Data(data) => data.len(),
                _ => 0,
            })
            .sum::<usize>()
            .to_string()
    };
    scratch.keep(content_length.len());

    let mut query: &[u8] = b"";
    let decoded;
    // C leaves before SERVER_SOFTWARE when it has a script name and lacks
    // the path info or the query string.
    let mut software = with.software;
    let mut script = Cow::Borrowed(script_name.unwrap_or_default());
    let mut info = Cow::Borrowed(path_info.unwrap_or_default());
    if !(given.script_name && given.path_info && given.query) {
        let path = uri::path(request_uri);
        if !given.script_name && path.is_none_or(<[u8]>::is_empty) {
            return Err(Unsendable::NoPath);
        }
        let mut path = path.unwrap_or_default();
        if !given.query
            && let Some(at) = path.iter().position(|&c| c == b'?')
        {
            query = &path[at + 1..];
            path = &path[..at];
        }
        if given.script_name {
            software = b"";
        } else {
            // The copy to decode needs a byte more for its end.
            if path.len() >= scratch.size - scratch.used.min(scratch.size) {
                return Err(Unsendable::BadPath);
            }
            scratch.keep(path.len());
            decoded = hap_core::encode::url_decode(path, false).map_err(|_| Unsendable::BadPath)?;
            script = Cow::Borrowed(&decoded[..]);
            let mut empty_at = None;
            if let Some(matching) = with.path_info {
                if decoded.contains(&b'\n') || decoded.contains(&0) {
                    return Err(Unsendable::BadPath);
                }
                if let Some(captures) = matching(&decoded)
                    && let Some(name) = captures.script_name
                {
                    empty_at = name.is_empty().then_some(name.start);
                    script = Cow::Borrowed(decoded.get(name).unwrap_or_default());
                    if !given.path_info
                        && let Some(rest) = captures.path_info
                    {
                        info = Cow::Borrowed(decoded.get(rest).unwrap_or_default());
                    }
                }
            }
            // C looks at the byte before an empty name too.
            let last = match script.last() {
                Some(&last) => Some(last),
                None => empty_at.and_then(|at| decoded.get(at.checked_sub(1)?).copied()),
            };
            if !with.index.is_empty() && last == Some(b'/') {
                if !(scratch.keep(script.len()) && scratch.keep(with.index.len())) {
                    return Err(Unsendable::BadPath);
                }
                script.to_mut().extend_from_slice(with.index);
            }
        }
    }

    record.default(given.gateway, "GATEWAY_INTERFACE", b"CGI/1.1")?;
    record.default(given.docroot, "DOCUMENT_ROOT", docroot)?;
    record.default(given.script_name, "SCRIPT_NAME", &script)?;
    record.default(given.path_info, "PATH_INFO", &info)?;
    record.default(given.uri, "REQUEST_URI", request_uri)?;
    record.default(given.method, "REQUEST_METHOD", method)?;
    record.default(given.query, "QUERY_STRING", query)?;
    record.default(given.server_name, "SERVER_NAME", server_name)?;
    record.default(given.server_port, "SERVER_PORT", server_port.as_bytes())?;
    record.default(given.protocol, "SERVER_PROTOCOL", version)?;
    record.default(given.remote_addr, "REMOTE_ADDR", remote_addr)?;
    record.default(given.remote_port, "REMOTE_PORT", remote_port.as_bytes())?;
    let file = [docroot, &script[..]].concat();
    record.default(given.script_file, "SCRIPT_FILENAME", &file)?;
    if !info.is_empty() {
        let translated = [docroot, &info[..]].concat();
        record.default(given.path_translated, "PATH_TRANSLATED", &translated)?;
    }
    record.default(
        given.content_length,
        "CONTENT_LENGTH",
        content_length.as_bytes(),
    )?;
    record.default(given.software, "SERVER_SOFTWARE", software)?;
    if with.https {
        record.default(given.https, "HTTPS", b"on")?;
    }
    // `limit` keeps it below 65536.
    Ok(u16::try_from(record.content.len() - before).unwrap_or(u16::MAX))
}
