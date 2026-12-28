//! Changes to the start line, and what follows from them for `Host`.
//! C: http_htx.c: http_replace_stline, http_replace_req_meth, http_replace_req_uri,
//! http_replace_req_path, http_replace_req_query, http_replace_res_status,
//! http_replace_res_reason, http_update_authority, http_update_host,
//! http_scheme_based_normalize

use super::{Block, Full, LineFlags, Message, RequestLine, START_LINE_SIZE, StatusLine, Text};
use crate::method::Method;
use crate::uri::{self, Form};

impl Message {
    /// The request line that is at the head of the message.
    fn first_request(&self) -> Option<&RequestLine> {
        match self.store.get(0) {
            Some(Block::Request(l)) => Some(l),
            _ => None,
        }
    }

    fn first_status(&self) -> Option<&StatusLine> {
        match self.store.get(0) {
            Some(Block::Response(l)) => Some(l),
            _ => None,
        }
    }

    /// Adds to the flags of the start line at the head of the message, for what
    /// only the headers tell.
    pub fn add_line_flags(&mut self, mask: u32) {
        match self.store.get_mut(0) {
            Some(Block::Request(l)) => l.flags.set(mask),
            Some(Block::Response(l)) => l.flags.set(mask),
            _ => {}
        }
    }

    fn first_request_mut(&mut self) -> Option<&mut RequestLine> {
        match self.store.get_mut(0) {
            Some(Block::Request(l)) => Some(l),
            _ => None,
        }
    }

    pub(super) fn has_authority(&self) -> bool {
        self.first_request()
            .is_some_and(|l| l.flags.has(LineFlags::HAS_AUTHORITY))
    }

    /// Replaces the three strings of the start line at the head of the message:
    /// method, target and version, or version, code and reason.
    fn replace_line(&mut self, parts: [Text; 3]) -> Result<(), Full> {
        let len = START_LINE_SIZE + parts.iter().map(|p| p.len()).sum::<usize>();
        if !matches!(
            self.store.get(0),
            Some(Block::Request(_) | Block::Response(_))
        ) {
            return Err(Full);
        }
        let at = self.store.resize(0, len)?;
        let [first, second, third] = parts;
        match self.store.get_mut(at) {
            Some(Block::Request(l)) => (l.name, l.uri, l.version) = (first, second, third),
            Some(Block::Response(l)) => (l.version, l.code, l.reason) = (first, second, third),
            _ => return Err(Full),
        }
        Ok(())
    }

    fn replace_target(&mut self, target: Vec<u8>) -> Result<(), Full> {
        let line = self.first_request().ok_or(Full)?;
        let parts = [line.name.clone(), target.into(), line.version.clone()];
        self.replace_line(parts)
    }

    /// Changes the method. The known method of the line changes even if there is
    /// no room for the name.
    pub fn replace_request_method(&mut self, name: &[u8]) -> Result<(), Full> {
        let line = self.first_request_mut().ok_or(Full)?;
        line.method = Method::from_bytes(name);
        let parts = [name.into(), line.uri.clone(), line.version.clone()];
        self.replace_line(parts)
    }

    /// Changes the whole target. It is no longer a normalized one, and an
    /// absolute one rewrites the `host` headers.
    pub fn replace_request_uri(&mut self, target: &[u8]) -> Result<(), Full> {
        self.replace_target(target.to_vec())?;
        if let Some(line) = self.first_request_mut() {
            line.flags.clear(LineFlags::NORMALIZED_URI);
        }
        self.update_host(target)
    }

    /// Changes the path of the target, keeping the query unless `with_query`. A
    /// target without a path is replaced whole.
    pub fn replace_request_path(&mut self, path: &[u8], with_query: bool) -> Result<(), Full> {
        let target = &self.first_request().ok_or(Full)?.uri;
        let old = uri::path(target).unwrap_or(target);
        let mut len = old.len();
        if !with_query {
            len = old.iter().position(|&c| c == b'?').unwrap_or(len);
        }
        let new = [&target[..target.len() - old.len()], path, &old[len..]].concat();
        self.replace_target(new)
    }

    /// Changes the query string. `query` starts with the `?`, which is only kept
    /// if the target has none and more follows.
    pub fn replace_request_query(&mut self, query: &[u8]) -> Result<(), Full> {
        let target = &self.first_request().ok_or(Full)?.uri;
        let mark = target.iter().position(|&c| c == b'?');
        let skip = usize::from(mark.is_some() || query.len() <= 1);
        let keep = mark.map_or(target.len(), |i| i + 1);
        let new = [&target[..keep], query.get(skip..).unwrap_or_default()].concat();
        self.replace_target(new)
    }

    /// Changes the status code, and the reason if one is given. The status of the
    /// line changes even if there is no room for the text.
    pub fn replace_response_status(
        &mut self,
        code: &[u8],
        reason: Option<&[u8]>,
    ) -> Result<(), Full> {
        let Some(Block::Response(line)) = self.store.get_mut(0) else {
            return Err(Full);
        };
        // C keeps the number in 16 bits
        line.status = crate::line::unchecked_number(code) as u16;
        let reason = Text::from(reason.unwrap_or(&line.reason));
        let parts = [line.version.clone(), code.into(), reason];
        self.replace_line(parts)
    }

    pub fn replace_response_reason(&mut self, reason: &[u8]) -> Result<(), Full> {
        let line = self.first_status().ok_or(Full)?;
        let parts = [line.version.clone(), line.code.clone(), reason.into()];
        self.replace_line(parts)
    }

    /// Puts `host` in place of the authority of the request target.
    pub(super) fn update_authority(&mut self, host: &[u8]) -> Result<(), Full> {
        let line = self.first_request().ok_or(Full)?;
        if Form::of(&line.uri) != Form::AbsoluteOrAuthority {
            return Err(Full);
        }
        let target = uri::split(&line.uri);
        if target.authority.is_empty() {
            return Err(Full);
        }
        if target.authority == host {
            return Ok(());
        }
        let new = [&line.uri[..target.authority_at], host, target.rest].concat();
        self.replace_target(new)
    }

    /// Makes the `host` headers and the flags of the line agree with a new
    /// target. An origin target leaves the headers alone.
    fn update_host(&mut self, target: &[u8]) -> Result<(), Full> {
        let line = self.first_request_mut().ok_or(Full)?;
        if Form::of(target) != Form::AbsoluteOrAuthority {
            line.flags.clear(LineFlags::HAS_AUTHORITY);
            return Ok(());
        }
        line.flags.set(LineFlags::HAS_AUTHORITY);
        let host = if line.method == Method::Connect {
            target
        } else {
            line.flags.set(LineFlags::HAS_SCHM);
            if target.len() > 4 && target[0] | 0x20 == b'h' {
                line.flags.set(if target[4] == b':' {
                    LineFlags::SCHM_HTTP
                } else {
                    LineFlags::SCHM_HTTPS
                });
            }
            let authority = uri::split(target).authority;
            if authority.is_empty() {
                return Err(Full);
            }
            authority
        };
        self.replace_hosts(host)
    }

    fn replace_hosts(&mut self, host: &[u8]) -> Result<(), Full> {
        let mut pos = None;
        while let Some(mut p) = self.find_header(b"host", pos.as_ref(), true) {
            self.replace_header_value(&mut p, host, false)?;
            pos = Some(p);
        }
        Ok(())
    }

    /// Removes a default port and adds a missing path to an absolute target, and
    /// does the same to matching `host` headers.
    pub fn normalize_scheme_based(&mut self) -> Result<(), Full> {
        let Some(line) = self.first_request() else {
            return Ok(());
        };
        if !line
            .flags
            .has(LineFlags::HAS_SCHM | LineFlags::HAS_AUTHORITY)
        {
            return Ok(());
        }
        let target = uri::split(&line.uri);
        let Some(scheme) = target.scheme else {
            return Ok(());
        };
        let mut normalize = false;
        let (mut host, port) = uri::split_host_port(target.authority);
        if port.is_some_and(|p| uri::is_default_port(Some(scheme), p)) {
            normalize = true;
        } else {
            host = target.authority;
        }
        let mut path = target.rest;
        if path.is_empty() && line.method != Method::Options {
            path = b"/";
            normalize = true;
        }
        if !normalize {
            let mut pos = None;
            while let Some(p) = self.find_header(b"host", pos.as_ref(), true) {
                let (name, port) = uri::split_host_port(self.header_value(&p));
                if port.is_some_and(|p| uri::is_default_port(Some(scheme), p))
                    && name.eq_ignore_ascii_case(host)
                {
                    normalize = true;
                    break;
                }
                pos = Some(p);
            }
        }
        if !normalize {
            return Ok(());
        }
        let host = host.to_vec();
        let new = [&line.uri[..target.authority_at], &host, path].concat();
        // as C, the Host headers are rewritten even if the longer target does
        // not fit
        let _ = self.replace_target(new);
        self.replace_hosts(&host)
    }
}

impl Message {
    /// Sets and clears flags of the start line at the head of the message, for
    /// a filter which changes how the body is framed.
    pub fn change_line_flags(&mut self, set: u32, clear: u32) {
        match self.store.get_mut(0) {
            Some(Block::Request(l)) => {
                l.flags.clear(clear);
                l.flags.set(set);
            }
            Some(Block::Response(l)) => {
                l.flags.clear(clear);
                l.flags.set(set);
            }
            _ => {}
        }
    }
}
