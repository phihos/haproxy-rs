//! What a server option works on and how it answers.

use std::borrow::Cow;

use super::settings::ServerSettings;
use crate::diag::Diagnostics;
use crate::parse::{Context, Statement};
use crate::proxy::Proxy;

/// What goes in front of the next message about the line: the file and line,
/// and the server once it exists. It is used up by the first message.
pub(super) struct Prefix(Option<Vec<u8>>);

impl Prefix {
    pub fn new(text: Vec<u8>) -> Self {
        Self(Some(text))
    }

    pub fn take(&mut self, message: &[u8]) -> Vec<u8> {
        let mut all = self.0.take().unwrap_or_default();
        all.extend_from_slice(message);
        all
    }

    pub fn alert(&mut self, diag: &mut Diagnostics, message: &[u8]) {
        let all = self.take(message);
        diag.alert(all);
    }

    pub fn warning(&mut self, diag: &mut Diagnostics, message: &[u8]) {
        let all = self.take(message);
        diag.warning(all);
    }
}

/// Why an option did not simply succeed. The message has no final period.
pub(super) enum Problem {
    /// The line ends here.
    Fatal(Vec<u8>),
    /// Reported, and the line goes on.
    Alert(Vec<u8>),
    Warning(Vec<u8>),
    /// The option said what is wrong already; only the word is named.
    Unexplained(Vec<u8>),
}

pub(super) fn fatal<T>(message: impl AsRef<[u8]>) -> Result<T, Problem> {
    Err(Problem::Fatal(message.as_ref().to_vec()))
}

pub(super) fn lossy(bytes: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(bytes)
}

/// The line, the settings being made and what else an option may look at.
pub(super) struct Target<'a, 'c> {
    pub context: &'a mut Context<'c>,
    pub proxy: &'a mut Proxy,
    pub statement: &'a Statement,
    /// The word of the keyword.
    pub at: usize,
    /// Words it has consumed after itself.
    pub used: usize,
    pub settings: &'a mut ServerSettings,
    /// `newsrv->id`, which templates and the unnamed `default-server` lack.
    pub name: Option<&'a [u8]>,
    pub id: &'a mut u32,
    /// The server has an IP address.
    pub inet: bool,
    /// The server is added at run time, when no file may be read.
    pub added: bool,
    pub prefix: &'a mut Prefix,
}

impl Target<'_, '_> {
    pub fn word(&self) -> &[u8] {
        self.statement.arg(self.at)
    }

    /// The keyword as messages show it.
    pub fn keyword(&self) -> String {
        lossy(self.word()).into_owned()
    }

    /// The value as messages show it.
    pub fn shown(&self) -> String {
        lossy(self.value()).into_owned()
    }

    /// The word after the keyword.
    pub fn value(&self) -> &[u8] {
        self.statement.arg(self.at + 1)
    }

    /// The value, or `'<keyword>' <what>.`
    pub fn required(&self, what: &str) -> Result<Vec<u8>, Problem> {
        if self.value().is_empty() {
            return fatal(format!("'{}' {what}.", lossy(self.word())));
        }
        Ok(self.value().to_vec())
    }

    pub fn server_id(&self) -> String {
        self.name
            .map_or_else(|| "(null)".to_string(), |n| lossy(n).into_owned())
    }

    pub fn warn(&mut self, message: Vec<u8>) {
        self.prefix.warning(self.context.diag, &message);
    }

    pub fn alert(&mut self, message: &[u8]) {
        self.prefix.alert(self.context.diag, message);
    }

    pub fn warning(&mut self, message: &[u8]) {
        self.prefix.warning(self.context.diag, message);
    }
}
