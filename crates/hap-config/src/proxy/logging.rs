//! What a proxy logs.

use super::{Caps, Mode, Proxy};
use crate::diag::Diagnostics;

/// The formats `option httplog` and `option tcplog` stand for, and the others
/// which are built in.
pub(super) const HTTP_LOG_FORMAT: &str = "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs %{+Q}r";
pub(super) const HTTPS_LOG_FORMAT: &str = "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs %{+Q}r %[fc_err]/%[ssl_fc_err,hex]/%[ssl_c_err]/%[ssl_c_ca_err]/%[ssl_fc_is_resumed] %[ssl_fc_sni]/%sslv/%sslc";
pub(super) const CLF_HTTP_LOG_FORMAT: &str = "%{+Q}o %{-Q}ci - - [%trg] %r %ST %B \"\" \"\" %cp %ms %ft %b %s %TR %Tw %Tc %Tr %Ta %tsc %ac %fc %bc %sc %rc %sq %bq %CC %CS %hrl %hsl";
pub(super) const TCP_LOG_FORMAT: &str =
    "%ci:%cp [%t] %ft %b/%s %Tw/%Tc/%Tt %B %ts %ac/%fc/%bc/%sc/%rc %sq/%bq";
pub(super) const CLF_TCP_LOG_FORMAT: &str = "%{+Q}o %{-Q}ci - - [%T] \"TCP \" 000 %B \"\" \"\" %cp %ms %ft %b %s %Th %Tw %Tc %Tt %U %ts-- %ac %fc %bc %sc %rc %sq %bq \"\" \"\" ";

/// Where a log format string came from, which messages tell apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Format {
    /// `log-format` and its siblings.
    Text(Vec<u8>),
    HttpLog,
    HttpLogClf,
    HttpsLog,
    TcpLog,
    TcpLogClf,
}

impl Format {
    /// What set a proxy's `log-format` (`proxy_logformat_origin()`).
    pub fn origin(&self) -> &'static str {
        match self {
            Format::Text(_) => "log-format",
            Format::HttpLog => "option httplog",
            Format::HttpLogClf => "option httplog clf",
            Format::HttpsLog => "option httpslog",
            Format::TcpLog => "option tcplog",
            Format::TcpLogClf => "option tcplog clf",
        }
    }

    pub fn text(&self) -> &[u8] {
        match self {
            Format::Text(text) => text,
            Format::HttpLog => HTTP_LOG_FORMAT.as_bytes(),
            Format::HttpLogClf => CLF_HTTP_LOG_FORMAT.as_bytes(),
            Format::HttpsLog => HTTPS_LOG_FORMAT.as_bytes(),
            Format::TcpLog => TCP_LOG_FORMAT.as_bytes(),
            Format::TcpLogClf => CLF_TCP_LOG_FORMAT.as_bytes(),
        }
    }
}

/// A format and the line that set it.
#[derive(Debug, Clone)]
pub struct FormatLine {
    pub format: Format,
    pub file: Vec<u8>,
    pub line: u32,
}

/// The logging settings of a section.
#[derive(Debug, Default, Clone)]
pub struct LogSettings {
    pub format: Option<FormatLine>,
    /// `option httplog clf` was given.
    pub clf: bool,
}

impl LogSettings {
    pub(super) fn inherit(&mut self, from: &LogSettings, caps: Caps) {
        self.clf = from.clf;
        if caps.contains(Caps::FE) {
            self.format.clone_from(&from.format);
        }
    }
}

/// Replaces the formats that need HTTP in a proxy of another mode.
/// C: proxy.c: proxy_cfg_ensure_no_http()
pub(super) fn fall_back_to_tcp(diag: &mut Diagnostics, proxy: &mut Proxy) {
    if proxy.mode == Mode::Http {
        return;
    }
    let kind = proxy.type_name();
    let name = String::from_utf8_lossy(&proxy.name);
    let Some(line) = &mut proxy.logging.format else {
        return;
    };
    let replacement = match line.format {
        Format::HttpLog | Format::HttpsLog => Format::TcpLog,
        Format::HttpLogClf => Format::TcpLogClf,
        _ => return,
    };
    diag.warning(format!(
        "parsing [{}:{}] : '{}' not usable with {kind} '{name}' (needs 'mode http'). Falling back \
         to '{}'.",
        String::from_utf8_lossy(&line.file),
        line.line,
        line.format.origin(),
        replacement.origin()
    ));
    line.format = replacement;
}

/// A format is of no use without a `log` line.
pub(super) fn report_unused(diag: &mut Diagnostics, proxy: &Proxy) {
    let applies = matches!(proxy.mode, Mode::Tcp | Mode::Http) && proxy.caps.contains(Caps::FE);
    if applies && proxy.logging.format.is_some() {
        diag.warning(format!(
            "log format ignored for {} '{}' since it has no log address.",
            proxy.type_name(),
            String::from_utf8_lossy(&proxy.name)
        ));
    }
}
