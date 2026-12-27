//! The statistics page as HTML, byte for byte.
//! C: stats-html.c

use std::io::Write as _;

use hap_config::proxy::stats::{Show, StatsPage};
use hap_config::proxy::{Caps, Proxy};
use hap_core::encode::html_encode;
use hap_core::version;

use super::view::{Status, View};
use crate::cli::stats::proxy::EXTRA;
use crate::runtime::Shared;

/// The style sheet and what else stands in the head after the title.
const STYLE: &str = include_str!("style.html");
/// What the colours mean, and the start of the column beside it.
const LEGEND: &str = include_str!("legend.html");

/// Appends the pieces to `out`: text as it is, anything else with `Display`.
macro_rules! put {
    ($out:expr, $($piece:expr),+ $(,)?) => {{
        $( Piece::put(&$piece, $out); )+
    }};
}

mod rows;

pub(super) use rows::row;

trait Piece {
    fn put(&self, out: &mut Vec<u8>);
}

impl Piece for &str {
    fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_bytes());
    }
}

impl Piece for String {
    fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_bytes());
    }
}

impl Piece for &[u8] {
    fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
}

impl<const N: usize> Piece for &[u8; N] {
    fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(*self);
    }
}

/// A count with its thousands marked (`U2H`).
struct Grouped(u64);

impl Piece for Grouped {
    fn put(&self, out: &mut Vec<u8>) {
        let digits = self.0.to_string();
        for (at, digit) in digits.bytes().enumerate() {
            // The digit left of each group of three is set apart.
            let left = digits.len() - at - 1;
            if left > 0 && left.is_multiple_of(3) {
                put!(out, "<span class=\"rls\">", [digit].as_slice(), "</span>");
            } else {
                out.push(digit);
            }
        }
    }
}

/// A number as it is.
struct Plain(i64);

impl Piece for Plain {
    fn put(&self, out: &mut Vec<u8>) {
        let _ = write!(out, "{}", self.0);
    }
}

/// `text` with what HTML cannot take as `&#n;`.
struct Encoded<'a>(&'a [u8]);

impl Piece for Encoded<'_> {
    fn put(&self, out: &mut Vec<u8>) {
        html_encode(out, self.0, usize::MAX);
    }
}

/// The share of `part` in `whole`, in percent.
fn percent(part: u64, whole: u64) -> Plain {
    Plain(match whole {
        0 => 0,
        _ => (part.wrapping_mul(100) / whole) as i64,
    })
}

/// The name of the node the page shows with `show-node`.
fn node<'a>(shared: &'a Shared, page: &'a StatsPage) -> &'a [u8] {
    let global = shared.global.node.as_deref();
    page.node.as_deref().or(global).unwrap_or(&shared.hostname)
}

pub(super) fn head(out: &mut Vec<u8>, shared: &Shared, page: &StatsPage) {
    put!(
        out,
        "<!DOCTYPE html>\n<html lang=\"en\"><head><title>Statistics Report for HAProxy"
    );
    if page.show.contains(Show::NODE) {
        put!(out, " on ", node(shared, page));
    }
    put!(out, "</title>\n", STYLE);
}

/// A link back to the page, keeping what the request chose.
struct Link<'a> {
    page: &'a StatsPage,
    view: &'a View,
}

impl Link<'_> {
    /// `<prefix><what>;up;norefresh?scope=...`
    fn put(&self, out: &mut Vec<u8>, what: &str, up: bool, no_refresh: bool) {
        put!(out, self.page.uri.as_slice(), what);
        if up {
            put!(out, ";up");
        }
        if no_refresh {
            put!(out, ";norefresh");
        }
        put!(out, self.view.scope_query().as_slice());
    }

    /// The same page as this one.
    fn here(&self, out: &mut Vec<u8>) {
        self.put(out, "", self.view.hide_down, self.view.no_refresh);
    }
}

/// The part about the process, the display options and the message about
/// what a form did.
pub(super) fn info(out: &mut Vec<u8>, shared: &Shared, page: &StatsPage, view: &View) {
    let show = page.show;
    let pid = std::process::id().to_string();
    let up = shared.started.elapsed().as_secs();
    let totals = *shared.totals.lock();
    let process = &shared.process;
    let connections = shared
        .connections
        .load(std::sync::atomic::Ordering::Relaxed);
    let max_connections = crate::cli::max_connections(shared);
    let warnings = shared.warnings.load(std::sync::atomic::Ordering::Relaxed);

    put!(
        out,
        "<body><h1><a href=\"http://www.haproxy.org/\" style=\"text-decoration: none;\">HAProxy"
    );
    if show.contains(Show::VERSION) {
        put!(
            out,
            " version ",
            version::version(),
            ", released ",
            version::date()
        );
    }
    put!(out, "</a></h1>\n<h2>Statistics Report for pid ", pid);
    if show.contains(Show::NODE) {
        put!(out, " on ", node(shared, page));
    }
    if show.contains(Show::DESCRIPTION) {
        let global = shared.global.description.as_deref();
        let text = page.description.as_deref().or(global).unwrap_or_default();
        put!(out, ": ", text);
    }
    put!(
        out,
        "</h2>\n<hr width=\"100%\" class=\"hr\">\n<h3>&gt; General process information</h3>\n\
         <table border=0><tr><td align=\"left\" nowrap width=\"1%\">\n<p><b>pid = </b> ",
        pid,
        " (process #1, nbproc = 1, nbthread = ",
        Plain(shared.threads.into()),
        ")<br>\n"
    );
    if show.contains(Show::NODE)
        && let Some(worker) = shared.env.get(b"HAPROXY_WORKER_ID")
    {
        if let Some(master) = &shared.master_id {
            put!(out, "<b>master-id = </b> ", master.as_slice(), "; ");
        }
        put!(out, "<b>worker-id = </b> ", worker, "<br>\n");
    }
    let memory = match process.memory_mb {
        0 => "unlimited".to_string(),
        limit => format!("{limit} MB"),
    };
    let text = format!(
        "<b>uptime = </b> {}d {}h{:02}m{:02}s; warnings = {warnings}<br>\n\
         <b>system limits:</b> memmax = {memory}; ulimit-n = {}<br>\n\
         <b>maxsock = </b> {}; <b>maxconn = </b> {max_connections}; <b>reached = </b> {}; \
         <b>maxpipes = </b> {}<br>\n",
        up / 86400,
        up % 86400 / 3600,
        up % 3600 / 60,
        up % 60,
        process.ulimit_n,
        process.max_sockets,
        totals.maxconn_reached,
        shared.splicing.pipes.max(),
    );
    put!(out, text);
    // The bytes of each thread and tasks are not counted.
    // As the Ethernet frames of the largest segments carry them.
    let bits = hap_net::sent_rate() * 8 * 1538 / 1448;
    let (scale, unit) = match bits {
        1_000_000_000.. => (1e9, 'G'),
        1_000_000.. => (1e6, 'M'),
        _ => (1e3, 'k'),
    };
    let used = shared.splicing.pipes.used();
    let made = used + shared.splicing.pipes.free();
    let text = format!(
        "current conns = {connections}; current pipes = {used}/{made}; conn rate = {}/sec; \
         bit rate = {:.3} {unit}bps<br>\nRunning tasks: 0/0 (0 niced); idle = 100 %<br>\n",
        totals.conn_rate.now.read(shared.clock.now()),
        bits as f64 / scale,
    );
    put!(out, text, LEGEND);

    let scope = view.scope.as_slice();
    put!(
        out,
        "<li><form method=\"GET\">Scope : <input value=\"",
        scope,
        "\" name=\"scope\" size=\"8\" maxlength=\"20\" tabindex=\"1\"/></form>\n"
    );
    let link = Link { page, view };
    let item = |out: &mut Vec<u8>, what: &str, up: bool, no_refresh: bool, label: &str| {
        put!(out, "<li><a href=\"");
        link.put(out, what, up, no_refresh);
        put!(out, "\">", label, "</a><br>\n");
    };
    if view.hide_down {
        item(out, "", false, view.no_refresh, "Show all servers");
    } else {
        item(out, "", true, view.no_refresh, "Hide 'DOWN' servers");
    }
    if page.refresh > 0 {
        if view.no_refresh {
            item(out, "", view.hide_down, false, "Enable refresh");
        } else {
            item(out, "", view.hide_down, true, "Disable refresh");
        }
    }
    item(out, "", view.hide_down, view.no_refresh, "Refresh now");
    let refreshes = page.refresh > 0;
    item(out, ";csv", false, refreshes, "CSV export");
    put!(out, "<li><a href=\"");
    link.put(out, ";json", false, refreshes);
    put!(
        out,
        "\">JSON export</a> (<a href=\"",
        page.uri.as_slice(),
        ";json-schema\">schema</a>)<br>\n"
    );
    put!(
        out,
        "</ul></td><td align=\"left\" valign=\"top\" nowrap width=\"1%\">\
         <b>External resources:</b><ul style=\"margin-top: 0.25em;\">\n\
         <li><a href=\"http://www.haproxy.org/\">Primary site</a><br>\n\
         <li><a href=\"http://www.haproxy.org/#down\">Updates (v",
        version::branch(),
        ")</a><br>\n<li><a href=\"http://www.haproxy.org/#docs\">Online manual</a><br>\n\
         </ul></td></tr></table>\n"
    );
    if let Some(status) = view.status {
        message(out, status, &link);
    }
}

fn message(out: &mut Vec<u8>, status: Status, link: &Link<'_>) {
    let (class, text) = match status {
        Status::Done => ("active_up", "Action processed successfully."),
        Status::None => ("active_going_down", "Nothing has changed."),
        Status::Part => (
            "active_going_down",
            "Action partially processed.<br>Some server names are probably unknown or ambiguous \
             (duplicated names in the backend).",
        ),
        Status::Errp => (
            "active_down",
            "Action not processed because of invalid parameters.<ul>\
             <li>The action is maybe unknown.</li>\
             <li>Invalid key parameter (empty or too long).</li>\
             <li>The backend name is probably unknown or ambiguous (duplicated names).</li>\
             <li>Some server names are probably unknown or ambiguous (duplicated names in the \
             backend).</li></ul>",
        ),
        Status::Excd => (
            "active_down",
            "<b>Action not processed : the buffer couldn't store all the data.<br>\
             You should retry with less servers at a time.</b>",
        ),
        Status::Deny => ("active_down", "<b>Action denied.</b>"),
        Status::Ival => (
            "active_down",
            "<b>Invalid requests (unsupported method or chunked encoded request).</b>",
        ),
        Status::Unkn => ("active_no_check", "Unexpected result."),
    };
    put!(out, "<p><div class=", class, "><a class=lfsb href=\"");
    link.here(out);
    put!(
        out,
        "\" title=\"Remove this message\">[X]</a> ",
        text,
        "</div>\n<p>\n"
    );
}

/// Whether the servers of the proxy can be chosen for a form.
fn has_form(proxy: &Proxy, admin: bool) -> bool {
    admin && proxy.caps.contains(Caps::BE) && proxy.servers.any_live()
}

/// The start of the table of one proxy.
pub(super) fn proxy_header(out: &mut Vec<u8>, proxy: &Proxy, show: Show, admin: bool) {
    let legends = show.contains(Show::LEGENDS);
    let name = proxy.name.as_slice();
    if has_form(proxy, admin) {
        put!(out, "<form method=\"post\">");
    }
    put!(
        out,
        "<table class=\"tbl\" width=\"100%\">\n<tr class=\"titre\">\
         <th class=\"pxname\" width=\"10%\"><a name=\"",
        name,
        "\"></a>",
        if legends { "<u>" } else { "" },
        "<a class=px href=\"#",
        name,
        "\">",
        name,
        "</a>"
    );
    if legends {
        put!(
            out,
            "<div class=tips>cap: ",
            proxy.type_name(),
            ", mode: ",
            proxy.mode.name(),
            ", id: ",
            Plain(proxy.uuid.into()),
            "</div>"
        );
    }
    let description = proxy.description.as_deref();
    put!(
        out,
        if legends { "</u>" } else { "" },
        "</th><th class=\"",
        if description.is_some() {
            "desc"
        } else {
            "empty"
        },
        "\" width=\"90%\">",
        description.unwrap_or_default(),
        "</th></tr>\n</table>\n<table class=\"tbl\" width=\"100%\">\n<tr class=\"titre\">"
    );
    if admin {
        if has_form(proxy, admin) {
            put!(
                out,
                "<th rowspan=2 width=1><input type=\"checkbox\" \
                 onclick=\"for(c in document.getElementsByClassName('",
                name,
                "-checkbox')) document.getElementsByClassName('",
                name,
                "-checkbox').item(c).checked = this.checked\"></th>"
            );
        } else {
            put!(out, "<th rowspan=2></th>");
        }
    }
    put!(
        out,
        "<th rowspan=2></th><th colspan=3>Queue</th><th colspan=3>Session rate</th>\
         <th colspan=6>Sessions</th><th colspan=2>Bytes</th><th colspan=2>Denied</th>\
         <th colspan=3>Errors</th><th colspan=2>Warnings</th><th colspan=9>Server</th>"
    );
    let modules = show.contains(Show::MODULES);
    if modules {
        put!(
            out,
            "<th colspan=",
            Plain(EXTRA.len() as i64),
            ">Extra modules</th>"
        );
    }
    put!(
        out,
        "</tr>\n<tr class=\"titre\"><th>Cur</th><th>Max</th><th>Limit</th>\
         <th>Cur</th><th>Max</th><th>Limit</th><th>Cur</th><th>Max</th>\
         <th>Limit</th><th>Total</th><th>LbTot</th><th>Last</th><th>In</th><th>Out</th>\
         <th>Req</th><th>Resp</th><th>Req</th><th>Conn</th>\
         <th>Resp</th><th>Retr</th><th>Redis</th>\
         <th>Status</th><th>LastChk</th><th>Wght</th><th>Act</th>\
         <th>Bck</th><th>Chk</th><th>Dwn</th><th>Dwntme</th>\
         <th>Thrtle</th>\n"
    );
    if modules {
        for (.., name) in EXTRA {
            put!(out, "<th>", name, "</th>");
        }
    }
    put!(out, "</tr>");
}

pub(super) fn proxy_end(out: &mut Vec<u8>, proxy: &Proxy, admin: bool) {
    put!(out, "</table>");
    if has_form(proxy, admin) {
        form_end(out, proxy);
    }
    put!(out, "<p>\n");
}

/// What to do with the servers chosen.
fn form_end(out: &mut Vec<u8>, proxy: &Proxy) {
    put!(
        out,
        "Choose the action to perform on the checked servers : <select name=action>\
         <option value=\"\"></option>"
    );
    for (value, label) in [
        ("ready", "Set state to READY"),
        ("drain", "Set state to DRAIN"),
        ("maint", "Set state to MAINT"),
        ("dhlth", "Health: disable checks"),
        ("ehlth", "Health: enable checks"),
        ("hrunn", "Health: force UP"),
        ("hnolb", "Health: force NOLB"),
        ("hdown", "Health: force DOWN"),
        ("dagent", "Agent: disable checks"),
        ("eagent", "Agent: enable checks"),
        ("arunn", "Agent: force UP"),
        ("adown", "Agent: force DOWN"),
        ("shutdown", "Kill Sessions"),
    ] {
        put!(out, "<option value=\"", value, "\">", label, "</option>");
    }
    put!(
        out,
        "</select><input type=\"hidden\" name=\"b\" value=\"#",
        Plain(proxy.uuid.into()),
        "\">&nbsp;<input type=\"submit\" value=\"Apply\"></form>"
    );
}

/// The end of the page.
pub(super) fn end(out: &mut Vec<u8>) {
    put!(out, "</body></html>\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thousands_are_marked() {
        let text = |n| {
            let mut out = Vec::new();
            put!(&mut out, Grouped(n));
            String::from_utf8_lossy(&out).into_owned()
        };
        assert_eq!(text(985), "985");
        assert_eq!(text(9985), "<span class=\"rls\">9</span>985");
        assert_eq!(
            text(1_234_567),
            "<span class=\"rls\">1</span>23<span class=\"rls\">4</span>567"
        );
    }
}
