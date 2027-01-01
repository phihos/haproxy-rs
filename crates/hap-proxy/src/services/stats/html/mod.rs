//! The statistics page as HTML, byte for byte.
//! C: stats-html.c
//!
//! Each `put!` is one `chunk_appendf` of C's, which a small buffer leaves out
//! as a whole, so what stands in one of them must not be moved to another.

use std::io::Write as _;
use std::sync::OnceLock;

use hap_config::proxy::stats::{Show, StatsPage};
use hap_config::proxy::{Caps, Proxy};
use hap_core::version;

use super::view::{Status, View};
use crate::cli::stats::Chunk;
use crate::cli::stats::proxy::EXTRA;
use crate::runtime::Shared;

/// The style sheet and what else stands in the head after the title.
const STYLE: &str = include_str!("style.html");
/// What the colours mean, and the start of the column beside it.
const LEGEND: &str = include_str!("legend.html");

/// Appends the pieces to the chunk as one: text as it is, anything else with
/// `Display`.
macro_rules! put {
    ($out:expr, $($piece:expr),+ $(,)?) => {{
        $out.add(|data| { $( Piece::put(&$piece, data); )+ });
    }};
}

mod rows;

pub(super) use rows::row;

trait Piece {
    fn put(&self, out: &mut Vec<u8>);
}

impl<T: Piece> Piece for Option<T> {
    fn put(&self, out: &mut Vec<u8>) {
        if let Some(piece) = self {
            piece.put(out);
        }
    }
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
                out.extend_from_slice(b"<span class=\"rls\">");
                out.push(digit);
                out.extend_from_slice(b"</span>");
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

pub(super) fn head(out: &mut Chunk, shared: &Shared, page: &StatsPage) {
    let show_node = page.show.contains(Show::NODE);
    let on = if show_node { " on " } else { "" };
    let name = if show_node { node(shared, page) } else { b"" };
    put!(
        out,
        "<!DOCTYPE html>\n<html lang=\"en\"><head><title>Statistics Report for HAProxy",
        on,
        name,
        "</title>\n",
        STYLE
    );
}

/// A link back to the page, keeping what the request chose.
struct Link<'a> {
    page: &'a StatsPage,
    view: &'a View,
}

/// `<prefix><what>;up;norefresh?scope=...`
struct To<'a> {
    link: &'a Link<'a>,
    what: &'a str,
    up: bool,
    no_refresh: bool,
}

impl Piece for To<'_> {
    fn put(&self, out: &mut Vec<u8>) {
        Piece::put(&self.link.page.uri.as_slice(), out);
        Piece::put(&self.what, out);
        if self.up {
            Piece::put(&";up", out);
        }
        if self.no_refresh {
            Piece::put(&";norefresh", out);
        }
        Piece::put(&self.link.view.scope_query().as_slice(), out);
    }
}

impl<'a> Link<'a> {
    fn to(&'a self, what: &'a str, up: bool, no_refresh: bool) -> To<'a> {
        To {
            link: self,
            what,
            up,
            no_refresh,
        }
    }

    /// The same page as this one.
    fn here(&'a self) -> To<'a> {
        self.to("", self.view.hide_down, self.view.no_refresh)
    }
}

/// The process's own id, asked for once as C does. No page is made before the last fork.
fn pid() -> u32 {
    static PID: OnceLock<u32> = OnceLock::new();
    *PID.get_or_init(std::process::id)
}

/// The part about the process, the display options and the message about
/// what a form did.
pub(super) fn info(out: &mut Chunk, shared: &Shared, page: &StatsPage, view: &View) {
    let show = page.show;
    let pid = pid().to_string();
    let up = shared.started.elapsed().as_secs();
    let totals = *shared.totals.lock();
    let process = &shared.process;
    let connections = shared
        .connections
        .load(std::sync::atomic::Ordering::Relaxed);
    let max_connections = crate::cli::max_connections(shared);
    let warnings = shared.warnings.load(std::sync::atomic::Ordering::Relaxed);

    let (show_version, show_node) = (show.contains(Show::VERSION), show.contains(Show::NODE));
    let mut title = Vec::new();
    if show_version {
        let text = format!(
            " version {}, released {}",
            version::version(),
            version::date()
        );
        title.extend_from_slice(text.as_bytes());
    }
    let mut on = Vec::new();
    if show_node {
        on.extend_from_slice(b" on ");
        on.extend_from_slice(node(shared, page));
    }
    if show.contains(Show::DESCRIPTION) {
        let global = shared.global.description.as_deref();
        on.extend_from_slice(b": ");
        on.extend_from_slice(page.description.as_deref().or(global).unwrap_or_default());
    }
    let mut ids = Vec::new();
    if show_node && let Some(worker) = shared.env.get(b"HAPROXY_WORKER_ID") {
        if let Some(master) = &shared.master_id {
            ids.extend_from_slice(b"<b>master-id = </b> ");
            ids.extend_from_slice(master);
            ids.extend_from_slice(b"; ");
        }
        ids.extend_from_slice(b"<b>worker-id = </b> ");
        ids.extend_from_slice(worker);
        ids.extend_from_slice(b"<br>\n");
    }
    let memory = match process.memory_mb {
        0 => "unlimited".to_string(),
        limit => format!("{limit} MB"),
    };
    let system = format!(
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
    let tasks = crate::cli::stats::tasks::count(shared);
    // As the Ethernet frames of the largest segments carry them.
    let bits = hap_net::sent_rate() * 8 * 1538 / 1448;
    let (scale, unit) = match bits {
        1_000_000_000.. => (1e9, 'G'),
        1_000_000.. => (1e6, 'M'),
        _ => (1e3, 'k'),
    };
    let used = shared.splicing.pipes.used();
    let made = used + shared.splicing.pipes.free();
    let current = format!(
        "current conns = {connections}; current pipes = {used}/{made}; conn rate = {}/sec; \
         bit rate = {:.3} {unit}bps<br>\nRunning tasks: 0/{tasks} (0 niced); idle = 100 %<br>\n",
        totals.conn_rate.now.read(shared.clock.now()),
        bits as f64 / scale,
    );
    put!(
        out,
        "<body><h1><a href=\"http://www.haproxy.org/\" style=\"text-decoration: none;\">HAProxy",
        title.as_slice(),
        "</a></h1>\n<h2>Statistics Report for pid ",
        pid,
        on.as_slice(),
        "</h2>\n<hr width=\"100%\" class=\"hr\">\n<h3>&gt; General process information</h3>\n\
         <table border=0><tr><td align=\"left\" nowrap width=\"1%\">\n<p><b>pid = </b> ",
        pid,
        " (process #1, nbproc = 1, nbthread = ",
        Plain(shared.threads.into()),
        ")<br>\n",
        ids.as_slice(),
        system,
        current,
        LEGEND
    );

    let scope = view.scope.as_slice();
    put!(
        out,
        "<li><form method=\"GET\">Scope : <input value=\"",
        scope,
        "\" name=\"scope\" size=\"8\" maxlength=\"20\" tabindex=\"1\"/></form>\n"
    );
    let link = Link { page, view };
    let item = |out: &mut Chunk, what: &str, up: bool, no_refresh: bool, label: &str| {
        let to = link.to(what, up, no_refresh);
        put!(out, "<li><a href=\"", to, "\">", label, "</a><br>\n");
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
    put!(
        out,
        "<li><a href=\"",
        link.to(";json", false, refreshes),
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
        put!(out, "<p>\n");
    }
}

fn message(out: &mut Chunk, status: Status, link: &Link<'_>) {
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
    put!(
        out,
        "<p><div class=",
        class,
        "><a class=lfsb href=\"",
        link.here(),
        "\" title=\"Remove this message\">[X]</a> ",
        text,
        "</div>\n"
    );
}

/// Whether the servers of the proxy can be chosen for a form.
fn has_form(proxy: &Proxy, admin: bool) -> bool {
    admin && proxy.caps.contains(Caps::BE) && proxy.servers.any_live()
}

/// The start of the table of one proxy.
pub(super) fn proxy_header(out: &mut Chunk, proxy: &Proxy, show: Show, admin: bool) {
    let legends = show.contains(Show::LEGENDS);
    let name = proxy.name.as_slice();
    if has_form(proxy, admin) {
        put!(out, "<form method=\"post\">");
    }
    put!(
        out,
        "<table class=\"tbl\" width=\"100%\">\n<tr class=\"titre\">\
         <th class=\"pxname\" width=\"10%\">"
    );
    let open = if legends { "<u>" } else { "" };
    put!(
        out,
        "<a name=\"",
        name,
        "\"></a>",
        open,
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
            Plain(proxy.uuid.into())
        );
        put!(out, "</div>");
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

pub(super) fn proxy_end(out: &mut Chunk, proxy: &Proxy, admin: bool) {
    put!(out, "</table>");
    if has_form(proxy, admin) {
        form_end(out, proxy);
    }
    put!(out, "<p>\n");
}

/// What to do with the servers chosen.
fn form_end(out: &mut Chunk, proxy: &Proxy) {
    put!(
        out,
        "Choose the action to perform on the checked servers : <select name=action>\
         <option value=\"\"></option>\
         <option value=\"ready\">Set state to READY</option>\
         <option value=\"drain\">Set state to DRAIN</option>\
         <option value=\"maint\">Set state to MAINT</option>\
         <option value=\"dhlth\">Health: disable checks</option>\
         <option value=\"ehlth\">Health: enable checks</option>\
         <option value=\"hrunn\">Health: force UP</option>\
         <option value=\"hnolb\">Health: force NOLB</option>\
         <option value=\"hdown\">Health: force DOWN</option>\
         <option value=\"dagent\">Agent: disable checks</option>\
         <option value=\"eagent\">Agent: enable checks</option>\
         <option value=\"arunn\">Agent: force UP</option>\
         <option value=\"adown\">Agent: force DOWN</option>\
         <option value=\"shutdown\">Kill Sessions</option>\
         </select><input type=\"hidden\" name=\"b\" value=\"#",
        Plain(proxy.uuid.into()),
        "\">&nbsp;<input type=\"submit\" value=\"Apply\"></form>"
    );
}

/// The end of the page.
pub(super) fn end(out: &mut Chunk) {
    put!(out, "</body></html>\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thousands_are_marked() {
        let text = |n| {
            let mut out = Vec::new();
            Grouped(n).put(&mut out);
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
