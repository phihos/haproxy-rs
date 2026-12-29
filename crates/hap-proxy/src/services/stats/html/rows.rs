//! The lines of the tables: frontends, listeners, servers and backends.
//! C: stats-html.c: stats_dump_fields_html()

use hap_config::proxy::stats::Show;
use hap_core::time::human_time;

use super::{Grouped, Piece, Plain, percent};
use crate::cli::stats::Chunk;
use crate::cli::stats::columns::{self, BE, FE, LI, SV, px};
use crate::cli::stats::proxy::{EXTRA, Line, TYPE_BE, TYPE_FE, TYPE_SO};

/// One line of a table.
pub(in super::super) fn row(out: &mut Chunk, line: &Line, show: Show, admin: bool) {
    match line.kind {
        TYPE_FE => frontend(out, line, admin),
        TYPE_SO => listener(out, line, show, admin),
        TYPE_BE => backend(out, line, show, admin),
        _ => return server(out, line, show, admin),
    }
    if show.contains(Show::MODULES) {
        let object = match line.kind {
            TYPE_FE => FE,
            TYPE_SO => LI,
            _ => BE,
        };
        modules(out, line, object);
    }
    put!(out, "</tr>");
}

/// The columns of `show-modules`.
fn modules(out: &mut Chunk, line: &Line, object: u8) {
    let mut at = columns::PROXY.len();
    for (group, objects, name) in EXTRA {
        put!(out, "<td>");
        if objects & object != 0 {
            put!(out, "<u>", name, "<div class=tips><table class=det>");
            for &(_, description, _) in group {
                let value = line.has(at).then(|| Grouped(line.number(at)));
                put!(
                    out,
                    "<tr><th>",
                    description,
                    "</th><td>",
                    value,
                    "</td></tr>"
                );
                at += 1;
            }
            put!(out, "</table></div></u>");
        } else {
            at += group.len();
        }
        put!(out, "</td>");
    }
}

/// `<tr><th>label</th><td>value</td></tr>`
struct Detail<'a>(&'a str, u64);

impl Piece for Detail<'_> {
    fn put(&self, out: &mut Vec<u8>) {
        for piece in ["<tr><th>", self.0, "</th><td>"] {
            piece.put(out);
        }
        Grouped(self.1).put(out);
        "</td></tr>".put(out);
    }
}

/// The same with the share of the first number in the second.
struct Share<'a>(&'a str, u64, u64);

impl Piece for Share<'_> {
    fn put(&self, out: &mut Vec<u8>) {
        for piece in ["<tr><th>", self.0, "</th><td>"] {
            piece.put(out);
        }
        Grouped(self.1).put(out);
        "</td><td>(".put(out);
        percent(self.1, self.2).put(out);
        "%)</td></tr>".put(out);
    }
}

/// `<td>value</td>`
struct Cell(u64);

impl Piece for Cell {
    fn put(&self, out: &mut Vec<u8>) {
        "<td>".put(out);
        Grouped(self.0).put(out);
        "</td>".put(out);
    }
}

/// A limit, `-` for none.
struct Limit(u64);

impl Piece for Limit {
    fn put(&self, out: &mut Vec<u8>) {
        match self.0 {
            0 => "-".put(out),
            limit => Plain(limit as i64).put(out),
        }
    }
}

fn frontend(out: &mut Chunk, line: &Line, admin: bool) {
    let n = |at| line.number(at);
    let name = line.text(px::PXNAME);
    let http = line.text(px::MODE) == b"http";
    put!(out, "<tr class=\"frontend\">");
    if admin {
        put!(out, "<td></td>");
    }
    put!(
        out,
        "<td class=ac><a name=\"",
        name,
        "/Frontend\"></a><a class=lfsb href=\"#",
        name,
        "/Frontend\">Frontend</a></td><td colspan=3></td>"
    );
    // Sessions a second: now, at most and the limit.
    for (end, label, shown, conn, request) in [
        ("", "Current", px::RATE, px::CONN_RATE, px::REQ_RATE),
        (
            "</table></div></u></td>",
            "Max",
            px::RATE_MAX,
            px::CONN_RATE_MAX,
            px::REQ_RATE_MAX,
        ),
    ] {
        put!(
            out,
            end,
            "<td><u>",
            Grouped(n(shown)),
            "<div class=tips><table class=det><tr><th>",
            label,
            " connection rate:</th><td>",
            Grouped(n(conn)),
            "/s</td></tr><tr><th>",
            label,
            " session rate:</th><td>",
            Grouped(n(shown)),
            "/s</td></tr>"
        );
        if http {
            put!(
                out,
                "<tr><th>",
                label,
                " request rate:</th><td>",
                Grouped(n(request)),
                "/s</td></tr>"
            );
        }
    }
    put!(
        out,
        "</table></div></u></td><td>",
        Limit(n(px::RATE_LIM)),
        "</td>"
    );
    put!(
        out,
        Cell(n(px::SCUR)),
        Cell(n(px::SMAX)),
        Cell(n(px::SLIM)),
        "<td><u>",
        Grouped(n(px::STOT)),
        "<div class=tips><table class=det>",
        Detail("Cum. connections:", n(px::CONN_TOT)),
        Detail("Cum. sessions:", n(px::STOT))
    );
    if http {
        put!(
            out,
            Detail("- HTTP/1 sessions:", n(px::H1SESS)),
            Detail("- HTTP/2 sessions:", n(px::H2SESS)),
            Detail("- HTTP/3 sessions:", n(px::H3SESS)),
            Detail("- other sessions:", n(px::SESS_OTHER)),
            Detail("Cum. HTTP requests:", n(px::REQ_TOT)),
            Detail("- HTTP/1 requests:", n(px::H1REQ)),
            Detail("- HTTP/2 requests:", n(px::H2REQ)),
            Detail("- HTTP/3 requests:", n(px::H3REQ)),
            Detail("- other requests:", n(px::REQ_OTHER))
        );
        put!(
            out,
            Detail("- HTTP 1xx responses:", n(px::HRSP_1XX)),
            Detail("- HTTP 2xx responses:", n(px::HRSP_2XX)),
            Share(
                "&nbsp;&nbsp;Compressed 2xx:",
                n(px::COMP_RSP),
                n(px::HRSP_2XX)
            ),
            Detail("- HTTP 3xx responses:", n(px::HRSP_3XX)),
            Detail("- HTTP 4xx responses:", n(px::HRSP_4XX)),
            Detail("- HTTP 5xx responses:", n(px::HRSP_5XX)),
            Detail("- other responses:", n(px::HRSP_OTHER))
        );
        put!(
            out,
            Detail("Intercepted requests:", n(px::INTERCEPTED)),
            Detail("Cache lookups:", n(px::CACHE_LOOKUPS)),
            Share("Cache hits:", n(px::CACHE_HITS), n(px::CACHE_LOOKUPS)),
            Detail("Cache hint hits:", n(px::CACHE_HINT_HITS)),
            Detail("Failed hdr rewrites:", n(px::WREW)),
            Detail("Internal errors:", n(px::EINT))
        );
    }
    put!(
        out,
        "</table></div></u></td><td></td><td></td>",
        Cell(n(px::BIN))
    );
    bytes_out(out, line);
    put!(
        out,
        Cell(n(px::DREQ)),
        Cell(n(px::DRESP)),
        Cell(n(px::EREQ)),
        "<td></td><td></td><td></td><td></td><td class=ac>",
        line.text(px::STATUS),
        "</td><td class=ac colspan=8></td>"
    );
}

/// The bytes sent, with what compression made of them.
fn bytes_out(out: &mut Chunk, line: &Line) {
    let n = |at| line.number(at);
    let (sent, taken, made, passed) = (
        n(px::BOUT),
        n(px::COMP_IN),
        n(px::COMP_OUT),
        n(px::COMP_BYP),
    );
    let compressed = taken != 0 || passed != 0;
    let saved = taken.wrapping_sub(made);
    put!(
        out,
        "<td>",
        if compressed { "<u>" } else { "" },
        Grouped(sent),
        "<div class=tips><table class=det>",
        Detail("Response bytes in:", sent),
        Detail("Compression in:", taken),
        Share("Compression out:", made, taken),
        Detail("Compression bypass:", passed),
        "<tr><th>Total bytes saved:</th><td>",
        Grouped(saved),
        "</td><td>(",
        percent(saved, sent),
        "%)</td></tr></table></div>",
        if compressed { "</u>" } else { "" },
        "</td>"
    );
}

/// `IPv4: <address>, ` of the tooltip.
fn address(out: &mut Chunk, line: &Line) {
    let address = line.text(px::ADDR);
    match address.first() {
        Some(c) if c.is_ascii_digit() => put!(out, "IPv4: ", address, ", "),
        Some(b'[') => put!(out, "IPv6: ", address, ", "),
        Some(_) => put!(out, address, ", "),
        None => {}
    }
}

fn listener(out: &mut Chunk, line: &Line, show: Show, admin: bool) {
    let n = |at| line.number(at);
    let legends = show.contains(Show::LEGENDS);
    let (proxy, name) = (line.text(px::PXNAME), line.text(px::SVNAME));
    put!(out, "<tr class=socket>");
    if admin {
        put!(out, "<td></td>");
    }
    put!(
        out,
        "<td class=ac><a name=\"",
        proxy,
        "/+",
        name,
        "\"></a>",
        if legends { "<u>" } else { "" },
        "<a class=lfsb href=\"#",
        proxy,
        "/+",
        name,
        "\">",
        name,
        "</a>"
    );
    if legends {
        put!(out, "<div class=tips>");
        address(out, line);
        put!(out, "proto=", line.text(px::PROTO), ", ");
        put!(out, "id: ", Plain(n(px::SID) as i64), "</div>");
    }
    put!(
        out,
        if legends { "</u>" } else { "" },
        "</td><td colspan=3></td><td colspan=3>&nbsp;</td>",
        Cell(n(px::SCUR)),
        Cell(n(px::SMAX)),
        Cell(n(px::SLIM)),
        Cell(n(px::STOT)),
        "<td>&nbsp;</td><td>&nbsp;</td>",
        Cell(n(px::BIN)),
        Cell(n(px::BOUT))
    );
    put!(
        out,
        Cell(n(px::DREQ)),
        Cell(n(px::DRESP)),
        Cell(n(px::EREQ)),
        "<td></td><td></td><td></td><td></td><td class=ac>",
        line.text(px::STATUS),
        "</td><td class=ac colspan=8></td>"
    );
}

/// The connections of a server or backend, and the times it takes.
fn times(out: &mut Chunk, line: &Line) {
    let n = |at| line.number(at);
    let http = line.text(px::MODE) == b"http";
    put!(
        out,
        "<tr><th colspan=3>Max / Avg over last 1024 success. conn.</th></tr>"
    );
    let mut time = |label: &str, max, average| {
        put!(
            out,
            "<tr><th>",
            label,
            "</th><td>",
            Grouped(n(max)),
            " / ",
            Grouped(n(average)),
            "</td><td>ms</td></tr>"
        );
    };
    time("- Queue time:", px::QT_MAX, px::QTIME);
    time("- Connect time:", px::CT_MAX, px::CTIME);
    if http {
        time("- Responses time:", px::RT_MAX, px::RTIME);
    }
    time("- Total time:", px::TT_MAX, px::TTIME);
}

/// How many connections were made and reused.
struct Reuse(u64, u64);

impl Reuse {
    fn of(line: &Line) -> Reuse {
        Reuse(line.number(px::CONNECT), line.number(px::REUSE))
    }
}

impl Piece for Reuse {
    fn put(&self, out: &mut Vec<u8>) {
        let Reuse(made, reused) = *self;
        Detail("New connections:", made).put(out);
        Share("Reused connections:", reused, made.wrapping_add(reused)).put(out);
    }
}

/// The errors of responses, and the retries and redispatches.
struct Resets<'a>(&'a Line);

impl Piece for Resets<'_> {
    fn put(&self, out: &mut Vec<u8>) {
        let n = |at| self.0.number(at);
        "<td><u>".put(out);
        Grouped(n(px::ERESP)).put(out);
        "<div class=tips>Connection resets during transfers: ".put(out);
        Plain(n(px::CLI_ABRT) as i64).put(out);
        " client, ".put(out);
        Plain(n(px::SRV_ABRT) as i64).put(out);
        " server</div></u></td><td>".put(out);
        Plain(n(px::WRETR) as i64).put(out);
        "</td><td>".put(out);
        Plain(n(px::WREDIS) as i64).put(out);
        "</td>".put(out);
    }
}

/// The duration of seconds, as the columns show it.
fn duration(seconds: u64) -> String {
    human_time(seconds as i32, 1)
}

fn server(out: &mut Chunk, line: &Line, show: Show, admin: bool) {
    let n = |at| line.number(at);
    let legends = show.contains(Show::LEGENDS);
    let (proxy, name) = (line.text(px::PXNAME), line.text(px::SVNAME));
    let status = line.text(px::STATUS);
    let backup = n(px::BCK) as u32 != 0;
    let health = n(px::CHECK_HEALTH) as u32;
    let full = (n(px::CHECK_RISE) as u32)
        .wrapping_add(n(px::CHECK_FALL) as u32)
        .wrapping_sub(1);

    let style = if status == b"DOWN" || status == b"DOWN (agent)" {
        "down"
    } else if status.starts_with(b"DOWN ") {
        "going_up"
    } else if status == b"DRAIN" {
        "draining"
    } else if status.starts_with(b"NOLB ") {
        "going_down"
    } else if status == b"NOLB" {
        "nolb"
    } else if status == b"no check" {
        "no_check"
    } else if !line.has(px::CHKFAIL) || health == full {
        if n(px::WEIGHT) != 0 { "up" } else { "draining" }
    } else {
        "going_down"
    };
    if status.starts_with(b"MAINT") {
        put!(out, "<tr class=\"maintain\">");
    } else {
        let kind = if backup { "backup" } else { "active" };
        put!(out, "<tr class=\"", kind, "_", style, "\">");
    }
    if admin {
        put!(
            out,
            "<td><input class='",
            proxy,
            "-checkbox' type=\"checkbox\" name=\"s\" value=\"",
            name,
            "\"></td>"
        );
    }
    put!(
        out,
        "<td class=ac><a name=\"",
        proxy,
        "/",
        name,
        "\"></a>",
        if legends { "<u>" } else { "" },
        "<a class=lfsb href=\"#",
        proxy,
        "/",
        name,
        "\">",
        name,
        "</a>"
    );
    if legends {
        put!(out, "<div class=tips>");
        address(out, line);
        put!(
            out,
            "id: ",
            Plain(n(px::SID) as i64),
            ", rid: ",
            Plain(n(px::SRID) as i64)
        );
        cookie(out, line);
        put!(out, "</div>");
    }
    put!(
        out,
        if legends { "</u>" } else { "" },
        "</td>",
        Cell(n(px::QCUR)),
        Cell(n(px::QMAX)),
        "<td>",
        Limit(n(px::QLIMIT)),
        "</td>",
        Cell(n(px::RATE)),
        Cell(n(px::RATE_MAX)),
        "<td></td>"
    );
    let idle_limit = line.has(px::SRV_ILIM).then(|| Grouped(n(px::SRV_ILIM)));
    let no_idle_limit = if idle_limit.is_some() { "" } else { "-" };
    put!(
        out,
        "<td><u>",
        Grouped(n(px::SCUR)),
        "<div class=tips><table class=det>",
        Detail("Current active connections:", n(px::SCUR)),
        Detail("Current used connections:", n(px::USED_CONN_CUR)),
        Detail("Current idle connections:", n(px::SRV_ICUR)),
        Detail("- unsafe:", n(px::IDLE_CONN_CUR)),
        Detail("- safe:", n(px::SAFE_CONN_CUR)),
        Detail("Estimated need of connections:", n(px::NEED_CONN_EST)),
        Detail("Private idle connections:", n(px::PRIV_IDLE_CUR)),
        "<tr><th>Active connections limit:</th><td>",
        Limit(n(px::SLIM)),
        "</td></tr><tr><th>Idle connections limit:</th><td>",
        idle_limit,
        no_idle_limit,
        "</td></tr></table></div></u></td>",
        Cell(n(px::SMAX)),
        "<td>",
        Limit(n(px::SLIM)),
        "</td><td><u>",
        Grouped(n(px::STOT)),
        "<div class=tips><table class=det>",
        Detail("Cum. sessions:", n(px::STOT))
    );
    match line.text(px::MODE) {
        b"http" => {
            let requests = n(px::REQ_TOT);
            let of_requests = |label, at| Share(label, n(at), requests);
            put!(
                out,
                Reuse::of(line),
                Detail("Cum. HTTP requests:", requests),
                of_requests("- HTTP 1xx responses:", px::HRSP_1XX),
                of_requests("- HTTP 2xx responses:", px::HRSP_2XX),
                of_requests("- HTTP 3xx responses:", px::HRSP_3XX),
                of_requests("- HTTP 4xx responses:", px::HRSP_4XX),
                of_requests("- HTTP 5xx responses:", px::HRSP_5XX),
                of_requests("- other responses:", px::HRSP_OTHER),
                Detail("Failed hdr rewrites:", n(px::WREW)),
                Detail("Internal error:", n(px::EINT))
            );
        }
        b"spop" => {
            put!(out, Reuse::of(line));
        }
        _ => {}
    }
    times(out, line);
    put!(
        out,
        "</table></div></u></td>",
        Cell(n(px::LBTOT)),
        "<td>",
        duration(n(px::LASTSESS)),
        "</td>"
    );
    put!(
        out,
        Cell(n(px::BIN)),
        Cell(n(px::BOUT)),
        "<td></td>",
        Cell(n(px::DRESP)),
        "<td></td>",
        Cell(n(px::ECON)),
        Resets(line)
    );
    server_status(out, line, health, full);
    put!(
        out,
        "</td><td class=ac>",
        Plain(n(px::WEIGHT) as i64),
        "/",
        Plain(n(px::UWEIGHT) as i64),
        "</td><td class=ac>",
        if backup { "-" } else { "Y" },
        "</td><td class=ac>",
        if backup { "Y" } else { "-" },
        "</td>"
    );
    if status == b"MAINT (resolution)" {
        put!(out, "<td class=ac colspan=3>resolution</td>");
    } else if line.has(px::CHKFAIL) {
        put!(out, "<td><u>", Plain(n(px::CHKFAIL) as i64));
        let analysed = line.has(px::HANAFAIL);
        if analysed {
            put!(out, "/", Plain(n(px::HANAFAIL) as i64));
        }
        put!(
            out,
            "<div class=tips>Failed Health Checks",
            if analysed { "/Health Analyses" } else { "" },
            "</div></u></td><td>",
            Plain(n(px::CHKDOWN) as i64),
            "</td><td>",
            duration(n(px::DOWNTIME)),
            "</td>"
        );
    } else if status != b"MAINT" && line.has(px::TRACKED) {
        let tracked = line.text(px::TRACKED);
        put!(
            out,
            "<td class=ac colspan=3><a class=lfsb href=\"#",
            tracked,
            "\">via ",
            tracked,
            "</a></td>"
        );
    } else {
        put!(out, "<td colspan=3></td>");
    }
    if line.has(px::THROTTLE) {
        put!(
            out,
            "<td class=ac>",
            Plain(n(px::THROTTLE) as i64),
            " %</td>\n"
        );
    } else {
        put!(out, "<td class=ac>-</td>");
    }
    if show.contains(Show::MODULES) {
        modules(out, line, SV);
    }
    put!(out, "</tr>\n");
}

/// `, cookie: '...'` of the tooltip.
fn cookie(out: &mut Chunk, line: &Line) {
    if line.has(px::COOKIE) {
        put!(out, ", cookie: '");
        out.encoded(line.text(px::COOKIE));
        put!(out, "'");
    }
}

/// The columns which say what a check or an agent found.
struct Outcome {
    status: usize,
    code: usize,
    duration: usize,
    description: usize,
    last: usize,
}

const CHECK: Outcome = Outcome {
    status: px::CHECK_STATUS,
    code: px::CHECK_CODE,
    duration: px::CHECK_DURATION,
    description: px::CHECK_DESC,
    last: px::LAST_CHK,
};

const AGENT: Outcome = Outcome {
    status: px::AGENT_STATUS,
    code: px::AGENT_CODE,
    duration: px::AGENT_DURATION,
    description: px::AGENT_DESC,
    last: px::LAST_AGT,
};

/// The cells of the status, the last change and the last check, without the
/// end of the latter.
fn server_status(out: &mut Chunk, line: &Line, health: u32, full: u32) {
    let status = line.text(px::STATUS);
    let changed = duration(line.number(px::LASTCHG));
    put!(out, "<td class=ac>");
    if status.starts_with(b"MAINT") {
        put!(out, changed, " MAINT");
    } else if status == b"no check" {
        put!(out, "<i>no check</i>");
    } else {
        put!(out, changed, " ", status);
        if status.starts_with(b"DOWN") {
            if health != 0 {
                put!(out, " &uarr;");
            }
        } else if health < full {
            put!(out, " &darr;");
        }
    }
    let agent_failed = status.starts_with(b"DOWN")
        && line.has(px::AGENT_STATUS)
        && line.number(px::AGENT_HEALTH) == 0;
    let found = if agent_failed {
        AGENT
    } else if line.has(px::CHECK_STATUS) {
        CHECK
    } else {
        put!(out, "</td><td>");
        return;
    };
    put!(out, "</td><td class=ac><u> ", line.text(found.status));
    if line.has(found.code) {
        put!(out, "/", Plain(line.number(found.code) as i64));
    }
    if line.has(found.duration) {
        put!(out, " in ", Plain(line.number(found.duration) as i64), "ms");
    }
    put!(out, "<div class=tips>", line.text(found.description));
    if !line.text(found.last).is_empty() {
        put!(out, ": ");
        out.encoded(line.text(found.last));
    }
    put!(out, "</div></u>");
}

fn backend(out: &mut Chunk, line: &Line, show: Show, admin: bool) {
    let n = |at| line.number(at);
    let legends = show.contains(Show::LEGENDS);
    let proxy = line.text(px::PXNAME);
    put!(out, "<tr class=\"backend\">");
    if admin {
        put!(out, "<td></td>");
    }
    put!(
        out,
        "<td class=ac>",
        if legends { "<u>" } else { "" },
        "<a name=\"",
        proxy,
        "/Backend\"></a><a class=lfsb href=\"#",
        proxy,
        "/Backend\">Backend</a>"
    );
    if legends {
        put!(out, "<div class=tips>balancing: ", line.text(px::ALGO));
        cookie(out, line);
        put!(out, "</div>");
    }
    put!(
        out,
        if legends { "</u>" } else { "" },
        "</td>",
        Cell(n(px::QCUR)),
        Cell(n(px::QMAX)),
        "<td></td>",
        Cell(n(px::RATE)),
        Cell(n(px::RATE_MAX)),
        "<td></td>"
    );
    put!(
        out,
        Cell(n(px::SCUR)),
        Cell(n(px::SMAX)),
        Cell(n(px::SLIM)),
        "<td><u>",
        Grouped(n(px::STOT)),
        "<div class=tips><table class=det>",
        Detail("Cum. sessions:", n(px::STOT))
    );
    match line.text(px::MODE) {
        b"http" => {
            put!(
                out,
                Reuse::of(line),
                Detail("Cum. HTTP requests:", n(px::REQ_TOT)),
                Detail("- HTTP 1xx responses:", n(px::HRSP_1XX)),
                Detail("- HTTP 2xx responses:", n(px::HRSP_2XX)),
                Share(
                    "&nbsp;&nbsp;Compressed 2xx:",
                    n(px::COMP_RSP),
                    n(px::HRSP_2XX)
                ),
                Detail("- HTTP 3xx responses:", n(px::HRSP_3XX)),
                Detail("- HTTP 4xx responses:", n(px::HRSP_4XX)),
                Detail("- HTTP 5xx responses:", n(px::HRSP_5XX)),
                Detail("- other responses:", n(px::HRSP_OTHER)),
                Detail("Cache lookups:", n(px::CACHE_LOOKUPS)),
                Share("Cache hits:", n(px::CACHE_HITS), n(px::CACHE_LOOKUPS)),
                Detail("Cache hint hits:", n(px::CACHE_HINT_HITS)),
                Detail("Failed hdr rewrites:", n(px::WREW)),
                Detail("Internal errors:", n(px::EINT))
            );
        }
        b"spop" => {
            put!(out, Reuse::of(line));
        }
        _ => {}
    }
    times(out, line);
    put!(
        out,
        "</table></div></u></td>",
        Cell(n(px::LBTOT)),
        "<td>",
        duration(n(px::LASTSESS)),
        "</td>",
        Cell(n(px::BIN))
    );
    bytes_out(out, line);
    let status = line.text(px::STATUS);
    let colour = if status.starts_with(b"DOWN") {
        Some("red")
    } else if status.windows(5).any(|w| w == b"UNPUB") {
        Some("orange")
    } else {
        None
    };
    let mut shown = Chunk::new(64);
    match colour {
        Some(colour) => put!(
            shown,
            "<font color=\"",
            colour,
            "\"><b>",
            status,
            "</b></font>"
        ),
        None => put!(shown, status),
    };
    put!(
        out,
        Cell(n(px::DREQ)),
        Cell(n(px::DRESP)),
        "<td></td>",
        Cell(n(px::ECON)),
        Resets(line),
        "<td class=ac>",
        duration(n(px::LASTCHG)),
        " ",
        shown.data.as_slice(),
        "</td><td class=ac>&nbsp;</td><td class=ac>",
        Plain(n(px::WEIGHT) as i64),
        "/",
        Plain(n(px::UWEIGHT) as i64),
        "</td><td class=ac>",
        Plain(n(px::ACT) as i64),
        "</td><td class=ac>",
        Plain(n(px::BCK) as i64),
        "</td>"
    );
    let downtime = line.has(px::DOWNTIME).then(|| duration(n(px::DOWNTIME)));
    let never = if downtime.is_some() { "" } else { "&nbsp;" };
    put!(
        out,
        "<td class=ac>&nbsp;</td><td>",
        Plain(n(px::CHKDOWN) as i64),
        "</td><td>",
        downtime,
        never,
        "</td><td></td>"
    );
}
