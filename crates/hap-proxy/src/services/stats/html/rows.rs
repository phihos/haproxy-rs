//! The lines of the tables: frontends, listeners, servers and backends.
//! C: stats-html.c: stats_dump_fields_html()

use hap_config::proxy::stats::Show;
use hap_core::time::human_time;

use super::{Encoded, Grouped, Piece, Plain, percent};
use crate::cli::stats::columns::{self, BE, FE, LI, SV, px};
use crate::cli::stats::proxy::{EXTRA, Line, TYPE_BE, TYPE_FE, TYPE_SO};

/// One line of a table.
pub(in super::super) fn row(out: &mut Vec<u8>, line: &Line, show: Show, admin: bool) {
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
fn modules(out: &mut Vec<u8>, line: &Line, object: u8) {
    let mut at = columns::PROXY.len();
    for (group, objects, name) in EXTRA {
        put!(out, "<td>");
        if objects & object != 0 {
            put!(out, "<u>", name, "<div class=tips><table class=det>");
            for &(_, description, _) in group {
                put!(out, "<tr><th>", description, "</th><td>");
                if line.has(at) {
                    put!(out, Grouped(line.number(at)));
                }
                put!(out, "</td></tr>");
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
fn detail(out: &mut Vec<u8>, label: &str, value: u64) {
    put!(
        out,
        "<tr><th>",
        label,
        "</th><td>",
        Grouped(value),
        "</td></tr>"
    );
}

/// The same with the share of `value` in `whole`.
fn detail_share(out: &mut Vec<u8>, label: &str, value: u64, whole: u64) {
    put!(
        out,
        "<tr><th>",
        label,
        "</th><td>",
        Grouped(value),
        "</td><td>(",
        percent(value, whole),
        "%)</td></tr>"
    );
}

fn cell(out: &mut Vec<u8>, value: u64) {
    put!(out, "<td>", Grouped(value), "</td>");
}

fn frontend(out: &mut Vec<u8>, line: &Line, admin: bool) {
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
    for (label, shown, conn, request) in [
        ("Current", px::RATE, px::CONN_RATE, px::REQ_RATE),
        ("Max", px::RATE_MAX, px::CONN_RATE_MAX, px::REQ_RATE_MAX),
    ] {
        put!(
            out,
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
        put!(out, "</table></div></u></td>");
    }
    put!(out, "<td>");
    match n(px::RATE_LIM) {
        0 => put!(out, "-"),
        limit => put!(out, Plain(limit as i64)),
    }
    put!(out, "</td>");
    for at in [px::SCUR, px::SMAX, px::SLIM] {
        cell(out, n(at));
    }
    put!(
        out,
        "<td><u>",
        Grouped(n(px::STOT)),
        "<div class=tips><table class=det>"
    );
    detail(out, "Cum. connections:", n(px::CONN_TOT));
    detail(out, "Cum. sessions:", n(px::STOT));
    if http {
        for (label, at) in [
            ("- HTTP/1 sessions:", px::H1SESS),
            ("- HTTP/2 sessions:", px::H2SESS),
            ("- HTTP/3 sessions:", px::H3SESS),
            ("- other sessions:", px::SESS_OTHER),
            ("Cum. HTTP requests:", px::REQ_TOT),
            ("- HTTP/1 requests:", px::H1REQ),
            ("- HTTP/2 requests:", px::H2REQ),
            ("- HTTP/3 requests:", px::H3REQ),
            ("- other requests:", px::REQ_OTHER),
            ("- HTTP 1xx responses:", px::HRSP_1XX),
            ("- HTTP 2xx responses:", px::HRSP_2XX),
        ] {
            detail(out, label, n(at));
        }
        detail_share(
            out,
            "&nbsp;&nbsp;Compressed 2xx:",
            n(px::COMP_RSP),
            n(px::HRSP_2XX),
        );
        for (label, at) in [
            ("- HTTP 3xx responses:", px::HRSP_3XX),
            ("- HTTP 4xx responses:", px::HRSP_4XX),
            ("- HTTP 5xx responses:", px::HRSP_5XX),
            ("- other responses:", px::HRSP_OTHER),
            ("Intercepted requests:", px::INTERCEPTED),
            ("Cache lookups:", px::CACHE_LOOKUPS),
        ] {
            detail(out, label, n(at));
        }
        detail_share(out, "Cache hits:", n(px::CACHE_HITS), n(px::CACHE_LOOKUPS));
        detail(out, "Cache hint hits:", n(px::CACHE_HINT_HITS));
        detail(out, "Failed hdr rewrites:", n(px::WREW));
        detail(out, "Internal errors:", n(px::EINT));
    }
    put!(out, "</table></div></u></td><td></td><td></td>");
    cell(out, n(px::BIN));
    bytes_out(out, line);
    cell(out, n(px::DREQ));
    cell(out, n(px::DRESP));
    cell(out, n(px::EREQ));
    put!(
        out,
        "<td></td><td></td><td></td><td></td><td class=ac>",
        line.text(px::STATUS),
        "</td><td class=ac colspan=8></td>"
    );
}

/// The bytes sent, with what compression made of them.
fn bytes_out(out: &mut Vec<u8>, line: &Line) {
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
        "<div class=tips><table class=det>"
    );
    detail(out, "Response bytes in:", sent);
    detail(out, "Compression in:", taken);
    detail_share(out, "Compression out:", made, taken);
    detail(out, "Compression bypass:", passed);
    put!(
        out,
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
fn address(out: &mut Vec<u8>, line: &Line) {
    let address = line.text(px::ADDR);
    match address.first() {
        Some(c) if c.is_ascii_digit() => put!(out, "IPv4: ", address, ", "),
        Some(b'[') => put!(out, "IPv6: ", address, ", "),
        Some(_) => put!(out, address, ", "),
        None => {}
    }
}

fn listener(out: &mut Vec<u8>, line: &Line, show: Show, admin: bool) {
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
        put!(
            out,
            "proto=",
            line.text(px::PROTO),
            ", id: ",
            Plain(n(px::SID) as i64),
            "</div>"
        );
    }
    put!(
        out,
        if legends { "</u>" } else { "" },
        "</td><td colspan=3></td><td colspan=3>&nbsp;</td>"
    );
    for at in [px::SCUR, px::SMAX, px::SLIM, px::STOT] {
        cell(out, n(at));
    }
    put!(out, "<td>&nbsp;</td><td>&nbsp;</td>");
    for at in [px::BIN, px::BOUT, px::DREQ, px::DRESP, px::EREQ] {
        cell(out, n(at));
    }
    put!(
        out,
        "<td></td><td></td><td></td><td></td><td class=ac>",
        line.text(px::STATUS),
        "</td><td class=ac colspan=8></td>"
    );
}

/// The connections of a server or backend, and the times it takes.
fn times(out: &mut Vec<u8>, line: &Line) {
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
fn reuse(out: &mut Vec<u8>, line: &Line) {
    let (made, reused) = (line.number(px::CONNECT), line.number(px::REUSE));
    detail(out, "New connections:", made);
    detail_share(
        out,
        "Reused connections:",
        reused,
        made.wrapping_add(reused),
    );
}

fn resets(out: &mut Vec<u8>, line: &Line) {
    let n = |at| line.number(at);
    put!(
        out,
        "<td><u>",
        Grouped(n(px::ERESP)),
        "<div class=tips>Connection resets during transfers: ",
        Plain(n(px::CLI_ABRT) as i64),
        " client, ",
        Plain(n(px::SRV_ABRT) as i64),
        " server</div></u></td><td>",
        Plain(n(px::WRETR) as i64),
        "</td><td>",
        Plain(n(px::WREDIS) as i64),
        "</td>"
    );
}

/// The duration of seconds, as the columns show it.
fn duration(seconds: u64) -> String {
    human_time(seconds as i32, 1)
}

fn server(out: &mut Vec<u8>, line: &Line, show: Show, admin: bool) {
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
        if line.has(px::COOKIE) {
            put!(out, ", cookie: '", Encoded(line.text(px::COOKIE)), "'");
        }
        put!(out, "</div>");
    }
    put!(out, if legends { "</u>" } else { "" }, "</td>");
    cell(out, n(px::QCUR));
    cell(out, n(px::QMAX));
    put!(out, "<td>");
    match n(px::QLIMIT) {
        0 => put!(out, "-"),
        limit => put!(out, Plain(limit as i64)),
    }
    put!(out, "</td>");
    cell(out, n(px::RATE));
    cell(out, n(px::RATE_MAX));
    put!(out, "<td></td>");

    let limit = |out: &mut Vec<u8>| match n(px::SLIM) {
        0 => put!(out, "-"),
        limit => put!(out, Plain(limit as i64)),
    };
    put!(
        out,
        "<td><u>",
        Grouped(n(px::SCUR)),
        "<div class=tips><table class=det>"
    );
    for (label, at) in [
        ("Current active connections:", px::SCUR),
        ("Current used connections:", px::USED_CONN_CUR),
        ("Current idle connections:", px::SRV_ICUR),
        ("- unsafe:", px::IDLE_CONN_CUR),
        ("- safe:", px::SAFE_CONN_CUR),
        ("Estimated need of connections:", px::NEED_CONN_EST),
        ("Private idle connections:", px::PRIV_IDLE_CUR),
    ] {
        detail(out, label, n(at));
    }
    put!(out, "<tr><th>Active connections limit:</th><td>");
    limit(out);
    put!(out, "</td></tr><tr><th>Idle connections limit:</th><td>");
    if line.has(px::SRV_ILIM) {
        put!(out, Grouped(n(px::SRV_ILIM)));
    } else {
        put!(out, "-");
    }
    put!(out, "</td></tr></table></div></u></td>");
    cell(out, n(px::SMAX));
    put!(out, "<td>");
    limit(out);
    put!(out, "</td>");
    put!(
        out,
        "<td><u>",
        Grouped(n(px::STOT)),
        "<div class=tips><table class=det>"
    );
    detail(out, "Cum. sessions:", n(px::STOT));
    match line.text(px::MODE) {
        b"http" => {
            reuse(out, line);
            let requests = n(px::REQ_TOT);
            detail(out, "Cum. HTTP requests:", requests);
            for (label, at) in [
                ("- HTTP 1xx responses:", px::HRSP_1XX),
                ("- HTTP 2xx responses:", px::HRSP_2XX),
                ("- HTTP 3xx responses:", px::HRSP_3XX),
                ("- HTTP 4xx responses:", px::HRSP_4XX),
                ("- HTTP 5xx responses:", px::HRSP_5XX),
                ("- other responses:", px::HRSP_OTHER),
            ] {
                detail_share(out, label, n(at), requests);
            }
            detail(out, "Failed hdr rewrites:", n(px::WREW));
            detail(out, "Internal error:", n(px::EINT));
        }
        b"spop" => reuse(out, line),
        _ => {}
    }
    times(out, line);
    put!(out, "</table></div></u></td>");
    cell(out, n(px::LBTOT));
    put!(out, "<td>", human_time(n(px::LASTSESS) as i32, 1), "</td>");
    cell(out, n(px::BIN));
    cell(out, n(px::BOUT));
    put!(out, "<td></td>");
    cell(out, n(px::DRESP));
    put!(out, "<td></td>");
    cell(out, n(px::ECON));
    resets(out, line);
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
        if line.has(px::HANAFAIL) {
            put!(out, "/", Plain(n(px::HANAFAIL) as i64));
        }
        put!(
            out,
            "<div class=tips>Failed Health Checks",
            if line.has(px::HANAFAIL) {
                "/Health Analyses"
            } else {
                ""
            },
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

/// The cells of the status, the last change and the last check, without the
/// end of the latter.
fn server_status(out: &mut Vec<u8>, line: &Line, health: u32, full: u32) {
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
    // There are no agent checks, whose result would show here instead.
    if !line.has(px::CHECK_STATUS) {
        put!(out, "</td><td>");
        return;
    }
    put!(out, "</td><td class=ac><u> ", line.text(px::CHECK_STATUS));
    if line.has(px::CHECK_CODE) {
        put!(out, "/", Plain(line.number(px::CHECK_CODE) as i64));
    }
    if line.has(px::CHECK_DURATION) {
        put!(
            out,
            " in ",
            Plain(line.number(px::CHECK_DURATION) as i64),
            "ms"
        );
    }
    put!(out, "<div class=tips>", line.text(px::CHECK_DESC));
    if !line.text(px::LAST_CHK).is_empty() {
        put!(out, ": ", Encoded(line.text(px::LAST_CHK)));
    }
    put!(out, "</div></u>");
}

fn backend(out: &mut Vec<u8>, line: &Line, show: Show, admin: bool) {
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
        if line.has(px::COOKIE) {
            put!(out, ", cookie: '", Encoded(line.text(px::COOKIE)), "'");
        }
        put!(out, "</div>");
    }
    put!(out, if legends { "</u>" } else { "" }, "</td>");
    cell(out, n(px::QCUR));
    cell(out, n(px::QMAX));
    put!(out, "<td></td>");
    cell(out, n(px::RATE));
    cell(out, n(px::RATE_MAX));
    put!(out, "<td></td>");
    for at in [px::SCUR, px::SMAX, px::SLIM] {
        cell(out, n(at));
    }
    put!(
        out,
        "<td><u>",
        Grouped(n(px::STOT)),
        "<div class=tips><table class=det>"
    );
    detail(out, "Cum. sessions:", n(px::STOT));
    match line.text(px::MODE) {
        b"http" => {
            reuse(out, line);
            for (label, at) in [
                ("Cum. HTTP requests:", px::REQ_TOT),
                ("- HTTP 1xx responses:", px::HRSP_1XX),
                ("- HTTP 2xx responses:", px::HRSP_2XX),
            ] {
                detail(out, label, n(at));
            }
            detail_share(
                out,
                "&nbsp;&nbsp;Compressed 2xx:",
                n(px::COMP_RSP),
                n(px::HRSP_2XX),
            );
            for (label, at) in [
                ("- HTTP 3xx responses:", px::HRSP_3XX),
                ("- HTTP 4xx responses:", px::HRSP_4XX),
                ("- HTTP 5xx responses:", px::HRSP_5XX),
                ("- other responses:", px::HRSP_OTHER),
                ("Cache lookups:", px::CACHE_LOOKUPS),
            ] {
                detail(out, label, n(at));
            }
            detail_share(out, "Cache hits:", n(px::CACHE_HITS), n(px::CACHE_LOOKUPS));
            detail(out, "Cache hint hits:", n(px::CACHE_HINT_HITS));
            detail(out, "Failed hdr rewrites:", n(px::WREW));
            detail(out, "Internal errors:", n(px::EINT));
        }
        b"spop" => reuse(out, line),
        _ => {}
    }
    times(out, line);
    put!(out, "</table></div></u></td>");
    cell(out, n(px::LBTOT));
    put!(out, "<td>", human_time(n(px::LASTSESS) as i32, 1), "</td>");
    cell(out, n(px::BIN));
    bytes_out(out, line);
    cell(out, n(px::DREQ));
    cell(out, n(px::DRESP));
    put!(out, "<td></td>");
    cell(out, n(px::ECON));
    resets(out, line);
    let status = line.text(px::STATUS);
    let colour = if status.starts_with(b"DOWN") {
        Some("red")
    } else if status.windows(5).any(|w| w == b"UNPUB") {
        Some("orange")
    } else {
        None
    };
    put!(out, "<td class=ac>", duration(n(px::LASTCHG)), " ");
    match colour {
        Some(colour) => put!(
            out,
            "<font color=\"",
            colour,
            "\"><b>",
            status,
            "</b></font>"
        ),
        None => put!(out, status),
    }
    put!(
        out,
        "</td><td class=ac>&nbsp;</td><td class=ac>",
        Plain(n(px::WEIGHT) as i64),
        "/",
        Plain(n(px::UWEIGHT) as i64),
        "</td><td class=ac>",
        Plain(n(px::ACT) as i64),
        "</td><td class=ac>",
        Plain(n(px::BCK) as i64),
        "</td><td class=ac>&nbsp;</td><td>",
        Plain(n(px::CHKDOWN) as i64),
        "</td><td>"
    );
    if line.has(px::DOWNTIME) {
        put!(out, duration(n(px::DOWNTIME)));
    } else {
        put!(out, "&nbsp;");
    }
    put!(out, "</td><td></td>");
}
