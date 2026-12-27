//! What can only be told about a `bind` line once its options, and once the
//! whole configuration, have been read.
//! C: listener.c: bind_parse_args_list(), proxy.c: proxy_finalize(),
//! ssl_sock.c: ssl_sock_prepare_bind_conf()

use hap_core::msg;
use std::collections::HashMap;

use hap_core::addr::{Protocol, SockType};
use hap_core::text::invalid_name_char;
use hap_tls::algorithms;

use super::threads::{self, Member, ThreadGroup};
use super::{BindLine, BindShards, BindTls};
use crate::certificates::{self, Certificates, Files};
use crate::diag::Diagnostics;
use crate::global::{Global, System};
use crate::parse::Context;
use crate::proxy::Mode;
use crate::proxy::server::{MUXES, Mux, MuxMode, TLS_VERSIONS};
use crate::text::cat;
use crate::tls;

/// The proxy of the lines, which for `stats socket` is the CLI's frontend.
#[derive(Clone, Copy)]
pub(crate) struct Frontend<'a> {
    /// `frontend`, `backend` or `proxy`.
    pub kind: &'static str,
    pub name: &'a [u8],
    pub mode: Mode,
    pub cli: bool,
}

/// The checks after the last option of a `bind` line. C: the end of
/// `bind_parse_args_list()`. `about` is what names the line in messages.
pub(crate) fn finish_line(bind: &mut BindLine, context: &mut Context, about: &[u8]) -> bool {
    let has = |test: fn(SockType, SockType) -> bool| {
        bind.listen
            .iter()
            .any(|l| test(l.address.sock_type, l.address.transport))
    };
    let dgram = has(|sock, _| sock == SockType::Dgram);
    let stream = has(|sock, _| sock == SockType::Stream);
    let carries_dgram = has(|_, transport| transport == SockType::Dgram);
    let carries_stream = has(|_, transport| transport == SockType::Stream);
    if dgram && stream || carries_dgram && carries_stream {
        context.alert(&[
            b" : ",
            about,
            b" : cannot mix datagram and stream protocols.",
        ]);
        return false;
    }
    if dgram && carries_stream {
        bind.quic_transport = true;
        if !bind.tls.enabled {
            bind.tls.enabled = true;
            context.warning(&[
                b" : ",
                about,
                b" : QUIC protocol detected, enabling ssl. Use 'ssl' to shut this warning.",
            ]);
        }
    }
    true
}

/// What [`finalize`] found.
#[derive(Default)]
pub(crate) struct Finalized {
    pub errors: usize,
    /// Nothing more of this proxy is to be checked.
    pub stop: bool,
    /// Something experimental was used.
    pub experimental: bool,
}

/// Whether `mux` serves the client side of such a line.
fn usable(mux: &Mux, mode: MuxMode, quic: bool) -> bool {
    mux.mode == mode && mux.framed == quic && !matches!(mux.name, "fcgi" | "spop")
}

fn contains(list: Option<&Vec<u8>>, name: &[u8]) -> bool {
    list.is_some_and(|l| l.windows(name.len()).any(|w| w == name))
}

/// What C does with every line of a proxy in `proxy_finalize()`. `failed`
/// says that a fatal error was seen before.
pub(crate) fn finalize(
    front: Frontend,
    bind: &BindLine,
    global: &Global,
    guids: &mut Vec<(Vec<u8>, Vec<u8>)>,
    failed: bool,
    diag: &mut Diagnostics,
) -> Finalized {
    let mut found = Finalized::default();
    let line = bind.line.to_string();
    let place = cat(&[&bind.file, b":", line.as_bytes()]);
    let named = cat(&[front.kind.as_bytes(), b" '", front.name, b"'"]);
    let at = cat(&[b" 'bind ", &bind.argument, b"' at [", &place, b"]."]);
    let kind = match front.mode {
        Mode::Http => MuxMode::Http,
        Mode::Spop => MuxMode::Spop,
        _ => MuxMode::Tcp,
    };
    // The addresses say whether it is QUIC; only proxies make QUIC of them.
    let datagrams = bind
        .listen
        .iter()
        .any(|l| l.address.sock_type == SockType::Dgram && l.address.transport == SockType::Stream);

    let mut mux = bind.mux;
    if bind.quic_transport {
        mux = mux.or_else(|| MUXES.iter().find(|m| m.name == "quic"));
        if bind.accept_proxy {
            diag.alert(cat(&[
                b"Binding [",
                &place,
                b"] for ",
                front.kind.as_bytes(),
                b" ",
                front.name,
                b": QUIC protocol does not support PROXY protocol yet. 'accept-proxy' option \
                  cannot be used with a QUIC listener.",
            ]));
            found.errors += 1;
        }
    }
    let mut has_mux = false;
    if let Some(mux) = mux {
        let fits = usable(mux, kind, datagrams);
        if !fits {
            diag.alert(cat(&[
                &named,
                b" : MUX protocol '",
                mux.name.as_bytes(),
                b"' is not usable for",
                &at,
            ]));
            found.errors += 1;
        }
        // C goes on with the default one, where there is one.
        has_mux = fits || !datagrams && kind != MuxMode::Spop;
    }

    let tls = &bind.tls;
    let alpn = tls.alpn.as_ref().filter(|a| !a.is_empty());
    let mut alpn = alpn.cloned();
    if front.mode == Mode::Http
        && let Some(alpn) = &mut alpn
        && !global.tune.h2_frontend
    {
        tls::remove_protocol(alpn, b"h2", false);
    }
    if front.mode == Mode::Http && global.tune.bufsize < 16384 {
        for (list, how) in [(tls.npn.as_ref(), "NPN"), (alpn.as_ref(), "ALPN")] {
            if contains(list, b"\x02h2") {
                let middle = msg!("' enables HTTP/2 via {} at [", how);
                let tail = msg!(
                    "], so global.tune.bufsize must be at least 16384 bytes ({} now).",
                    global.tune.bufsize
                );
                diag.alert(cat(&[
                    b"HTTP frontend '",
                    front.name,
                    middle.as_slice(),
                    &place,
                    tail.as_slice(),
                ]));
                found.errors += 1;
            }
        }
    }
    // A QUIC line whose protocol cannot be, and which names none, gets HTTP/3.
    if bind.quic_transport
        && front.mode == Mode::Http
        && tls.alpn.is_none()
        && tls.npn.is_none()
        && global.tune.bufsize >= 16384
    {
        alpn = Some(b"\x02h3".to_vec());
    }
    if front.mode == Mode::Http && !has_mux && contains(alpn.as_ref(), b"\x02h3") {
        if !global.experimental_allowed {
            diag.alert(cat(&[
                b"HTTP/3 on TCP listed via ALPN on frontend '",
                front.name,
                b"' at [",
                &place,
                b"] relies on the experimental QMux protocol, must be allowed via a global \
                  'expose-experimental-directives'.",
            ]));
            found.errors += 1;
        }
        found.experimental = true;
    }

    if bind.quic_transport {
        let binding = cat(&[
            b"Binding [",
            &place,
            b"] for ",
            front.kind.as_bytes(),
            b" ",
            front.name,
        ]);
        let unpaced = bind
            .quic
            .congestion
            .as_ref()
            .is_some_and(|c| c.algorithm == "bbr");
        if unpaced && !global.quic.fe.pacing {
            diag.warning(cat(&[
                &binding,
                b": using the selected congestion algorithm without pacing may cause slowdowns \
                  or high loss rates during transfers.",
            ]));
        }
        if tls.early_data && global.tune.streams_elasticity != 0 {
            // C: the message lacks its newline.
            diag.notice_unterminated(cat(&[
                &binding,
                b": stream elasticity is ignored for initial connection settings as this is \
                  incompatible with 0-RTT.",
            ]));
        }
    }

    // `bind_complete_thread_setup()`
    let groups = thread_groups(global);
    let mut listeners = 0u64;
    match bind.threads.resolve(&groups) {
        Err(error) => {
            diag.alert(cat(&[
                &named,
                b": ",
                &error,
                b" in 'bind ",
                &bind.argument,
                b"' at [",
                &place,
                b"].",
            ]));
            found.errors += 1;
            if failed {
                found.stop = true;
                return found;
            }
            // The sockets stay as they are, and get their GUIDs.
            listeners = bind.listen.iter().map(|l| u64::from(l.count())).sum();
        }
        Ok(resolved) => {
            let threads: u32 = resolved.iter().map(|m| m.count_ones()).sum();
            let spread = resolved.iter().filter(|&&m| m != 0).count() as u32;
            let listening = bind.listen.iter().filter_map(|l| {
                let protocol = l.address.protocol?;
                Some(std::iter::repeat_n(protocol, l.count() as usize))
            });
            for protocol in listening.flatten() {
                let (name, reusable) = describe(protocol);
                let ipv6 = matches!(
                    protocol,
                    Protocol::Tcp6 | Protocol::Mptcp6 | Protocol::Udp6 | Protocol::Quic6
                );
                let reusable = reusable && global.reuseport && !(ipv6 && global.no_ipv6_reuseport);
                let disabled = |what: &str| {
                    let middle = msg!("]: Disabling {} for listener in ", what);
                    let tail = msg!(" because SO_REUSEPORT is disabled for {} protocol.", name);
                    cat(&[b"[", &place, middle.as_slice(), &named, tail.as_slice()])
                };
                if bind.shards == BindShards::ByThread && !reusable && !front.cli {
                    diag.diag_warning(disabled("per-thread sharding"));
                }
                let mut shards = shard_count(bind.shards, (threads, spread), reusable);
                if shards > 1 && !reusable {
                    diag.warning(disabled("sharding"));
                    shards = 1;
                }
                listeners += u64::from(threads::listeners(&resolved, shards));
            }
        }
    }

    // `bind_generate_guid()`
    if let Some(prefix) = &bind.guid_prefix {
        let owner = cat(&[b"listener ", front.name, b" (", &place, b")"]);
        for index in 0..listeners {
            let number = msg!("-{}", index);
            let guid = cat(&[prefix, number.as_slice()]);
            let error = if guid.len() > 127 {
                Some(b"invalid length".to_vec())
            } else if let Some(bad) = invalid_name_char(&guid) {
                let c = guid.get(bad..=bad).unwrap_or_default();
                Some(cat(&[b"invalid character '", c, b"'"]))
            } else {
                let taken = guids.iter().find(|(g, _)| *g == guid);
                taken.map(|(_, by)| cat(&[b"duplicate entry with ", by]))
            };
            if let Some(error) = error {
                diag.alert(cat(&[
                    b"[",
                    &place,
                    b"] : error on GUID generation : ",
                    &error,
                    b". You may fix it by adjusting guid-prefix.",
                ]));
                found.errors += 1;
                found.stop = true;
                return found;
            }
            guids.push((guid, owner.clone()));
        }
    }
    found
}

/// The shards a `bind` line asks for with `threads` threads in `spread` groups.
/// More than one of a protocol which cannot be `reusable` is for the caller to
/// refuse.
fn shard_count(shards: BindShards, (threads, spread): (u32, u32), reusable: bool) -> u32 {
    match shards {
        BindShards::ByThread if reusable => threads,
        BindShards::ByGroup if reusable => spread,
        BindShards::ByThread | BindShards::ByGroup => 1,
        BindShards::Count(n) => n,
    }
    .min(threads)
}

/// The thread groups `thread` is resolved against.
fn thread_groups(global: &Global) -> Vec<ThreadGroup> {
    match global.thread_groups.as_slice() {
        [] => vec![ThreadGroup {
            base: 0,
            count: global.threads.count.unwrap_or(1),
        }],
        groups => groups.to_vec(),
    }
}

/// The listeners made of one address of `protocol` on a `bind` line, in C's
/// order. None for a line whose threads there are not, which has been refused.
pub fn line_listeners(bind: &BindLine, protocol: Protocol, global: &Global) -> Vec<Member> {
    let Ok(resolved) = bind.threads.resolve(&thread_groups(global)) else {
        return Vec::new();
    };
    let threads = resolved.iter().map(|m| m.count_ones()).sum();
    let spread = resolved.iter().filter(|&&m| m != 0).count() as u32;
    let ipv6 = matches!(protocol, Protocol::Tcp6 | Protocol::Mptcp6);
    let reusable = describe(protocol).1 && global.reuseport && !(ipv6 && global.no_ipv6_reuseport);
    let shards = shard_count(bind.shards, (threads, spread), reusable);
    let shards = if reusable { shards } else { shards.min(1) };
    threads::layout(&resolved, shards)
}

/// The protocol's name in C, and whether it has `SO_REUSEPORT`.
fn describe(protocol: Protocol) -> (&'static str, bool) {
    match protocol {
        Protocol::Tcp4 => ("tcpv4", true),
        Protocol::Tcp6 => ("tcpv6", true),
        Protocol::Mptcp4 => ("mptcpv4", true),
        Protocol::Mptcp6 => ("mptcpv6", true),
        Protocol::Udp4 => ("udp4", true),
        Protocol::Udp6 => ("udp6", true),
        Protocol::Quic4 => ("quic4", true),
        Protocol::Quic6 => ("quic6", true),
        Protocol::UnixStream => ("unix_stream", false),
        Protocol::UnixDgram => ("uxdg", false),
        Protocol::AbnsStream => ("abns_stream", false),
        Protocol::AbnsDgram => ("abns_dgram", false),
        Protocol::AbnszStream => ("abnsz_stream", false),
        Protocol::AbnszDgram => ("abnsz_dgram", false),
        Protocol::Sockpair => ("sockpair", false),
        Protocol::Rhttp => ("rhttp", false),
    }
}

/// Where the messages of [`prepare`] are about.
struct Line<'a> {
    front: Frontend<'a>,
    bind: &'a BindLine,
}

impl Line<'_> {
    /// `Proxy 'x': <head> '<bind>' at [file:line]<tail>`
    fn message(&self, head: impl AsRef<[u8]>, tail: impl AsRef<[u8]>) -> Vec<u8> {
        let line = self.bind.line.to_string();
        cat(&[
            b"Proxy '",
            self.front.name,
            b"': ",
            head.as_ref(),
            b" '",
            &self.bind.argument,
            b"' at [",
            &self.bind.file,
            b":",
            line.as_bytes(),
            b"]",
            tail.as_ref(),
        ])
    }
}

/// `ssl_sock_prepare_bind_conf()`: what making the TLS context of a line
/// with `ssl` complains about, as far as it does not take reading the
/// certificates. True if the line cannot be served.
pub(crate) fn prepare(
    front: Frontend,
    bind: &BindLine,
    system: &dyn System,
    certificates: &mut Certificates,
    saved: &mut EntryVersions,
    mode_async: bool,
    diag: &mut Diagnostics,
) -> bool {
    let line = Line { front, bind };
    let env = certificates.env.clone();
    let files = Files {
        system,
        // Only `@system-ca` asks, and CA files are loaded already.
        ca_dir: certificates::CA_DIR,
        env: &env,
    };
    if !bind.tls.enabled {
        // C only prepares the lines whose transport is TLS, so its warning
        // about certificates without `ssl` is never seen.
        return false;
    }
    let tls = &bind.tls;
    let none = "no SSL certificate specified for bind";
    if tls.sni.is_empty() {
        if tls.strict_sni && !tls.generate_certificates {
            diag.warning(line.message(none, ", ssl connections will fail (use 'crt')."));
        } else {
            diag.alert(line.message(none, " (use 'crt')."));
            return true;
        }
    }
    if tls.strict_sni && tls.explicit_default() {
        diag.warning(line.message(
            "both 'default-crt' and 'strict-sni' keywords are used in bind",
            ", certificates won't be used as fallback (use 'crt' instead).",
        ));
    }
    if tls.generate_certificates && !tls.has_default() {
        let place = msg!(
            "' and 'generate-certificates' option at [{}:{}] (use 'crt').",
            &bind.file,
            bind.line
        );
        diag.alert(cat(&[
            b"Proxy '",
            front.name,
            b"': no SSL certificate specified for bind '",
            &bind.argument,
            place.as_slice(),
        ]));
        return true;
    }
    let range = check_versions(&line, diag);
    let mut failed = range == (0, 0);
    if bind.quic_transport {
        failed |= check_quic_context(&line, mode_async, diag);
    }

    // One message for all that the contexts lack, the one the line starts
    // with and then each certificate's.
    let mut lacking = Vec::new();
    for entry in tls.contexts() {
        if entry.is_some_and(|e| no_version_left(range, e, saved)) {
            lacking.extend(line.message("all SSL/TLS versions are disabled for bind", ".\n"));
        }
        if tls.verification_lacks_ca(entry) {
            let what = "verify is enabled but no CA file specified for bind";
            lacking.extend(line.message(what, ".\n"));
        }
        for what in refused_lists(tls, entry) {
            lacking.extend(line.message(what, ".\n"));
        }
    }
    if lacking.pop().is_some() {
        diag.alert(lacking);
        failed = true;
    }

    if tls.generate_certificates {
        match &tls.ca_sign_file {
            None => {
                let at = msg!(":{}].", bind.line);
                diag.alert(cat(&[
                    b"Proxy '",
                    front.name,
                    b"': cannot enable certificate generation, no CA certificate File configured \
                      at [",
                    &bind.file,
                    at.as_slice(),
                ]));
                failed = true;
            }
            Some(file) => {
                let mut reports = Vec::new();
                let loaded = certificates
                    .store
                    .check_signing_ca(&files, file, &mut reports);
                for report in reports {
                    let message = certificates::message(&report.message);
                    if report.alert {
                        diag.alert(message);
                    } else {
                        diag.warning(message);
                    }
                }
                if let Err(why) = loaded {
                    let at = msg!(
                        "' at [{}:{}]. Chain loading failed: ",
                        &bind.file,
                        bind.line
                    );
                    diag.alert(cat(&[
                        b"Proxy '",
                        front.name,
                        b"': Failed to read CA certificate file '",
                        file,
                        at.as_slice(),
                        &why,
                    ]));
                    failed = true;
                }
            }
        }
    }
    failed
}

/// What OpenSSL does not accept of the lists of one context, those of a
/// `crt-list` line before those of its `bind` line. C: `ssl_sock_prepare_ctx()`
fn refused_lists(line: &BindTls, entry: Option<&BindTls>) -> Vec<Vec<u8>> {
    type List = fn(&BindTls) -> &Option<Vec<u8>>;
    let value = |list: List| {
        entry
            .and_then(|e| list(e).as_deref())
            .or(list(line).as_deref())
    };
    type Accepts = fn(&[u8]) -> bool;
    let cipher: Accepts = |v| algorithms::ciphers(v).is_some();
    let suites: Accepts = |v| algorithms::ciphersuites(v).is_some();
    let group: Accepts = |v| algorithms::groups(v).is_some();
    let signature: Accepts = |v| algorithms::sigalgs(v).is_some();
    // `ecdhe` is only looked at without `curves`.
    let ecdhe = value(|t| &t.curves).map_or(value(|t| &t.ecdhe), |_| None);
    [
        ("SSL cipher list", value(|t| &t.ciphers), cipher),
        ("TLS 1.3 cipher suites", value(|t| &t.ciphersuites), suites),
        ("SSL curves list", value(|t| &t.curves), group),
        ("elliptic named curve", ecdhe, group),
        (
            "SSL Signature Algorithm list",
            value(|t| &t.sigalgs),
            signature,
        ),
        (
            "SSL Signature Algorithm list",
            value(|t| &t.client_sigalgs),
            signature,
        ),
    ]
    .into_iter()
    .filter_map(|(what, list, accepts)| {
        let list = list.filter(|l| !accepts(l))?;
        let head = msg!("unable to set {} to '", what);
        Some([head.as_slice(), list, b"' for bind"].concat())
    })
    .collect()
}

/// The QUIC part of `ssl_initial_ctx()`: whether the lists of the line, which
/// there stand in for the ones built in, cannot be set.
fn check_quic_context(line: &Line, mode_async: bool, diag: &mut Diagnostics) -> bool {
    let said = |what: &str| {
        let number = msg!(":{}] for ", line.bind.line);
        cat(&[
            b"Binding [",
            &line.bind.file,
            number.as_slice(),
            line.front.kind.as_bytes(),
            b" ",
            line.front.name,
            b": ",
            what.as_bytes(),
        ])
    };
    if mode_async {
        diag.warning(said(
            "'ssl-mode-async' is not supported with QUIC, ignored.",
        ));
    }
    let tls = &line.bind.tls;
    let mut failed = false;
    if let Some(list) = &tls.ciphersuites
        && algorithms::ciphersuites(list).is_none()
    {
        diag.warning(said("default QUIC cipher suites setting failed."));
        failed = true;
    }
    if let Some(list) = &tls.curves
        && algorithms::groups(list).is_none()
    {
        diag.warning(said("default QUIC cipher curves setting failed."));
        failed = true;
    }
    failed
}

/// The limits each set of `crt-list` options was last left with. C writes
/// them into the options, which all lines that use the list share.
pub(crate) type EntryVersions = HashMap<*const BindTls, (u8, u8)>;

/// Whether the limits of a `crt-list` line and those its `bind` line came to
/// leave no version, in `ssl_sock_prepare_ctx()`, which does not look at
/// `no-tlsv1x`.
fn no_version_left(line: (u8, u8), entry: &BindTls, saved: &mut EntryVersions) -> bool {
    let own = (entry.versions.min, entry.versions.max);
    let limits = saved.entry(std::ptr::from_ref(entry)).or_insert(own);
    let min = if limits.0 > 0 { limits.0 } else { line.0 };
    let max = if limits.1 > 0 { limits.1 } else { line.1 };
    // TLSv1.0 is the second; SSLv3 is not there.
    let mut left = (2..=TLS_VERSIONS.len() as u8)
        .filter(|&v| (min == 0 || v >= min) && (max == 0 || v <= max));
    let lowest = left.next();
    *limits = lowest.map_or((0, 0), |low| (low, left.next_back().unwrap_or(low)));
    lowest.is_none()
}

/// The versions part of `ssl_initial_ctx()`: the lowest and highest version
/// it leaves the line, both 0 for none.
fn check_versions(line: &Line, diag: &mut Diagnostics) -> (u8, u8) {
    const TLS12: u8 = 4;
    const TLS13: u8 = 5;
    let versions = line.bind.tls.versions;
    let (mut disabled, mut min, mut max) = (versions.disabled, versions.min, versions.max);
    if line.bind.quic_transport {
        if max != 0 && max < TLS13 || disabled & (1 << (TLS13 - 1)) != 0 {
            diag.warning(line.message(
                "TLSv1.3 is mandatory for QUIC bind",
                ", ignoring the configured version limits.",
            ));
        }
        (disabled, min, max) = (0, TLS13, TLS13);
    } else if disabled != 0 && (min != 0 || max != 0) {
        diag.warning(line.message(
            "no-sslv3/no-tlsv1x are ignored for bind",
            ". Use only 'ssl-min-ver' and 'ssl-max-ver' to fix.",
        ));
        disabled = 0;
    }
    let name = |version: u8| TLS_VERSIONS.get(usize::from(version) - 1).copied();
    if min == 0 {
        if max == 0 || max >= TLS12 {
            min = TLS12;
        } else {
            let below = name(max).unwrap_or_default();
            diag.warning(line.message(
                "Ambiguous configuration for bind",
                &msg!(
                    ": the ssl-min-ver value is not configured and the ssl-max-ver value is lower \
                     than the default ssl-min-ver value (TLSv1.2). Setting the ssl-min-ver to \
                     {}. Use 'ssl-min-ver' to fix this.",
                    below
                ),
            ));
            min = max;
        }
    }
    disabled |= (1 << (min - 1)) - 1;
    if max != 0 {
        disabled |= !((1 << max) - 1);
    }
    let range = tls::version_range(disabled);
    for hole in &range.holes {
        diag.warning(line.message(
            "SSL/TLS versions range not contiguous for bind",
            &msg!(
                ". Hole find for {}. Use only 'ssl-min-ver' and 'ssl-max-ver' to fix.",
                hole
            ),
        ));
    }
    if !range.any {
        diag.alert(line.message("all SSL/TLS versions are disabled for bind", "."));
        return (0, 0);
    }
    let mut left = (2..=TLS_VERSIONS.len() as u8).filter(|v| disabled & (1 << (v - 1)) == 0);
    let low = left.next().unwrap_or(0);
    (low, left.next_back().unwrap_or(low))
}

impl BindLine {
    /// Which of TLS 1.2 and 1.3 the line serves, with the certificate of a
    /// `crt-list` line with options of its own in `entry`
    /// (`ssl_initial_ctx()`, `ssl_sock_prepare_ctx()`).
    pub fn tls_versions(&self, entry: Option<&BindTls>) -> (bool, bool) {
        const TLS12: u8 = 4;
        let versions = self.tls.versions;
        let (mut min, max) = (versions.min, versions.max);
        // `no-tlsv1x` count only without the other two.
        let disabled = if min != 0 || max != 0 {
            0
        } else {
            versions.disabled
        };
        if min == 0 {
            min = if max == 0 || max >= TLS12 { TLS12 } else { max };
        }
        let allowed = |v: u8| disabled & (1 << (v - 1)) == 0 && v >= min && (max == 0 || v <= max);
        let Some(entry) = entry else {
            return (allowed(TLS12), allowed(TLS12 + 1));
        };
        // For the certificate it is the line's range, without what is
        // disabled, unless its own line says otherwise.
        let low = (2..=TLS12 + 1).find(|&v| allowed(v)).unwrap_or(0);
        let high = (2..=TLS12 + 1).rev().find(|&v| allowed(v)).unwrap_or(0);
        let low = if entry.versions.min > 0 {
            entry.versions.min
        } else {
            low
        };
        let high = if entry.versions.max > 0 {
            entry.versions.max
        } else {
            high
        };
        let allowed = |v: u8| v >= low && v <= high;
        (allowed(TLS12), allowed(TLS12 + 1))
    }

    /// Whether the line has TLS and it, or one of its certificates, asks
    /// for what `asks` looks for.
    fn tls_asks(&self, asks: fn(&BindTls) -> bool) -> bool {
        let entries = self.tls.instances.iter();
        self.tls.enabled
            && (asks(&self.tls)
                || entries
                    .filter_map(|i| i.entry.settings.as_deref())
                    .any(asks))
    }

    /// What of the line the runtime does not do yet, as a start names it.
    pub(crate) fn unserved(&self) -> Vec<&'static str> {
        let settings = [
            (self.tls_asks(|t| t.npn.is_some()), "bind npn"),
            (
                self.quic_transport && self.tls_asks(|t| t.early_data),
                "bind allow-0rtt",
            ),
            (
                self.quic_transport && self.tls.enabled && self.tls.generate_certificates,
                "bind generate-certificates",
            ),
            (self.tls_asks(|t| t.ktls), "bind ktls"),
            (
                self.tls.enabled
                    && self.tls.instances.iter().any(|i| {
                        let data = i.entry.certificate.as_ref();
                        data.is_some_and(|d| !d.key.can_sign())
                    }),
                "bind crt with a key that rustls cannot sign with",
            ),
            (
                self.mux
                    .is_some_and(|m| !matches!(m.name, "h1" | "h2" | "none" | "qmux")),
                "bind proto",
            ),
            (self.idle_ping != 0, "bind idle-ping"),
            // QUIC connections are found on the socket their first datagram
            // came to.
            (
                self.quic_transport
                    && !matches!(self.shards, BindShards::ByGroup | BindShards::Count(1))
                    && self.shards_given,
                "bind shards",
            ),
        ];
        settings
            .iter()
            .filter_map(|&(set, name)| set.then_some(name))
            // Keywords of `crt-list` lines.
            .chain(self.tls.unserved.iter().copied())
            .chain(self.tls.unusable())
            .collect()
    }
}
