//! `monitor-uri` and `monitor fail`: requests the frontend answers itself,
//! before any HTTP rule, and says nothing of in the logs.
//! C: http_ana.c: http_wait_for_request

use hap_config::proxy::Proxy;
use hap_http::uri;
use hap_sample::{Context, opt};

use super::Stream;
use super::phases::Intercept;

/// The answer to a request for the frontend's monitor URI: `200`, or `503`
/// when a `monitor fail` condition holds.
pub(super) fn check<'a>(stream: &mut Stream<'_>) -> Result<(), Intercept<'a>> {
    // Few frontends have a monitor: the others take no count of the shared state.
    let at = stream.session.frontend;
    if stream.shared.proxies[at].monitor.uri.is_none() {
        return Ok(());
    }
    let shared = stream.shared.clone();
    let frontend: &Proxy = &shared.proxies[at];
    let Some(wanted) = frontend.monitor.uri.as_deref() else {
        return Ok(());
    };
    let asked = stream
        .request
        .request_line()
        .is_some_and(|line| asks_for(&line.uri, wanted));
    if !asked {
        return Ok(());
    }
    stream.frontend(|c| c.intercepted += 1);
    let fails = frontend.monitor.fail.iter().any(|condition| {
        let context: &mut dyn Context = stream;
        condition.holds(opt::DIR_REQ | opt::FINAL, context) == Some(true)
    });
    // C: SF_MONITOR: no line is logged when the stream ends.
    stream.unlogged = true;
    Err(Intercept::Error(if fails { 503 } else { 200 }, *b"LR"))
}

/// A monitor URI which starts with a slash is compared with the path, query
/// included, and any other with the whole URI. The latter also covers one
/// with a slash.
fn asks_for(asked: &[u8], wanted: &[u8]) -> bool {
    asked == wanted || (wanted.starts_with(b"/") && uri::path(asked) == Some(wanted))
}

#[cfg(test)]
mod tests {
    use super::asks_for;

    #[test]
    fn the_path_or_the_whole_uri() {
        assert!(asks_for(b"/mon", b"/mon"));
        assert!(asks_for(b"http://host:1/mon", b"/mon"));
        assert!(asks_for(b"https://host/mon", b"https://host/mon"));
        assert!(!asks_for(b"/mon?x", b"/mon"));
        assert!(!asks_for(b"/mon/", b"/mon"));
        assert!(!asks_for(b"host:80", b"/mon"));
        assert!(!asks_for(b"*", b"/mon"));
        assert!(asks_for(b"*", b"*"));
    }
}
