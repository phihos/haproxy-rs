//! Whole lines, as the reference answers them, and what a start still refuses.

use super::{BindShards, ClientVerify};
use crate::proxy::tests::{accepted, messages};

const HEAD: &str = "defaults\n mode http\n timeout client 1s\nfrontend f\n";

#[test]
fn options_are_kept() {
    let proxies = accepted(&format!(
        "{HEAD} bind :1 nice -3 label l guid-prefix g shards by-thread idle-ping 1s proto h1\n \
         bind :2 verify optional no-alpn thread 1\n"
    ));
    let [first, second] = proxies.list[0].binds.as_slice() else {
        panic!("two lines");
    };
    assert_eq!((first.nice, first.idle_ping), (-3, 1000));
    assert_eq!(first.shards, BindShards::ByThread);
    assert_eq!(
        first.unserved(),
        ["bind idle-ping", "bind shards"]
    );
    assert_eq!(second.tls.verify, ClientVerify::Optional);
    assert_eq!(second.tls.alpn.as_deref(), Some(&b""[..]));
    assert!(second.unserved().is_empty());
}

#[test]
fn socket_settings_start() {
    let proxies = accepted(&format!("{HEAD} bind :1 nice 5 cc reno tcp-ss 2\n"));
    let line = &proxies.list[0].binds[0];
    assert_eq!((line.cc.as_deref(), line.tcp_ss), (Some(&b"reno"[..]), 2));
    assert!(line.unserved().is_empty());
}

#[test]
fn checks_of_the_proxy() {
    let all = messages(&format!(
        "{HEAD} bind :1 proto fcgi\n bind :2 thread 2/1\n bind :3 alpn h3\n"
    ));
    assert_eq!(
        all[..3],
        [
            "frontend 'f' : MUX protocol 'fcgi' is not usable for 'bind :1' at [t.cfg:5].",
            "frontend 'f': 'thread' directive references non-existing thread group 2 in 'bind :2' \
             at [t.cfg:6].",
            "HTTP/3 on TCP listed via ALPN on frontend 'f' at [t.cfg:7] relies on the \
             experimental QMux protocol, must be allowed via a global \
             'expose-experimental-directives'.",
        ]
    );
}

#[test]
fn contexts_need_certificates() {
    let all = messages(&format!("{HEAD} bind :1 ssl\n"));
    assert_eq!(
        all,
        ["Proxy 'f': no SSL certificate specified for bind ':1' at [t.cfg:5] (use 'crt')."]
    );
}
