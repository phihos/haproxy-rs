//! What the steps and the resolved checks come out as.

use std::sync::Arc;

use super::*;
use crate::proxy::tests::{accepted, messages};
use crate::proxy::{Proxies, Proxy};

const HEAD: &str = "defaults\n mode http\n timeout client 1s\n timeout server 1s\n \
                    timeout connect 1s\n";

fn read(body: &str) -> Proxies {
    accepted(&format!("{HEAD}{body}"))
}

fn named<'a>(proxies: &'a Proxies, name: &str) -> &'a Proxy {
    let found = proxies.list.iter().find(|p| p.name == name.as_bytes());
    found.expect("a proxy of the name")
}

fn check(proxies: &Proxies, backend: &str, server: usize) -> ServerCheck {
    let check = named(proxies, backend).servers[server].check.as_ref();
    check.expect("the server is checked").as_ref().clone()
}

fn rules(check: &ServerCheck) -> Arc<Ruleset> {
    match &check.target {
        CheckTarget::Rules(rules) => rules.clone(),
        CheckTarget::External { .. } => panic!("an external check"),
    }
}

fn kinds(steps: &[Step]) -> Vec<&'static str> {
    steps
        .iter()
        .map(|s| match s.action {
            Action::Connect(_) => "connect",
            Action::Send(_) => "send",
            Action::Expect(_) => "expect",
            Action::Variable(_) => "var",
            Action::Comment(_) => "comment",
        })
        .collect()
}

#[test]
fn a_backend_without_an_option_connects_and_no_more() {
    let proxies = read("backend b\n server s 127.0.0.1:81 check\n");
    let check = check(&proxies, "b", 0);
    assert_eq!(
        (check.port, check.inter, check.rise, check.fall),
        (81, 2000, 2, 3)
    );
    assert_eq!(kinds(&rules(&check).steps), ["connect"]);
    assert!(named(&proxies, "b").servers[0].agent.is_none());
}

#[test]
fn the_request_of_the_option_merges_with_the_first_send() {
    let proxies = read(
        "backend b\n option httpchk GET /a\n http-check connect port 90\n \
         http-check send ver HTTP/1.1 hdr Host h comment lost\n \
         http-check expect status 200,300-302\n server s 127.0.0.1:80 check\n",
    );
    let check = check(&proxies, "b", 0);
    let ruleset = rules(&check);
    assert_eq!(kinds(&ruleset.steps), ["connect", "send", "expect"]);
    let [connect, send, expect] = &ruleset.steps[..] else {
        panic!("three steps");
    };
    assert!(matches!(&connect.action, Action::Connect(c) if c.port == 90 && c.has_data));
    let Action::Send(Send::Http(http)) = &send.action else {
        panic!("an HTTP request");
    };
    assert_eq!(http.method.as_deref(), Some(&b"GET"[..]));
    assert_eq!(http.version.as_deref(), Some(&b"HTTP/1.1"[..]));
    assert_eq!((http.headers.len(), send.comment.is_none()), (1, true));
    let Action::Expect(expect) = &expect.action else {
        panic!("an expectation");
    };
    assert!(matches!(&expect.matcher, Matcher::Status(r) if r == &[(200, 200), (300, 302)]));
}

#[test]
fn an_http_ruleset_is_completed() {
    let proxies = read(
        "backend b\n option httpchk\n http-check comment why\n \
         server s 127.0.0.1:80 check\n",
    );
    let ruleset = rules(&check(&proxies, "b", 0));
    assert_eq!(kinds(&ruleset.steps), ["connect", "send", "expect"]);
    assert!(matches!(&ruleset.steps[0].action, Action::Connect(c) if c.implicit && c.default));
}

#[test]
fn comments_go_to_the_steps_after_them_and_expects_have_a_head() {
    let proxies = read(
        "backend b\n option tcp-check\n tcp-check comment first\n tcp-check send a\n \
         tcp-check send b\n tcp-check expect ! string x\n tcp-check expect string y\n \
         server s 127.0.0.1:80 check\n",
    );
    let ruleset = rules(&check(&proxies, "b", 0));
    let comments: Vec<_> = ruleset.steps.iter().map(|s| s.comment.is_some()).collect();
    assert_eq!(comments, [false, true, true, false, false]);
    let heads: Vec<_> = ruleset
        .steps
        .iter()
        .filter_map(|s| match &s.action {
            Action::Expect(e) => Some(e.head),
            _ => None,
        })
        .collect();
    assert_eq!(heads, [3, 3]);
}

#[test]
fn protocol_options_bring_their_steps_and_variables() {
    let proxies = read(
        "backend m\n option mysql-check user ab post-80\n server s 127.0.0.1:80 check\n\
         backend s\n option smtpchk EHLO host\n server s 127.0.0.1:25 check\n",
    );
    let mysql = check(&proxies, "m", 0);
    assert_eq!(
        kinds(&rules(&mysql).steps),
        ["connect", "send", "expect", "expect", "send", "expect"]
    );
    // 2 letters of the name, 34 of the packet and 22 of the plugin's name.
    let header = PresetValue::Str(vec![58, 0, 0, 1]);
    assert_eq!(mysql.vars[0].value, header);
    let smtp = check(&proxies, "s", 0);
    assert_eq!(smtp.vars[0].value, PresetValue::Str(b"EHLO host".to_vec()));
    assert_eq!(rules(&smtp).steps.len(), 7);
}

#[test]
fn a_healthcheck_section_serves_the_servers_which_name_it() {
    let proxies = accepted(&format!(
        "healthcheck h\n type pgsql-check user u\n{HEAD}backend b\n \
         server s 127.0.0.1:80 check healthcheck h\n server t 127.0.0.1:80 check\n"
    ));
    let (named, plain) = (check(&proxies, "b", 0), check(&proxies, "b", 1));
    assert_eq!(rules(&named).protocol, Protocol::Pgsql);
    assert_eq!(named.vars[0].name, "check.username");
    assert_eq!(rules(&plain).protocol, Protocol::None);
    assert!(plain.vars.is_empty());
}

#[test]
fn checks_go_where_the_settings_say() {
    let proxies = read(
        "backend b\n server s 127.0.0.1:80 check ssl verify none send-proxy\n \
         server t 127.0.0.1:80 check ssl verify none send-proxy port 81\n \
         server u 127.0.0.1:80 check addr 127.0.0.2:82 check-ssl verify none\n \
         server v 127.0.0.1:80 agent-check agent-port 9 agent-send hi\n",
    );
    let settings = |i| {
        let c = check(&proxies, "b", i);
        (c.port, c.tls, c.send_proxy)
    };
    assert_eq!(settings(0), (80, true, true));
    assert_eq!(settings(1), (81, false, false));
    assert_eq!(settings(2), (82, true, false));
    let server = &named(&proxies, "b").servers[3];
    let agent = server.agent.as_ref().expect("an agent check");
    assert_eq!((agent.port, agent.vars.len()), (9, 1));
    assert_eq!(kinds(&agent.rules.steps), ["connect", "send", "expect"]);
}

#[test]
fn an_unserved_request_of_the_shared_rules_is_about_ports() {
    // Whether the implicit `connect` is there already depends on the backends
    // checked before.
    let body = "backend a\n server s 127.0.0.1:80\nbackend b\n server s 127.0.0.1 check\n";
    let text = messages(&format!("{HEAD}{body}"));
    assert_eq!(
        text[0],
        "config: backend 'b': server 's' has neither service port nor check port nor \
         tcp_check rule 'connect' with port information."
    );
}

#[test]
fn email_alerts_need_all_three_and_a_known_section() {
    let proxies = accepted(&format!(
        "mailers m\n mailer a 127.0.0.1:25\n{HEAD}backend b\n email-alert from a@b\n \
         email-alert to c@d\n email-alert mailers m\n email-alert level notice\n\
         backend c\n email-alert from a@b\n"
    ));
    assert_eq!(named(&proxies, "b").email_alert.level, 5);
    assert!(named(&proxies, "c").email_alert.from.is_none());
}
