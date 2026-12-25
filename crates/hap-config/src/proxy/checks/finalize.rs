//! What is added to a ruleset once a proxy or a server runs it, which every
//! one of them does again: the ruleset is shared.
//! C: tcpcheck.c: check_tcpcheck_ruleset()

use std::sync::Arc;

use super::lines::from_option;
use super::steps::{Action, Connect, Expect, Matcher, Send, Step};
use super::{Protocol, Ruleset};

/// The positions of the steps which talk to the server.
fn talking(steps: &[Step]) -> impl Iterator<Item = usize> + '_ {
    steps
        .iter()
        .enumerate()
        .filter(|(_, s)| s.action.talks())
        .map(|(i, _)| i)
}

/// Completes the steps: the implicit `connect` and `expect`, the comments and
/// the runs of `expect`.
pub(crate) fn finalize(ruleset: &mut Ruleset) {
    let http = ruleset.protocol == Protocol::Http;
    let steps = &mut ruleset.steps;
    if http {
        // The request of `option httpchk` follows the first `connect`.
        let mut order = talking(steps);
        let (first, next) = (order.next(), order.next());
        drop(order);
        if let (Some(first), Some(next)) = (first, next)
            && from_option(&steps[first].action)
            && matches!(steps[next].action, Action::Connect(_))
        {
            let mut send = steps.remove(first);
            send.index = steps[next - 1].index + 1;
            steps.insert(next, send);
        }
        // A last `send` still wants an answer.
        if let Some(last) = talking(steps).last()
            && matches!(steps[last].action, Action::Send(_))
        {
            let expect = Expect::new(Matcher::Status(vec![(200, 399)]));
            steps.push(Step {
                index: steps[last].index + 1,
                comment: None,
                action: Action::Expect(Box::new(expect)),
            });
        }
    }

    let connects = talking(steps)
        .next()
        .is_some_and(|i| matches!(steps[i].action, Action::Connect(_)));
    if !connects {
        let connect = Connect {
            default: true,
            implicit: true,
            ..Connect::default()
        };
        steps.insert(
            0,
            Step {
                index: 0,
                comment: None,
                action: Action::Connect(Box::new(connect)),
            },
        );
    }

    if http {
        name_server_after_host(steps);
    }
    give_comments(steps);
    find_heads(steps);
}

/// An implicit `connect` without `sni` takes the `Host` of the request that
/// follows it.
fn name_server_after_host(steps: &mut [Step]) {
    let mut waiting = None;
    for i in 0..steps.len() {
        match &steps[i].action {
            Action::Connect(c) if c.implicit && c.sni.is_none() => waiting = Some(i),
            Action::Send(send) if waiting.is_some() => {
                let host = match send {
                    Send::Http(send) => send
                        .headers
                        .iter()
                        .rfind(|(name, _)| name.eq_ignore_ascii_case(b"host"))
                        .map(|(_, value)| value.clone()),
                    _ => None,
                };
                if let Some(at) = waiting.take()
                    && let Some(host) = host
                    && let Action::Connect(connect) = &mut steps[at].action
                {
                    connect.sni_format = Some(host);
                }
            }
            _ => {}
        }
    }
}

/// Removes the `comment` steps, whose text goes to the steps after them, and
/// says which connections have data to send.
fn give_comments(steps: &mut Vec<Step>) {
    #[derive(PartialEq, Clone, Copy)]
    enum Kind {
        Connect,
        Send,
        Expect,
        Variable,
        Comment,
    }
    let kind = |action: &Action| match action {
        Action::Connect(_) => Kind::Connect,
        Action::Send(_) => Kind::Send,
        Action::Expect(_) => Kind::Expect,
        Action::Variable(_) => Kind::Variable,
        Action::Comment(_) => Kind::Comment,
    };
    let mut comment: Option<Arc<[u8]>> = None;
    let mut previous = Kind::Comment;
    let mut i = 0;
    while i < steps.len() {
        let current = kind(&steps[i].action);
        if current != previous && previous != Kind::Comment {
            comment = None;
        }
        previous = current;
        let has_data = current == Kind::Connect
            && talking(&steps[i + 1..])
                .next()
                .is_some_and(|n| matches!(steps[i + 1 + n].action, Action::Send(_)));
        let step = &mut steps[i];
        match &mut step.action {
            Action::Comment(text) => {
                comment = Some(text.clone());
                steps.remove(i);
                continue;
            }
            Action::Connect(connect) => {
                connect.has_data |= has_data;
                step.comment = step.comment.take().or(comment.take());
            }
            Action::Variable(_) => comment = None,
            Action::Send(_) | Action::Expect(_) => {
                step.comment = step.comment.take().or_else(|| comment.clone());
            }
        }
        i += 1;
    }
}

/// Every `expect` points back to the first inverted one of its run.
fn find_heads(steps: &mut [Step]) {
    let mut head = None;
    for (i, step) in steps.iter_mut().enumerate() {
        match &mut step.action {
            Action::Expect(expect) => {
                expect.head = head.unwrap_or(i);
                if expect.inverted && head.is_none() {
                    head = Some(i);
                }
            }
            Action::Comment(_) | Action::Variable(_) => {}
            _ => head = None,
        }
    }
}
