use std::path::PathBuf;

use super::{Event, SpoeFilter, filters};
use crate::proxy::Mode;
use crate::proxy::tests::{accepted, messages};

const HEAD: &str = "defaults\n mode http\n timeout client 1s\n timeout server 1s\n \
                    timeout connect 1s\n";

/// An SPOE file of its own for a test, removed with it.
struct File(PathBuf);

impl File {
    fn new(name: &str, content: &str) -> File {
        let name = format!("hap-spoe-{}-{name}.conf", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, content).unwrap();
        File(path)
    }

    /// A frontend using it, with `rules`, and the backend of its agent.
    fn config(&self, rules: &str) -> String {
        format!(
            "{HEAD}frontend f\n bind :1\n filter spoe engine e config {}\n{rules}\
             backend agents\n mode tcp\n server s 127.0.0.1:1\n",
            self.0.display()
        )
    }
}

impl Drop for File {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

const AGENT: &str = "[other]\nspoe-agent hidden\n[e]\nspoe-agent a\n messages m\n groups g\n \
                     timeout processing 1s\n use-backend agents\n option var-prefix p\n\
                     spoe-message m\n args ip=src path\n event on-backend-http-request if TRUE\n\
                     spoe-message n\n args src\nspoe-group g\n messages n\n";

#[test]
fn sections_of_the_scope_are_tied_to_the_agent() {
    let file = File::new("tied", AGENT);
    let proxies = accepted(&file.config(" http-request send-spoe-group e g\n"));
    let found: Vec<&SpoeFilter> = filters(&proxies.list[0]).collect();
    let [filter] = found.as_slice() else {
        panic!("one filter")
    };
    assert_eq!(filter.engine, b"e");
    assert_eq!(filter.agent.id, b"a");
    assert_eq!(filter.agent.processing, 1000);
    assert_eq!(filter.on_event, [0]);
    // A backend event of a frontend's message is the frontend's.
    assert_eq!(filter.messages[0].event, Some(Event::BackendHttpRequest));
    assert_eq!(filter.messages[0].args.len(), 2);
    assert_eq!(filter.groups[0].messages, [1]);
    // C makes an SPOP backend of the TCP one.
    assert_eq!(proxies.list[1].mode, Mode::Spop);
}

#[test]
fn messages_of_the_file_and_its_uses() {
    let file = File::new(
        "bad",
        "[e]\nspoe-agent a\n messages gone\n use-backend agents\n timeout processing 1s\n",
    );
    let text = messages(&file.config("")).join("\n");
    assert!(
        text.contains("try to use undefined SPOE message 'gone' at"),
        "{text}"
    );
    assert!(text.contains("'filter' : SPOE agent 'a'"), "{text}");

    let file = File::new(
        "group",
        "[e]\nspoe-agent a\n use-backend agents\n timeout processing 1s\n",
    );
    let text = messages(&file.config(" http-request send-spoe-group e g\n")).join("\n");
    assert!(
        text.contains("unable to find SPOE group 'g' into SPOE engine 'e' configuration"),
        "{text}"
    );
}

#[test]
fn a_file_which_cannot_be_read_takes_the_sections_away() {
    let config = format!(
        "{HEAD}frontend f\n bind :1\n filter spoe config /nonexistent/spoe\nbackend b\n xyz\n"
    );
    let text = messages(&config).join("\n");
    assert!(
        text.contains("error encountered while processing 'spoe'"),
        "{text}"
    );
    assert!(
        text.contains("unknown keyword 'xyz' in 'frontend' section"),
        "{text}"
    );
}
