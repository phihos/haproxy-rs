//! No thread of a serving process may gain privileges, those which C does not
//! have included.
#![allow(clippy::unwrap_used)]

mod common;

use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

use common::{Files, LIMIT, front, start};

/// The names of the threads of `pid`, each with its `NoNewPrivs`.
fn threads(pid: u32) -> Vec<(String, String)> {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };
    tasks
        .filter_map(|task| {
            let status = std::fs::read_to_string(task.ok()?.path().join("status")).ok()?;
            let field = |name: &str| {
                let line = status.lines().find_map(|l| l.strip_prefix(name))?;
                Some(line.trim().to_string())
            };
            Some((field("Name:")?, field("NoNewPrivs:")?))
        })
        .collect()
}

#[test]
fn every_thread_is_kept_from_new_privileges() {
    let front = front();
    let text = format!(
        "global\n nbthread 2\ndefaults\n mode http\n timeout client 5s\n timeout server 5s\n \
         timeout connect 5s\nfrontend f\n bind {front}\n"
    );
    let mut files = Files::new();
    let config = files.write("threads.cfg", front, &text);
    let proxy = start(&config, Stdio::null());
    let end = Instant::now() + LIMIT;
    loop {
        let threads = threads(proxy.0.id());
        // The first thread, two which serve and the watching one.
        if threads.len() >= 4 && threads.iter().all(|(_, kept)| kept == "1") {
            break;
        }
        assert!(Instant::now() < end, "{threads:?}");
        thread::sleep(Duration::from_millis(20));
    }
}
