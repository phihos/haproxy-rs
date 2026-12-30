//! No thread of a serving process may gain privileges, those which C does not
//! have included.
#![allow(clippy::unwrap_used)]

use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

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
    let config = std::env::temp_dir().join(format!("haproxy-threads-{}.cfg", std::process::id()));
    // Free a moment ago.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let text = format!(
        "global\n nbthread 2\ndefaults\n mode http\n timeout client 5s\n timeout server 5s\n \
         timeout connect 5s\nfrontend f\n bind 127.0.0.1:{port}\n"
    );
    std::fs::write(&config, text).unwrap();
    let proxy = Command::new(env!("CARGO_BIN_EXE_haproxy"))
        .args(["-db", "-f"])
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let proxy = Proxy(proxy);
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let threads = threads(proxy.0.id());
        // The first thread, two which serve and the watching one.
        if threads.len() >= 4 && threads.iter().all(|(_, kept)| kept == "1") {
            break;
        }
        assert!(Instant::now() < end, "{threads:?}");
        thread::sleep(Duration::from_millis(20));
    }
    std::fs::remove_file(&config).unwrap();
}
