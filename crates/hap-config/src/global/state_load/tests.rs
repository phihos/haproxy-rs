//! What the reference says about the files.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use hap_core::addr::{IpFamily, SocketInfo};

use super::*;
use crate::cond::{Facts, Switches};
use crate::diag::ErrorCode;
use crate::env::Environment;
use crate::parse::Parser;

/// Only reads files, from a map.
struct Files(HashMap<&'static str, Vec<u8>>);

impl System for Files {
    fn read_file(&self, path: &Path) -> io::Result<Vec<u8>> {
        let found = path.to_str().and_then(|p| self.0.get(p));
        found
            .cloned()
            .ok_or_else(|| io::Error::from_raw_os_error(2))
    }

    fn user_id(&self, _: &[u8]) -> Result<u32, i32> {
        Err(0)
    }

    fn group_id(&self, _: &[u8]) -> Result<u32, i32> {
        Err(0)
    }

    fn host_name(&self) -> Vec<u8> {
        Vec::new()
    }

    fn resolve(&self, _: &[u8], _: Option<IpFamily>, _: bool) -> Option<IpAddr> {
        None
    }

    fn socket(&self, _: i32) -> Result<SocketInfo, String> {
        Err(String::new())
    }

    fn current_dir(&self) -> io::Result<PathBuf> {
        Ok("/".into())
    }

    fn set_current_dir(&self, _: &Path) -> io::Result<()> {
        Ok(())
    }

    fn set_niceness(&self, _: i32) -> io::Result<()> {
        Ok(())
    }

    fn niceness(&self) -> io::Result<i32> {
        Ok(0)
    }
}

/// What checking the state files of `config` says.
fn said(config: &str, files: &[(&'static str, &str)]) -> Vec<String> {
    let files = files
        .iter()
        .map(|&(name, content)| (name, content.as_bytes().to_vec()));
    let system = Box::new(Files(files.collect()));
    let facts = Facts::of_this_build(Switches::default());
    let mut parser = Parser::new(facts, system);
    let (mut diag, _, err) = Diagnostics::captured();
    let mut env = Environment::default();
    let status = parser.parse(b"t.cfg", config.as_bytes(), &mut env, &mut diag, false);
    assert!(!status.unwrap().contains(ErrorCode::FATAL));
    assert!(!parser.check_validity(&mut diag).contains(ErrorCode::FATAL));
    let before = err.text().len();
    parser.check_state_files(&mut diag);
    err.text()[before..]
        .lines()
        .filter(|l| !l.contains("haproxy version"))
        .filter_map(|l| l.split_once(") : "))
        .map(|(_, m)| m.to_string())
        .collect()
}

const PROXIES: &str = "defaults\nmode http\ntimeout client 1s\ntimeout server 1s\n\
    timeout connect 1s\nbackend be\nguid b1\nload-server-state-from-file global\n\
    server s 127.0.0.1:1\nserver c 127.0.0.1:1 check\n";

fn state(server: &str, op_state: &str, check_address: &str) -> String {
    format!(
        "1\n# names\n2 be 1 {server} 127.0.0.1 {op_state} 0 1 1 10 1 0 0 0 0 0 0 - 80 - 0 0 \
         {check_address} -\n"
    )
}

#[test]
fn server_state_files() {
    let config = format!("global\nserver-state-file /state\n{PROXIES}");
    let says = |content: &str| said(&config, &[("/state", content)]);
    assert_eq!(
        says(""),
        ["config: Empty global server state file '/state'."]
    );
    assert_eq!(
        says("2\n"),
        ["config: Can't get version of the global server state file '/state'."]
    );
    assert_eq!(
        says("1\nx\n"),
        ["config: corrupted global server state file '/state' at line 1."]
    );
    // Both enums are a byte wide.
    assert_eq!(
        says(&state("s", "258", "1.2.3.4")),
        [
            "server-state partially applied for server 'be/s', health checks are not enabled on \
             this server"
        ]
    );
    assert_eq!(
        says(&state("c", "4", "-")),
        ["server-state application failed for server 'be/c', invalid srv_op_state value '4'"]
    );
    assert_eq!(
        says(&state("c", "2", "1.2.3.4")),
        ["server-state partially applied for server 'be/c', invalid addr '1.2.3.4'"]
    );
    assert_eq!(says(&state("c", "2", "-")), Vec::<String>::new());
    // A colon is no part of a domain name.
    assert_eq!(
        says(&state("c", "2", "-").replace(" - 80 ", " ::1 80 ")),
        ["server-state application failed for server 'be/c', invalid srv_fqdn value '::1'"]
    );
    assert_eq!(
        said(&config, &[]),
        ["config: Can't open global server state file '/state': No such file or directory"]
    );
}

#[test]
fn stats_files() {
    let config = format!("global\nstats-file /stats\n{PROXIES}");
    let says = |content: &str| said(&config, &[("/stats", content)]);
    assert_eq!(says("#be guid,x,\nb1,1\n"), Vec::<String>::new());
    assert_eq!(
        says("b1,1\n"),
        ["config: Invalid stats-file format in file '/stats'."]
    );
    assert_eq!(
        says("#be guid,\n#be x,\nbad name,1\n"),
        ["config: Ignored stats-file header line '2' in file '/stats'.",]
    );
    assert_eq!(
        said(&config, &[]),
        ["config: Can't load stats-file '/stats': cannot open file."]
    );
}

#[test]
fn lines_are_cut_like_fgets_does() {
    let system = Files(HashMap::from([("/f", b"abcdefg\nhi\0j\nk".to_vec())]));
    let mut lines = Lines::open(&system, b"/f", 5).unwrap();
    let mut found = Vec::new();
    while let Some(line) = lines.next() {
        found.push(line);
    }
    let expected: [&[u8]; 5] = [b"abcd", b"efg\n", b"hi", b"\n", b"k"];
    assert_eq!(found, expected);
}

#[test]
fn a_state_file_takes_servers_and_their_trackers_down() {
    let config = "global\nserver-state-file /state\ndefaults\nmode http\ntimeout client 1s\n\
        timeout server 1s\ntimeout connect 1s\nbackend be\nload-server-state-from-file global\n\
        server c 127.0.0.1:1 check\nserver t 127.0.0.1:1 track be/c\n";
    assert_eq!(
        said(config, &[("/state", &state("c", "0", "-"))]),
        [
            "Server be/c is DOWN, changed from server-state after a reload. 1 active and 0 \
             backup servers left. 0 sessions active, 0 requeued, 0 remaining in queue.",
            "Server be/t is DOWN via be/c. 0 active and 0 backup servers left. 0 sessions \
             active, 0 requeued, 0 remaining in queue.",
        ]
    );
}
