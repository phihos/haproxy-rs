//! The first checks are timed from the moment the configuration is done with, so
//! what takes the start longer after that delays none of them: those whose time
//! has passed run at once (`start_checks()` of C).
#![allow(clippy::unwrap_used)]

mod common;

use std::process::Stdio;
use std::time::Instant;

use common::{Files, accept, front, server, start};

#[test]
fn checks_whose_time_passed_while_the_proxy_started_run_at_once() {
    let (first, first_port) = server();
    let (second, second_port) = server();
    let front = front();
    let mut files = Files::new();
    // Longer than the second server's place in the interval of 2s.
    let script = files.write(
        "slow.lua",
        front,
        "core.register_init(function() os.execute('/bin/sleep 1.5') end)\n",
    );
    let text = format!(
        "global\n lua-load {}\ndefaults\n mode http\n option httpchk\n timeout connect 5s\n timeout client 5s\n \
         timeout server 5s\nlisten l\n bind {front}\n \
         server a 127.0.0.1:{} check inter 2s\n server b 127.0.0.1:{} check inter 2s\n",
        script.display(),
        first_port,
        second_port,
    );
    let config = files.write("start.cfg", front, &text);
    let _proxy = start(&config, Stdio::null());
    let _one = accept(&first);
    let reached = Instant::now();
    let _other = accept(&second);
    // It would be 1s after the first if the checks were timed from the end of the start.
    let between = reached.elapsed();
    assert!(between.as_millis() < 600, "{between:?}");
}
