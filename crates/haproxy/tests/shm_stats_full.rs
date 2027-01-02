//! What is said where every place of a `shm-stats-file` belongs to a process which is alive.
#![allow(clippy::unwrap_used)]

use std::process::Command;

/// C ends the line once: nothing empty stands behind the warning.
#[test]
fn a_file_without_a_free_place_is_warned_of_in_one_line() {
    let dir = std::env::temp_dir().join(format!("haproxy-shm-full-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // The header: the version, the clock, and 64 places whose time is not over yet.
    let now_ms = 100_000_u32;
    let mut file = vec![0; 672];
    file[..2].copy_from_slice(&[1, 3]);
    file[4..8].copy_from_slice(&now_ms.to_ne_bytes());
    file[8..16].copy_from_slice(&(u64::from(now_ms) * 1_000_000).to_ne_bytes());
    for place in file[24..24 + 64 * 8].chunks_exact_mut(8) {
        place[..4].copy_from_slice(&std::process::id().to_ne_bytes());
        place[4..].copy_from_slice(&(now_ms + 60_000).to_ne_bytes());
    }
    std::fs::write(dir.join("full.bin"), file).unwrap();
    std::fs::write(
        dir.join("full.cfg"),
        "global\n shm-stats-file full.bin\ndefaults\n mode http\n timeout client 1s\n \
         timeout server 1s\n timeout connect 1s\nfrontend f\n bind 127.0.0.1:1\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_haproxy"))
        .args(["-c", "-f", "full.cfg"])
        .current_dir(&dir)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let said = String::from_utf8(out.stderr).unwrap();
    assert!(
        said.ends_with(
            "config: failed to get shm stats file slot for 'full.bin', all slots are occupied\n"
        ) && !said.ends_with("\n\n"),
        "{said}"
    );
    assert_eq!(out.status.code(), Some(0));
}
