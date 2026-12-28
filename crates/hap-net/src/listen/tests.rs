use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;

use super::*;
use crate::sockaddr::query_name;

fn bound_port(receiver: &Receiver) -> u16 {
    query_name(receiver.as_raw_fd(), false)
        .ok()
        .and_then(|a| a.as_socket())
        .map_or(0, |a| a.port())
}

fn inet(port: u16) -> Endpoint {
    Endpoint {
        address: Address::V4(Ipv4Addr::LOCALHOST),
        port,
        mptcp: false,
        datagram: false,
    }
}

fn options() -> BindOptions {
    BindOptions {
        backlog: 16,
        no_reuseport: true,
        ..BindOptions::default()
    }
}

fn start(endpoint: &Endpoint, options: &BindOptions) -> Receiver {
    let (status, receiver) = bind_receiver(endpoint, None, options);
    assert_eq!(status, Status::default());
    let (status, receiver) = receiver.expect("bound").listen(options);
    assert_eq!(status, Status::default());
    receiver.expect("listening")
}

#[test]
fn tcp_options() {
    let options = BindOptions {
        defer_accept: true,
        tcp_user_timeout: 5000,
        mss: 1000,
        nolinger: true,
        tfo: true,
        interface: Some(b"lo".to_vec()),
        ..options()
    };
    let (status, receiver) = bind_receiver(&inet(0), None, &options);
    // Binding to a device needs a privilege some systems lack.
    assert!(status.flags.is_empty() || status.flags == ErrorFlags::WARN);
    let (status, receiver) = receiver.expect("bound").listen(&options);
    assert_eq!(status, Status::default());
    let receiver = receiver.expect("listening");
    let fd = receiver.as_raw_fd();
    let tcp = |name| sys::get_int(fd, libc::IPPROTO_TCP, name).expect("option");
    assert_eq!(tcp(libc::TCP_USER_TIMEOUT), 5000);
    assert!(tcp(libc::TCP_DEFER_ACCEPT) > 0);
    assert_eq!(sys::get_linger(fd).expect("linger").l_onoff, 1);
    TcpStream::connect(("127.0.0.1", bound_port(&receiver))).expect("connect");
}

#[test]
fn address_in_use() {
    let other = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = other.local_addr().expect("name").port();
    let (status, receiver) = bind_receiver(&inet(port), None, &options());
    assert!(receiver.is_none());
    assert_eq!(status.flags, RETRY_ALERT);
    assert_eq!(
        String::from_utf8_lossy(&status.message.expect("message")),
        format!("cannot bind socket (Address already in use) for [127.0.0.1:{port}]")
    );
}

#[test]
fn descriptor_limit() {
    let options = BindOptions {
        max_fd: Some(0),
        ..options()
    };
    let (status, _) = bind_receiver(&inet(0), None, &options);
    assert_eq!(status.flags, FATAL_ALERT | ErrorFlags::ABORT);
    assert_eq!(
        String::from_utf8_lossy(&status.message.expect("message")),
        "not enough free sockets (raise '-n' parameter) for [127.0.0.1:0]"
    );
}

#[test]
fn inherited_socket() {
    let parent = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = parent.local_addr().expect("name").port();
    let (status, receiver) = bind_receiver(&inet(port), Some(parent.into()), &options());
    assert_eq!(status, Status::default());
    let (status, receiver) = receiver.expect("bound").listen(&options());
    assert_eq!(status, Status::default());
    assert!(accepting(receiver.expect("listening").as_raw_fd()));
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("hap-net-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn unix(path: &std::path::Path) -> Endpoint {
    use std::os::unix::ffi::OsStrExt;
    Endpoint {
        address: Address::Unix(path.as_os_str().as_bytes().to_vec()),
        port: 0,
        mptcp: false,
        datagram: false,
    }
}

#[test]
fn unix_socket_replaces() {
    let dir = scratch("replace");
    let path = dir.join("s");
    fs::write(&path, "old").expect("write");
    let options = BindOptions {
        mode: 0o600,
        ..options()
    };
    let _receiver = start(&unix(&path), &options);
    let meta = fs::metadata(&path).expect("socket");
    assert_eq!(meta.mode() & 0o170_777, 0o140_600);
    std::os::unix::net::UnixStream::connect(&path).expect("connect");
    assert_eq!(fs::read_dir(&dir).expect("dir").count(), 1);
    fs::remove_dir_all(dir).expect("remove");
}

#[test]
fn unix_errors() {
    let path = scratch("errors").join("no/s");
    let (status, _) = bind_receiver(&unix(&path), None, &options());
    assert_eq!(status.flags, FATAL_ALERT);
    assert_eq!(
        String::from_utf8_lossy(&status.message.expect("message")),
        format!(
            "cannot bind UNIX socket (No such file or directory) [{}]",
            path.display()
        )
    );
    let long = scratch("long").join("x".repeat(100));
    let (status, _) = bind_receiver(&unix(&long), None, &options());
    assert_eq!(
        String::from_utf8_lossy(&status.message.expect("message")),
        format!(
            "name too long for UNIX socket (limit usually 97) [{}]",
            long.display()
        )
    );
}

#[test]
fn abstract_names() {
    let name = format!("hap-net-{}", std::process::id()).into_bytes();
    let endpoint = |address| Endpoint {
        address,
        port: 0,
        mptcp: false,
        datagram: false,
    };
    // The same name is two different addresses in the two families.
    let _abns = start(&endpoint(Address::Abns(name.clone())), &options());
    let _abnsz = start(&endpoint(Address::Abnsz(name.clone())), &options());
    let (status, _) = bind_receiver(&endpoint(Address::Abns(name.clone())), None, &options());
    assert_eq!(status.flags, RETRY_ALERT);
    assert_eq!(
        String::from_utf8_lossy(&status.message.expect("message")),
        format!(
            "cannot bind UNIX socket (already in use) [abns@{}]",
            String::from_utf8_lossy(&name)
        )
    );
}

#[test]
fn backlog_order() {
    assert_eq!(listener_backlog(0, 0, 0, 0), 1024);
    assert_eq!(listener_backlog(0, 0, 5, 9), 5);
    assert_eq!(listener_backlog(3, 4, 5, 9), 3);
}

#[test]
fn a_socket_which_cannot_be_had_twice_is_named() {
    let error = std::io::Error::from_raw_os_error(libc::EMFILE);
    let status = not_duplicated(&inet(19006), &error);
    let message = status.message.unwrap_or_default();
    assert_eq!(
        String::from_utf8_lossy(&message),
        "cannot dup() receiving socket (Too many open files) for [127.0.0.1:19006]"
    );
}

#[test]
fn copies_for_thread_groups_are_passed_on_unless_the_parent_does() {
    let (_, bound) = bind_receiver(&inet(0), None, &options());
    let bound = bound.expect("bound");
    assert!(bound.duplicate().expect("copy").is_exported());
    let parent = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = parent.local_addr().expect("address").port();
    let (_, handed) = bind_receiver(&inet(port), Some(parent.into()), &options());
    let handed = handed.expect("taken");
    assert!(!handed.duplicate().expect("copy").is_exported());
    assert!(handed.transferred().is_exported());
}
