//! What parsing the `global` section needs from the operating system. The
//! binary supplies it; configurations and tests see nothing else of it.

use std::io::{self, Cursor, ErrorKind, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hap_core::addr::{AddrEnv, Address, IpFamily, SocketInfo};
use hap_lua::api::Platform;
use hap_sample::LocalTime;

use crate::env::Environment;

/// What trying to reach a datagram address ends in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Datagram {
    Ready,
    NoSocket,
    NoConnect,
}

pub trait System {
    /// `getpwnam()`. The error is `errno`, 0 when there is no such user.
    fn user_id(&self, name: &[u8]) -> Result<u32, i32>;
    /// `getgrnam()`, with the same error.
    fn group_id(&self, name: &[u8]) -> Result<u32, i32>;
    fn host_name(&self) -> Vec<u8>;
    /// `localtime_r()`, for what is evaluated while parsing. UTC where this is
    /// not supplied.
    fn local_time(&self, seconds: i64) -> LocalTime {
        LocalTime {
            tm: hap_core::time::gmtime(seconds),
            seconds,
            offset: 0,
            zone: "UTC".to_string(),
        }
    }
    /// 32 random bits.
    fn random(&self) -> u32 {
        0
    }
    /// Looks a host name up, `gai` telling whether `getaddrinfo()` may be used.
    fn resolve(&self, name: &[u8], family: Option<IpFamily>, gai: bool) -> Option<IpAddr>;
    /// Inspects an inherited socket. The error is the system's message.
    fn socket(&self, fd: i32) -> Result<SocketInfo, String>;
    /// Reads a whole file the configuration names.
    fn read_file(&self, path: &Path) -> io::Result<Vec<u8>>;
    /// Whether datagrams can be sent to `address`, as tried for the
    /// nameservers of `resolvers` sections.
    fn datagram_socket(&self, _address: &Address, _port: i32) -> Datagram {
        Datagram::Ready
    }
    /// The size `stat()` gives for a path, 0 when there is none. Only messages
    /// about what cannot be read, a directory, ask for it.
    fn file_size(&self, _path: &Path) -> u64 {
        0
    }
    /// Opens a file that is read piece by piece, such as a certificate, which
    /// may be `/dev/zero`.
    fn open(&self, path: &Path) -> io::Result<Box<dyn Read + '_>> {
        Ok(Box::new(Cursor::new(self.read_file(path)?)))
    }
    /// Whether what `path` names can be read again from its start, as a pipe
    /// cannot.
    fn seekable(&self, _path: &Path) -> bool {
        true
    }
    /// `stat()`: whether `path` is a directory.
    fn is_dir(&self, path: &Path) -> io::Result<bool> {
        match self.read_file(path) {
            Ok(_) => Ok(false),
            Err(e) if e.kind() == ErrorKind::IsADirectory => Ok(true),
            Err(e) => Err(e),
        }
    }
    /// `stat()`: whether `path` is a regular file.
    fn is_file(&self, path: &Path) -> io::Result<bool> {
        Ok(!self.is_dir(path)?)
    }
    /// The names of what a directory holds.
    fn read_dir(&self, _path: &Path) -> io::Result<Vec<Vec<u8>>> {
        Err(ErrorKind::Unsupported.into())
    }
    /// Runs `command`, which `ssl-passphrase-cmd` names, with the variables
    /// of the configuration: its exit status and the first `limit` bytes of
    /// its output. Nothing runs where this is not supplied.
    fn run(
        &self,
        _command: &[&[u8]],
        _env: &Environment,
        _limit: u64,
    ) -> io::Result<(u8, Vec<u8>)> {
        Err(ErrorKind::Unsupported.into())
    }
    /// Makes the file of a new key, with the permissions the reference gives
    /// it, and writes `content` to it. Where this is not supplied nothing is
    /// written.
    fn create_key_file(&self, _path: &Path, _content: &[u8]) -> io::Result<()> {
        Err(ErrorKind::Unsupported.into())
    }
    fn current_dir(&self) -> io::Result<PathBuf>;
    fn set_current_dir(&self, path: &Path) -> io::Result<()>;
    fn set_niceness(&self, niceness: i32) -> io::Result<()>;
    fn niceness(&self) -> io::Result<i32>;
    /// What Lua states get of the process.
    fn lua_platform(&self) -> Arc<dyn Platform> {
        Arc::new(NoPlatform)
    }
    /// The variables `os.getenv` sees from now on: those of the configuration.
    fn lua_environment(&self, _env: &Environment) {}
    /// Ends the process, where C does in the middle of parsing.
    fn exit(&self, _status: i32) {}
    /// `DDD/HHMMSS (pid)` of the lines scripts write to standard error.
    fn log_stamp(&self) -> String {
        String::new()
    }
}

/// The platform of a host which has none.
struct NoPlatform;

impl Platform for NoPlatform {
    fn system(&self) -> Box<dyn hap_lua::System> {
        Box::new(NoFiles)
    }
    fn print(&self, _: &[u8]) {}
    fn cpu_ms(&self) -> u64 {
        0
    }
}

struct NoFiles;

impl hap_lua::System for NoFiles {}

/// The view of [`System`] that address parsing takes: variables are those of
/// the configuration.
pub(crate) struct ParserEnv<'a> {
    pub env: &'a Environment,
    pub system: &'a dyn System,
    pub gai: bool,
}

impl AddrEnv for ParserEnv<'_> {
    fn var(&self, name: &[u8]) -> Option<Vec<u8>> {
        self.env.get(name).map(<[u8]>::to_vec)
    }

    fn resolve(&self, name: &[u8], family: Option<IpFamily>) -> Option<IpAddr> {
        self.system.resolve(name, family, self.gai)
    }

    fn socket(&self, fd: i32) -> Result<SocketInfo, String> {
        self.system.socket(fd)
    }
}
