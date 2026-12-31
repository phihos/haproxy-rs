//! What Lua states get of the process: files, processes, time, `print` and the environment of the
//! configuration (`hap_lua::System`).

use std::fs::OpenOptions;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use hap_config::env::Environment;
use hap_config::text::os_error;
use hap_lua::api::Platform;
use hap_lua::{File, Status, SysError, System, Tm, utc_seconds};

use crate::process;

/// The variables `os.getenv` sees.
static ENVIRONMENT: Mutex<Option<Environment>> = Mutex::new(None);

pub fn set_environment(env: &Environment) {
    *ENVIRONMENT.lock().unwrap_or_else(PoisonError::into_inner) = Some(env.clone());
}

/// The platform of every state.
pub struct Host;

impl Platform for Host {
    fn system(&self) -> Box<dyn System> {
        Box::new(Files)
    }

    fn resolve4(&self, name: &[u8]) -> Option<std::net::Ipv4Addr> {
        use std::net::{SocketAddr, ToSocketAddrs};
        let name = std::str::from_utf8(name).ok().filter(|n| !n.is_empty())?;
        let found = (name, 0).to_socket_addrs().ok()?;
        found
            .filter_map(|a| match a {
                SocketAddr::V4(a) => Some(*a.ip()),
                SocketAddr::V6(_) => None,
            })
            .next()
    }

    fn print(&self, text: &[u8]) {
        let mut out = io::stdout().lock();
        // A script cannot be told that nobody reads.
        let _ = out.write_all(text).and_then(|()| out.flush());
    }

    fn cpu_ms(&self) -> u64 {
        process::thread_cpu_ms()
    }

    fn traceback_wanted(&self) -> bool {
        hap_proxy::traceback_wanted()
    }

    fn traceback(&self, lines: Vec<u8>) {
        hap_proxy::traceback(lines);
    }
}

pub fn platform() -> Arc<dyn Platform> {
    Arc::new(Host)
}

fn error(error: &io::Error) -> SysError {
    SysError::new(error.raw_os_error().unwrap_or(5), os_error(error))
}

struct Files;

fn status(status: ExitStatus) -> Status {
    match status.signal() {
        Some(signal) => Status::Signaled(signal),
        None => Status::Exited(status.code().unwrap_or(1)),
    }
}

fn path(name: &[u8]) -> &Path {
    Path::new(std::ffi::OsStr::from_bytes(name))
}

/// An open file.
struct Plain(std::fs::File);

impl File for Plain {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, SysError> {
        self.0.read(buffer).map_err(|e| error(&e))
    }
    fn write(&mut self, data: &[u8]) -> Result<(), SysError> {
        self.0.write_all(data).map_err(|e| error(&e))
    }
    fn seek(&mut self, position: SeekFrom) -> Result<u64, SysError> {
        self.0.seek(position).map_err(|e| error(&e))
    }
}

/// A standard stream.
struct Standard(u8);

impl File for Standard {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, SysError> {
        io::stdin().read(buffer).map_err(|e| error(&e))
    }
    fn write(&mut self, data: &[u8]) -> Result<(), SysError> {
        let written = if self.0 == 2 {
            io::stderr().write_all(data)
        } else {
            io::stdout().write_all(data)
        };
        written.map_err(|e| error(&e))
    }
    fn seek(&mut self, _: SeekFrom) -> Result<u64, SysError> {
        Err(SysError::new(29, "Illegal seek"))
    }
    fn flush(&mut self) -> Result<(), SysError> {
        let flushed = if self.0 == 2 {
            io::stderr().flush()
        } else {
            io::stdout().flush()
        };
        flushed.map_err(|e| error(&e))
    }
}

/// A pipe to or from a shell.
struct Pipe(Child);

impl File for Pipe {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, SysError> {
        match &mut self.0.stdout {
            Some(out) => out.read(buffer).map_err(|e| error(&e)),
            None => Err(SysError::new(9, "Bad file descriptor")),
        }
    }
    fn write(&mut self, data: &[u8]) -> Result<(), SysError> {
        match &mut self.0.stdin {
            Some(input) => input.write_all(data).map_err(|e| error(&e)),
            None => Err(SysError::new(9, "Bad file descriptor")),
        }
    }
    fn seek(&mut self, _: SeekFrom) -> Result<u64, SysError> {
        Err(SysError::new(29, "Illegal seek"))
    }
    fn close(mut self: Box<Self>) -> Result<Option<Status>, SysError> {
        drop(self.0.stdin.take());
        drop(self.0.stdout.take());
        let done = self.0.wait().map_err(|e| error(&e))?;
        Ok(Some(status(done)))
    }
}

/// `/bin/sh -c command` with the environment of the configuration, which a C
/// script's `popen()` and `system()` pass on.
fn shell(command: &[u8]) -> Command {
    use std::ffi::OsStr;
    let mut shell = Command::new("/bin/sh");
    shell.arg("-c").arg(OsStr::from_bytes(command));
    let env = ENVIRONMENT.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(env) = env.as_ref() {
        shell.env_clear().envs(
            env.entries()
                .map(|(n, v)| (OsStr::from_bytes(n), OsStr::from_bytes(v))),
        );
    }
    shell
}

/// A new empty file which only its owner can read.
fn create_temporary() -> Result<(std::fs::File, Vec<u8>), SysError> {
    let mut last = SysError::new(17, "File exists");
    for _ in 0..16 {
        let name = format!("/tmp/lua_{:016x}", process::random_seed()).into_bytes();
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true).mode(0o600);
        match options.open(path(&name)) {
            Ok(file) => return Ok((file, name)),
            Err(e) => last = error(&e),
        }
    }
    Err(last)
}

fn broken_down(seconds: i64) -> Tm {
    let local = process::local_time(seconds);
    let tm = local.tm;
    let start = hap_core::time::Tm {
        month: 0,
        day: 1,
        ..tm
    };
    let days = (hap_core::time::timegm(&tm) - hap_core::time::timegm(&start)) / 86_400;
    Tm {
        sec: tm.second.into(),
        min: tm.minute.into(),
        hour: tm.hour.into(),
        mday: tm.day.into(),
        month: tm.month.into(),
        year: tm.year - 1900,
        wday: i64::from(tm.weekday % 7),
        yday: days,
        isdst: 0,
        offset: local.offset.into(),
        zone: local.zone.to_string(),
    }
}

impl System for Files {
    fn time(&mut self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    }

    fn clock(&mut self) -> f64 {
        process::process_cpu_seconds()
    }

    fn entropy(&mut self) -> u64 {
        process::random_seed()
    }

    fn getenv(&mut self, name: &[u8]) -> Option<Vec<u8>> {
        let env = ENVIRONMENT.lock().unwrap_or_else(PoisonError::into_inner);
        env.as_ref()?.get(name).map(<[u8]>::to_vec)
    }

    fn local_time(&mut self, t: i64) -> Option<Tm> {
        Some(broken_down(t))
    }

    fn make_time(&mut self, tm: &Tm) -> Option<(i64, Tm)> {
        let utc = utc_seconds(tm)?;
        // The zone's offset at the time itself, found in two steps.
        let guess = utc.checked_sub(broken_down(utc).offset)?;
        let t = utc.checked_sub(broken_down(guess).offset)?;
        Some((t, broken_down(t)))
    }

    fn open(&mut self, name: &[u8], mode: &[u8]) -> Result<Box<dyn File>, SysError> {
        let mut options = OpenOptions::new();
        let update = mode.contains(&b'+');
        match mode.first() {
            Some(b'w') => options.write(true).create(true).truncate(true).read(update),
            Some(b'a') => options.append(true).create(true).read(update),
            _ => options.read(true).write(update),
        };
        let file = options.open(path(name)).map_err(|e| error(&e))?;
        Ok(Box::new(Plain(file)))
    }

    fn popen(&mut self, command: &[u8], write: bool) -> Result<Box<dyn File>, SysError> {
        let mut shell = shell(command);
        if write {
            shell.stdin(Stdio::piped());
        } else {
            shell.stdout(Stdio::piped());
        }
        let child = shell.spawn().map_err(|e| error(&e))?;
        Ok(Box::new(Pipe(child)))
    }

    fn temporary_file(&mut self) -> Result<Box<dyn File>, SysError> {
        let (file, name) = create_temporary()?;
        let _ = std::fs::remove_file(path(&name));
        Ok(Box::new(Plain(file)))
    }

    fn standard(&mut self, fd: u8) -> Option<Box<dyn File>> {
        Some(Box::new(Standard(fd)))
    }

    fn remove(&mut self, name: &[u8]) -> Result<(), SysError> {
        let path = path(name);
        let removed = std::fs::remove_file(path).or_else(|e| match e.kind() {
            io::ErrorKind::IsADirectory => std::fs::remove_dir(path),
            _ => Err(e),
        });
        removed.map_err(|e| error(&e))
    }

    fn rename(&mut self, from: &[u8], to: &[u8]) -> Result<(), SysError> {
        std::fs::rename(path(from), path(to)).map_err(|e| error(&e))
    }

    fn temporary_name(&mut self) -> Result<Vec<u8>, SysError> {
        create_temporary().map(|(_, name)| name)
    }

    fn execute(&mut self, command: Option<&[u8]>) -> Result<Status, SysError> {
        let Some(command) = command else {
            return Ok(Status::Exited(i32::from(Path::new("/bin/sh").exists())));
        };
        let done = shell(command).status().map_err(|e| error(&e))?;
        Ok(status(done))
    }

    fn exit(&mut self, status: i32) {
        std::process::exit(status);
    }
}
