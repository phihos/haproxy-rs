//! A [`System`] over the standard library, for the corpus test and `lua-run`: real files and processes, time in UTC,
//! standard output into the sink that `print` writes to.

use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use hap_lua::{File, Status, SysError, System, Tm};

pub type Sink = Arc<Mutex<dyn Write + Send>>;

pub struct Host {
    pub out: Sink,
    /// The names given by `os.tmpname`, whose files a script may leave behind.
    temporaries: Vec<Vec<u8>>,
}

impl Host {
    pub fn new(out: Sink) -> Self {
        Host {
            out,
            temporaries: Vec::new(),
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        for name in &self.temporaries {
            // Gone already where the script was tidy.
            let _ = std::fs::remove_file(path(name));
        }
    }
}

fn error(e: std::io::Error) -> SysError {
    let text = e.to_string();
    let message = text.split(" (os error").next().unwrap_or_default();
    SysError::new(e.raw_os_error().unwrap_or(0), message)
}

fn path(bytes: &[u8]) -> &Path {
    Path::new(std::ffi::OsStr::from_bytes(bytes))
}

struct Disk(std::fs::File);

impl File for Disk {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, SysError> {
        self.0.read(buffer).map_err(error)
    }
    fn write(&mut self, data: &[u8]) -> Result<(), SysError> {
        self.0.write_all(data).map_err(error)
    }
    fn seek(&mut self, position: SeekFrom) -> Result<u64, SysError> {
        self.0.seek(position).map_err(error)
    }
}

/// Standard output and error; standard input is empty.
struct Std(Option<Sink>);

impl File for Std {
    fn read(&mut self, _: &mut [u8]) -> Result<usize, SysError> {
        Ok(0)
    }
    fn write(&mut self, data: &[u8]) -> Result<(), SysError> {
        match &self.0 {
            Some(sink) => sink
                .lock()
                .map_or(Ok(()), |mut s| s.write_all(data).map_err(error)),
            None => Ok(()),
        }
    }
    fn seek(&mut self, _: SeekFrom) -> Result<u64, SysError> {
        Err(SysError::new(29, "Illegal seek"))
    }
}

struct Pipe {
    child: std::process::Child,
}

impl File for Pipe {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, SysError> {
        match &mut self.child.stdout {
            Some(out) => out.read(buffer).map_err(error),
            None => Err(SysError::new(9, "Bad file descriptor")),
        }
    }
    fn write(&mut self, data: &[u8]) -> Result<(), SysError> {
        match &mut self.child.stdin {
            Some(input) => input.write_all(data).map_err(error),
            None => Err(SysError::new(9, "Bad file descriptor")),
        }
    }
    fn seek(&mut self, _: SeekFrom) -> Result<u64, SysError> {
        Err(SysError::new(29, "Illegal seek"))
    }
    fn close(mut self: Box<Self>) -> Result<Option<Status>, SysError> {
        drop(self.child.stdin.take());
        drop(self.child.stdout.take());
        let status = self.child.wait().map_err(error)?;
        Ok(Some(ended(status)))
    }
}

fn ended(status: std::process::ExitStatus) -> Status {
    use std::os::unix::process::ExitStatusExt;
    match status.signal() {
        Some(signal) => Status::Signaled(signal),
        None => Status::Exited(status.code().unwrap_or(0)),
    }
}

fn shell(command: &[u8]) -> std::process::Command {
    let mut shell = std::process::Command::new("/bin/sh");
    shell.arg("-c").arg(std::ffi::OsStr::from_bytes(command));
    shell
}

impl System for Host {
    fn time(&mut self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    }

    fn local_time(&mut self, t: i64) -> Option<Tm> {
        // As with `TZ=UTC`, under which the outputs are recorded.
        let mut tm = hap_lua::utc_time(t)?;
        tm.zone = "UTC".to_string();
        Some(tm)
    }

    fn getenv(&mut self, name: &[u8]) -> Option<Vec<u8>> {
        std::env::var_os(std::ffi::OsStr::from_bytes(name)).map(|v| v.as_bytes().to_vec())
    }

    fn open(&mut self, name: &[u8], mode: &[u8]) -> Result<Box<dyn File>, SysError> {
        let plus = mode.contains(&b'+');
        let first = mode.first().copied().unwrap_or(b'r');
        let file = std::fs::OpenOptions::new()
            .read(first == b'r' || plus)
            .write(first == b'w' || (first == b'r' && plus))
            .append(first == b'a')
            .create(first != b'r')
            .truncate(first == b'w')
            .open(path(name))
            .map_err(error)?;
        Ok(Box::new(Disk(file)))
    }

    fn popen(&mut self, command: &[u8], write: bool) -> Result<Box<dyn File>, SysError> {
        let mut shell = shell(command);
        if write {
            shell.stdin(std::process::Stdio::piped());
        } else {
            shell.stdout(std::process::Stdio::piped());
        }
        let child = shell.spawn().map_err(error)?;
        Ok(Box::new(Pipe { child }))
    }

    fn temporary_file(&mut self) -> Result<Box<dyn File>, SysError> {
        let name = self.temporary_name()?;
        let file = self.open(&name, b"r+");
        self.remove(&name)?;
        file
    }

    fn standard(&mut self, fd: u8) -> Option<Box<dyn File>> {
        Some(Box::new(Std((fd != 0).then(|| self.out.clone()))))
    }

    fn remove(&mut self, name: &[u8]) -> Result<(), SysError> {
        let name = path(name);
        // As `remove` does: a directory goes to `rmdir`.
        std::fs::remove_file(name)
            .or_else(|e| match e.kind() {
                std::io::ErrorKind::IsADirectory => std::fs::remove_dir(name),
                _ => Err(e),
            })
            .map_err(error)
    }

    fn rename(&mut self, from: &[u8], to: &[u8]) -> Result<(), SysError> {
        std::fs::rename(path(from), path(to)).map_err(error)
    }

    fn temporary_name(&mut self) -> Result<Vec<u8>, SysError> {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        // Process numbers come round again: a name an earlier run left is passed over.
        loop {
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let name = format!("/tmp/lua_{}_{n}", std::process::id());
            match std::fs::File::create_new(&name) {
                Ok(_) => {
                    self.temporaries.push(name.clone().into_bytes());
                    return Ok(name.into_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(error(e)),
            }
        }
    }

    fn execute(&mut self, command: Option<&[u8]>) -> Result<Status, SysError> {
        match command {
            Some(command) => shell(command).status().map(ended).map_err(error),
            None => Ok(Status::Exited(1)),
        }
    }
}
