//! The startup messages that a master and its worker write together until the
//! worker is ready, in a file in memory which the fork shares. C has them in a
//! ring in shared memory (`startup_logs`).

use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::FileExt;
use std::sync::Arc;

use hap_config::diag::StartupLog;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::sys::memfd::{MFdFlags, memfd_create};

#[derive(Debug, Clone)]
pub struct SharedLog(Arc<File>);

impl SharedLog {
    pub fn new() -> io::Result<SharedLog> {
        let file = memfd_create(c"startup-logs", MFdFlags::MFD_CLOEXEC)?;
        // Two processes append to it.
        fcntl(&file, FcntlArg::F_SETFL(OFlag::O_APPEND))?;
        Ok(SharedLog(Arc::new(File::from(file))))
    }

    /// What [`hap_config::diag::Diagnostics::share`] writes to.
    pub fn writer(&self) -> Box<dyn Write> {
        Box::new(self.clone())
    }

    /// What has been written so far.
    pub fn read(&self) -> StartupLog {
        let length = self.0.metadata().map_or(0, |m| m.len());
        // Both processes write bounded amounts while they start.
        let mut records = vec![0; usize::try_from(length).unwrap_or(0)];
        if self.0.read_exact_at(&mut records, 0).is_err() {
            records.clear();
        }
        StartupLog::from_records(&records)
    }
}

impl Write for SharedLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.0).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_written_is_read_as_messages() {
        let log = SharedLog::new().expect("memfd");
        let mut other = log.clone();
        log.writer().write_all(b"one\0two\nlines\0").expect("write");
        other.write_all(b"three\0").expect("write");
        let messages: Vec<_> = log.read().messages().map(<[u8]>::to_vec).collect();
        assert_eq!(messages, [&b"one"[..], b"two\nlines", b"three"]);
    }
}
