use super::PlatformSystem;
use crate::system::{File, Status, SysError, System, Tm};

impl System for PlatformSystem {
    fn time(&mut self) -> i64 {
        self.0.time()
    }
    fn clock(&mut self) -> f64 {
        self.0.clock()
    }
    fn entropy(&mut self) -> u64 {
        self.0.entropy()
    }
    fn getenv(&mut self, name: &[u8]) -> Option<Vec<u8>> {
        self.0.getenv(name)
    }
    fn local_time(&mut self, t: i64) -> Option<Tm> {
        self.0.local_time(t)
    }
    fn make_time(&mut self, tm: &Tm) -> Option<(i64, Tm)> {
        self.0.make_time(tm)
    }
    fn open(&mut self, path: &[u8], mode: &[u8]) -> Result<Box<dyn File>, SysError> {
        self.0.open(path, mode)
    }
    fn popen(&mut self, command: &[u8], write: bool) -> Result<Box<dyn File>, SysError> {
        self.0.popen(command, write)
    }
    fn temporary_file(&mut self) -> Result<Box<dyn File>, SysError> {
        self.0.temporary_file()
    }
    fn standard(&mut self, fd: u8) -> Option<Box<dyn File>> {
        self.0.standard(fd)
    }
    fn remove(&mut self, path: &[u8]) -> Result<(), SysError> {
        self.0.remove(path)
    }
    fn rename(&mut self, from: &[u8], to: &[u8]) -> Result<(), SysError> {
        self.0.rename(from, to)
    }
    fn temporary_name(&mut self) -> Result<Vec<u8>, SysError> {
        self.0.temporary_name()
    }
    fn execute(&mut self, command: Option<&[u8]>) -> Result<Status, SysError> {
        self.0.execute(command)
    }
    fn set_locale(&mut self, category: &str, locale: Option<&[u8]>) -> Option<Vec<u8>> {
        self.0.set_locale(category, locale)
    }
    fn exit(&mut self, status: i32) {
        self.0.exit(status)
    }
}
