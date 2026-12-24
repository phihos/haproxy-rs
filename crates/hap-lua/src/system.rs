//! What the `os`, `io` and `package` libraries, `dofile` and `loadfile` need from the outside: files, the clock, the
//! environment and processes. The crate does no I/O itself; the host implements [`System`] and gives it to
//! [`crate::Lua::set_system`] before it opens those libraries. Without one, everything fails.

use std::io::SeekFrom;

/// A failed system call: `errno` and what `strerror` says about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysError {
    pub errno: i32,
    pub message: String,
}

impl SysError {
    pub fn new(errno: i32, message: impl Into<String>) -> SysError {
        SysError {
            errno,
            message: message.into(),
        }
    }

    /// `ENOSYS`.
    pub fn unsupported() -> SysError {
        SysError::new(38, "Function not implemented")
    }
}

/// How a process ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Exited(i32),
    Signaled(i32),
}

/// The modes of `setvbuf`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Buffering {
    None,
    Full,
    Line,
}

/// An open file, pipe or standard stream. Reading ahead for `read("n")` and the like is done by the library.
pub trait File: Send {
    /// Returns 0 at the end.
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, SysError>;
    fn write(&mut self, data: &[u8]) -> Result<(), SysError>;
    fn seek(&mut self, position: SeekFrom) -> Result<u64, SysError>;

    fn flush(&mut self) -> Result<(), SysError> {
        Ok(())
    }

    fn set_buffering(&mut self, _mode: Buffering, _size: usize) -> Result<(), SysError> {
        Ok(())
    }

    /// Closes the file; a pipe from [`System::popen`] tells how its process ended.
    fn close(self: Box<Self>) -> Result<Option<Status>, SysError> {
        Ok(None)
    }
}

/// A broken-down time (`struct tm`): `month` counts from 0, `year` from 1900, `yday` from 0, `wday` from Sunday.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tm {
    pub sec: i64,
    pub min: i64,
    pub hour: i64,
    pub mday: i64,
    pub month: i64,
    pub year: i64,
    pub wday: i64,
    pub yday: i64,
    /// Whether summer time is in effect; negative when unknown.
    pub isdst: i64,
    /// Seconds east of UTC.
    pub offset: i64,
    pub zone: String,
}

/// Days from 1970-01-01 to the given date; `month` from 1 to 12.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let month = (month + 9) % 12;
    let doy = (153 * month + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

/// `gmtime`: `None` when the year does not fit an `int`.
pub fn utc_time(t: i64) -> Option<Tm> {
    let days = t.div_euclid(86_400);
    let seconds = t.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    i32::try_from(year - 1900).ok()?;
    Some(Tm {
        sec: seconds % 60,
        min: seconds / 60 % 60,
        hour: seconds / 3600,
        mday: day,
        month: month - 1,
        year: year - 1900,
        wday: (days + 4).rem_euclid(7),
        yday: days - days_from_civil(year, 1, 1),
        isdst: 0,
        offset: 0,
        zone: "GMT".to_string(),
    })
}

/// `timegm`: the seconds of a time given in UTC, with fields that may be out of range.
pub fn utc_seconds(tm: &Tm) -> Option<i64> {
    let year = tm
        .year
        .checked_add(1900)?
        .checked_add(tm.month.div_euclid(12))?;
    let days = days_from_civil(year, tm.month.rem_euclid(12) + 1, 1).checked_add(tm.mday - 1)?;
    days.checked_mul(86_400)?
        .checked_add(tm.hour * 3600 + tm.min * 60 + tm.sec)
}

/// The host of a Lua state. Every operation fails unless it is implemented.
pub trait System: Send {
    /// Seconds since the epoch.
    fn time(&mut self) -> i64 {
        0
    }

    /// Processor time used, in seconds (`clock`).
    fn clock(&mut self) -> f64 {
        0.0
    }

    /// Something that differs between states, to seed `math.random` as C does with an address.
    fn entropy(&mut self) -> u64 {
        0
    }

    fn getenv(&mut self, _name: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn local_time(&mut self, t: i64) -> Option<Tm> {
        utc_time(t)
    }

    /// `mktime`: the seconds of a local time and its fields normalised.
    fn make_time(&mut self, tm: &Tm) -> Option<(i64, Tm)> {
        let t = utc_seconds(tm)?;
        Some((t, utc_time(t)?))
    }

    /// `fopen`.
    fn open(&mut self, _path: &[u8], _mode: &[u8]) -> Result<Box<dyn File>, SysError> {
        Err(SysError::unsupported())
    }

    fn popen(&mut self, _command: &[u8], _write: bool) -> Result<Box<dyn File>, SysError> {
        Err(SysError::unsupported())
    }

    fn temporary_file(&mut self) -> Result<Box<dyn File>, SysError> {
        Err(SysError::unsupported())
    }

    /// Standard stream 0, 1 or 2; `None` if there is none to give.
    fn standard(&mut self, _fd: u8) -> Option<Box<dyn File>> {
        None
    }

    fn remove(&mut self, _path: &[u8]) -> Result<(), SysError> {
        Err(SysError::unsupported())
    }

    fn rename(&mut self, _from: &[u8], _to: &[u8]) -> Result<(), SysError> {
        Err(SysError::unsupported())
    }

    /// Creates an empty file with a new name (`mkstemp`).
    fn temporary_name(&mut self) -> Result<Vec<u8>, SysError> {
        Err(SysError::unsupported())
    }

    /// `system`; without a command, whether there is a shell is `Ok(Exited(1))`.
    fn execute(&mut self, _command: Option<&[u8]>) -> Result<Status, SysError> {
        Err(SysError::unsupported())
    }

    /// `setlocale`: the name of the locale now in effect for `category`, `None` if it cannot be set.
    fn set_locale(&mut self, _category: &str, locale: Option<&[u8]>) -> Option<Vec<u8>> {
        match locale {
            None | Some(b"C" | b"POSIX" | b"") => Some(b"C".to_vec()),
            Some(_) => None,
        }
    }

    /// Ends the process; returns only if it cannot.
    fn exit(&mut self, _status: i32) {}
}

/// The host that offers nothing.
pub(crate) struct NoSystem;

impl System for NoSystem {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_both_ways() {
        for t in [0, 1, -1, 951_782_400, 4_102_444_799, -62_135_596_800] {
            let tm = utc_time(t).unwrap();
            assert_eq!(utc_seconds(&tm), Some(t));
        }
        let tm = utc_time(951_782_400).unwrap();
        assert_eq!(
            (tm.year, tm.month, tm.mday, tm.wday, tm.yday),
            (100, 1, 29, 2, 59)
        );
    }
}
