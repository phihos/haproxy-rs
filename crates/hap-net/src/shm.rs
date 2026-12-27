//! A file mapped into memory and shared with other processes, for
//! `shm-stats-file`.
//!
//! What the file holds is whatever those processes, or anyone who can write
//! it, have put there. Every access is checked against what is mapped and
//! what the file has behind it, so a wrong offset or a short file gives zeros
//! and loses writes where C would take a signal.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// The size of the pages a mapping is made of.
fn page_size() -> usize {
    // SAFETY: sysconf only reads.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size).ok().filter(|&n| n > 0).unwrap_or(4096)
}

/// Nanoseconds of `CLOCK_MONOTONIC`, which all processes of a boot share
/// (`now_mono_time`).
pub fn monotonic_ns() -> u64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a timespec the call may write.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } != 0 {
        return 0;
    }
    (time.tv_sec as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(time.tv_nsec as u64)
}

/// A file opened to be shared, not mapped yet.
#[derive(Debug)]
pub struct SharedFile(File);

impl SharedFile {
    /// Opens `path` for appending, and says whether this call has made it.
    pub fn open(path: &Path) -> io::Result<(SharedFile, bool)> {
        let mut options = OpenOptions::new();
        options.read(true).append(true).mode(0o600);
        match options.clone().create_new(true).open(path) {
            Ok(file) => Ok((SharedFile(file), true)),
            Err(_) => options.open(path).map(|file| (SharedFile(file), false)),
        }
    }

    /// Appends `bytes` zeros. Processes which grow the file at once can only
    /// make it longer.
    pub fn grow(&self, mut bytes: usize) -> io::Result<()> {
        let zeros = [0_u8; 1024];
        while bytes > 0 {
            let written = (&self.0).write(&zeros[..bytes.min(zeros.len())])?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            bytes -= written;
        }
        Ok(())
    }

    /// Maps `size` bytes, however short the file is now.
    pub fn map(self, size: usize) -> io::Result<SharedMap> {
        if size == 0 || size > isize::MAX as usize {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // SAFETY: a new mapping, of which nothing else knows.
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                self.0.as_raw_fd(),
                0,
            )
        };
        if address == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let Some(base) = NonNull::new(address.cast::<u8>()) else {
            return Err(io::ErrorKind::OutOfMemory.into());
        };
        let map = SharedMap {
            base,
            size,
            backed: AtomicUsize::new(0),
            file: self.0,
        };
        map.look();
        Ok(map)
    }
}

/// The mapping. Every value is read and written atomically, at offsets which
/// are multiples of its size.
#[derive(Debug)]
pub struct SharedMap {
    base: NonNull<u8>,
    size: usize,
    /// How much of the mapping the file stands behind, as it was last seen.
    backed: AtomicUsize,
    file: File,
}

// SAFETY: the memory is only reached through atomics, and stays mapped until
// the value is dropped.
unsafe impl Send for SharedMap {}
// SAFETY: as above.
unsafe impl Sync for SharedMap {}

macro_rules! accessors {
    ($type:ty, $atomic:ty, $load:ident, $store:ident) => {
        /// The value at `at`, 0 where the file has none.
        pub fn $load(&self, at: usize) -> $type {
            self.pointer(at, size_of::<$type>())
                .map_or(0, |p| {
                    // SAFETY: `pointer` has checked bounds and alignment.
                    unsafe { <$atomic>::from_ptr(p.cast()) }.load(Ordering::SeqCst)
                })
        }

        /// Writes `value` at `at`; lost where the file has no room.
        pub fn $store(&self, at: usize, value: $type) {
            if let Some(p) = self.pointer(at, size_of::<$type>()) {
                // SAFETY: `pointer` has checked bounds and alignment.
                unsafe { <$atomic>::from_ptr(p.cast()) }.store(value, Ordering::SeqCst);
            }
        }
    };
}

impl SharedMap {
    /// Looks how long the file is now. Only whole pages beyond its end cannot
    /// be touched.
    fn look(&self) {
        let length = self.file.metadata().map_or(0, |m| m.len());
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        let page = page_size();
        let backed = length.div_ceil(page).saturating_mul(page).min(self.size);
        self.backed.store(backed, Ordering::Release);
    }

    /// Whether the file holds the first `end` bytes of the mapping.
    pub fn holds(&self, end: usize) -> bool {
        if end > self.backed.load(Ordering::Acquire) {
            self.look();
        }
        end <= self.backed.load(Ordering::Acquire)
    }

    fn pointer(&self, at: usize, size: usize) -> Option<*mut u8> {
        let end = at.checked_add(size)?;
        if !at.is_multiple_of(size) || !self.holds(end) {
            return None;
        }
        // SAFETY: `end` is within the mapping.
        Some(unsafe { self.base.as_ptr().add(at) })
    }

    /// Appends to the file, see [`SharedFile::grow`].
    pub fn grow(&self, mut bytes: usize) -> io::Result<()> {
        let zeros = [0_u8; 1024];
        while bytes > 0 {
            let written = (&self.file).write(&zeros[..bytes.min(zeros.len())])?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            bytes -= written;
        }
        Ok(())
    }

    accessors!(u8, AtomicU8, load_u8, store_u8);
    accessors!(u16, AtomicU16, load_u16, store_u16);
    accessors!(u32, AtomicU32, load_u32, store_u32);
    accessors!(u64, AtomicU64, load_u64, store_u64);

    /// Puts `new` at `at` if `old` is there, or says what is.
    pub fn compare_u32(&self, at: usize, old: u32, new: u32) -> Result<(), u32> {
        let Some(p) = self.pointer(at, 4) else {
            return Err(0);
        };
        // SAFETY: `pointer` has checked bounds and alignment.
        unsafe { AtomicU32::from_ptr(p.cast()) }
            .compare_exchange(old, new, Ordering::SeqCst, Ordering::SeqCst)
            .map(drop)
    }

    /// As [`SharedMap::compare_u32`].
    pub fn compare_u64(&self, at: usize, old: u64, new: u64) -> Result<(), u64> {
        let Some(p) = self.pointer(at, 8) else {
            return Err(0);
        };
        // SAFETY: `pointer` has checked bounds and alignment.
        unsafe { AtomicU64::from_ptr(p.cast()) }
            .compare_exchange(old, new, Ordering::SeqCst, Ordering::SeqCst)
            .map(drop)
    }

    /// Adds, wrapping, and returns what was there.
    pub fn add_u32(&self, at: usize, value: u32) -> u32 {
        self.pointer(at, 4).map_or(0, |p| {
            // SAFETY: `pointer` has checked bounds and alignment.
            unsafe { AtomicU32::from_ptr(p.cast()) }.fetch_add(value, Ordering::SeqCst)
        })
    }

    /// As [`SharedMap::add_u32`].
    pub fn add_u64(&self, at: usize, value: u64) -> u64 {
        self.pointer(at, 8).map_or(0, |p| {
            // SAFETY: `pointer` has checked bounds and alignment.
            unsafe { AtomicU64::from_ptr(p.cast()) }.fetch_add(value, Ordering::SeqCst)
        })
    }

    /// Exchanges the value at `at`.
    pub fn swap_u32(&self, at: usize, value: u32) -> u32 {
        self.pointer(at, 4).map_or(0, |p| {
            // SAFETY: `pointer` has checked bounds and alignment.
            unsafe { AtomicU32::from_ptr(p.cast()) }.swap(value, Ordering::SeqCst)
        })
    }

    pub fn or_u64(&self, at: usize, bits: u64) -> u64 {
        self.pointer(at, 8).map_or(0, |p| {
            // SAFETY: `pointer` has checked bounds and alignment.
            unsafe { AtomicU64::from_ptr(p.cast()) }.fetch_or(bits, Ordering::SeqCst)
        })
    }

    pub fn and_u64(&self, at: usize, bits: u64) -> u64 {
        self.pointer(at, 8).map_or(0, |p| {
            // SAFETY: `pointer` has checked bounds and alignment.
            unsafe { AtomicU64::from_ptr(p.cast()) }.fetch_and(bits, Ordering::SeqCst)
        })
    }

    /// The bytes from `at`, up to the first NUL or `length` of them.
    pub fn text(&self, at: usize, length: usize) -> Vec<u8> {
        (0..length)
            .map(|n| self.load_u8(at.saturating_add(n)))
            .take_while(|&byte| byte != 0)
            .collect()
    }

    /// Writes zeros over `length` bytes from `at`, a multiple of 8.
    pub fn zero(&self, at: usize, length: usize) {
        for n in (0..length).step_by(8) {
            self.store_u64(at.saturating_add(n), 0);
        }
    }
}

impl Drop for SharedMap {
    fn drop(&mut self) {
        // SAFETY: the mapping made in `SharedFile::map`, which no reference
        // outlives.
        unsafe { libc::munmap(self.base.as_ptr().cast(), self.size) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_file_lacks_reads_as_zero() {
        let path = std::env::temp_dir().join(format!("hap-shm-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (file, made) = SharedFile::open(&path).unwrap();
        assert!(made);
        let map = file.map(3 * page_size()).unwrap();
        assert_eq!(map.load_u64(0), 0);
        map.store_u64(0, 7);
        assert_eq!(map.load_u64(0), 0);
        map.grow(16).unwrap();
        map.store_u64(0, 7);
        assert_eq!(map.load_u64(0), 7);
        // Not aligned, beyond the file and beyond the mapping.
        assert_eq!(map.load_u32(1), 0);
        assert_eq!(map.load_u64(2 * page_size()), 0);
        map.store_u64(3 * page_size(), 1);
        assert_eq!(map.load_u64(usize::MAX - 7), 0);
        let (other, made) = SharedFile::open(&path).unwrap();
        assert!(!made);
        assert_eq!(other.map(64).unwrap().load_u64(0), 7);
        std::fs::remove_file(&path).unwrap();
    }
}
