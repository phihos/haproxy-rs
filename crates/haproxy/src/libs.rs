//! `-dL` and `-dA`: the object files this process runs from, listed or packed into a tar file.
//!
//! C: tools.c: dump_libs(), collect_libs(), copy_libs_to_file(), make_tar_header()

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use hap_core::msg;
use nix::unistd::{SysconfVar, sysconf};

use crate::process::{self, Object};

const BLOCK: usize = 512;

/// The name of `object` as C shows it; `None` for one that is no file, such as the vDSO.
fn file_name(object: &Object, executable: &[u8]) -> Option<Vec<u8>> {
    if object.name.is_empty() {
        Some(executable.to_vec())
    } else {
        object.name.contains(&b'/').then(|| object.name.clone())
    }
}

/// One line for every object file, with its addresses if asked.
pub fn list(with_addresses: bool) -> Vec<u8> {
    let executable = process::exec_path().unwrap_or_default();
    let mut text = Vec::new();
    for object in process::loaded_objects() {
        let Some(name) = file_name(&object, &executable) else {
            continue;
        };
        if with_addresses {
            let Some((first, last)) = object.range else {
                continue;
            };
            let size = last.wrapping_sub(first).wrapping_add(1);
            let _ = write!(text, "0x{first:012x}-0x{last:012x} (0x{size:07x}) ");
        }
        text.extend(msg!("{}\n", name));
    }
    text
}

/// Writes the field of a tar header: `value` and a NUL byte over what is there.
fn field(field: &mut [u8], value: &str) {
    let used = value.len().min(field.len() - 1);
    field[..used].copy_from_slice(&value.as_bytes()[..used]);
    field[used] = 0;
}

/// The header of the entry `name` in the directory `prefix`.
fn header(prefix: &str, name: &[u8], size: u64, mode: u32) -> [u8; BLOCK] {
    let mut block = [0; BLOCK];
    let mut put = |at: usize, value: &[u8]| block[at..at + value.len()].copy_from_slice(value);
    let name = &name[..name.len().min(99)];
    put(0, name);
    put(108, b"0000000");
    put(116, b"0000000");
    put(124, b"00000000000");
    put(136, b"00000000000");
    put(148, b"        ");
    put(156, b"0");
    put(157, b"haproxy-libs-dump");
    put(257, b"ustar\x0000");
    put(265, b"root");
    put(297, b"root");
    put(329, b"0");
    put(337, b"0");
    put(345, prefix.as_bytes());
    field(&mut block[124..136], &format!("{size:o}"));
    field(&mut block[100..108], &format!("{mode:07o}"));
    let sum: u32 = block.iter().map(|&b| u32::from(b)).sum();
    field(&mut block[148..156], &format!("{sum:06o}"));
    block
}

/// Appends the file at `path`, and says whether it was there. One that cannot be read is listed empty.
fn add(tar: &mut Vec<u8>, prefix: &str, path: &[u8]) -> bool {
    let file = Path::new(OsStr::from_bytes(path));
    let Ok(metadata) = fs::metadata(file) else {
        return false;
    };
    let mut mode = metadata.permissions().mode();
    if mode & 0o111 != 0 {
        mode |= 0o111;
    }
    if mode & 0o444 != 0 {
        mode |= 0o444;
    }
    mode &= 0o555;
    let (content, mode, read) = match fs::read(file) {
        Ok(content) => (content, mode, true),
        Err(_) => (Vec::new(), 0, false),
    };
    let name = path.strip_prefix(b"/").unwrap_or(path);
    tar.extend_from_slice(&header(prefix, name, content.len() as u64, mode));
    tar.extend_from_slice(&content);
    tar.resize(tar.len().next_multiple_of(BLOCK), 0);
    read
}

/// The archive of all object files, their debug symbols and the library a debugger needs for the threads.
fn archive() -> Vec<u8> {
    let prefix = format!("core-{}", std::process::id());
    let executable = process::exec_path().unwrap_or_default();
    let mut tar = Vec::new();
    let mut thread_library = None;
    for object in process::loaded_objects() {
        let Some(name) = file_name(&object, &executable) else {
            continue;
        };
        add(&mut tar, &prefix, &name);
        if name.starts_with(b"/") {
            add(
                &mut tar,
                &prefix,
                &[b"/usr/lib/debug", name.as_slice()].concat(),
            );
        }
        if thread_library.is_none()
            && let Some(slash) = name.iter().rposition(|&c| c == b'/')
            && (name[slash..].starts_with(b"/libpthread.so")
                || name[slash..].starts_with(b"/libc.so"))
        {
            thread_library = Some(name[..slash].to_vec());
        }
    }
    let known: [&[u8]; 4] = [b"/usr/lib64", b"/lib64", b"/usr/lib", b"/lib"];
    for directory in thread_library.iter().map(Vec::as_slice).chain(known) {
        let path = [directory, b"/libthread_db.so.1"].concat();
        if !directory.is_empty() && add(&mut tar, &prefix, &path) {
            break;
        }
    }
    // Two empty blocks end an archive, and C writes whole pages.
    let page = sysconf(SysconfVar::PAGE_SIZE)
        .ok()
        .flatten()
        .map_or(4096, |p| p as usize);
    tar.resize((tar.len() + 2 * BLOCK).next_multiple_of(page), 0);
    tar
}

/// `-dA<file>`. C does not truncate what the file already holds. The error is the text of its alert.
pub fn save(path: &[u8]) -> Result<(), Vec<u8>> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o700)
        .open(OsStr::from_bytes(path))
        .map_err(|e| {
            msg!(
                "Cannot create output file to dump dependencies: {}.",
                reason(&e)
            )
        })?;
    file.write_all(&archive()).map_err(|e| {
        msg!(
            "Failed to write dependencies to output file: {}.",
            reason(&e)
        )
    })
}

/// The text `strerror()` gives.
fn reason(error: &io::Error) -> String {
    let text = error.to_string();
    match text.find(" (os error ") {
        Some(end) => text[..end].to_string(),
        None => text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_fields_keep_what_c_leaves_behind_them() {
        let block = header("core-1", b"lib/x", 9, 0o555);
        assert_eq!(&block[..6], b"lib/x\0");
        assert_eq!(&block[100..108], b"0000555\0");
        assert_eq!(&block[124..136], b"11\x0000000000\0");
        assert_eq!(&block[148..156][6..], b"\0 ");
        assert_eq!(&block[257..265], b"ustar\x0000");
    }

    #[test]
    fn this_process_is_in_its_own_list() {
        let text = list(false);
        let executable = process::exec_path().unwrap();
        assert!(text.starts_with(&executable));
    }
}
