//! Finds the configuration files and reads them into memory.

use hap_core::msg;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read;
use std::os::unix::ffi::{OsStrExt, OsStringExt};

use crate::diag::Diagnostics;
use crate::parse::LINE_SIZE;
use crate::text::os_error;

/// Limit for inputs whose size is unknown (`MAX_CFG_SIZE`).
const MAX_SIZE: usize = 10_485_760;

pub struct ConfigFile {
    pub name: Vec<u8>,
    pub content: Vec<u8>,
}

/// A problem that has been reported and ends the process.
#[derive(Debug, PartialEq, Eq)]
pub struct Reported;

/// Replaces every directory by the `*.cfg` files in it, in lexical order.
/// Hidden files and anything that is not a regular file are left out.
pub fn expand_directories(
    paths: &[OsString],
    diag: &mut Diagnostics,
) -> Result<Vec<OsString>, Reported> {
    let mut files = Vec::new();
    for path in paths {
        let shown = path.as_bytes();
        let cannot = |what: &str, shown: &[u8], error: &std::io::Error| {
            [
                b"Cannot open configuration ",
                what.as_bytes(),
                b" ",
                shown,
                b" : ",
                os_error(error).as_bytes(),
            ]
            .concat()
        };
        let metadata = fs::metadata(path).map_err(|e| {
            diag.alert(cannot("file/directory", shown, &e));
            Reported
        })?;
        if !metadata.is_dir() {
            files.push(path.clone());
            continue;
        }
        let entries = fs::read_dir(path).and_then(|d| {
            d.map(|entry| entry.map(|e| e.file_name().into_vec()))
                .collect::<Result<Vec<_>, _>>()
        });
        let mut names = entries.map_err(|e| {
            diag.alert(cannot("directory", shown, &e));
            Reported
        })?;
        names.sort_unstable();
        for name in names {
            // The first `.cfg` of the name has to be its end.
            let first = name.windows(4).position(|w| w == b".cfg");
            if name.starts_with(b".") || first != Some(name.len().wrapping_sub(4)) {
                continue;
            }
            let file = [shown, b"/", &name].concat();
            let metadata = fs::metadata(OsStr::from_bytes(&file)).map_err(|e| {
                diag.alert(cannot("file", shown, &e));
                Reported
            })?;
            if metadata.is_file() {
                files.push(OsString::from_vec(file));
            }
        }
    }
    Ok(files)
}

/// Reads one file, which may also be a pipe or a device.
pub fn load(path: &OsStr, diag: &mut Diagnostics) -> Result<ConfigFile, Reported> {
    let name = path.as_bytes().to_vec();
    let mut fail = |what: &str, error: std::io::Error| {
        let message = [
            what.as_bytes(),
            b" configuration file ",
            &name,
            b" : ",
            os_error(&error).as_bytes(),
        ]
        .concat();
        diag.alert(message);
        Reported
    };
    let size = fs::metadata(path)
        .map_err(|e| fail("stat() failed for", e))?
        .len();
    let file = fs::File::open(path).map_err(|e| fail("Could not open", e))?;
    let content = if size > 0 {
        let mut content = Vec::new();
        // What could be read before an error is used, as with fread().
        let _ = { file }.read_to_end(&mut content);
        content
    } else {
        read_unsized(file, &name, diag)?
    };
    Ok(ConfigFile { name, content })
}

/// Reads in the same growing steps as C, so the limit is reported alike.
fn read_unsized(
    mut file: impl Read,
    name: &[u8],
    diag: &mut Diagnostics,
) -> Result<Vec<u8>, Reported> {
    let mut content = Vec::new();
    let (mut capacity, mut step) = (0, LINE_SIZE);
    loop {
        let wanted = content.len() + step;
        if wanted > MAX_SIZE {
            let sizes = msg!(
                " : input is too large {}MB, limited to {}MB. Exiting.",
                wanted / (1024 * 1024),
                MAX_SIZE / (1024 * 1024)
            );
            // C has no space before the colon.
            diag.alert([b"Loading ", name, &sizes.as_slice()[1..]].concat());
            return Err(Reported);
        }
        if wanted > capacity {
            capacity = wanted * 2;
        }
        step = capacity - content.len();
        let read = (&mut file)
            .take(step as u64)
            .read_to_end(&mut content)
            .unwrap_or(0);
        if read < step {
            return Ok(content);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endless_input_is_refused() {
        let (mut diag, _, err) = Diagnostics::captured();
        let result = read_unsized(std::io::repeat(b'x'), b"z", &mut diag);
        assert_eq!(result, Err(Reported));
        assert!(
            err.text().contains("Loading z: input is too large "),
            "{}",
            err.text()
        );
    }
}
