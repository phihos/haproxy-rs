//! `default-path`: the directory that relative paths of a configuration file
//! are taken from (C's `cfg_apply_default_path()`).

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::system::System;
use crate::text::{cat, os_error};

const PATH_MAX: usize = 4096;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The working directory, as started.
    #[default]
    Current,
    /// The configuration file's directory.
    Config,
    /// The parent of that directory.
    Parent,
    /// A given directory.
    Origin,
}

/// Lasts across files and passes, as the mode applies to every following file.
#[derive(Debug, Default, Clone)]
pub struct DefaultPath {
    pub mode: Mode,
    initial: Option<PathBuf>,
    current: Vec<u8>,
}

fn path(bytes: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(bytes))
}

impl DefaultPath {
    /// Changes to the directory for the configuration file `file`. `origin` is
    /// the directory of a `default-path origin` line.
    pub fn apply(
        &mut self,
        system: &dyn System,
        file: &[u8],
        origin: Option<&[u8]>,
    ) -> Result<(), Vec<u8>> {
        let initial = match &self.initial {
            None => {
                let cwd = system.current_dir().map_err(|e| {
                    cat(&[
                        b"Impossible to retrieve startup directory name: ",
                        os_error(&e).as_bytes(),
                    ])
                })?;
                self.initial.insert(cwd).clone()
            }
            Some(initial) => {
                system.set_current_dir(initial).map_err(|e| {
                    cat(&[
                        b"Impossible to get back to initial directory '",
                        initial.as_os_str().as_bytes(),
                        b"': ",
                        os_error(&e).as_bytes(),
                    ])
                })?;
                initial.clone()
            }
        };
        let end = file.iter().rposition(|&c| c == b'/').unwrap_or(0);
        let too_long = || {
            cat(&[
                b"Config file path too long, cannot use for relative paths: '",
                file,
                b"'",
            ])
        };
        match self.mode {
            Mode::Current => return Ok(()),
            Mode::Origin => {
                if let Some(origin) = origin {
                    if origin.len() > PATH_MAX {
                        return Err(cat(&[b"Absolute path too long: '", origin, b"'"]));
                    }
                    self.current = origin[..origin.len().min(PATH_MAX - 1)].to_vec();
                }
            }
            Mode::Config => {
                if end >= PATH_MAX {
                    return Err(too_long());
                }
                self.current = file[..end].to_vec();
            }
            Mode::Parent => {
                if end + 3 >= PATH_MAX {
                    return Err(too_long());
                }
                let up: &[u8] = if end > 0 { b"/.." } else { b".." };
                self.current = cat(&[&file[..end], up]);
            }
        }
        if !self.current.is_empty() {
            system.set_current_dir(path(&self.current)).map_err(|e| {
                // C names the startup directory here.
                cat(&[
                    b"Impossible to get back to directory '",
                    initial.as_os_str().as_bytes(),
                    b"': ",
                    os_error(&e).as_bytes(),
                ])
            })?;
        }
        Ok(())
    }

    /// Back to where the process was started.
    pub fn restore(&self, system: &dyn System) {
        if let Some(initial) = &self.initial {
            // C gives up silently on the final return as well.
            let _ = system.set_current_dir(initial);
        }
    }
}
