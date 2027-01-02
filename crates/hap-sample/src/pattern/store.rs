//! Every file of patterns of the configuration, how they are read and how the
//! command line interface names them.
//! C: pattern.c: pat_ref_new, pat_ref_read_from_file*, pattern_finalize_config

use hap_core::msg;
use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::Arc;

use hap_core::number::read_i64;

use super::{File, Line, Reader, Text};

pub(super) fn parse_file(content: &[u8], two_columns: bool) -> Vec<Line> {
    let blank = |c: &u8| *c == b' ' || *c == b'\t';
    // All at once: a vector which grows by itself is copied over and over,
    // and needs the room of both while it is.
    let mut lines = Vec::with_capacity(memchr::memchr_iter(b'\n', content).count() + 1);
    let mut rest = content;
    let mut number = 0;
    while !rest.is_empty() {
        let end = memchr::memchr(b'\n', rest).map_or(rest.len(), |at| at + 1);
        let (line, after) = rest.split_at(end);
        rest = after;
        number += 1;
        if line.first() == Some(&b'#') {
            continue;
        }
        let line = &line[line.iter().take_while(|c| blank(c)).count()..];
        // A line ends at the first of these; `\n` is the last byte if any.
        let stop = memchr::memchr2(0, b'\r', line);
        let stop = stop.or_else(|| line.strip_suffix(b"\n").map(<[u8]>::len));
        let line = &line[..stop.unwrap_or(line.len())];
        if line.is_empty() {
            continue;
        }
        let (key, value) = if two_columns {
            let key_end = memchr::memchr2(b' ', b'\t', line).unwrap_or(line.len());
            let value = &line[key_end..];
            let value = &value[value.iter().take_while(|c| blank(c)).count()..];
            let len = value.len() - value.iter().rev().take_while(|c| blank(c)).count();
            (&line[..key_end], Some(Text::from(&value[..len])))
        } else {
            (line, None)
        };
        lines.push(Line {
            key: Text::from(key),
            value,
            number,
        });
    }
    lines
}

/// Every pattern file of the configuration, and the ids `-u` has taken.
#[derive(Debug, Default)]
pub struct PatternStore {
    files: Vec<Arc<File>>,
    named: HashMap<Vec<u8>, Arc<File>>,
    ids: HashSet<i32>,
}

impl PatternStore {
    /// The files in the order they were created, inline ones included.
    pub fn files(&self) -> &[Arc<File>] {
        &self.files
    }

    /// The id `-u` asks for, which no other ACL may have.
    pub(crate) fn check_id(&mut self, id: &[u8]) -> Result<i32, Vec<u8>> {
        let (value, used) = read_i64(id);
        if id.is_empty() || used < id.len() {
            return Err("the argument of -u must be an integer".into());
        }
        // C keeps an int, whose -1 means that none is given.
        let value = value as i32;
        if value != -1 && self.ids.contains(&value) {
            return Err("the id is already used".into());
        }
        Ok(value)
    }

    /// Gives the inline patterns of an ACL the id `-u` asked for.
    pub(crate) fn use_id(&mut self, file: &File, id: i32) {
        self.ids.insert(id);
        file.set_id(id);
    }

    /// A new file for the inline patterns of an ACL.
    pub(crate) fn inline(&mut self) -> Arc<File> {
        let file = Arc::new(File::new(b"", false, Vec::new()));
        self.files.push(file.clone());
        file
    }

    /// Reads the file `name`, or returns it if it was read before
    /// (`pattern_read_from_file`). `virt@` names no file and `opt@` one that may
    /// be missing.
    pub fn load(
        &mut self,
        name: &[u8],
        two_columns: bool,
        read: Reader<'_>,
    ) -> Result<Arc<File>, Vec<u8>> {
        let virtual_only = name.len() > 5 && name.starts_with(b"virt@");
        let optional = name.len() > 4 && name.starts_with(b"opt@");
        let path = path_of(name);
        if let Some(file) = self.named.get(path) {
            if two_columns != file.two_columns {
                let (old, new) = if two_columns {
                    ("one", "two")
                } else {
                    ("two", "one")
                };
                return Err(msg!(
                    "The file \"{}\" is already used as {} column file and cannot be used by as {} column file.",
                    name,
                    old,
                    new
                ));
            }
            return Ok(file.clone());
        }
        let lines = if virtual_only {
            Vec::new()
        } else {
            match read(path) {
                Ok(content) => parse_file(&content, two_columns),
                // A directory opens and then cannot be read, which C reports
                // apart, for a file that may be missing too (`ferror` in
                // `pat_ref_read_from_file_smp`).
                Err(e) if e.kind() == io::ErrorKind::IsADirectory => {
                    return Err(msg!(
                        "error encountered while reading  <{}> : Is a directory",
                        path
                    ));
                }
                Err(_) if optional => Vec::new(),
                Err(_) => {
                    return Err(msg!("failed to open pattern file <{}>", path));
                }
            }
        };
        Ok(self.keep(path, two_columns, lines))
    }

    /// [`PatternStore::load`] for `set-vars-from-map` (`parse_set_vars_from_map`),
    /// which unlike every other user keeps the name of a file it could not
    /// take: whoever asks for it next gets an empty file of keys and values.
    pub fn load_keeping(&mut self, name: &[u8], read: Reader<'_>) -> Result<Arc<File>, Vec<u8>> {
        let path = path_of(name);
        if self.named.contains_key(path) {
            return self.load(name, true, read);
        }
        let result = if path.len() > 5 && path.starts_with(b"virt@") {
            Err(msg!(
                "set-vars-from-map only accepts file-based maps ('{}')",
                name
            ))
        } else {
            self.load(name, true, read)
        };
        if result.is_err() {
            self.keep(path, true, Vec::new());
        }
        result
    }

    fn keep(&mut self, path: &[u8], two_columns: bool, lines: Vec<Line>) -> Arc<File> {
        let file = Arc::new(File::new(path, two_columns, lines));
        self.files.push(file.clone());
        self.named.insert(path.to_vec(), file.clone());
        file
    }
}

/// The name a file is known by: `file@` and `opt@` only say how to take it
/// (`pat_ref_lookup`).
fn path_of(name: &[u8]) -> &[u8] {
    match name {
        [b'f', b'i', b'l', b'e', b'@', path @ ..] | [b'o', b'p', b't', b'@', path @ ..]
            if !path.is_empty() =>
        {
            path
        }
        _ => name,
    }
}

/// What is done when every file has been read (`pattern_finalize_config`):
/// gives every file without a chosen id the next one that is free, and the long
/// lists of expressions what their searches need.
pub fn number_files(files: &[Arc<File>]) {
    let taken: HashSet<i32> = files
        .iter()
        .map(|f| f.id())
        .filter(|&id| id != -1)
        .collect();
    let mut next = 0;
    for file in files.iter().filter(|f| f.id() == -1) {
        while taken.contains(&next) {
            next += 1;
        }
        file.set_id(next);
        next += 1;
    }
    for file in files {
        file.loaded();
    }
}

/// The file a rule or a script names (`pat_ref_lookup`).
pub fn lookup_name<'f>(files: &'f [Arc<File>], name: &[u8]) -> Option<&'f Arc<File>> {
    let path = path_of(name);
    if path.is_empty() {
        return None;
    }
    files.iter().find(|f| f.name == path)
}

/// The file the command line interface names: `#<id>`, or the name a rule or
/// an ACL loads it by (`pat_ref_lookup_ref`).
pub fn lookup<'f>(files: &'f [Arc<File>], name: &[u8]) -> Option<&'f Arc<File>> {
    if let Some(number) = name.strip_prefix(b"#") {
        // `strtol`, then cut to an int.
        let blank = number
            .iter()
            .take_while(|c| c.is_ascii_whitespace())
            .count();
        let number = &number[blank..];
        let (value, used) = match number {
            [] => (0, 0),
            _ => read_i64(number.strip_prefix(b"+").unwrap_or(number)),
        };
        let used = used + usize::from(number.starts_with(b"+"));
        let empty = matches!(number, b"+" | b"-");
        if empty || used < number.len() {
            return None;
        }
        return files.iter().find(|f| f.id() == value as i32);
    }
    lookup_name(files, name)
}
