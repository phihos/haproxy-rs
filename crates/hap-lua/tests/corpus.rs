//! Scripts whose output was recorded with liblua 5.4 (`.claude/skills/compare-with-liblua`), run here and compared.
#![allow(clippy::unwrap_used)]

#[path = "common/host.rs"]
mod host;

use std::sync::{Arc, Mutex};

use hap_lua::{ErrorKind, Lua, LuaError, Resume, Value};

fn message(lua: &Lua, error: LuaError) -> Vec<u8> {
    match error.value {
        Value::Str(_) => lua.bytes(error.value).unwrap_or_default().to_vec(),
        Value::Int(i) => i.to_string().into_bytes(),
        Value::Float(f) => hap_lua::float_to_string(f).into_bytes(),
        v => format!("(error object is a {} value)", v.type_name()).into_bytes(),
    }
}

/// What `liblua.py` prints for the same script.
fn run(source: &[u8]) -> Vec<u8> {
    let out = Arc::new(Mutex::new(Vec::new()));
    let mut lua = Lua::new();
    let sink = out.clone();
    lua.set_print(move |s| sink.lock().unwrap().extend_from_slice(s));
    lua.set_system(host::Host::new(out.clone()));
    lua.open_all().unwrap();
    let end = match lua.load(source, b"=case") {
        Err(e) => Some([b"syntax: ".to_vec(), message(&lua, e)].concat()),
        Ok(function) => {
            let thread = lua.create_thread(function).unwrap();
            lua.create_ref(Value::Thread(thread)).unwrap();
            match lua.resume(thread, &[]) {
                Resume::Done(_) => None,
                Resume::Yielded(values) => Some(format!("yielded {}", values.len()).into_bytes()),
                Resume::Preempted => Some(b"preempted".to_vec()),
                Resume::Error(e) => {
                    let status = match e.kind {
                        ErrorKind::Runtime | ErrorKind::Panic => 2,
                        ErrorKind::Syntax => 3,
                        ErrorKind::Memory => 4,
                        ErrorKind::Handler => 5,
                    };
                    let head = format!("error {status}: ").into_bytes();
                    Some([head, message(&lua, e)].concat())
                }
            }
        }
    };
    let mut out = out.lock().unwrap().clone();
    if let Some(end) = end {
        out.extend_from_slice(&end);
        out.push(b'\n');
    }
    out
}

/// The sections of a file, each starting with a `--- name` line.
fn sections(text: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = Vec::new();
    for line in text.split_inclusive(|&c| c == b'\n') {
        if let Some(name) = line.strip_prefix(b"--- ") {
            found.push((String::from_utf8_lossy(name).trim().to_string(), Vec::new()));
        } else if let Some(section) = found.last_mut() {
            section.1.extend_from_slice(line);
        }
    }
    found
}

#[test]
fn corpus_matches_liblua() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
    let mut total = 0;
    let mut failures = Vec::new();
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "lua"))
        .collect();
    files.sort();
    for path in files {
        let cases = sections(&std::fs::read(&path).unwrap());
        let expected = sections(&std::fs::read(path.with_extension("out")).unwrap());
        assert_eq!(cases.len(), expected.len(), "{path:?} needs recording");
        for ((name, source), (_, want)) in cases.iter().zip(&expected) {
            total += 1;
            // The line before the next header ends the script.
            let source = source.strip_suffix(b"\n").unwrap_or(source);
            if std::env::var_os("LUA_CORPUS_TRACE").is_some() {
                eprintln!("{name}");
            }
            let got =
                std::panic::catch_unwind(|| run(source)).unwrap_or_else(|_| b"PANIC\n".to_vec());
            if got != *want {
                failures.push(format!(
                    "--- {name} ({})\nwant: {}\n got: {}",
                    path.file_name().unwrap().to_string_lossy(),
                    String::from_utf8_lossy(want),
                    String::from_utf8_lossy(&got),
                ));
            }
        }
    }
    let shown = failures.iter().take(40).cloned().collect::<Vec<_>>();
    assert!(
        failures.is_empty(),
        "{} of {total} differ:\n{}",
        failures.len(),
        shown.join("")
    );
}
