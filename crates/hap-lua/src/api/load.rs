//! Loading a script (`hlua_load_state`), `lua-prepend-path` and the `register_init` functions.

use super::trace::traceback;
use super::{Host, State, lock};
use crate::error::{ErrorKind, LuaError};
use crate::value::Value;
use crate::vm::Resume;

/// Why a script could not be loaded.
#[derive(Debug, PartialEq, Eq)]
pub enum LoadError {
    Message(Vec<u8>),
}

impl LoadError {
    pub fn message(&self) -> &[u8] {
        match self {
            LoadError::Message(message) => message,
        }
    }
}

impl State {
    fn read(&mut self, path: &[u8]) -> Result<Vec<u8>, Vec<u8>> {
        let failed = |what: &str, message: &str| {
            [
                format!("cannot {what} ").as_bytes(),
                path,
                format!(": {message}").as_bytes(),
            ]
            .concat()
        };
        let mut system = self.platform.system();
        let mut file = system
            .open(path, b"r")
            .map_err(|e| failed("open", &e.message))?;
        let mut contents = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match file.read(&mut chunk) {
                Ok(0) => return Ok(contents),
                Ok(n) => contents.extend_from_slice(&chunk[..n]),
                Err(e) => return Err(failed("read", &e.message)),
            }
        }
    }

    /// What an error says where C prints `%s` of `lua_tostring`.
    fn error_text(&self, error: &LuaError) -> Vec<u8> {
        self.text_of(error.value)
            .unwrap_or_else(|| b"(null)".to_vec())
    }

    /// Runs the file `words[0]` with the other words as its arguments.
    pub(crate) fn load(&mut self, words: &[Vec<u8>], host: &mut dyn Host) -> Result<(), LoadError> {
        self.with_memory(|state| state.load_limited(words, host))
    }

    fn load_limited(&mut self, words: &[Vec<u8>], host: &mut dyn Host) -> Result<(), LoadError> {
        let path = &words[0];
        let in_file = |text: &[u8]| {
            LoadError::Message([b"error in Lua file '", &path[..], b"': ", text].concat())
        };
        let contents = self.read(path).map_err(|text| in_file(&text))?;
        let chunk = [b"@", &path[..]].concat();
        let function = self
            .lua
            .load_file(&contents, &chunk)
            .map_err(|e| in_file(&self.error_text(&e)))?;
        let out_of_memory = || LoadError::Message(b"Lua out of memory error".to_vec());
        let mut args = Vec::new();
        for word in &words[1..] {
            args.push(self.lua.new_string(word).map_err(|_| out_of_memory())?);
        }
        let result = self.lua.call_hosted(function, &args, host);
        result.map(drop).map_err(|error| {
            let what: &[u8] = match error.kind {
                ErrorKind::Memory => return out_of_memory(),
                ErrorKind::Handler => b"Lua message handler error: ",
                ErrorKind::Runtime | ErrorKind::Syntax | ErrorKind::Panic => b"Lua runtime error: ",
            };
            LoadError::Message([what, &self.error_text(&error)].concat())
        })
    }

    /// `package.<kind> = path .. ";" .. package.<kind>`
    pub(crate) fn prepend_path(&mut self, kind: &str, path: &[u8]) -> Result<(), Vec<u8>> {
        let failed = || b"attempt to index a nil value".to_vec();
        let memory = |_| b"not enough memory".to_vec();
        let package = self.lua.global("package").map_err(memory)?;
        let Value::Table(package) = package else {
            return Err(failed());
        };
        let old = self.lua.get_field(package, kind).map_err(memory)?;
        let Some(old) = self.lua.bytes(old).map(<[u8]>::to_vec) else {
            return Err(b"attempt to concatenate a nil value".to_vec());
        };
        let new = [path, b";", &old].concat();
        let new = self.lua.new_string(new).map_err(memory)?;
        self.lua.set_field(package, kind, new).map_err(memory)
    }

    /// Runs the functions of `core.register_init`, each once; false stops the start (`hlua_post_init_state`).
    pub(crate) fn run_inits(&mut self, host: &mut dyn Host, errors: &mut Vec<Vec<u8>>) -> bool {
        // C walks the list while the functions add to it, so one registered by another runs too.
        loop {
            let inits = std::mem::take(&mut lock(&self.data).inits);
            if inits.is_empty() {
                return true;
            }
            let done = inits.into_iter().all(|init| {
                self.with_memory(|state| {
                    let function = state.lua.deref_ref(&init);
                    state.run_init(function, host, errors)
                })
            });
            if !done {
                return false;
            }
        }
    }

    fn run_init(
        &mut self,
        function: Value,
        host: &mut dyn Host,
        errors: &mut Vec<Vec<u8>>,
    ) -> bool {
        // A thread of its own, so that the frames of an error remain for the traceback.
        let thread = self.lua.create_thread(function);
        let Ok(thread) = thread else {
            errors.push(b"Lua init: out of memory error: ".to_vec());
            return false;
        };
        let Ok(anchor) = self.lua.create_ref(Value::Thread(thread)) else {
            errors.push(b"Lua init: out of memory error: ".to_vec());
            return false;
        };
        let mut outcome = self.lua.resume_hosted(thread, &[], host);
        while outcome == Resume::Preempted {
            outcome = self.lua.resume_hosted(thread, &[], host);
        }
        let done = match outcome {
            Resume::Done(_) | Resume::Preempted => true,
            Resume::Yielded(_) => {
                errors.push(b"Lua init: yield not allowed: ".to_vec());
                false
            }
            Resume::Error(error) => {
                let trace = traceback(&self.lua, thread);
                let message = match error.kind {
                    ErrorKind::Memory => [b"Lua init: out of memory error: ", &trace[..]].concat(),
                    kind => {
                        let kind: &[u8] = if kind == ErrorKind::Handler {
                            b"message handler error"
                        } else {
                            b"runtime error"
                        };
                        match self.text_of(error.value) {
                            Some(text) => {
                                [b"Lua init: ", kind, b": '", &text, b"' from ", &trace].concat()
                            }
                            None => [b"Lua init: unknown ", kind, b" from ", &trace].concat(),
                        }
                    }
                };
                errors.push(message);
                false
            }
        };
        self.lua.release(anchor);
        done
    }
}
