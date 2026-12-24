//! The io library (`liolib.c`) over the host's [`File`]s, with what C's `stdio` adds: looking ahead for `read`.

use std::io::SeekFrom;

use super::buffer::Buffer;
use super::os::{check_option, exec_result};
use super::{LibFn, file_result};
use crate::error::LuaError;
use crate::system::{Buffering, File, SysError};
use crate::value::{TableRef, Type, Value};
use crate::vm::{Action, Lua};

type Outcome = Result<Action, LuaError>;

/// The registry name of the metatable of files.
const HANDLE: &str = "FILE*";
const INPUT: &str = "_IO_input";
const OUTPUT: &str = "_IO_output";
/// `LUAL_BUFFERSIZE`.
const CHUNK: usize = 1024;
/// The longest numeral `read("n")` takes.
const MAX_NUMERAL: usize = 200;
/// Formats `lines` can keep.
const MAX_LINE_FORMATS: usize = 250;
/// What an open `FILE` takes.
const FILE_BYTES: usize = 4096;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Regular,
    Pipe,
    Standard,
}

struct Stream {
    file: Option<Box<dyn File>>,
    kind: Kind,
    /// Read from the file but not yet taken: from `at` on.
    ahead: Vec<u8>,
    at: usize,
    error: Option<SysError>,
}

fn closed_file(lua: &mut Lua) -> LuaError {
    lua.error_from_host("attempt to use a closed file")
}

impl Stream {
    fn new(file: Option<Box<dyn File>>, kind: Kind) -> Stream {
        Stream {
            file,
            kind,
            ahead: Vec::new(),
            at: 0,
            error: None,
        }
    }

    fn pending(&self) -> usize {
        self.ahead.len() - self.at
    }

    /// The buffered bytes, reading more if there are none. Empty at the end or on an error.
    fn peek(&mut self) -> &[u8] {
        if self.pending() == 0 && self.error.is_none() {
            self.ahead.resize(CHUNK, 0);
            self.at = 0;
            let read = match &mut self.file {
                Some(file) => file.read(&mut self.ahead),
                None => Ok(0),
            };
            let n = read.unwrap_or_else(|e| {
                self.error = Some(e);
                0
            });
            self.ahead.truncate(n);
        }
        &self.ahead[self.at..]
    }

    fn next(&mut self) -> Option<u8> {
        let c = self.peek().first().copied()?;
        self.at += 1;
        Some(c)
    }

    /// Gives back what was read ahead, before writing or seeking.
    fn settle(&mut self) {
        let pending = self.pending() as i64;
        if pending > 0
            && let Some(file) = &mut self.file
        {
            let _ = file.seek(SeekFrom::Current(-pending));
        }
        self.ahead.clear();
        self.at = 0;
    }

    fn write(&mut self, data: &[u8]) -> Result<(), SysError> {
        if self.pending() > 0 {
            self.settle();
        }
        match &mut self.file {
            Some(file) => file.write(data),
            None => Ok(()),
        }
    }
}

fn give(lua: &mut Lua, value: Value) -> Outcome {
    lua.push(value)?;
    Ok(Action::Return(1))
}

fn give_text(lua: &mut Lua, text: &str) -> Outcome {
    let value = lua.new_string(text)?;
    give(lua, value)
}

/// Whether a value is a file handle.
fn is_file(lua: &Lua, value: Value) -> bool {
    lua.userdata::<Stream>(value).is_some()
}

/// Argument 1 must be a file handle (`luaL_checkudata`).
fn check_handle(lua: &mut Lua) -> Result<Value, LuaError> {
    let value = lua.arg(1);
    if is_file(lua, value) {
        Ok(value)
    } else {
        Err(lua.arg_type_error(1, HANDLE))
    }
}

/// Argument 1 must be an open file.
fn check_open(lua: &mut Lua) -> Result<Value, LuaError> {
    let handle = check_handle(lua)?;
    if lua
        .userdata::<Stream>(handle)
        .is_some_and(|s| s.file.is_none())
    {
        return Err(closed_file(lua));
    }
    Ok(handle)
}

fn metatable(lua: &mut Lua) -> Result<TableRef, LuaError> {
    let registry = lua.registry;
    match lua.get_field(registry, HANDLE)? {
        Value::Table(t) => Ok(t),
        _ => Err(lua.error_from_host("no metatable for files")),
    }
}

/// A new handle, pushed.
fn new_handle(lua: &mut Lua, stream: Stream) -> Result<Value, LuaError> {
    let metatable = metatable(lua)?;
    let handle = lua.create_userdata(stream, FILE_BYTES)?;
    lua.push(handle)?;
    lua.set_metatable(handle, Some(metatable));
    Ok(handle)
}

/// Closes an open handle and pushes the outcome (`aux_close`).
fn close_handle(lua: &mut Lua, handle: Value) -> Outcome {
    let Some(stream) = lua.userdata_mut::<Stream>(handle) else {
        return Ok(Action::Return(0));
    };
    let kind = stream.kind;
    if kind == Kind::Standard {
        lua.push(Value::Nil)?;
        let message = lua.new_string("cannot close standard file")?;
        lua.push(message)?;
        return Ok(Action::Return(2));
    }
    let Some(file) = stream.file.take() else {
        return Ok(Action::Return(0));
    };
    let closed = file.close();
    match (kind, closed) {
        (Kind::Pipe, Ok(Some(status))) => exec_result(lua, Ok(status)),
        (_, closed) => file_result(lua, closed.map(drop), None),
    }
}

fn close_method(lua: &mut Lua) -> Outcome {
    let handle = check_open(lua)?;
    close_handle(lua, handle)
}

fn io_close(lua: &mut Lua) -> Outcome {
    if lua.arg_type(1).is_none() {
        let output = default_file(lua, OUTPUT)?;
        lua.push(output)?;
    }
    close_method(lua)
}

/// `__gc` and `__close`.
fn collect(lua: &mut Lua) -> Outcome {
    let handle = check_handle(lua)?;
    if lua
        .userdata::<Stream>(handle)
        .is_some_and(|s| s.file.is_some())
    {
        close_handle(lua, handle)?;
    }
    Ok(Action::Return(0))
}

fn to_string(lua: &mut Lua) -> Outcome {
    let handle = check_handle(lua)?;
    if lua
        .userdata::<Stream>(handle)
        .is_some_and(|s| s.file.is_none())
    {
        return give_text(lua, "file (closed)");
    }
    let address = lua.address_text(handle);
    let text = [b"file (", &address[..], b")"].concat();
    let text = lua.intern_collecting(&text)?;
    give(lua, text)
}

fn kind(lua: &mut Lua) -> Outcome {
    let value = lua.check_any(1)?;
    let closed = lua.userdata::<Stream>(value).map(|s| s.file.is_none());
    match closed {
        None => give(lua, Value::Nil),
        Some(true) => give_text(lua, "closed file"),
        Some(false) => give_text(lua, "file"),
    }
}

/// The name and mode of a call that opens: strings as C sees them.
fn c_name(s: &[u8]) -> &[u8] {
    s.split(|&c| c == 0).next().unwrap_or_default()
}

fn open_file(lua: &mut Lua) -> Outcome {
    let name = lua.check_bytes(1)?;
    let mode = lua.opt_bytes(2, b"r")?;
    let (name, mode) = (c_name(&name), c_name(&mode));
    // `[rwa]%+?b*`
    let mut rest = mode.strip_prefix(b"r");
    rest = rest.or_else(|| mode.strip_prefix(b"w"));
    rest = rest.or_else(|| mode.strip_prefix(b"a"));
    let valid = rest.is_some_and(|r| {
        let r = r.strip_prefix(b"+").unwrap_or(r);
        r.iter().all(|&c| c == b'b')
    });
    if !valid {
        return Err(lua.arg_error(2, "invalid mode"));
    }
    match lua.system().open(name, mode) {
        Ok(file) => {
            new_handle(lua, Stream::new(Some(file), Kind::Regular))?;
            Ok(Action::Return(1))
        }
        Err(error) => file_result(lua, Err(error), Some(name)),
    }
}

fn popen(lua: &mut Lua) -> Outcome {
    let command = lua.check_bytes(1)?;
    let mode = lua.opt_bytes(2, b"r")?;
    let (command, mode) = (c_name(&command), c_name(&mode));
    if !matches!(mode, b"r" | b"w") {
        return Err(lua.arg_error(2, "invalid mode"));
    }
    match lua.system().popen(command, mode == b"w") {
        Ok(file) => {
            new_handle(lua, Stream::new(Some(file), Kind::Pipe))?;
            Ok(Action::Return(1))
        }
        Err(error) => file_result(lua, Err(error), Some(command)),
    }
}

fn tmpfile(lua: &mut Lua) -> Outcome {
    match lua.system().temporary_file() {
        Ok(file) => {
            new_handle(lua, Stream::new(Some(file), Kind::Regular))?;
            Ok(Action::Return(1))
        }
        Err(error) => file_result(lua, Err(error), None),
    }
}

fn default_file(lua: &mut Lua, which: &str) -> Result<Value, LuaError> {
    let registry = lua.registry;
    lua.get_field(registry, which)
}

/// The default input or output, which must be open.
fn open_default(lua: &mut Lua, which: &str) -> Result<Value, LuaError> {
    let handle = default_file(lua, which)?;
    if lua
        .userdata::<Stream>(handle)
        .is_none_or(|s| s.file.is_none())
    {
        let name = which.trim_start_matches("_IO_");
        return Err(lua.error_from_host(format!("default {name} file is closed")));
    }
    Ok(handle)
}

/// Opens a file that must be there, and pushes its handle (`opencheck`).
fn open_or_fail(lua: &mut Lua, name: &[u8], mode: &[u8]) -> Result<Value, LuaError> {
    match lua.system().open(name, mode) {
        Ok(file) => new_handle(lua, Stream::new(Some(file), Kind::Regular)),
        Err(error) => {
            let mut message = b"cannot open file '".to_vec();
            message.extend_from_slice(name);
            message.extend_from_slice(format!("' ({})", error.message).as_bytes());
            Err(lua.error_from_host(message))
        }
    }
}

/// `io.input` and `io.output`.
fn default_stream(lua: &mut Lua, which: &str, mode: &[u8]) -> Outcome {
    if !lua.arg(1).is_nil() {
        let handle = match lua.arg(1) {
            Value::Str(_) | Value::Int(_) | Value::Float(_) => {
                let name = lua.check_bytes(1)?;
                open_or_fail(lua, c_name(&name), mode)?
            }
            _ => check_open(lua)?,
        };
        let registry = lua.registry;
        lua.set_field(registry, which, handle)?;
    }
    let current = default_file(lua, which)?;
    give(lua, current)
}

fn input(lua: &mut Lua) -> Outcome {
    default_stream(lua, INPUT, b"r")
}

fn output(lua: &mut Lua) -> Outcome {
    default_stream(lua, OUTPUT, b"w")
}

// ---- reading ----

fn stream(lua: &mut Lua, handle: Value) -> Option<&mut Stream> {
    lua.userdata_mut::<Stream>(handle)
}

/// The next byte of the file, left in place.
fn look(lua: &mut Lua, handle: Value) -> Option<u8> {
    stream(lua, handle)?.peek().first().copied()
}

fn take(lua: &mut Lua, handle: Value) {
    if let Some(s) = stream(lua, handle) {
        s.next();
    }
}

/// A numeral being read (`read_number`).
struct Numeral {
    text: Vec<u8>,
    overflowed: bool,
}

impl Numeral {
    /// Takes the next byte if `accept` likes it.
    fn accept(&mut self, lua: &mut Lua, handle: Value, accept: impl Fn(u8) -> bool) -> bool {
        match look(lua, handle) {
            Some(c) if accept(c) => {
                if self.text.len() >= MAX_NUMERAL {
                    self.overflowed = true;
                    return false;
                }
                self.text.push(c);
                take(lua, handle);
                true
            }
            _ => false,
        }
    }

    fn digits(&mut self, lua: &mut Lua, handle: Value, hex: bool) -> usize {
        let mut n = 0;
        while self.accept(lua, handle, |c| {
            if hex {
                c.is_ascii_hexdigit()
            } else {
                c.is_ascii_digit()
            }
        }) {
            n += 1;
        }
        n
    }
}

fn read_number(lua: &mut Lua, handle: Value) -> Result<Value, LuaError> {
    while look(lua, handle).is_some_and(crate::number::is_space) {
        take(lua, handle);
    }
    let mut n = Numeral {
        text: Vec::new(),
        overflowed: false,
    };
    n.accept(lua, handle, |c| matches!(c, b'-' | b'+'));
    let mut count = 0;
    let mut hex = false;
    if n.accept(lua, handle, |c| c == b'0') {
        if n.accept(lua, handle, |c| matches!(c, b'x' | b'X')) {
            hex = true;
        } else {
            count = 1;
        }
    }
    count += n.digits(lua, handle, hex);
    if n.accept(lua, handle, |c| c == b'.') {
        count += n.digits(lua, handle, hex);
    }
    let marks = if hex { *b"pP" } else { *b"eE" };
    if count > 0 && n.accept(lua, handle, |c| marks.contains(&c)) {
        n.accept(lua, handle, |c| matches!(c, b'-' | b'+'));
        n.digits(lua, handle, false);
    }
    let number = if n.overflowed {
        None
    } else {
        lua.string_to_number(&n.text)
    };
    Ok(number.unwrap_or(Value::Nil))
}

/// A line, or `None` at the end of the file.
fn read_line(lua: &mut Lua, handle: Value, chop: bool) -> Result<Option<Value>, LuaError> {
    let mut line = Buffer::new();
    let mut ended = false;
    let mut chunk = [0u8; CHUNK];
    while !ended {
        let Some(s) = stream(lua, handle) else {
            break;
        };
        let ahead = s.peek();
        if ahead.is_empty() {
            break;
        }
        let end = ahead.iter().position(|&c| c == b'\n');
        let n = end.unwrap_or(ahead.len());
        chunk[..n].copy_from_slice(&ahead[..n]);
        s.at += n + usize::from(end.is_some());
        ended = end.is_some();
        line.push(lua, &chunk[..n])?;
    }
    if ended && !chop {
        line.push_byte(lua, b'\n')?;
    }
    if !ended && line.len() == 0 {
        return Ok(None);
    }
    line.string(lua).map(Some)
}

/// Up to `count` bytes.
fn read_bytes(lua: &mut Lua, handle: Value, count: usize) -> Result<Buffer, LuaError> {
    let mut data = Buffer::new();
    let mut chunk = [0u8; CHUNK];
    while data.len() < count {
        let Some(s) = stream(lua, handle) else {
            break;
        };
        let ahead = s.peek();
        if ahead.is_empty() {
            break;
        }
        let n = ahead.len().min(count - data.len());
        chunk[..n].copy_from_slice(&ahead[..n]);
        s.at += n;
        data.push(lua, &chunk[..n])?;
    }
    Ok(data)
}

/// Reads what the arguments from `first` on ask for, and pushes the results (`g_read`).
fn read_formats(lua: &mut Lua, handle: Value, first: usize) -> Result<usize, LuaError> {
    let top = lua.top();
    let count = (top + 1).saturating_sub(first);
    if let Some(s) = stream(lua, handle) {
        s.error = None;
    }
    let mut success = true;
    let mut n = first;
    if count == 0 {
        match read_line(lua, handle, true)? {
            Some(line) => lua.push(line)?,
            None => {
                lua.push(Value::Nil)?;
                success = false;
            }
        }
        n += 1;
    }
    while success && n < first + count {
        if lua.arg_type(n) == Some(Type::Number) {
            let length = lua.check_integer(n)? as usize;
            if length == 0 {
                success = look(lua, handle).is_some();
                let empty = lua.new_string("")?;
                lua.push(empty)?;
            } else {
                let mut data = read_bytes(lua, handle, length)?;
                success = data.len() > 0;
                let text = data.string(lua)?;
                lua.push(text)?;
            }
        } else {
            let format = lua.check_bytes(n)?;
            let format = format.strip_prefix(b"*").unwrap_or(&format);
            match format.first() {
                Some(b'n') => {
                    let value = read_number(lua, handle)?;
                    success = !value.is_nil();
                    lua.push(value)?;
                }
                Some(&c @ (b'l' | b'L')) => match read_line(lua, handle, c == b'l')? {
                    Some(line) => lua.push(line)?,
                    None => {
                        success = false;
                        lua.push(Value::Nil)?;
                    }
                },
                Some(b'a') => {
                    let text = read_bytes(lua, handle, usize::MAX)?.string(lua)?;
                    lua.push(text)?;
                }
                _ => return Err(lua.arg_error(n, "invalid format")),
            }
        }
        n += 1;
    }
    if let Some(error) = stream(lua, handle).and_then(|s| s.error.take()) {
        return match file_result(lua, Err(error), None)? {
            Action::Return(n) => Ok(n),
            _ => Ok(0),
        };
    }
    if !success {
        lua.pop();
        lua.push(Value::Nil)?;
    }
    Ok(n - first)
}

fn io_read(lua: &mut Lua) -> Outcome {
    let handle = open_default(lua, INPUT)?;
    let n = read_formats(lua, handle, 1)?;
    Ok(Action::Return(n))
}

fn read_method(lua: &mut Lua) -> Outcome {
    let handle = check_open(lua)?;
    let n = read_formats(lua, handle, 2)?;
    Ok(Action::Return(n))
}

/// The iterator of `lines`. Upvalues: the file, the number of formats, whether to close, then the formats.
fn line_step(lua: &mut Lua) -> Outcome {
    let handle = lua.upvalue(1);
    let Value::Int(count) = lua.upvalue(2) else {
        return Ok(Action::Return(0));
    };
    if lua
        .userdata::<Stream>(handle)
        .is_none_or(|s| s.file.is_none())
    {
        return Err(lua.error_from_host("file is already closed"));
    }
    lua.set_top(1)?;
    for i in 0..count as usize {
        let format = lua.upvalue(4 + i);
        lua.push(format)?;
    }
    let n = read_formats(lua, handle, 2)?;
    let first = lua.arg(lua.top() + 1 - n);
    if first.truthy() {
        return Ok(Action::Return(n));
    }
    if n > 1 {
        // The second result says what went wrong.
        let message = lua.arg(lua.top() + 2 - n);
        let message = lua.string_like(message).map(|m| m.into_owned());
        return Err(lua.error_from_host(message.unwrap_or_default()));
    }
    if lua.upvalue(3).truthy() {
        close_handle(lua, handle)?;
    }
    Ok(Action::Return(0))
}

/// Pushes the iterator for the file at index 1, with the arguments after it as formats (`aux_lines`).
fn push_iterator(lua: &mut Lua, close: bool) -> Result<(), LuaError> {
    let count = lua.top() - 1;
    if count > MAX_LINE_FORMATS {
        return Err(lua.arg_error(MAX_LINE_FORMATS + 2, "too many arguments"));
    }
    let mut upvalues = vec![lua.arg(1), Value::Int(count as i64), Value::Bool(close)];
    upvalues.extend((2..=count + 1).map(|i| lua.arg(i)));
    let iterator = lua.create_function(upvalues, line_step)?;
    lua.push(iterator)
}

fn lines_method(lua: &mut Lua) -> Outcome {
    check_open(lua)?;
    push_iterator(lua, false)?;
    Ok(Action::Return(1))
}

fn io_lines(lua: &mut Lua) -> Outcome {
    if lua.arg_type(1).is_none() {
        lua.push(Value::Nil)?;
    }
    let close = !lua.arg(1).is_nil();
    let handle = if close {
        let name = lua.check_bytes(1)?;
        let handle = open_or_fail(lua, c_name(&name), b"r")?;
        lua.pop();
        handle
    } else {
        default_file(lua, INPUT)?
    };
    lua.set_arg(1, handle);
    if !close {
        check_open(lua)?;
    }
    push_iterator(lua, close)?;
    if !close {
        return Ok(Action::Return(1));
    }
    // The file is closed when a generic `for` ends.
    lua.push(Value::Nil)?;
    lua.push(Value::Nil)?;
    lua.push(handle)?;
    Ok(Action::Return(4))
}

// ---- writing ----

/// Writes the arguments from `first` on; on success the handle is the result (`g_write`).
fn write_values(lua: &mut Lua, handle: Value, first: usize, top: usize) -> Outcome {
    let mut failed = None;
    for i in first..=top {
        let data = match lua.arg(i) {
            Value::Int(n) => n.to_string().into_bytes().into(),
            Value::Float(f) => crate::number::format_g(f, 14).into_bytes().into(),
            _ => lua.check_bytes(i)?,
        };
        lua.work_bytes(data.len());
        if failed.is_none()
            && let Some(s) = stream(lua, handle)
        {
            failed = s.write(&data).err();
        }
    }
    match failed {
        None => give(lua, handle),
        Some(error) => file_result(lua, Err(error), None),
    }
}

fn io_write(lua: &mut Lua) -> Outcome {
    let top = lua.top();
    let handle = open_default(lua, OUTPUT)?;
    write_values(lua, handle, 1, top)
}

fn write_method(lua: &mut Lua) -> Outcome {
    let top = lua.top();
    let handle = check_open(lua)?;
    write_values(lua, handle, 2, top)
}

fn seek(lua: &mut Lua) -> Outcome {
    let handle = check_open(lua)?;
    let whence = check_option(lua, 2, Some("cur"), &["set", "cur", "end"])?;
    let offset = lua.opt_integer(3, 0)?;
    let Some(s) = stream(lua, handle) else {
        return Ok(Action::Return(0));
    };
    s.settle();
    let position = match whence {
        0 => u64::try_from(offset)
            .map(SeekFrom::Start)
            .map_err(|_| SysError::new(22, "Invalid argument")),
        1 => Ok(SeekFrom::Current(offset)),
        _ => Ok(SeekFrom::End(offset)),
    };
    let result = position.and_then(|p| match &mut s.file {
        Some(file) => file.seek(p),
        None => Ok(0),
    });
    match result {
        Ok(at) => give(lua, Value::Int(at as i64)),
        Err(error) => file_result(lua, Err(error), None),
    }
}

fn setvbuf(lua: &mut Lua) -> Outcome {
    let handle = check_open(lua)?;
    let mode = check_option(lua, 2, None, &["no", "full", "line"])?;
    let size = lua.opt_integer(3, CHUNK as i64)?;
    let mode = [Buffering::None, Buffering::Full, Buffering::Line][mode];
    let result = match stream(lua, handle).and_then(|s| s.file.as_mut()) {
        Some(file) => file.set_buffering(mode, size as usize),
        None => Ok(()),
    };
    file_result(lua, result, None)
}

fn flush_handle(lua: &mut Lua, handle: Value) -> Outcome {
    let result = match stream(lua, handle).and_then(|s| s.file.as_mut()) {
        Some(file) => file.flush(),
        None => Ok(()),
    };
    file_result(lua, result, None)
}

fn io_flush(lua: &mut Lua) -> Outcome {
    let handle = open_default(lua, OUTPUT)?;
    flush_handle(lua, handle)
}

fn flush_method(lua: &mut Lua) -> Outcome {
    let handle = check_open(lua)?;
    flush_handle(lua, handle)
}

fn set_functions(
    lua: &mut Lua,
    table: TableRef,
    functions: &[(&str, LibFn)],
) -> Result<(), LuaError> {
    for &(name, f) in functions {
        let function = lua.create_function(Vec::new(), f)?;
        lua.set_field(table, name, function)?;
    }
    Ok(())
}

pub(crate) fn open(lua: &mut Lua) -> Result<(), LuaError> {
    let library = super::register(
        lua,
        "io",
        &[
            ("close", io_close),
            ("flush", io_flush),
            ("input", input),
            ("lines", io_lines),
            ("open", open_file),
            ("output", output),
            ("popen", popen),
            ("read", io_read),
            ("tmpfile", tmpfile),
            ("type", kind),
            ("write", io_write),
        ],
    )?;
    let metatable = lua.create_table(0, 5)?;
    let registry = lua.registry;
    lua.set_field(registry, HANDLE, Value::Table(metatable))?;
    let name = lua.new_string(HANDLE)?;
    lua.set_field(metatable, "__name", name)?;
    set_functions(
        lua,
        metatable,
        &[
            ("__gc", collect),
            ("__close", collect),
            ("__tostring", to_string),
        ],
    )?;
    let methods = lua.create_table(0, 7)?;
    set_functions(
        lua,
        methods,
        &[
            ("read", read_method),
            ("write", write_method),
            ("lines", lines_method),
            ("flush", flush_method),
            ("seek", seek),
            ("close", close_method),
            ("setvbuf", setvbuf),
        ],
    )?;
    lua.set_field(metatable, "__index", Value::Table(methods))?;
    let standard = [
        (0, "stdin", Some(INPUT)),
        (1, "stdout", Some(OUTPUT)),
        (2, "stderr", None),
    ];
    for (fd, name, default) in standard {
        let file = lua.system().standard(fd);
        let handle = lua.create_userdata(Stream::new(file, Kind::Standard), FILE_BYTES)?;
        lua.set_field(library, name, handle)?;
        lua.set_metatable(handle, Some(metatable));
        if let Some(default) = default {
            lua.set_field(registry, default, handle)?;
        }
    }
    Ok(())
}
