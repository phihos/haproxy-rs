//! What a host function uses: its arguments and upvalues, the checks of `lauxlib.c` with their messages, and
//! operations that may run Lua code.
//!
//! Argument indices count from 1, as messages show them.

use std::sync::Arc;

use crate::error::LuaError;
use crate::heap::Function;
use crate::number::{float_to_string, str_to_number};
use crate::value::{Type, Value};
use crate::vm::{Action, CallStatus, Event, Lua, ProtectedBy};

impl Lua {
    fn frame_base(&self) -> usize {
        match self.thread.frames.last().map(|f| &f.kind) {
            Some(crate::vm::thread::FrameKind::Host(f)) => f.base,
            _ => 0,
        }
    }

    /// The number of values on the stack of the running function.
    pub fn top(&self) -> usize {
        self.thread.top.saturating_sub(self.frame_base())
    }

    /// The value at `index`, nil when there is none.
    pub fn arg(&self, index: usize) -> Value {
        if index == 0 || index > self.top() {
            return Value::Nil;
        }
        self.thread.stack[self.frame_base() + index - 1]
    }

    /// The type of an argument, `None` when it was not passed.
    pub fn arg_type(&self, index: usize) -> Option<Type> {
        (index >= 1 && index <= self.top()).then(|| self.arg(index).type_of())
    }

    /// Replaces the value at `index`, which must exist.
    pub fn set_arg(&mut self, index: usize, value: Value) {
        if index >= 1 && index <= self.top() {
            let at = self.frame_base() + index - 1;
            self.thread.stack[at] = value;
        }
    }

    /// Cuts the stack to `n` values, or pads it with nils.
    pub fn set_top(&mut self, n: usize) -> Result<(), LuaError> {
        while self.top() < n {
            self.push(Value::Nil)?;
        }
        self.thread.top = self.frame_base() + n;
        Ok(())
    }

    pub fn pop(&mut self) -> Value {
        if self.top() == 0 {
            return Value::Nil;
        }
        self.thread.top -= 1;
        self.thread.stack[self.thread.top]
    }

    /// Inserts `value` below the top `n` values.
    pub fn insert_below(&mut self, n: usize, value: Value) -> Result<(), LuaError> {
        self.push(value)?;
        let top = self.thread.top;
        self.thread.stack[top - n - 1..top].rotate_right(1);
        Ok(())
    }

    /// The `index`th upvalue (from 1) of the running host function.
    pub fn upvalue(&self, index: usize) -> Value {
        let Some(crate::vm::thread::FrameKind::Host(f)) =
            self.thread.frames.last().map(|f| &f.kind)
        else {
            return Value::Nil;
        };
        match self.function(f.function) {
            Some(Function::Host { upvalues, .. }) => index
                .checked_sub(1)
                .and_then(|i| upvalues.get(i))
                .copied()
                .unwrap_or_default(),
            _ => Value::Nil,
        }
    }

    // ---- errors ----

    /// Raises `value`, as `lua_error` does.
    pub fn raise(&mut self, value: Value) -> LuaError {
        LuaError::runtime(value)
    }

    /// An error with the position of the code that called the running function (`luaL_error`).
    pub fn error_from_host(&mut self, message: impl AsRef<[u8]>) -> LuaError {
        let mut text = self.position(1);
        text.extend_from_slice(message.as_ref());
        match self.intern_collecting(&text) {
            Ok(value) => LuaError::runtime(value),
            Err(e) => e,
        }
    }

    /// `bad argument #n to 'f' (message)` (`luaL_argerror`).
    pub fn arg_error(&mut self, index: usize, message: impl AsRef<[u8]>) -> LuaError {
        let message = message.as_ref();
        let (name, function) = self.running_name();
        let mut index = index;
        if let Some(("method", method)) = &name {
            index -= 1;
            if index == 0 {
                let head = format!("calling '{method}' on bad self (");
                return self.error_from_host([head.as_bytes(), message, b")"].concat());
            }
        }
        let name = match name {
            Some((_, name)) => name,
            None => self
                .global_function_name(function)
                .unwrap_or_else(|| "?".to_string()),
        };
        let head = format!("bad argument #{index} to '{name}' (");
        self.error_from_host([head.as_bytes(), message, b")"].concat())
    }

    /// An argument of the wrong type (`luaL_typeerror`).
    pub fn arg_type_error(&mut self, index: usize, expected: &str) -> LuaError {
        let value = self.arg(index);
        let named = match self.metamethod(value, Event::Name) {
            Value::Str(s) => Some(String::from_utf8_lossy(self.heap.str(s)).into_owned()),
            _ => None,
        };
        let got = match (named, self.arg_type(index)) {
            (Some(name), _) => name,
            (None, Some(Type::LightUserData)) => "light userdata".to_string(),
            (None, Some(t)) => t.name().to_string(),
            (None, None) => "no value".to_string(),
        };
        self.arg_error(index, format!("{expected} expected, got {got}"))
    }

    pub fn check_any(&mut self, index: usize) -> Result<Value, LuaError> {
        if self.arg_type(index).is_none() {
            return Err(self.arg_error(index, "value expected"));
        }
        Ok(self.arg(index))
    }

    pub fn check_type(&mut self, index: usize, expected: Type) -> Result<Value, LuaError> {
        if self.arg_type(index) != Some(expected) {
            return Err(self.arg_type_error(index, expected.name()));
        }
        Ok(self.arg(index))
    }

    pub fn check_number(&mut self, index: usize) -> Result<f64, LuaError> {
        match self.to_number(self.arg(index)) {
            Some(Value::Int(i)) => Ok(i as f64),
            Some(Value::Float(f)) => Ok(f),
            _ => Err(self.arg_type_error(index, "number")),
        }
    }

    pub fn check_integer(&mut self, index: usize) -> Result<i64, LuaError> {
        match self.to_number(self.arg(index)) {
            Some(Value::Int(i)) => Ok(i),
            Some(Value::Float(f)) => crate::number::float_to_int(f)
                .ok_or_else(|| self.arg_error(index, "number has no integer representation")),
            _ => Err(self.arg_type_error(index, "number")),
        }
    }

    pub fn opt_integer(&mut self, index: usize, default: i64) -> Result<i64, LuaError> {
        if self.arg(index).is_nil() {
            Ok(default)
        } else {
            self.check_integer(index)
        }
    }

    /// A string argument; a number is converted in place, as `lua_tolstring` does.
    pub fn check_string(&mut self, index: usize) -> Result<Vec<u8>, LuaError> {
        match self.arg(index) {
            Value::Str(s) => Ok(self.heap.str(s).to_vec()),
            v @ (Value::Int(_) | Value::Float(_)) => {
                let text = self.number_text(v);
                let string = self.intern_collecting(text.as_bytes())?;
                self.set_arg(index, string);
                Ok(text.into_bytes())
            }
            _ => Err(self.arg_type_error(index, "string")),
        }
    }

    /// [`Lua::check_string`] without the copy: [`Lua::text`] then has the bytes.
    pub(crate) fn check_text(&mut self, index: usize) -> Result<(), LuaError> {
        match self.arg(index) {
            Value::Str(_) => Ok(()),
            v @ (Value::Int(_) | Value::Float(_)) => {
                let text = self.number_text(v);
                let string = self.intern_collecting(text.as_bytes())?;
                self.set_arg(index, string);
                Ok(())
            }
            _ => Err(self.arg_type_error(index, "string")),
        }
    }

    /// The bytes of an argument which [`Lua::check_text`] has passed.
    pub(crate) fn text(&self, index: usize) -> &[u8] {
        self.bytes(self.arg(index)).unwrap_or_default()
    }

    pub fn opt_string(&mut self, index: usize, default: &[u8]) -> Result<Vec<u8>, LuaError> {
        if self.arg(index).is_nil() {
            Ok(default.to_vec())
        } else {
            self.check_string(index)
        }
    }

    /// Like [`Lua::check_string`], sharing the bytes instead of copying them.
    pub(crate) fn check_bytes(&mut self, index: usize) -> Result<Arc<[u8]>, LuaError> {
        match self.arg(index) {
            Value::Str(s) => Ok(self.heap.shared_str(s)),
            v @ (Value::Int(_) | Value::Float(_)) => {
                let text = self.number_text(v);
                let string = self.intern_collecting(text.as_bytes())?;
                self.set_arg(index, string);
                Ok(Arc::from(text.as_bytes()))
            }
            _ => Err(self.arg_type_error(index, "string")),
        }
    }

    /// The bytes of the string `value`, shared with it; nothing of another value.
    pub(crate) fn check_shared(&self, value: Value) -> Arc<[u8]> {
        match value {
            Value::Str(s) => self.heap.shared_str(s),
            _ => Arc::from(&b""[..]),
        }
    }

    pub(crate) fn opt_bytes(
        &mut self,
        index: usize,
        default: &[u8],
    ) -> Result<Arc<[u8]>, LuaError> {
        if self.arg(index).is_nil() {
            Ok(Arc::from(default))
        } else {
            self.check_bytes(index)
        }
    }

    /// Slots of the running thread in use, as `lua_checkstack` counts them.
    pub(crate) fn stack_used(&self) -> usize {
        self.thread.top
    }

    /// Makes room for `n` more values on the stack.
    pub(crate) fn reserve_values(&mut self, n: usize) -> Result<(), LuaError> {
        self.reserve_stack(self.thread.top + n)
    }

    pub(crate) fn number_text(&self, v: Value) -> String {
        match v {
            Value::Int(i) => i.to_string(),
            Value::Float(f) => float_to_string(f),
            _ => String::new(),
        }
    }

    /// The number a string holds, if all of it is a numeral.
    pub fn string_to_number(&self, s: &[u8]) -> Option<Value> {
        str_to_number(s)
    }

    /// The text `tostring` gives a value without a `__tostring` metamethod.
    pub(crate) fn plain_text(&self, v: Value) -> Vec<u8> {
        match v {
            Value::Nil => return b"nil".to_vec(),
            Value::Bool(b) => return b.to_string().into_bytes(),
            Value::Int(_) | Value::Float(_) => return self.number_text(v).into_bytes(),
            Value::Str(s) => return self.heap.str(s).to_vec(),
            _ => {}
        }
        let kind = match self.metamethod(v, Event::Name) {
            Value::Str(s) => self.heap.str(s).to_vec(),
            _ => v.type_name().as_bytes().to_vec(),
        };
        [&kind[..], b": ", &self.address_text(v)].concat()
    }

    /// Something that looks like the address `%p` prints for an object, and keeps different objects apart.
    pub(crate) fn address_text(&self, v: Value) -> Vec<u8> {
        let index = match v {
            Value::LightUserData(0) => return b"(null)".to_vec(),
            Value::LightUserData(p) => return format!("{p:#x}").into_bytes(),
            Value::Str(s) => u64::from(s.0),
            Value::Table(t) => (1 << 28) + u64::from(t.0),
            Value::Function(f) => (2 << 28) + u64::from(f.0),
            Value::UserData(u) => (3 << 28) + u64::from(u.0),
            Value::Thread(t) => (4 << 28) + u64::from(t.0),
            _ => 0,
        };
        format!("{:#014x}", 0x5600_0000_0000 + index * 64).into_bytes()
    }

    // ---- operations for library tasks ----

    /// Pushes `object[key]` and returns true, or pushes a metamethod and its two arguments, whose call will leave
    /// the value there, and returns false.
    pub(crate) fn fetch(&mut self, mut object: Value, key: Value) -> Result<bool, LuaError> {
        for _ in 0..2000 {
            let handler = if let Value::Table(t) = object {
                let value = self.raw_get(t, key);
                let handler = if value.is_nil() {
                    self.metamethod(object, Event::Index)
                } else {
                    Value::Nil
                };
                if handler.is_nil() {
                    self.push(value)?;
                    return Ok(true);
                }
                handler
            } else {
                let handler = self.metamethod(object, Event::Index);
                if handler.is_nil() {
                    let source = crate::vm::ops::Source::None;
                    return Err(self.type_error(object, source, "index"));
                }
                handler
            };
            if handler.is_function() {
                self.push(handler)?;
                self.push(object)?;
                self.push(key)?;
                return Ok(false);
            }
            object = handler;
        }
        Err(self.error("'__index' chain too long; possible loop"))
    }

    /// `object[key] = value`; true when done, false when a metamethod and its three arguments have been pushed.
    pub(crate) fn store(
        &mut self,
        mut object: Value,
        key: Value,
        value: Value,
    ) -> Result<bool, LuaError> {
        for _ in 0..2000 {
            let handler = if let Value::Table(t) = object {
                let handler = if self.heap.metatable_of(object).is_some()
                    && self.heap.raw_get(t, key).is_nil()
                {
                    self.metamethod(object, Event::NewIndex)
                } else {
                    Value::Nil
                };
                if handler.is_nil() {
                    self.raw_set(t, key, value)?;
                    return Ok(true);
                }
                handler
            } else {
                let handler = self.metamethod(object, Event::NewIndex);
                if handler.is_nil() {
                    let source = crate::vm::ops::Source::None;
                    return Err(self.type_error(object, source, "index"));
                }
                handler
            };
            if handler.is_function() {
                self.push(handler)?;
                self.push(object)?;
                self.push(key)?;
                self.push(value)?;
                return Ok(false);
            }
            object = handler;
        }
        Err(self.error("'__newindex' chain too long; possible loop"))
    }

    /// The string `tostring` gives a value, or `None` after pushing `__tostring` and its argument.
    pub(crate) fn string_without_call(&mut self, value: Value) -> Result<Option<Value>, LuaError> {
        let handler = self.metamethod(value, Event::ToString);
        if handler.is_nil() {
            return match value {
                Value::Str(_) => Ok(Some(value)),
                _ => {
                    let text = self.plain_text(value);
                    Ok(Some(self.intern_collecting(&text)?))
                }
            };
        }
        self.push(handler)?;
        self.push(value)?;
        Ok(None)
    }

    pub(crate) fn tostring_result(&mut self, result: Value) -> Result<Value, LuaError> {
        match result {
            Value::Str(_) => Ok(result),
            Value::Int(_) | Value::Float(_) => {
                let text = self.number_text(result);
                self.intern_collecting(text.as_bytes())
            }
            _ => Err(self.error_from_host("'__tostring' must return a string")),
        }
    }

    /// `#object`, or `None` after pushing `__len` and its two arguments.
    pub(crate) fn length_without_call(&mut self, object: Value) -> Result<Option<i64>, LuaError> {
        let handler = self.metamethod(object, Event::Len);
        if handler.is_nil() {
            return match object {
                Value::Table(t) => Ok(Some(self.raw_len(t))),
                Value::Str(s) => Ok(Some(self.heap.str(s).len() as i64)),
                _ => {
                    let source = crate::vm::ops::Source::None;
                    Err(self.type_error(object, source, "get length of"))
                }
            };
        }
        self.push(handler)?;
        self.push(object)?;
        self.push(object)?;
        Ok(None)
    }

    pub(crate) fn length_result(&mut self, result: Value) -> Result<i64, LuaError> {
        match self.to_number(result) {
            Some(Value::Int(i)) => Ok(i),
            Some(Value::Float(f)) if crate::number::float_to_int(f).is_some() => Ok(f as i64),
            _ => Err(self.error_from_host("object length is not an integer")),
        }
    }

    /// Converts `value` to a string as `tostring` does, calling `__tostring` if there is one, and continues with it.
    pub fn with_string_of(
        &mut self,
        value: Value,
        then: impl FnOnce(&mut Lua, Value) -> Result<Action, LuaError> + Send + 'static,
    ) -> Result<Action, LuaError> {
        let handler = self.metamethod(value, Event::ToString);
        if handler.is_nil() {
            let text = match value {
                Value::Str(_) => value,
                _ => {
                    let text = self.plain_text(value);
                    self.intern_collecting(&text)?
                }
            };
            return then(self, text);
        }
        self.push(handler)?;
        self.push(value)?;
        Ok(Action::Call {
            args: 1,
            results: Some(1),
            protect: ProtectedBy::Nothing,
            yieldable: false,
            then: Box::new(move |lua, _: CallStatus| {
                let result = lua.pop();
                let text = match result {
                    Value::Str(_) => result,
                    Value::Int(_) | Value::Float(_) => {
                        let text = lua.number_text(result);
                        lua.intern_collecting(text.as_bytes())?
                    }
                    _ => return Err(lua.error_from_host("'__tostring' must return a string")),
                };
                then(lua, text)
            }),
        })
    }

    /// `object[key]` with metamethods, then continues with the value (`lua_gettable`).
    pub fn with_index(
        &mut self,
        object: Value,
        key: Value,
        then: impl FnOnce(&mut Lua, Value) -> Result<Action, LuaError> + Send + 'static,
    ) -> Result<Action, LuaError> {
        let mut object = object;
        for _ in 0..2000 {
            let handler = if let Value::Table(t) = object {
                let value = self.raw_get(t, key);
                let handler = if value.is_nil() {
                    self.metamethod(object, Event::Index)
                } else {
                    Value::Nil
                };
                if handler.is_nil() {
                    return then(self, value);
                }
                handler
            } else {
                let handler = self.metamethod(object, Event::Index);
                if handler.is_nil() {
                    let source = crate::vm::ops::Source::None;
                    return Err(self.type_error(object, source, "index"));
                }
                handler
            };
            if handler.is_function() {
                self.push(handler)?;
                self.push(object)?;
                self.push(key)?;
                return Ok(Action::Call {
                    args: 2,
                    results: Some(1),
                    protect: ProtectedBy::Nothing,
                    yieldable: false,
                    then: Box::new(move |lua, _| {
                        let value = lua.pop();
                        then(lua, value)
                    }),
                });
            }
            object = handler;
        }
        Err(self.error("'__index' chain too long; possible loop"))
    }
}
