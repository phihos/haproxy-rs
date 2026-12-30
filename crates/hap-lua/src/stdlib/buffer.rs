//! Strings being built (`luaL_Buffer`): every byte must fit under the memory limit before it is allocated.

use crate::error::LuaError;
use crate::value::Value;
use crate::vm::Lua;

/// The first block of a buffer: no more than [`Buffer::hold`] leaves uncounted.
const FIRST: usize = 32;

/// Beyond this a `luaL_Buffer` is a block of its own, which the memory limit sees beside the string made of it
/// (`LUAL_BUFFERSIZE`).
const INLINE: usize = 1024;

/// A string of `len` bytes made from a buffer needs room for both.
pub(crate) fn room_for_copy(lua: &mut Lua, len: usize) -> Result<(), LuaError> {
    if len > INLINE {
        lua.make_room(len.saturating_mul(2).saturating_add(25), &[])?;
    }
    Ok(())
}

#[derive(Default)]
pub(crate) struct Buffer {
    data: Vec<u8>,
    /// Stack index of the slot that accounts for the buffer while Lua code runs, 0 for none.
    slot: usize,
}

struct Held;

impl Buffer {
    pub fn new() -> Buffer {
        Buffer::default()
    }

    /// A buffer of a function that calls into Lua. It takes a stack slot, above the arguments, for a userdata that
    /// makes the bytes count.
    pub fn with_slot(lua: &mut Lua) -> Result<Buffer, LuaError> {
        lua.push(Value::Nil)?;
        Ok(Buffer {
            data: Vec::new(),
            slot: lua.top(),
        })
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn bytes(&self) -> &[u8] {
        &self.data
    }

    /// Makes room for `more` bytes. The values of the caller must be on the stack: this may collect.
    pub fn reserve(&mut self, lua: &mut Lua, more: usize) -> Result<(), LuaError> {
        let size = self.data.len().saturating_add(more);
        if size <= self.data.capacity() {
            return Ok(());
        }
        let held = lua.userdata_size(lua.arg(self.slot)).unwrap_or(0);
        let extra = size.saturating_sub(held);
        lua.make_room(extra, &[])?;
        // Grow as a buffer does, but not past what still fits. A short string is
        // usually made of a few pieces: one block for them.
        let room = lua.heap.room().saturating_add(held);
        let capacity = self
            .data
            .capacity()
            .saturating_mul(2)
            .max(FIRST)
            .min(room)
            .max(size);
        self.data
            .try_reserve_exact(capacity - self.data.len())
            .or_else(|_| self.data.try_reserve_exact(more))
            .map_err(|_| lua.memory_error())
    }

    pub fn push(&mut self, lua: &mut Lua, bytes: &[u8]) -> Result<(), LuaError> {
        self.reserve(lua, bytes.len())?;
        self.data.extend_from_slice(bytes);
        Ok(())
    }

    pub fn push_byte(&mut self, lua: &mut Lua, byte: u8) -> Result<(), LuaError> {
        if self.data.len() == self.data.capacity() {
            self.reserve(lua, 1)?;
        }
        self.data.push(byte);
        Ok(())
    }

    /// Appends what is in the buffer to itself until it holds `length` bytes, copying twice as much each time.
    /// The room must have been reserved.
    pub fn repeat_to(&mut self, length: usize) {
        while !self.data.is_empty() && self.data.len() < length {
            let more = self.data.len().min(length - self.data.len());
            self.data.extend_from_within(..more);
        }
    }

    /// Charges what has been collected to the heap before Lua code runs.
    pub fn hold(&mut self, lua: &mut Lua) -> Result<(), LuaError> {
        if self.slot == 0 {
            return Ok(());
        }
        let size = self.data.capacity();
        let held = lua.arg(self.slot);
        if held.is_nil() {
            if size > 64 {
                let held = lua.create_userdata(Held, size)?;
                lua.set_arg(self.slot, held);
            }
        } else {
            lua.resize_userdata(held, size)?;
        }
        Ok(())
    }

    /// The string built so far.
    pub fn string(&mut self, lua: &mut Lua) -> Result<Value, LuaError> {
        room_for_copy(lua, self.data.len())?;
        // Counted here rather than per piece: most pieces are too small to count.
        lua.work_bytes(self.data.len());
        let value = lua.intern_collecting(&self.data)?;
        self.data = Vec::new();
        Ok(value)
    }

    /// Pushes the string built.
    pub fn finish(mut self, lua: &mut Lua) -> Result<(), LuaError> {
        let value = self.string(lua)?;
        lua.push(value)
    }
}
