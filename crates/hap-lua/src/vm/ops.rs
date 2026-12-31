//! The operators: numbers, strings and metamethods (`lvm.c`, `ltm.c`).

use super::call::{Step, Stepped};
use super::thread::Meta;
use super::{Event, Lua};
use crate::bytecode::ArithOp;
use crate::error::LuaError;
use crate::number::{float_to_int, float_to_string, in_int_range, str_to_number};
use crate::table::KeyError;
use crate::value::{StrRef, Type, Value};

/// Steps of an `__index` or `__newindex` chain before it counts as a loop.
const MAX_TAG_LOOP: usize = 2000;

#[derive(Debug)]
pub(crate) enum ArithError {
    ModByZero,
    DivByZero,
    NotNumbers,
}

/// The name errors give to a value: a register, an upvalue or nothing.
#[derive(Clone, Copy)]
pub(crate) enum Source {
    Register(u8),
    Upvalue(u8),
    None,
}

fn to_float(v: Value) -> Option<f64> {
    match v {
        Value::Int(i) => Some(i as f64),
        Value::Float(f) => Some(f),
        _ => None,
    }
}

fn exact_int(v: Value) -> Option<i64> {
    match v {
        Value::Int(i) => Some(i),
        Value::Float(f) => float_to_int(f),
        _ => None,
    }
}

fn shift_left(x: i64, y: i64) -> i64 {
    if y <= -64 || y >= 64 {
        0
    } else if y < 0 {
        ((x as u64) >> -y) as i64
    } else {
        ((x as u64) << y) as i64
    }
}

fn float_mod(a: f64, b: f64) -> f64 {
    let mut m = a % b;
    if (m > 0.0 && b < 0.0) || (m < 0.0 && b > 0.0) {
        m += b;
    }
    m
}

/// An operator on two numbers. Unary operators ignore `b`.
pub(crate) fn arithmetic(op: ArithOp, a: Value, b: Value) -> Result<Value, ArithError> {
    use ArithOp::*;
    if op.is_bitwise() {
        let (Some(x), Some(y)) = (exact_int(a), exact_int(b)) else {
            return Err(ArithError::NotNumbers);
        };
        return Ok(Value::Int(match op {
            BAnd => x & y,
            BOr => x | y,
            BXor => x ^ y,
            Shl => shift_left(x, y),
            Shr => shift_left(x, y.wrapping_neg()),
            _ => !x,
        }));
    }
    if let (Value::Int(x), Value::Int(y)) = (a, b) {
        match op {
            Add => return Ok(Value::Int(x.wrapping_add(y))),
            Sub => return Ok(Value::Int(x.wrapping_sub(y))),
            Mul => return Ok(Value::Int(x.wrapping_mul(y))),
            Unm => return Ok(Value::Int(x.wrapping_neg())),
            Mod => {
                if y == 0 {
                    return Err(ArithError::ModByZero);
                }
                let mut r = x.wrapping_rem(y);
                if r != 0 && (r ^ y) < 0 {
                    r += y;
                }
                return Ok(Value::Int(r));
            }
            IDiv => {
                if y == 0 {
                    return Err(ArithError::DivByZero);
                }
                let mut q = x.wrapping_div(y);
                if x.wrapping_rem(y) != 0 && (x ^ y) < 0 {
                    q -= 1;
                }
                return Ok(Value::Int(q));
            }
            _ => {}
        }
    }
    let (Some(x), Some(y)) = (to_float(a), to_float(b)) else {
        return Err(ArithError::NotNumbers);
    };
    Ok(Value::Float(match op {
        Add => x + y,
        Sub => x - y,
        Mul => x * y,
        Div => x / y,
        Pow => x.powf(y),
        IDiv => (x / y).floor(),
        Mod => float_mod(x, y),
        _ => -x,
    }))
}

fn int_less(i: i64, f: f64, or_equal: bool) -> bool {
    const EXACT: i64 = 1 << 53;
    if (-EXACT..=EXACT).contains(&i) {
        let x = i as f64;
        return if or_equal { x <= f } else { x < f };
    }
    // i < f  <=>  i < ceil(f);  i <= f  <=>  i <= floor(f)
    let bound = if or_equal { f.floor() } else { f.ceil() };
    if in_int_range(bound) {
        if or_equal {
            i <= bound as i64
        } else {
            i < bound as i64
        }
    } else {
        f > 0.0
    }
}

fn float_less(f: f64, i: i64, or_equal: bool) -> bool {
    const EXACT: i64 = 1 << 53;
    if (-EXACT..=EXACT).contains(&i) {
        let y = i as f64;
        return if or_equal { f <= y } else { f < y };
    }
    let bound = if or_equal { f.ceil() } else { f.floor() };
    if in_int_range(bound) {
        if or_equal {
            bound as i64 <= i
        } else {
            (bound as i64) < i
        }
    } else {
        f < 0.0
    }
}

/// `a < b` or `a <= b` on two numbers.
pub(crate) fn number_order(a: Value, b: Value, or_equal: bool) -> Option<bool> {
    Some(match (a, b) {
        (Value::Int(x), Value::Int(y)) => {
            if or_equal {
                x <= y
            } else {
                x < y
            }
        }
        (Value::Int(x), Value::Float(y)) => int_less(x, y, or_equal),
        (Value::Float(x), Value::Int(y)) => float_less(x, y, or_equal),
        (Value::Float(x), Value::Float(y)) => {
            if or_equal {
                x <= y
            } else {
                x < y
            }
        }
        _ => return None,
    })
}

/// The largest buffer of `..` which is kept for the next one.
const MAX_KEPT: usize = 1 << 20;

impl Lua {
    /// Equality without metamethods.
    pub fn raw_equal(&self, a: Value, b: Value) -> bool {
        match (a, b) {
            (Value::Int(i), Value::Float(f)) | (Value::Float(f), Value::Int(i)) => {
                float_to_int(f) == Some(i)
            }
            (Value::Str(x), Value::Str(y)) => self.heap.same_string(x, y),
            _ => a == b,
        }
    }

    /// The number a value is, converting strings.
    pub fn to_number(&self, value: Value) -> Option<Value> {
        match value {
            Value::Int(_) | Value::Float(_) => Some(value),
            Value::Str(s) => str_to_number(self.heap.str(s)),
            _ => None,
        }
    }

    /// The bytes of a string, or of a number converted to one.
    pub fn string_like(&self, value: Value) -> Option<std::borrow::Cow<'_, [u8]>> {
        use std::borrow::Cow;
        match value {
            Value::Str(s) => Some(Cow::Borrowed(self.heap.str(s))),
            Value::Int(i) => Some(Cow::Owned(i.to_string().into_bytes())),
            Value::Float(f) => Some(Cow::Owned(float_to_string(f).into_bytes())),
            _ => None,
        }
    }

    pub(crate) fn key_error(&mut self, error: KeyError) -> LuaError {
        self.error(error.message())
    }

    /// [`Lua::index_into`] without going round, for what `t` does not have itself but the `__index` table of
    /// its metatable does: the methods of an object, or of a string.
    fn inherited(&mut self, t: Value, key: StrRef, dst: usize) -> bool {
        // Equal long strings have different handles: the general way finds them.
        if key.is_long() {
            return false;
        }
        let metatable = match t {
            Value::Table(table) => match self.heap.tables.get(table.index()) {
                Some(table) if table.get_str(key).is_nil() => table.metatable,
                _ => None,
            },
            Value::Str(_) => self.type_metatables[Type::String as usize],
            _ => None,
        };
        let Some(metatable) = metatable.and_then(|m| self.heap.tables.get(m.index())) else {
            return false;
        };
        let Value::Str(index) = self.event_names[Event::Index as usize] else {
            return false;
        };
        let Value::Table(class) = *metatable.get_str(index) else {
            return false;
        };
        let Some(class) = self.heap.tables.get(class.index()) else {
            return false;
        };
        let value = class.get_str(key);
        if value.is_nil() {
            return false;
        }
        self.thread.stack[dst] = *value;
        true
    }

    /// `dst = t[key]` for the running instruction.
    pub(crate) fn index_into(
        &mut self,
        mut t: Value,
        key: Value,
        mut source: Source,
        dst: usize,
    ) -> Stepped {
        if let Value::Str(name) = key
            && self.inherited(t, name, dst)
        {
            return Ok(Step::Run);
        }
        for _ in 0..MAX_TAG_LOOP {
            let handler;
            if let Value::Table(table) = t {
                let value = self.heap.raw_get(table, key);
                handler = if value.is_nil() {
                    self.metamethod(t, Event::Index)
                } else {
                    Value::Nil
                };
                if handler.is_nil() {
                    self.thread.stack[dst] = value;
                    return Ok(Step::Run);
                }
            } else {
                handler = self.metamethod(t, Event::Index);
                if handler.is_nil() {
                    return Err(self.type_error(t, source, "index"));
                }
            }
            if handler.is_function() {
                return self.call_meta(handler, &[t, key], Meta::Store(dst));
            }
            t = handler;
            source = Source::None;
        }
        Err(self.error("'__index' chain too long; possible loop"))
    }

    /// `t[key] = value` for the running instruction.
    pub(crate) fn assign(
        &mut self,
        mut t: Value,
        key: Value,
        value: Value,
        mut source: Source,
    ) -> Stepped {
        for _ in 0..MAX_TAG_LOOP {
            let handler;
            if let Value::Table(table) = t {
                handler = if self.heap.metatable_of(t).is_some()
                    && self.heap.raw_get(table, key).is_nil()
                {
                    self.metamethod(t, Event::NewIndex)
                } else {
                    Value::Nil
                };
                if handler.is_nil() {
                    self.raw_set(table, key, value)?;
                    return Ok(Step::Run);
                }
            } else {
                handler = self.metamethod(t, Event::NewIndex);
                if handler.is_nil() {
                    return Err(self.type_error(t, source, "index"));
                }
            }
            if handler.is_function() {
                return self.call_meta(handler, &[t, key, value], Meta::Discard);
            }
            t = handler;
            source = Source::None;
        }
        Err(self.error("'__newindex' chain too long; possible loop"))
    }

    fn binary_metamethod(&self, a: Value, b: Value, event: Event) -> Value {
        let handler = self.metamethod(a, event);
        if handler.is_nil() {
            self.metamethod(b, event)
        } else {
            handler
        }
    }

    /// The fallback of an arithmetic or bitwise operator whose operands are not both suitable numbers.
    pub(crate) fn arithmetic_fallback(
        &mut self,
        op: ArithOp,
        a: (Value, Source),
        b: (Value, Source),
        dst: usize,
    ) -> Stepped {
        let event = match op {
            ArithOp::Add => Event::Add,
            ArithOp::Sub => Event::Sub,
            ArithOp::Mul => Event::Mul,
            ArithOp::Mod => Event::Mod,
            ArithOp::Pow => Event::Pow,
            ArithOp::Div => Event::Div,
            ArithOp::IDiv => Event::IDiv,
            ArithOp::BAnd => Event::BAnd,
            ArithOp::BOr => Event::BOr,
            ArithOp::BXor => Event::BXor,
            ArithOp::Shl => Event::Shl,
            ArithOp::Shr => Event::Shr,
            ArithOp::Unm => Event::Unm,
            ArithOp::BNot => Event::BNot,
        };
        // C calls the metamethod of a binary operator, or converts a string for it, by a second
        // instruction.
        if !matches!(op, ArithOp::Unm | ArithOp::BNot) && self.count_second() {
            return Ok(Step::Run);
        }
        let handler = self.binary_metamethod(a.0, b.0, event);
        if !handler.is_nil() {
            return self.call_meta(handler, &[a.0, b.0], Meta::Store(dst));
        }
        let is_number = |v: Value| matches!(v, Value::Int(_) | Value::Float(_));
        Err(if op.is_bitwise() && is_number(a.0) && is_number(b.0) {
            let culprit = if exact_int(a.0).is_none() { a } else { b };
            self.integer_error(culprit.1)
        } else {
            let culprit = if !is_number(a.0) { a } else { b };
            let what = if op.is_bitwise() {
                "perform bitwise operation on"
            } else {
                "perform arithmetic on"
            };
            self.type_error(culprit.0, culprit.1, what)
        })
    }

    /// Ends a comparison: `result != k` skips the jump that follows.
    pub(crate) fn compare_done(&mut self, result: bool, k: bool) -> Stepped {
        if result != k {
            self.skip_instruction();
        }
        Ok(Step::Run)
    }

    pub(crate) fn equal(&mut self, a: Value, b: Value, k: bool) -> Stepped {
        if self.raw_equal(a, b) {
            return self.compare_done(true, k);
        }
        let same_kind = matches!(
            (a, b),
            (Value::Table(_), Value::Table(_)) | (Value::UserData(_), Value::UserData(_))
        );
        if same_kind {
            let handler = self.binary_metamethod(a, b, Event::Eq);
            if !handler.is_nil() {
                let meta = Meta::Compare { k, negate: false };
                return self.call_meta(handler, &[a, b], meta);
            }
        }
        self.compare_done(false, k)
    }

    pub(crate) fn order(&mut self, a: Value, b: Value, or_equal: bool, k: bool) -> Stepped {
        if let Some(result) = number_order(a, b, or_equal) {
            return self.compare_done(result, k);
        }
        if let (Value::Str(x), Value::Str(y)) = (a, b) {
            let (x, y) = (self.heap.str(x), self.heap.str(y));
            let result = if or_equal { x <= y } else { x < y };
            return self.compare_done(result, k);
        }
        let event = if or_equal { Event::Le } else { Event::Lt };
        let handler = self.binary_metamethod(a, b, event);
        if !handler.is_nil() {
            let meta = Meta::Compare { k, negate: false };
            return self.call_meta(handler, &[a, b], meta);
        }
        if or_equal {
            // Without `__le`, `a <= b` is `not (b < a)`.
            let handler = self.binary_metamethod(a, b, Event::Lt);
            if !handler.is_nil() {
                let meta = Meta::Compare { k, negate: true };
                return self.call_meta(handler, &[b, a], meta);
            }
        }
        Err(self.order_error(a, b))
    }

    /// `a < b` as `lua_lessthan` computes it: the result, or `None` after pushing `__lt` and its two arguments.
    pub(crate) fn compare_less(&mut self, a: Value, b: Value) -> Result<Option<bool>, LuaError> {
        if let Some(result) = number_order(a, b, false) {
            return Ok(Some(result));
        }
        if let (Value::Str(x), Value::Str(y)) = (a, b) {
            return Ok(Some(self.heap.str(x) < self.heap.str(y)));
        }
        let handler = self.binary_metamethod(a, b, Event::Lt);
        if handler.is_nil() {
            return Err(self.order_error(a, b));
        }
        self.push(handler)?;
        self.push(a)?;
        self.push(b)?;
        Ok(None)
    }

    /// `a == b` as `lua_compare` computes it: the result, or `None` after pushing `__eq` and its two arguments.
    pub(crate) fn compare_equal(&mut self, a: Value, b: Value) -> Result<Option<bool>, LuaError> {
        if self.raw_equal(a, b) {
            return Ok(Some(true));
        }
        let same_kind = matches!(
            (a, b),
            (Value::Table(_), Value::Table(_)) | (Value::UserData(_), Value::UserData(_))
        );
        let handler = if same_kind {
            self.binary_metamethod(a, b, Event::Eq)
        } else {
            Value::Nil
        };
        if handler.is_nil() {
            return Ok(Some(false));
        }
        self.push(handler)?;
        self.push(a)?;
        self.push(b)?;
        Ok(None)
    }

    pub(crate) fn length_into(&mut self, v: Value, source: Source, dst: usize) -> Stepped {
        let handler = self.metamethod(v, Event::Len);
        if handler.is_nil() {
            let length = match v {
                Value::Table(t) => self.raw_len(t),
                Value::Str(s) => self.heap.str(s).len() as i64,
                _ => return Err(self.type_error(v, source, "get length of")),
            };
            self.thread.stack[dst] = Value::Int(length);
            return Ok(Step::Run);
        }
        self.call_meta(handler, &[v, v], Meta::Store(dst))
    }

    /// Interns, collecting first if that is what it takes to stay under the limit.
    pub(crate) fn intern_collecting(&mut self, bytes: &[u8]) -> Result<Value, LuaError> {
        if let Ok(s) = self.heap.intern(bytes) {
            return Ok(Value::Str(s));
        }
        self.make_room(25 + bytes.len(), &[])?;
        self.heap
            .intern(bytes)
            .map(Value::Str)
            .map_err(|_| self.memory_error())
    }

    /// The one value of `texts` which is not the empty string, if it is a string and there is one.
    fn only_text(&self, texts: &[Value]) -> Option<Value> {
        let mut only = None;
        for &value in texts {
            match value {
                Value::Str(s) if self.heap.str(s).is_empty() => {}
                Value::Str(_) if only.is_none() => only = Some(value),
                _ => return None,
            }
        }
        only
    }

    /// Concatenates the `n` values from slot `a` into slot `a`.
    pub(crate) fn concat(&mut self, a: usize, mut n: usize) -> Stepped {
        let text = |v: Value| matches!(v, Value::Str(_) | Value::Int(_) | Value::Float(_));
        while n > 1 {
            let x = self.thread.stack[a + n - 2];
            let y = self.thread.stack[a + n - 1];
            if text(x) && text(y) {
                let mut first = n - 2;
                while first > 0 && text(self.thread.stack[a + first - 1]) {
                    first -= 1;
                }
                // Where all but one of them are empty strings, that one is the result, the object itself.
                if let Some(only) = self.only_text(&self.thread.stack[a + first..=a + n - 1]) {
                    self.thread.stack[a + first] = only;
                    n = first + 1;
                    continue;
                }
                // The lengths first, so that the bytes are copied only once. A number counts with room for any.
                let length = (first..n)
                    .map(|i| match self.thread.stack[a + i] {
                        Value::Str(s) => self.heap.str(s).len(),
                        _ => 32,
                    })
                    .fold(0, usize::saturating_add);
                let room = match self.heap.limit {
                    0 => length,
                    limit => length.min(limit),
                };
                let mut joined = std::mem::take(&mut self.joined);
                joined.clear();
                joined.try_reserve(room).map_err(|_| self.memory_error())?;
                for i in first..n {
                    if let Some(s) = self.string_like(self.thread.stack[a + i]) {
                        if self.heap.limit != 0 && joined.len() + s.len() > self.heap.limit {
                            return Err(self.memory_error());
                        }
                        joined.extend_from_slice(&s);
                    }
                }
                self.thread.stack[a + first] = self.intern_collecting(&joined)?;
                if joined.capacity() <= MAX_KEPT {
                    self.joined = joined;
                }
                n = first + 1;
                continue;
            }
            let handler = self.binary_metamethod(x, y, Event::Concat);
            if handler.is_nil() {
                let (culprit, slot) = if text(x) {
                    (y, a + n - 1)
                } else {
                    (x, a + n - 2)
                };
                let source = self.register_of_slot(slot);
                return Err(self.type_error(culprit, source, "concatenate"));
            }
            return self.call_meta(handler, &[x, y], Meta::Concat { a, n });
        }
        Ok(Step::Run)
    }

    pub(crate) fn finish_meta(&mut self, meta: Meta, result: Value) -> Stepped {
        match meta {
            Meta::Store(dst) => {
                self.thread.stack[dst] = result;
                Ok(Step::Run)
            }
            Meta::Compare { k, negate } => self.compare_done(result.truthy() != negate, k),
            Meta::Concat { a, n } => {
                self.thread.stack[a + n - 2] = result;
                self.concat(a, n - 1)
            }
            Meta::Discard => Ok(Step::Run),
        }
    }
}
