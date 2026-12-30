//! The math library (`lmathlib.c`), with the `LUA_COMPAT_MATHLIB` functions of the reference's build and its
//! xoshiro256** generator.

use std::f64::consts::PI;

use super::task::{self, Request, Task};
use super::{LibFn, register, set_leaves};
use crate::error::LuaError;
use crate::number::float_to_int;
use crate::value::{Type, Value};
use crate::vm::ops::number_order;
use crate::vm::{Action, Leaf, Lua};

type Outcome = Result<Action, LuaError>;

fn give(lua: &mut Lua, value: Value) -> Outcome {
    lua.push(value)?;
    Ok(Action::Return(1))
}

fn float(lua: &mut Lua, x: f64) -> Outcome {
    give(lua, Value::Float(x))
}

/// An integer if `x` fits in one, else the float.
fn integer_or_float(x: f64) -> Value {
    float_to_int(x).map_or(Value::Float(x), Value::Int)
}

fn abs(lua: &mut Lua) -> Outcome {
    match lua.arg(1) {
        Value::Int(n) => give(lua, Value::Int(n.wrapping_abs())),
        _ => {
            let x = lua.check_number(1)?;
            float(lua, x.abs())
        }
    }
}

macro_rules! unary {
    ($($name:ident => |$x:ident| $value:expr),*) => {
        $(fn $name(lua: &mut Lua) -> Outcome {
            let $x = lua.check_number(1)?;
            float(lua, $value)
        })*
    };
}

unary!(
    sin => |x| x.sin(),
    cos => |x| x.cos(),
    tan => |x| x.tan(),
    asin => |x| x.asin(),
    acos => |x| x.acos(),
    sqrt => |x| x.sqrt(),
    exp => |x| x.exp(),
    deg => |x| x * (180.0 / PI),
    rad => |x| x * (PI / 180.0),
    cosh => |x| x.cosh(),
    sinh => |x| x.sinh(),
    tanh => |x| x.tanh(),
    log10 => |x| x.log10()
);

fn atan(lua: &mut Lua) -> Outcome {
    let y = lua.check_number(1)?;
    let x = if lua.arg(2).is_nil() {
        1.0
    } else {
        lua.check_number(2)?
    };
    float(lua, y.atan2(x))
}

fn tointeger(lua: &mut Lua) -> Outcome {
    let n = match lua.to_number(lua.arg(1)) {
        Some(Value::Int(i)) => Some(i),
        Some(Value::Float(f)) => float_to_int(f),
        _ => None,
    };
    match n {
        Some(n) => give(lua, Value::Int(n)),
        None => {
            lua.check_any(1)?;
            give(lua, Value::Nil)
        }
    }
}

fn rounded(lua: &mut Lua, round: fn(f64) -> f64) -> Outcome {
    match lua.arg(1) {
        Value::Int(n) => give(lua, Value::Int(n)),
        _ => {
            let x = lua.check_number(1)?;
            give(lua, integer_or_float(round(x)))
        }
    }
}

fn floor(lua: &mut Lua) -> Outcome {
    rounded(lua, f64::floor)
}

/// A number argument which needs no conversion from a string.
fn number(args: &[Value], index: usize) -> Option<f64> {
    match *args.get(index)? {
        Value::Int(i) => Some(i as f64),
        Value::Float(f) => Some(f),
        _ => None,
    }
}

fn at_once(value: Value) -> Option<(Value, u32)> {
    Some((value, 0))
}

fn rounded_at_once(args: &[Value], round: fn(f64) -> f64) -> Option<(Value, u32)> {
    match *args.first()? {
        v @ Value::Int(_) => at_once(v),
        Value::Float(x) => at_once(integer_or_float(round(x))),
        _ => None,
    }
}

macro_rules! unary_at_once {
    ($($name:ident => $of:path),*) => {
        $(fn $name(_: &Lua, args: &[Value]) -> Option<(Value, u32)> {
            at_once(Value::Float($of(number(args, 0)?)))
        })*
    };
}

unary_at_once!(
    sin_at_once => f64::sin,
    cos_at_once => f64::cos,
    tan_at_once => f64::tan,
    sqrt_at_once => f64::sqrt,
    exp_at_once => f64::exp
);

fn floor_at_once(_: &Lua, args: &[Value]) -> Option<(Value, u32)> {
    rounded_at_once(args, f64::floor)
}

fn ceil_at_once(_: &Lua, args: &[Value]) -> Option<(Value, u32)> {
    rounded_at_once(args, f64::ceil)
}

fn abs_at_once(_: &Lua, args: &[Value]) -> Option<(Value, u32)> {
    match *args.first()? {
        Value::Int(n) => at_once(Value::Int(n.wrapping_abs())),
        Value::Float(x) => at_once(Value::Float(x.abs())),
        _ => None,
    }
}

fn fmod_at_once(_: &Lua, args: &[Value]) -> Option<(Value, u32)> {
    if let (Some(&Value::Int(n)), Some(&Value::Int(d))) = (args.first(), args.get(1)) {
        return match d {
            0 => None,
            -1 => at_once(Value::Int(0)),
            _ => at_once(Value::Int(n % d)),
        };
    }
    at_once(Value::Float(number(args, 0)? % number(args, 1)?))
}

fn kind_at_once(lua: &Lua, args: &[Value]) -> Option<(Value, u32)> {
    match *args.first()? {
        Value::Int(_) => at_once(lua.existing_string(b"integer")?),
        Value::Float(_) => at_once(lua.existing_string(b"float")?),
        _ => at_once(Value::Nil),
    }
}

/// [`Extreme`] over numbers, which calls nothing: a step of it for each argument.
fn extreme_at_once(args: &[Value], greatest: bool) -> Option<(Value, u32)> {
    let mut best = *args.first()?;
    if !matches!(best, Value::Int(_) | Value::Float(_)) {
        return None;
    }
    for &other in &args[1..] {
        let better = if greatest {
            number_order(best, other, false)?
        } else {
            number_order(other, best, false)?
        };
        if better {
            best = other;
        }
    }
    Some((best, u32::try_from(args.len()).unwrap_or(u32::MAX)))
}

fn min_at_once(_: &Lua, args: &[Value]) -> Option<(Value, u32)> {
    extreme_at_once(args, false)
}

fn max_at_once(_: &Lua, args: &[Value]) -> Option<(Value, u32)> {
    extreme_at_once(args, true)
}

fn ceil(lua: &mut Lua) -> Outcome {
    rounded(lua, f64::ceil)
}

fn fmod(lua: &mut Lua) -> Outcome {
    if let (Value::Int(n), Value::Int(d)) = (lua.arg(1), lua.arg(2)) {
        return match d {
            0 => Err(lua.arg_error(2, "zero")),
            -1 => give(lua, Value::Int(0)),
            _ => give(lua, Value::Int(n % d)),
        };
    }
    // Both checks are arguments of one call in C, which checks the second first.
    let y = lua.check_number(2)?;
    let x = lua.check_number(1)?;
    float(lua, x % y)
}

fn modf(lua: &mut Lua) -> Outcome {
    if let Value::Int(n) = lua.arg(1) {
        lua.push(Value::Int(n))?;
        lua.push(Value::Float(0.0))?;
    } else {
        let n = lua.check_number(1)?;
        let whole = if n < 0.0 { n.ceil() } else { n.floor() };
        lua.push(integer_or_float(whole))?;
        lua.push(Value::Float(if n == whole { 0.0 } else { n - whole }))?;
    }
    Ok(Action::Return(2))
}

fn ult(lua: &mut Lua) -> Outcome {
    let a = lua.check_integer(1)?;
    let b = lua.check_integer(2)?;
    give(lua, Value::Bool((a as u64) < (b as u64)))
}

fn log(lua: &mut Lua) -> Outcome {
    let x = lua.check_number(1)?;
    if lua.arg(2).is_nil() {
        return float(lua, x.ln());
    }
    let base = lua.check_number(2)?;
    let result = if base == 2.0 {
        x.log2()
    } else if base == 10.0 {
        x.log10()
    } else {
        x.ln() / base.ln()
    };
    float(lua, result)
}

/// `math.min` and `math.max`.
struct Extreme {
    count: usize,
    best: usize,
    next: usize,
    greatest: bool,
}

impl Task for Extreme {
    fn step(&mut self, lua: &mut Lua, answer: Value) -> Result<Request, LuaError> {
        if self.next > 2 && answer.truthy() {
            self.best = self.next - 1;
        }
        if self.next > self.count {
            let best = lua.arg(self.best);
            lua.push(best)?;
            return Ok(Request::Done(1));
        }
        let (best, other) = (lua.arg(self.best), lua.arg(self.next));
        self.next += 1;
        Ok(if self.greatest {
            Request::Less(best, other)
        } else {
            Request::Less(other, best)
        })
    }
}

fn extreme(lua: &mut Lua, greatest: bool) -> Outcome {
    let count = lua.top();
    if count < 1 {
        return Err(lua.arg_error(1, "value expected"));
    }
    task::run(
        lua,
        Extreme {
            count,
            best: 1,
            next: 2,
            greatest,
        },
    )
}

fn min(lua: &mut Lua) -> Outcome {
    extreme(lua, false)
}

fn max(lua: &mut Lua) -> Outcome {
    extreme(lua, true)
}

fn kind(lua: &mut Lua) -> Outcome {
    if lua.arg_type(1) == Some(Type::Number) {
        let name = match lua.arg(1) {
            Value::Int(_) => "integer",
            _ => "float",
        };
        let name = lua.new_string(name)?;
        return give(lua, name);
    }
    lua.check_any(1)?;
    give(lua, Value::Nil)
}

fn pow(lua: &mut Lua) -> Outcome {
    let x = lua.check_number(1)?;
    let y = lua.check_number(2)?;
    float(lua, x.powf(y))
}

fn frexp(lua: &mut Lua) -> Outcome {
    let x = lua.check_number(1)?;
    let (fraction, exponent) = split(x);
    lua.push(Value::Float(fraction))?;
    lua.push(Value::Int(exponent))?;
    Ok(Action::Return(2))
}

/// `frexp`: `x` as a fraction in `[0.5, 1)` and a power of two.
fn split(x: f64) -> (f64, i64) {
    if x == 0.0 || !x.is_finite() {
        return (x, 0);
    }
    let raw = (x.to_bits() >> 52) & 0x7ff;
    if raw == 0 {
        let (fraction, exponent) = split(x * 2f64.powi(54));
        return (fraction, exponent - 54);
    }
    let fraction = f64::from_bits((x.to_bits() & !(0x7ff << 52)) | (1022 << 52));
    (fraction, raw as i64 - 1022)
}

fn ldexp(lua: &mut Lua) -> Outcome {
    let mut x = lua.check_number(1)?;
    let mut e = i64::from(lua.check_integer(2)? as i32);
    // Steps that stay representable, so that only the last one rounds.
    while e > 1023 {
        x *= 2f64.powi(1023);
        e = (e - 1023).min(2100);
        if x.is_infinite() || x == 0.0 {
            break;
        }
    }
    while e < -1022 {
        x *= 2f64.powi(-969);
        e = (e + 969).max(-2100);
        if x == 0.0 || !x.is_finite() {
            break;
        }
    }
    let result = x * 2f64.powi(e.clamp(-1022, 1023) as i32);
    float(lua, result)
}

/// xoshiro256**.
#[derive(Clone, Copy)]
struct Random([u64; 4]);

impl Random {
    fn next(&mut self) -> u64 {
        let [s0, s1, s2, s3] = self.0;
        let s2 = s2 ^ s0;
        let s3 = s3 ^ s1;
        let result = s1.wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        self.0 = [s0 ^ s3, s1 ^ s2, s2 ^ (s1 << 17), s3.rotate_left(45)];
        result
    }

    fn seeded(first: u64, second: u64) -> Random {
        let mut random = Random([first, 0xff, second, 0]);
        for _ in 0..16 {
            random.next();
        }
        random
    }

    /// A number in `0 ..= n` from `value`, drawing again while it falls outside.
    fn project(&mut self, value: u64, n: u64) -> u64 {
        if n & n.wrapping_add(1) == 0 {
            return value & n;
        }
        let limit = u64::MAX >> n.leading_zeros();
        let mut value = value & limit;
        while value > n {
            value = self.next() & limit;
        }
        value
    }
}

fn generator(lua: &Lua) -> Value {
    lua.upvalue(1)
}

fn random(lua: &mut Lua) -> Outcome {
    let state = generator(lua);
    let Some(value) = lua.userdata_mut::<Random>(state).map(Random::next) else {
        return give(lua, Value::Nil);
    };
    let (low, up) = match lua.top() {
        0 => return float(lua, (value >> 11) as f64 * (0.5 / (1u64 << 52) as f64)),
        1 => {
            let up = lua.check_integer(1)?;
            if up == 0 {
                return give(lua, Value::Int(value as i64));
            }
            (1, up)
        }
        2 => (lua.check_integer(1)?, lua.check_integer(2)?),
        _ => return Err(lua.error_from_host("wrong number of arguments")),
    };
    if low > up {
        return Err(lua.arg_error(1, "interval is empty"));
    }
    let span = (up as u64).wrapping_sub(low as u64);
    let drawn = lua
        .userdata_mut::<Random>(state)
        .map_or(0, |r| r.project(value, span));
    give(lua, Value::Int(drawn.wrapping_add(low as u64) as i64))
}

/// Seeds from the time and the state's address, as C does.
fn fresh_seed(lua: &mut Lua) -> (u64, u64) {
    (lua.system().time() as u64, lua.entropy())
}

fn randomseed(lua: &mut Lua) -> Outcome {
    let state = generator(lua);
    let (first, second) = if lua.arg_type(1).is_none() {
        fresh_seed(lua)
    } else {
        let first = lua.check_integer(1)?;
        let second = lua.opt_integer(2, 0)?;
        (first as u64, second as u64)
    };
    if let Some(random) = lua.userdata_mut::<Random>(state) {
        *random = Random::seeded(first, second);
    }
    lua.push(Value::Int(first as i64))?;
    lua.push(Value::Int(second as i64))?;
    Ok(Action::Return(2))
}

pub(crate) fn open(lua: &mut Lua) -> Result<(), LuaError> {
    let functions: [(&str, LibFn); 29] = [
        ("abs", abs),
        ("acos", acos),
        ("asin", asin),
        ("atan", atan),
        ("ceil", ceil),
        ("cos", cos),
        ("deg", deg),
        ("exp", exp),
        ("tointeger", tointeger),
        ("floor", floor),
        ("fmod", fmod),
        ("ult", ult),
        ("log", log),
        ("max", max),
        ("min", min),
        ("modf", modf),
        ("rad", rad),
        ("sin", sin),
        ("sqrt", sqrt),
        ("tan", tan),
        ("type", kind),
        ("atan2", atan),
        ("cosh", cosh),
        ("sinh", sinh),
        ("tanh", tanh),
        ("pow", pow),
        ("frexp", frexp),
        ("ldexp", ldexp),
        ("log10", log10),
    ];
    let library = register(lua, "math", &functions)?;
    let leaves: [(&str, Leaf); 12] = [
        ("abs", abs_at_once),
        ("ceil", ceil_at_once),
        ("cos", cos_at_once),
        ("exp", exp_at_once),
        ("floor", floor_at_once),
        ("fmod", fmod_at_once),
        ("max", max_at_once),
        ("min", min_at_once),
        ("sin", sin_at_once),
        ("sqrt", sqrt_at_once),
        ("tan", tan_at_once),
        ("type", kind_at_once),
    ];
    set_leaves(lua, library, &leaves)?;
    lua.set_field(library, "pi", Value::Float(PI))?;
    lua.set_field(library, "huge", Value::Float(f64::INFINITY))?;
    lua.set_field(library, "maxinteger", Value::Int(i64::MAX))?;
    lua.set_field(library, "mininteger", Value::Int(i64::MIN))?;
    let (first, second) = fresh_seed(lua);
    let state = lua.create_userdata(Random::seeded(first, second), 32)?;
    for (name, f) in [("random", random as LibFn), ("randomseed", randomseed)] {
        let function = lua.create_function(vec![state], f)?;
        lua.set_field(library, name, function)?;
    }
    Ok(())
}
