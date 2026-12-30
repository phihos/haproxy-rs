//! `string.format`: the conversions of C's `printf` with the flags `lstrlib.c` lets through.

use std::io::Write;
use std::sync::Arc;

use crate::error::LuaError;
use crate::stdlib::buffer::Buffer;
use crate::stdlib::task::{self, Request, Task};
use crate::value::Value;
use crate::vm::{Action, Lua};

type Outcome = Result<Action, LuaError>;

/// Flags, width and precision `getformat` collects.
const SPEC_CHARS: &[u8] = b"-+#0 123456789.";

/// A conversion specification.
#[derive(Default, Clone, Copy)]
pub(crate) struct Spec {
    pub left: bool,
    pub plus: bool,
    pub space: bool,
    pub alternate: bool,
    pub zero: bool,
    pub width: usize,
    pub precision: Option<usize>,
}

impl Spec {
    /// Reads `flags width .precision` if it is exactly that, with only these flags.
    fn parse(text: &[u8], flags: &[u8], with_precision: bool) -> Option<Spec> {
        let mut spec = Spec::default();
        let mut rest = text;
        while let Some((&c, tail)) = rest.split_first()
            && flags.contains(&c)
        {
            match c {
                b'-' => spec.left = true,
                b'+' => spec.plus = true,
                b' ' => spec.space = true,
                b'#' => spec.alternate = true,
                _ => spec.zero = true,
            }
            rest = tail;
        }
        let two_digits = |rest: &mut &[u8]| {
            let mut n = 0;
            for _ in 0..2 {
                let Some((&c @ b'0'..=b'9', tail)) = rest.split_first() else {
                    break;
                };
                n = n * 10 + usize::from(c - b'0');
                *rest = tail;
            }
            n
        };
        if rest.first() != Some(&b'0') {
            spec.width = two_digits(&mut rest);
            if with_precision && rest.first() == Some(&b'.') {
                rest = &rest[1..];
                spec.precision = Some(two_digits(&mut rest));
            }
        }
        rest.is_empty().then_some(spec)
    }

    /// `sign` and `prefix` go before the zeros that fill the width, `body` after them.
    fn pad(&self, sign: &[u8], body: &[u8], zeros: bool) -> Vec<u8> {
        let fill = self.width.saturating_sub(sign.len() + body.len());
        let mut out = Vec::with_capacity(sign.len() + body.len() + fill);
        if self.left {
            out.extend_from_slice(sign);
            out.extend_from_slice(body);
            out.resize(out.len() + fill, b' ');
        } else if zeros && self.zero {
            out.extend_from_slice(sign);
            out.resize(out.len() + fill, b'0');
            out.extend_from_slice(body);
        } else {
            out.resize(fill, b' ');
            out.extend_from_slice(sign);
            out.extend_from_slice(body);
        }
        out
    }

    fn sign(&self, negative: bool) -> &'static [u8] {
        match () {
            () if negative => b"-",
            () if self.plus => b"+",
            () if self.space => b" ",
            () => b"",
        }
    }

    /// `%d`, `%u`, `%o`, `%x`, `%X`.
    pub(crate) fn integer(&self, conversion: u8, value: i64) -> Vec<u8> {
        let signed = matches!(conversion, b'd' | b'i');
        let magnitude = if signed {
            value.unsigned_abs()
        } else {
            value as u64
        };
        let mut digits = match conversion {
            b'o' => format!("{magnitude:o}"),
            b'x' => format!("{magnitude:x}"),
            b'X' => format!("{magnitude:X}"),
            _ => magnitude.to_string(),
        };
        if let Some(precision) = self.precision {
            if precision == 0 && magnitude == 0 {
                digits.clear();
            }
            while digits.len() < precision {
                digits.insert(0, '0');
            }
        }
        if self.alternate && conversion == b'o' && !digits.starts_with('0') {
            digits.insert(0, '0');
        }
        let mut sign = if signed { self.sign(value < 0) } else { b"" };
        if self.alternate && magnitude != 0 {
            match conversion {
                b'x' => sign = b"0x",
                b'X' => sign = b"0X",
                _ => {}
            }
        }
        self.pad(sign, digits.as_bytes(), self.precision.is_none())
    }

    /// `%e`, `%f`, `%g`, `%a` and their upper case forms.
    pub(crate) fn float(&self, conversion: u8, value: f64) -> Vec<u8> {
        let upper = conversion.is_ascii_uppercase();
        let sign = self.sign(value.is_sign_negative());
        let magnitude = value.abs();
        let (mut prefix, mut body, finite) = if !magnitude.is_finite() {
            let name = if magnitude.is_nan() { "nan" } else { "inf" };
            (Vec::new(), name.to_string(), false)
        } else {
            match conversion.to_ascii_lowercase() {
                b'e' => (
                    Vec::new(),
                    exponential(magnitude, self.precision.unwrap_or(6), self.alternate),
                    true,
                ),
                b'f' => (
                    Vec::new(),
                    fixed(magnitude, self.precision.unwrap_or(6), self.alternate),
                    true,
                ),
                b'g' => (Vec::new(), general(magnitude, self), true),
                _ => (
                    b"0x".to_vec(),
                    hexadecimal(magnitude, self.precision, self.alternate),
                    true,
                ),
            }
        };
        if upper {
            body.make_ascii_uppercase();
            prefix.make_ascii_uppercase();
        }
        let sign = [sign, &prefix].concat();
        self.pad(&sign, body.as_bytes(), finite)
    }

    /// `%s` and `%c`: cut to the precision, filled with spaces.
    pub(crate) fn text(&self, value: &[u8]) -> Vec<u8> {
        let cut = self.precision.map_or(value.len(), |p| p.min(value.len()));
        self.pad(b"", &value[..cut], false)
    }
}

fn fixed(x: f64, precision: usize, alternate: bool) -> String {
    let mut s = format!("{x:.precision$}");
    if alternate && precision == 0 {
        s.push('.');
    }
    s
}

/// The mantissa and the decimal exponent of `x` rounded to `precision` digits after the point.
fn split_exponential(x: f64, precision: usize) -> (String, i32) {
    let s = format!("{x:.precision$e}");
    let (mantissa, exponent) = s.split_once('e').unwrap_or((&s, "0"));
    (mantissa.to_string(), exponent.parse().unwrap_or(0))
}

fn with_exponent(mut mantissa: String, exponent: i32) -> String {
    let sign = if exponent < 0 { '-' } else { '+' };
    mantissa.push('e');
    mantissa.push(sign);
    mantissa.push_str(&format!("{:02}", exponent.unsigned_abs()));
    mantissa
}

fn exponential(x: f64, precision: usize, alternate: bool) -> String {
    let (mut mantissa, exponent) = split_exponential(x, precision);
    if alternate && precision == 0 {
        mantissa.push('.');
    }
    with_exponent(mantissa, exponent)
}

fn general(x: f64, spec: &Spec) -> String {
    let precision = match spec.precision {
        None => 6,
        Some(0) => 1,
        Some(p) => p,
    };
    let (mut mantissa, exponent) = split_exponential(x, precision - 1);
    let scientific = exponent < -4 || exponent >= precision as i32;
    if !scientific {
        let decimals = (precision as i32 - 1 - exponent).max(0) as usize;
        mantissa = format!("{x:.decimals$}");
    }
    if spec.alternate {
        if !mantissa.contains('.') {
            mantissa.push('.');
        }
    } else if mantissa.contains('.') {
        let kept = mantissa.trim_end_matches('0').trim_end_matches('.').len();
        mantissa.truncate(kept);
    }
    if scientific {
        with_exponent(mantissa, exponent)
    } else {
        mantissa
    }
}

/// `%a` without the `0x`, as glibc writes a double: one digit before the point, the leading bit for normal numbers.
fn hexadecimal(x: f64, precision: Option<usize>, alternate: bool) -> String {
    let bits = x.to_bits();
    let raw = (bits >> 52) & 0x7ff;
    let mut fraction = bits & ((1 << 52) - 1);
    let mut lead = u64::from(raw != 0);
    let exponent = match raw {
        0 if fraction == 0 => 0,
        0 => -1022,
        _ => raw as i32 - 1023,
    };
    const DIGITS: usize = 13;
    let shown = precision.map_or(DIGITS, |p| p.min(DIGITS));
    if shown < DIGITS {
        // Round to even.
        let drop = 4 * (DIGITS - shown) as u32;
        let rest = fraction & ((1 << drop) - 1);
        let half = 1 << (drop - 1);
        let mut kept = (lead << (52 - drop)) | (fraction >> drop);
        if rest > half || (rest == half && kept & 1 == 1) {
            kept += 1;
        }
        lead = kept >> (52 - drop);
        fraction = (kept << drop) & ((1 << 52) - 1);
    }
    let all = format!("{fraction:013x}");
    let digits = match precision {
        None => all.trim_end_matches('0').to_string(),
        Some(p) => {
            let mut d = all[..shown].to_string();
            d.extend(std::iter::repeat_n('0', p - shown));
            d
        }
    };
    let point = if !digits.is_empty() || alternate {
        "."
    } else {
        ""
    };
    format!("{lead}{point}{digits}p{exponent:+}")
}

/// `%q` of a string: a literal that `load` reads back.
fn quoted(lua: &mut Lua, out: &mut Buffer, s: &[u8]) -> Result<(), LuaError> {
    out.push_byte(lua, b'"')?;
    for (i, &c) in s.iter().enumerate() {
        match c {
            b'"' | b'\\' | b'\n' => {
                out.push_byte(lua, b'\\')?;
                out.push_byte(lua, c)?;
            }
            _ if c.is_ascii_control() => {
                let next_is_digit = s.get(i + 1).is_some_and(u8::is_ascii_digit);
                let text = if next_is_digit {
                    format!("\\{c:03}")
                } else {
                    format!("\\{c}")
                };
                out.push(lua, text.as_bytes())?;
            }
            _ => out.push_byte(lua, c)?,
        }
    }
    out.push_byte(lua, b'"')
}

/// A number or other value as a literal (`addliteral`).
fn literal(lua: &mut Lua, out: &mut Buffer, index: usize) -> Result<Option<Value>, LuaError> {
    match lua.arg(index) {
        Value::Str(_) => {
            let s = lua.check_bytes(index)?;
            quoted(lua, out, &s)?;
        }
        Value::Int(i) => {
            let text = if i == i64::MIN {
                format!("0x{i:x}")
            } else {
                i.to_string()
            };
            out.push(lua, text.as_bytes())?;
        }
        Value::Float(f) => {
            let text = if f == f64::INFINITY {
                b"1e9999".to_vec()
            } else if f == f64::NEG_INFINITY {
                b"-1e9999".to_vec()
            } else if f.is_nan() {
                b"(0/0)".to_vec()
            } else {
                Spec::default().float(b'a', f)
            };
            out.push(lua, &text)?;
        }
        v @ (Value::Nil | Value::Bool(_)) => return Ok(Some(v)),
        _ => return Err(lua.arg_error(index, "value has no literal form")),
    }
    Ok(None)
}

/// What an argument's string conversion is for.
#[derive(Clone, Copy)]
enum Waiting {
    Nothing,
    /// `%s` with this specification, the form for errors, and the argument.
    String(Option<Spec>, bool),
    /// `%q` of nil or a boolean.
    Literal,
}

struct Format {
    format: Arc<[u8]>,
    at: usize,
    arg: usize,
    top: usize,
    out: Buffer,
    waiting: Waiting,
    /// The specification of the `%s` being converted, and its text.
    form: Vec<u8>,
}

fn address(lua: &mut Lua, value: Value) -> Option<Vec<u8>> {
    match value {
        Value::Nil | Value::Bool(_) | Value::Int(_) | Value::Float(_) => None,
        Value::LightUserData(0) => None,
        _ => Some(lua.address_text(value)),
    }
}

impl Format {
    /// Appends the string `%s` asked for.
    fn add_string(&mut self, lua: &mut Lua, text: Value) -> Result<(), LuaError> {
        let text = super::shared(lua, text);
        let Waiting::String(spec, simple) = self.waiting else {
            return Ok(());
        };
        if simple {
            return self.out.push(lua, &text);
        }
        if text.contains(&0) {
            return Err(lua.arg_error(self.arg, "string contains zeros"));
        }
        let Some(spec) = spec else {
            return Err(self.invalid_specification(lua));
        };
        if !self.form.contains(&b'.') && text.len() >= 100 {
            self.out.push(lua, &text)
        } else {
            self.out.push(lua, &spec.text(&text))
        }
    }

    /// `%d` without flags, width or precision, which needs no string of its own.
    fn push_plain(&mut self, lua: &mut Lua, value: i64) -> Result<(), LuaError> {
        let mut digits = [0; 20];
        let mut left = &mut digits[..];
        // Twenty bytes hold every integer.
        let _ = write!(left, "{value}");
        let length = 20 - left.len();
        self.out.push(lua, &digits[..length])
    }

    fn invalid_specification(&self, lua: &mut Lua) -> LuaError {
        let form = crate::vm::debug::c_text(&self.form);
        lua.error_from_host(format!("invalid conversion specification: '{form}'"))
    }

    fn spec(&self, lua: &mut Lua, flags: &[u8], precision: bool) -> Result<Spec, LuaError> {
        Spec::parse(&self.form[1..self.form.len() - 1], flags, precision)
            .ok_or_else(|| self.invalid_specification(lua))
    }

    /// One conversion; a request when an argument must be turned into a string first.
    fn convert(&mut self, lua: &mut Lua, conversion: u8) -> Result<Option<Request>, LuaError> {
        let arg = self.arg;
        match conversion {
            b'c' => {
                let spec = self.spec(lua, b"-", false)?;
                let c = lua.check_integer(arg)? as u8;
                self.out.push(lua, &spec.text(&[c]))?;
            }
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' => {
                let flags: &[u8] = match conversion {
                    b'd' | b'i' => b"-+0 ",
                    b'u' => b"-0",
                    _ => b"-#0",
                };
                let value = lua.check_integer(arg)?;
                if self.form.len() == 2 && matches!(conversion, b'd' | b'i') {
                    self.push_plain(lua, value)?;
                } else {
                    let spec = self.spec(lua, flags, true)?;
                    self.out.push(lua, &spec.integer(conversion, value))?;
                }
            }
            b'a' | b'A' => {
                let spec = self.spec(lua, b"-+#0 ", true)?;
                let value = lua.check_number(arg)?;
                self.out.push(lua, &spec.float(conversion, value))?;
            }
            b'f' | b'e' | b'E' | b'g' | b'G' => {
                let value = lua.check_number(arg)?;
                let spec = self.spec(lua, b"-+#0 ", true)?;
                self.out.push(lua, &spec.float(conversion, value))?;
            }
            b'p' => {
                let value = lua.arg(arg);
                let spec = self.spec(lua, b"-", false)?;
                let text = address(lua, value).unwrap_or_else(|| b"(null)".to_vec());
                self.out.push(lua, &spec.text(&text))?;
            }
            b'q' => {
                if self.form.len() != 2 {
                    return Err(lua.error_from_host("specifier '%q' cannot have modifiers"));
                }
                if let Some(value) = literal(lua, &mut self.out, arg)? {
                    self.waiting = Waiting::Literal;
                    self.out.hold(lua)?;
                    return Ok(Some(Request::ToString(value)));
                }
            }
            b's' => {
                let simple = self.form.len() == 2;
                let spec = Spec::parse(&self.form[1..self.form.len() - 1], b"-", true);
                self.waiting = Waiting::String(spec, simple);
                self.out.hold(lua)?;
                return Ok(Some(Request::ToString(lua.arg(arg))));
            }
            _ => {
                let form = crate::vm::debug::c_text(&self.form);
                return Err(lua.error_from_host(format!("invalid conversion '{form}' to 'format'")));
            }
        }
        Ok(None)
    }
}

impl Task for Format {
    fn step(&mut self, lua: &mut Lua, answer: Value) -> Result<Request, LuaError> {
        match self.waiting {
            Waiting::Nothing => {}
            Waiting::Literal => {
                let text = super::shared(lua, answer);
                self.out.push(lua, &text)?;
            }
            Waiting::String(..) => self.add_string(lua, answer)?,
        }
        self.waiting = Waiting::Nothing;
        let format = self.format.clone();
        while self.at < format.len() {
            let rest = &format[self.at..];
            if rest[0] != b'%' {
                let run = rest.iter().position(|&c| c == b'%').unwrap_or(rest.len());
                self.out.push(lua, &rest[..run])?;
                self.at += run;
                continue;
            }
            if rest.get(1) == Some(&b'%') {
                self.out.push_byte(lua, b'%')?;
                self.at += 2;
                continue;
            }
            self.arg += 1;
            if self.arg > self.top {
                return Err(lua.arg_error(self.arg, "no value"));
            }
            let rest = &rest[1..];
            let span = rest.iter().take_while(|c| SPEC_CHARS.contains(c)).count();
            // The conversion character counts too.
            if span + 1 >= 22 {
                return Err(lua.error_from_host("invalid format (too long)"));
            }
            // Past the end, C reads the terminator.
            let conversion = rest.get(span).copied().unwrap_or(0);
            self.form.clear();
            self.form.push(b'%');
            self.form.extend_from_slice(&rest[..span]);
            self.form.push(conversion);
            self.at = (self.at + span + 2).min(format.len());
            lua.work(4);
            if let Some(request) = self.convert(lua, conversion)? {
                return Ok(request);
            }
        }
        let result = self.out.string(lua)?;
        lua.push(result)?;
        Ok(Request::Done(1))
    }
}

pub(super) fn format(lua: &mut Lua) -> Outcome {
    let format = lua.check_bytes(1)?;
    let top = lua.top();
    let out = Buffer::with_slot(lua)?;
    task::run(
        lua,
        Format {
            format,
            at: 0,
            arg: 1,
            top,
            out,
            waiting: Waiting::Nothing,
            form: Vec::new(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn float(spec: &str, x: f64) -> String {
        let (text, conversion) = spec.as_bytes().split_at(spec.len() - 1);
        let spec = Spec::parse(text, b"-+#0 ", true).unwrap();
        String::from_utf8(spec.float(conversion[0], x)).unwrap()
    }

    #[test]
    fn floats_as_printf_writes_them() {
        assert_eq!(float("g", 0.0001), "0.0001");
        assert_eq!(float("g", 0.00001), "1e-05");
        assert_eq!(float(".3g", 1234.5), "1.23e+03");
        assert_eq!(float("#g", 1.0), "1.00000");
        assert_eq!(float("10.2e", -1.005), " -1.00e+00");
        assert_eq!(float("a", 1.0), "0x1p+0");
        assert_eq!(float("a", 0.1), "0x1.999999999999ap-4");
        assert_eq!(float(".1a", 1.96875), "0x2.0p+0");
        assert_eq!(float("+05.1f", f64::INFINITY), " +inf");
    }

    #[test]
    fn integers_as_printf_writes_them() {
        let spec = Spec::parse(b"+08", b"-+0 ", true).unwrap();
        assert_eq!(spec.integer(b'd', 42), b"+0000042");
        let spec = Spec::parse(b"#08.3", b"-#0", true).unwrap();
        assert_eq!(spec.integer(b'x', 10), b"   0x00a");
        assert!(Spec::parse(b"#", b"-+0 ", true).is_none());
        assert!(Spec::parse(b"100", b"-", true).is_none());
    }
}
