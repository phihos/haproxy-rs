//! The fetch and converter keywords: const tables next to their code, gathered
//! here.
//! C: sample.c: sample_register_fetches, find_sample_fetch, find_sample_conv

use hap_core::ip;
use hap_core::msg;

use crate::args::{Arg, ArgType, Spec};
use crate::context::Context;
use crate::expr::ParseEnv;
use crate::late::{Objects, Proxy};
use crate::place::valid_places;
use crate::regex::Regex;
use crate::sample::{Sample, SmpType};

/// A fetch or converter function: false means there is no result.
pub type FetchFn = fn(&[Arg], &mut Sample, &mut dyn Context) -> bool;

/// Validates and rewrites arguments at parse time. The error is the text C
/// puts after "invalid args in ... : ".
pub type CheckFn = fn(&mut Vec<Arg>, &mut ParseEnv) -> Result<(), Vec<u8>>;

pub struct Fetch {
    /// For messages of the built-in ones; what a script has registered may be
    /// no UTF-8, and only [`Fetch::raw`] says what it is.
    pub name: &'static str,
    /// The name as it is looked up.
    pub raw: &'static [u8],
    pub args: Spec,
    pub check: Option<CheckFn>,
    pub output: SmpType,
    /// The sources read (`SMP_USE_*`).
    pub use_bits: u32,
    /// Places it may be used at besides those of its sources (a `val` of its own).
    also_at: u32,
    pub run: FetchFn,
}

impl Fetch {
    /// The places it may be used at (`SMP_VAL_*`).
    pub fn places(&self) -> u32 {
        valid_places(self.use_bits) | self.also_at
    }

    pub(crate) const fn also_at(mut self, places: u32) -> Fetch {
        self.also_at = places;
        self
    }
}

pub struct Conv {
    /// For messages of the built-in ones; what a script has registered may be
    /// no UTF-8, and only [`Conv::raw`] says what it is.
    pub name: &'static str,
    /// The name as it is looked up.
    pub raw: &'static [u8],
    pub args: Spec,
    pub check: Option<CheckFn>,
    pub input: SmpType,
    pub output: SmpType,
    pub run: FetchFn,
}

pub(crate) const fn new_fetch(
    name: &'static str,
    args: Spec,
    check: Option<CheckFn>,
    output: SmpType,
    use_bits: u32,
    run: FetchFn,
) -> Fetch {
    Fetch {
        name,
        raw: name.as_bytes(),
        args,
        check,
        output,
        use_bits,
        also_at: 0,
        run,
    }
}

pub(crate) const fn new_conv(
    name: &'static str,
    args: Spec,
    check: Option<CheckFn>,
    input: SmpType,
    output: SmpType,
    run: FetchFn,
) -> Conv {
    Conv {
        name,
        raw: name.as_bytes(),
        args,
        check,
        input,
        output,
        run,
    }
}

/// The arguments of a keyword, the first `min` of which are mandatory.
pub(crate) const fn spec(min: usize, types: &'static [ArgType]) -> Spec {
    Spec { min, types }
}

/// Stands for a keyword which gives nothing: the ones only declared, and those
/// Lua registers, which its states answer.
fn not_served(_: &[Arg], _: &mut Sample, _: &mut dyn Context) -> bool {
    false
}

/// A fetch that is only declared.
pub(crate) const fn later_fetch(
    name: &'static str,
    args: Spec,
    check: Option<CheckFn>,
    output: SmpType,
    use_bits: u32,
) -> Fetch {
    new_fetch(name, args, check, output, use_bits, not_served)
}

/// Every fetch keyword.
pub fn fetches() -> impl Iterator<Item = &'static Fetch> {
    crate::fetch::TABLES.iter().copied().flatten()
}

/// Every converter keyword.
pub fn converters() -> impl Iterator<Item = &'static Conv> {
    crate::conv::TABLES.iter().copied().flatten()
}

pub fn find_fetch(name: &[u8]) -> Option<&'static Fetch> {
    fetches().find(|f| f.raw == name)
}

pub fn find_conv(name: &[u8]) -> Option<&'static Conv> {
    converters().find(|c| c.raw == name)
}

/// What names the keywords scripts register (`core.register_fetches`, `core.register_converters`).
pub const LUA_PREFIX: &str = "lua.";

/// The arguments of a registered keyword: twelve strings, none needed (`ARG12(0, STR, ...)`).
const LUA_ARGS: Spec = Spec {
    min: 0,
    types: &[ArgType::Str; 12],
};

/// The keywords whose names are only known once the scripts are loaded. Each name is kept once for as long as
/// the process runs, as C keeps what it registers.
#[derive(Debug, Default, Clone)]
pub struct Keywords {
    fetches: Vec<&'static Fetch>,
    convs: Vec<&'static Conv>,
}

/// `lua.<name>`, kept for good: as text and as it is.
fn lua_name(name: &[u8]) -> (&'static str, &'static [u8]) {
    let raw = [LUA_PREFIX.as_bytes(), name].concat();
    let text = String::from_utf8_lossy(&raw).into_owned();
    (
        Box::leak(text.into_boxed_str()),
        Box::leak(raw.into_boxed_slice()),
    )
}

impl Keywords {
    pub fn fetches(&self) -> &[&'static Fetch] {
        &self.fetches
    }

    pub fn converters(&self) -> &[&'static Conv] {
        &self.convs
    }

    /// The fetch `name`, registered or built in.
    pub fn find_fetch(&self, name: &[u8]) -> Option<&'static Fetch> {
        find_fetch(name).or_else(|| {
            let found = self.fetches.iter().find(|f| f.raw == name);
            found.copied()
        })
    }

    pub fn find_conv(&self, name: &[u8]) -> Option<&'static Conv> {
        find_conv(name).or_else(|| {
            let found = self.convs.iter().find(|c| c.raw == name);
            found.copied()
        })
    }

    /// The fetch a script registered as `name` (without `lua.`), which the context runs
    /// ([`Context::lua_fetch`]).
    pub fn add_lua_fetch(&mut self, name: &[u8]) {
        let found = |f: &&Fetch| f.raw.strip_prefix(b"lua.") == Some(name);
        if self.fetches.iter().any(found) {
            return;
        }
        // C: it says HTTP, though it serves TCP rules too.
        let (text, raw) = lua_name(name);
        let mut fetch = new_fetch(
            text,
            LUA_ARGS,
            None,
            SmpType::Str,
            crate::place::use_::HTTP_ANY,
            not_served,
        );
        fetch.raw = raw;
        self.fetches.push(Box::leak(Box::new(fetch)));
    }

    pub fn add_lua_conv(&mut self, name: &[u8]) {
        let found = |c: &&Conv| c.raw.strip_prefix(b"lua.") == Some(name);
        if self.convs.iter().any(found) {
            return;
        }
        let (text, raw) = lua_name(name);
        let mut conv = new_conv(text, LUA_ARGS, None, SmpType::Str, SmpType::Str, not_served);
        conv.raw = raw;
        self.convs.push(Box::leak(Box::new(conv)));
    }
}

/// What is wrong with one of the values given to a keyword.
#[derive(Debug, PartialEq, Eq)]
pub struct ArgFault {
    /// Counted from 0.
    pub at: usize,
    pub message: Vec<u8>,
}

/// The type of a value as a script gives it.
fn given_name(value: &Arg) -> &'static str {
    match value {
        Arg::Sint(_) => "integer",
        _ => "string",
    }
}

fn len_to_mask4(len: i64) -> std::net::Ipv4Addr {
    let bits = match len {
        ..=0 => 0,
        32.. => u32::MAX,
        len => u32::MAX << (32 - len),
    };
    bits.into()
}

fn len_to_mask6(len: i64) -> std::net::Ipv6Addr {
    let bits = match len {
        ..=0 => 0,
        128.. => u128::MAX,
        len => u128::MAX << (128 - len),
    };
    bits.into()
}

/// The argument list of a keyword called by a script, from the integers and strings it gave
/// (`hlua_lua2arg_check`). `own` is the proxy of the rules, which `objects` knows like the others; a server is
/// written `backend/server` in the result.
pub fn args_from_values(
    spec: Spec,
    given: Vec<Arg>,
    own: Proxy<'_>,
    objects: &dyn Objects,
) -> Result<Vec<Arg>, ArgFault> {
    // Each value is made what the keyword takes in its place.
    let mut args = given;
    let mut at = 0;
    loop {
        let fault = |message: &[u8]| {
            Err(ArgFault {
                at,
                message: message.to_vec(),
            })
        };
        let kind = spec.types.get(at).copied();
        if at == args.len() {
            if at >= spec.min {
                return Ok(args);
            }
            // Only the first may be left out: it then means the proxy of the rules.
            let own_name = || Arg::Str(own.name.to_vec());
            match (at, kind) {
                (0, Some(ArgType::Fe)) if own.frontend => args.push(own_name()),
                (0, Some(ArgType::Be)) if own.backend => args.push(own_name()),
                (0, Some(ArgType::Tab)) if objects.has_table(own.name) => {
                    args.push(own_name());
                }
                _ => return fault(b"Mandatory argument expected"),
            }
            return Ok(args);
        }
        let Some(kind) = kind else {
            return fault(b"Last argument expected");
        };
        let value = std::mem::take(&mut args[at]);
        let room = match &value {
            Arg::Str(text) => text.len() as u64 + 1,
            _ => 0,
        };
        let given = given_name(&value);
        // A string argument keeps what is after a NUL, as C's buffer does; a name is read up to it.
        let (value, text) = match value {
            Arg::Str(mut text) => {
                if kind != ArgType::Str {
                    text.truncate(text.iter().position(|&c| c == 0).unwrap_or(text.len()));
                }
                (Arg::Empty, Some(text))
            }
            other => (other, None),
        };
        let value = match (kind, text) {
            (ArgType::Sint | ArgType::Time | ArgType::Size, None) => value,
            (ArgType::Sint | ArgType::Time | ArgType::Size, Some(_)) => {
                return fault(b"integer expected");
            }
            // C: len2mask4() and len2mask6() take an int.
            (ArgType::Mask4, None) => Arg::Ipv4(len_to_mask4(i64::from(value_of(&value) as i32))),
            (ArgType::Mask4, Some(text)) => match ip::parse_mask4(&text) {
                Some(mask) => Arg::Ipv4(mask),
                None => return fault(b"invalid IPv4 mask"),
            },
            (ArgType::Mask6, None) => Arg::Ipv6(len_to_mask6(i64::from(value_of(&value) as i32))),
            (ArgType::Mask6, Some(text)) => match ip::parse_mask6(&text) {
                Some(mask) => Arg::Ipv6(mask),
                None => return fault(b"invalid IPv6 mask"),
            },
            // C refuses the addresses which are valid. Of the others it keeps what the place held, which is
            // that of a string: the room of its buffer, one more than the length. The rest of an IPv6
            // address is a pointer there, and zeros here.
            (ArgType::Ipv4, Some(text)) => match ip::parse_ipv4(&text) {
                Some(_) => return fault(b"invalid IPv4 address"),
                None => {
                    let [a, b, c, d, ..] = room.to_le_bytes();
                    Arg::Ipv4([a, b, c, d].into())
                }
            },
            (ArgType::Ipv6, Some(text)) => match ip::parse_ipv6(&text) {
                Some(_) => return fault(b"invalid IPv6 address"),
                None => Arg::Ipv6((u128::from(room.swap_bytes()) << 64).into()),
            },
            (ArgType::Str, None) => return fault(b"unable to duplicate string arg"),
            (
                ArgType::Fe
                | ArgType::Be
                | ArgType::Tab
                | ArgType::Srv
                | ArgType::Usr
                | ArgType::Reg
                | ArgType::Ipv4
                | ArgType::Ipv6,
                None,
            ) => return fault(b"string expected"),
            (ArgType::Str, Some(text)) => Arg::Str(text),
            (ArgType::Fe, Some(name)) if objects.has_frontend(&name) => Arg::Str(name),
            (ArgType::Fe, Some(_)) => return fault(b"frontend doesn't exist"),
            (ArgType::Be, Some(name)) if objects.has_backend(&name) => Arg::Str(name),
            (ArgType::Be, Some(_)) => return fault(b"backend doesn't exist"),
            (ArgType::Tab, Some(name)) if objects.has_table(&name) => Arg::Str(name),
            (ArgType::Tab, Some(_)) => return fault(b"table doesn't exist"),
            (ArgType::Srv, Some(name)) => {
                let (backend, server) = match name.iter().rposition(|&c| c == b'/') {
                    Some(slash) => {
                        let backend = &name[..slash];
                        if !objects.has_backend(backend) {
                            return fault(b"backend doesn't exist");
                        }
                        (backend, &name[slash + 1..])
                    }
                    None => (own.name, &name[..]),
                };
                if !objects.has_server(backend, server) {
                    return fault(b"server doesn't exist");
                }
                Arg::Str([backend, b"/", server].concat())
            }
            (ArgType::Usr, Some(name)) if objects.has_userlist(&name) => Arg::Str(name),
            (ArgType::Usr, Some(name)) => {
                return fault(&msg!("unable to find userlist '{}'", name));
            }
            // Flags are only known once the keyword's own check has run.
            (ArgType::Reg, Some(source)) => match Regex::new(&source, false) {
                Ok(regex) => Arg::Regex(std::sync::Arc::new(regex)),
                Err(error) => {
                    return fault(&msg!("error compiling regex '{}' : '{}'", source, error));
                }
            },
            (ArgType::Id | ArgType::PbufFnum, _) => {
                let wanted = if kind == ArgType::Id {
                    "identifier"
                } else {
                    "Protocol buffers field number"
                };
                return fault(&msg!("'{}' expected, got '{}'", wanted, given));
            }
        };
        args[at] = value;
        at += 1;
    }
}

fn value_of(value: &Arg) -> i64 {
    match value {
        Arg::Sint(value) => *value,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct OneBackend;

    impl Objects for OneBackend {
        fn has_backend(&self, name: &[u8]) -> bool {
            name == b"be"
        }
        fn has_server(&self, backend: &[u8], server: &[u8]) -> bool {
            backend == b"be" && server == b"s1"
        }
    }

    fn convert(spec: Spec, given: &[Arg]) -> Result<Vec<Arg>, ArgFault> {
        let own = Proxy {
            name: b"be",
            defaults: false,
            frontend: false,
            backend: true,
        };
        args_from_values(spec, given.to_vec(), own, &OneBackend)
    }

    #[test]
    fn names_of_scripts_keep_their_bytes() {
        let mut keywords = Keywords::default();
        for name in [&b"\xe9"[..], b"\xea", b"\xe9"] {
            keywords.add_lua_fetch(name);
            keywords.add_lua_conv(name);
        }
        assert_eq!(keywords.fetches().len(), 2);
        assert_eq!(keywords.converters().len(), 2);
        let fetch = keywords.find_fetch(b"lua.\xea").expect("registered");
        assert_eq!(fetch.raw, b"lua.\xea");
        assert!(keywords.find_conv(b"lua.\xe9").is_some());
        assert!(keywords.find_fetch(b"lua.\xeb").is_none());
    }

    #[test]
    fn what_scripts_give_is_taken_as_c_takes_it() {
        let spec = find_conv(b"iif").expect("iif").args;
        let text = |t: &[u8]| Arg::Str(t.to_vec());
        let list = convert(spec, &[text(b"\0x"), text(b"b")]).expect("strings");
        assert!(matches!(&list[..], [Arg::Str(a), _] if a == b"\0x"));
        let spec = find_fetch(b"ipv4").expect("ipv4").args;
        let list = convert(spec, &[text(b"58")]).expect("no address");
        assert!(matches!(list[..], [Arg::Ipv4(a)] if a.octets() == [3, 0, 0, 0]));
        assert!(convert(spec, &[text(b"1.2.3.4\0")]).is_err());
        let spec = find_conv(b"ipmask").expect("ipmask").args;
        let list = convert(spec, &[Arg::Sint((1 << 32) + 8)]).expect("cut to an int");
        assert!(matches!(list[..], [Arg::Ipv4(a)] if a.octets() == [255, 0, 0, 0]));
    }

    #[test]
    fn values_of_scripts() {
        let spec = find_conv(b"ipmask").expect("ipmask").args;
        let fault = |given: &[Arg]| match convert(spec, given) {
            Ok(_) => String::new(),
            Err(e) => format!("{} {}", e.at, String::from_utf8_lossy(&e.message)),
        };
        assert_eq!(fault(&[]), "0 Mandatory argument expected");
        assert_eq!(fault(&[Arg::Str(b"x".to_vec())]), "0 invalid IPv4 mask");
        let three = [Arg::Sint(1), Arg::Sint(2), Arg::Sint(3)];
        assert_eq!(fault(&three), "2 Last argument expected");
        assert!(matches!(
            convert(spec, &[Arg::Sint(24)]).as_deref(),
            Ok([Arg::Ipv4(mask)]) if mask.octets() == [255, 255, 255, 0]
        ));

        let spec = find_fetch(b"srv_conn").expect("srv_conn").args;
        for name in [&b"s1"[..], b"be/s1"] {
            let list = convert(spec, &[Arg::Str(name.to_vec())]).expect("server");
            assert!(matches!(&list[..], [Arg::Str(full)] if full == b"be/s1"));
        }
        let spec = find_fetch(b"be_conn").expect("be_conn").args;
        assert!(matches!(convert(spec, &[]).as_deref(), Ok([Arg::Str(n)]) if n == b"be"));
        let spec = find_fetch(b"fe_conn").expect("fe_conn").args;
        assert!(convert(spec, &[]).is_err());
    }

    #[test]
    fn registered_names() {
        let mut keywords = Keywords::default();
        keywords.add_lua_fetch(b"x");
        keywords.add_lua_fetch(b"x");
        keywords.add_lua_conv(b"x");
        assert_eq!(keywords.fetches().len(), 1);
        assert!(keywords.find_fetch(b"lua.x").is_some());
        assert!(keywords.find_fetch(b"path").is_some());
        assert!(keywords.find_conv(b"lua.x").is_some());
        assert!(keywords.find_fetch(b"lua.y").is_none());
    }

    #[test]
    fn names_are_unique() {
        let mut names: Vec<&str> = fetches().map(|f| f.name).collect();
        let count = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count);
        let mut names: Vec<&str> = converters().map(|c| c.name).collect();
        let count = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count);
    }
}
