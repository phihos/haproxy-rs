//! The names of the addresses a trace holds.

use std::io::Read as _;
use std::sync::OnceLock;

use object::{Object as _, ObjectSection as _, ObjectSymbol as _, ReadCache, ReadRef, SymbolKind};

use super::modules::{Loaded, loaded};

/// One line of a trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Where the call returns to; of the innermost one, where it was.
    pub address: u64,
    /// The bytes of code before that address.
    pub before: [Option<u8>; 8],
    /// `function+0x84/0x40d`, as far as it is known.
    pub symbol: String,
    /// The function the call just before the address goes to, if its
    /// instruction says so.
    pub callee: Option<String>,
}

/// A function: where it starts, its size and its name in the file.
type Function = (u64, u64, &'static str);

/// The section where a stripped file has its symbols: an ELF file with a
/// symbol table, compressed with xz.
const DEBUG_DATA: &str = ".gnu_debugdata";

/// Whether the running program names its functions, in a symbol table or in
/// [`DEBUG_DATA`] (`MINIDEBUG`). Only the file's headers are looked at.
pub fn has_symbols() -> bool {
    fn names<'a, R: ReadRef<'a>>(data: R) -> bool {
        object::File::parse(data).is_ok_and(|file| {
            file.section_by_name(".symtab").is_some() || file.section_by_name(DEBUG_DATA).is_some()
        })
    }
    // What a trace would read is there also after a `chroot`.
    if let Some(program) = super::modules::known().and_then(|m| m.objects.first()) {
        return names(program.image);
    }
    std::fs::File::open("/proc/self/exe").is_ok_and(|file| names(&ReadCache::new(file)))
}

/// The functions a symbol names, if it does.
fn function(symbol: object::Symbol<'static, '_>) -> Option<Function> {
    if symbol.kind() != SymbolKind::Text || symbol.address() == 0 {
        return None;
    }
    Some((symbol.address(), symbol.size(), symbol.name().ok()?))
}

/// The functions [`DEBUG_DATA`] names, which stays in memory for them.
fn compressed_functions(compressed: &[u8]) -> Option<Vec<Function>> {
    let mut plain = Vec::new();
    lzma_rust2::XzReader::new(compressed, false)
        .read_to_end(&mut plain)
        .ok()?;
    let file = object::File::parse(&*plain.leak()).ok()?;
    Some(file.symbols().filter_map(function).collect())
}

/// The functions of an object, by address.
fn functions(object: &Loaded) -> Vec<Function> {
    let Ok(file) = object::File::parse(object.image) else {
        return Vec::new();
    };
    let mut functions: Vec<Function> = file.symbols().filter_map(function).collect();
    if functions.is_empty() {
        let compressed = file.section_by_name(DEBUG_DATA);
        let compressed = compressed.and_then(|section| section.data().ok());
        functions = compressed
            .and_then(compressed_functions)
            .unwrap_or_default();
    }
    if functions.is_empty() {
        // A stripped file names what it offers to others.
        functions = file.dynamic_symbols().filter_map(function).collect();
    }
    functions.sort_unstable_by_key(|f| (f.0, f.1));
    functions
}

fn tables() -> &'static [Vec<Function>] {
    static TABLES: OnceLock<Vec<Vec<Function>>> = OnceLock::new();
    TABLES.get_or_init(|| loaded().objects.iter().map(functions).collect())
}

/// The object `address` is code of, with its place in the list.
fn object_of(address: u64) -> Option<(usize, &'static Loaded)> {
    loaded()
        .objects
        .iter()
        .enumerate()
        .find(|(_, o)| o.code.iter().any(|c| c.contains(&address)))
}

/// The function which `address`, moved back by the bias, is in.
fn find(table: &[Function], address: u64) -> Option<Function> {
    let at = table.partition_point(|f| f.0 <= address).checked_sub(1)?;
    let found @ (start, size, _) = table[at];
    (address == start || address - start < size).then_some(found)
}

/// The part of an object's file name between the last `/` and the first `.`.
fn object_name(name: &[u8]) -> String {
    let base = name.rsplit(|&b| b == b'/').next().unwrap_or(name);
    let base = base.split(|&b| b == b'.').next().unwrap_or(base);
    String::from_utf8_lossy(base).into_owned()
}

/// Generic functions have names of any length; this much of one is shown.
const LONGEST: usize = 240;

/// A symbol as it is written in the source, without its hash.
fn demangle(name: &str) -> String {
    let full = format!("{:#}", rustc_demangle::demangle(name));
    let length = full.chars().count();
    if length <= LONGEST {
        return full;
    }
    let head: String = full.chars().take(LONGEST / 2).collect();
    let tail: String = full.chars().skip(length - LONGEST / 2).collect();
    format!("{head}...{tail}")
}

/// What is known of `address`: `[object:]function+0xoff/0xsize`, or how far it
/// is from the start of its library, or from `main`. `within` is the address
/// whose function is meant, which for a return address is the call's.
fn name(address: u64, within: u64) -> String {
    let object = object_of(within);
    if let Some((at, object)) = object {
        let in_program = object.name.is_empty();
        let prefix = match in_program {
            true => String::new(),
            false => format!("{}:", object_name(&object.name)),
        };
        if let Some((start, size, symbol)) = tables()
            .get(at)
            .and_then(|table| find(table, within.wrapping_sub(object.bias)))
        {
            let offset = address.wrapping_sub(object.bias).wrapping_sub(start);
            let symbol = demangle(symbol);
            return match (offset, size) {
                (0, _) => format!("{prefix}{symbol}"),
                (_, 0) => format!("{prefix}{symbol}+{offset:#x}"),
                _ => format!("{prefix}{symbol}+{offset:#x}/{size:#x}"),
            };
        }
        if !in_program {
            return format!("{prefix}+{:#x}", address.wrapping_sub(object.bias));
        }
    }
    unsafe extern "C" {
        fn main(argc: libc::c_int, argv: *const *const libc::c_char) -> libc::c_int;
    }
    let start = (main as *const ()).addr() as u64;
    if address < start {
        format!("main-{:#x}", start - address)
    } else {
        format!("main+{:#x}", address - start)
    }
}

/// `length` bytes of code which start at `start`, if an object has them.
fn code(start: u64, length: u64) -> Option<&'static [u8]> {
    let (_, object) = object_of(start)?;
    let end = start.checked_add(length)?;
    object
        .code
        .iter()
        .find(|c| c.contains(&start) && end <= c.end)?;
    // SAFETY: all of it lies in a segment of a loaded object which is mapped
    // to be executed, and read; objects are not unloaded.
    Some(unsafe {
        std::slice::from_raw_parts(
            std::ptr::with_exposed_provenance(start as usize),
            length as usize,
        )
    })
}

/// Where the call which ends before `address` goes.
fn callee(address: u64) -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    {
        // `call` with an offset of 32 bits
        let call = code(address.checked_sub(5)?, 5)?;
        let offset = i32::from_le_bytes(call.get(1..)?.try_into().ok()?);
        (call.first() == Some(&0xe8)).then(|| address.wrapping_add_signed(offset.into()))
    }
    #[cfg(target_arch = "aarch64")]
    {
        // `bl` with an offset of 26 bits, in instructions
        let call = u32::from_le_bytes(code(address.checked_sub(4)?, 4)?.try_into().ok()?);
        let offset = (i64::from(call) << 38) >> 36;
        (call & 0xfc00_0000 == 0x9400_0000).then(|| (address - 4).wrapping_add_signed(offset))
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = address;
        None
    }
}

/// The names which start the part of a thread that every thread has.
const SCHEDULER: [&str; 3] = [
    "tokio::runtime::task::",
    "tokio::runtime::scheduler::",
    "tokio::task::local::",
];

/// The lines of a trace, the innermost first. The walk itself is left out,
/// and, as C stops before its polling loop and scheduler, all that runs a
/// task or waits for one.
/// A stripped program has no names to tell these by: then all calls are shown.
pub fn describe(addresses: &[u64]) -> Vec<Frame> {
    // A return address may be the first of the next function.
    let symbol_of =
        |at: usize, address: u64| name(address, address - u64::from(at > 0 && address > 0));
    // What has asked for its own trace was in the system call for it.
    let skip = addresses
        .iter()
        .take(4)
        .enumerate()
        .rfind(|&(at, &address)| {
            let symbol = symbol_of(at, address);
            symbol
                .trim_start_matches('<')
                .starts_with("hap_net::stack::Handle")
        })
        .map_or(0, |(at, _)| at + 1);
    let mut frames: Vec<Frame> = Vec::new();
    let mut own = false;
    for (at, &address) in addresses.iter().enumerate().skip(skip) {
        let symbol = symbol_of(at, address);
        let scheduler = SCHEDULER.iter().any(|s| symbol.contains(s));
        if own && scheduler {
            break;
        }
        own |= !scheduler && !symbol.contains("tokio::");
        let mut before = [None; 8];
        if let Some(bytes) = address.checked_sub(8).and_then(|start| code(start, 8)) {
            for (to, &byte) in before.iter_mut().zip(bytes) {
                *to = Some(byte);
            }
        }
        let callee = match at {
            0 => None,
            _ => callee(address).map(|to| name(to, to)),
        };
        frames.push(Frame {
            address,
            before,
            symbol,
            callee,
        });
    }
    frames
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_function_holds_its_size_in_bytes() {
        let table = [(0x10, 0x10, "a"), (0x30, 0, "b")];
        assert_eq!(find(&table, 0x0f), None);
        assert_eq!(find(&table, 0x1f), Some((0x10, 0x10, "a")));
        assert_eq!(find(&table, 0x20), None);
        assert_eq!(find(&table, 0x30), Some((0x30, 0, "b")));
        assert_eq!(find(&table, 0x31), None);
    }

    #[test]
    fn a_program_which_is_not_stripped_has_symbols() {
        assert!(has_symbols());
    }

    #[test]
    fn names() {
        assert_eq!(object_name(b"/lib/x86_64-linux-gnu/libc.so.6"), "libc");
        assert_eq!(object_name(b"linux-vdso.so.1"), "linux-vdso");
        assert_eq!(
            demangle("_ZN7hap_net5stack7prepare17h0123456789abcdefE"),
            "hap_net::stack::prepare"
        );
        assert_eq!(demangle("malloc"), "malloc");
        let long = "x".repeat(1000);
        assert_eq!(demangle(&long).len(), LONGEST + 3);
    }
}
