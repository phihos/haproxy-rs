//! Log-format strings: compiled to a list of nodes, then turned into bytes for
//! a stream. Logs, `http-request return`, `set-header`, `set-var-fmt` and
//! friends all go through here.
//!
//! ```text
//! compile()  ->  LogFormat::check()  ->  LogFormat::render(context, size)
//! ```

mod alias;
mod compile;
mod fields;
mod render;
mod scratch;
mod stream;
mod write;

pub use alias::{ALIASES, Alias, Field, lw};
pub use compile::{
    Format, LogFormat, LogProxy, Node, Requirements, Typecast, compile, compile_into,
};
pub use scratch::{listen, overwrite, said};
pub use stream::{Counts, Endpoint, LogAddress, LogContext, Timing};

/// Options of a node (`LOG_OPT_*`).
pub mod options {
    pub const HEXA: u32 = 0x0001;
    pub const MANDATORY: u32 = 0x0002;
    pub const QUOTE: u32 = 0x0004;
    pub const REQ_CAP: u32 = 0x0008;
    pub const RES_CAP: u32 = 0x0010;
    /// The value is encoded for use in HTTP.
    pub const HTTP: u32 = 0x0020;
    pub const ESC: u32 = 0x0040;
    /// Runs of spaces become one separator.
    pub const MERGE_SPACES: u32 = 0x0080;
    pub const BIN: u32 = 0x0100;
    pub const UTF8: u32 = 0x0200;
    pub const JSON: u32 = 0x1000;
    pub const CBOR: u32 = 0x2000;
    pub const ENCODE: u32 = JSON | CBOR;
}

#[cfg(test)]
mod tests;
