//! The `trace` filter's arguments. C: flt_trace.c: parse_trace_flt()

use hap_core::number::atol;

/// `filter trace`
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TraceFilter {
    pub name: Option<Vec<u8>>,
    pub quiet: bool,
    pub random_forwarding: bool,
    pub hexdump: bool,
    /// The most bytes forwarded at once, 0 for no limit.
    pub max_forward: u32,
}

/// Reads the options of `words`, which start after the name of the filter.
/// Returns how many it took with the filter.
pub(super) fn parse(words: &[&[u8]]) -> Result<(TraceFilter, usize), Vec<u8>> {
    let word = |i: usize| words.get(i).copied().unwrap_or_default();
    let mut filter = TraceFilter::default();
    let mut at = 0;
    loop {
        let option = word(at);
        let failed = |tail: &str| [b"'trace' : '", option, b"' ", tail.as_bytes()].concat();
        match option {
            b"name" => {
                if word(at + 1).is_empty() {
                    return Err(failed("option without value"));
                }
                if filter.name.is_some() {
                    return Err(failed("option already defined"));
                }
                filter.name = Some(word(at + 1).to_vec());
                at += 1;
            }
            b"quiet" => filter.quiet = true,
            b"random-parsing" => {}
            b"random-forwarding" => filter.random_forwarding = true,
            b"hexdump" => filter.hexdump = true,
            b"max-fwd" => {
                if word(at + 1).is_empty() {
                    return Err(failed("option without value"));
                }
                filter.max_forward = u32::try_from(atol(word(at + 1)))
                    .map_err(|_| failed("expect unsigned integer (0 to 4294967295 expected)"))?;
                at += 1;
            }
            _ => break,
        }
        at += 1;
    }
    Ok((filter, at))
}
