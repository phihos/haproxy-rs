//! The `-dM` option. There are no memory pools here, so beyond checking the
//! names and printing the help it has no effect.

/// Name that sets, name that clears, help.
const OPTIONS: &[(&str, &str, &str)] = &[
    ("fail", "no-fail", "randomly fail allocations"),
    ("no-merge", "merge", "disable merging of similar pools"),
    ("cold-first", "hot-first", "pick cold objects first"),
    ("integrity", "no-integrity", "enable cache integrity checks"),
    ("no-global", "global", "disable global shared cache"),
    ("no-cache", "cache", "disable thread-local cache"),
    ("caller", "no-caller", "save caller information in cache"),
    ("tag", "no-tag", "add tag at end of allocated objects"),
    ("poison", "no-poison", "poison newly allocated objects"),
    ("uaf", "no-uaf", "enable use-after-free checks (slow)"),
    ("backup", "no-backup", "compare object contents on re-alloc"),
];

const NO_CACHE: u32 = 1 << 5;
const POISON: u32 = 1 << 8;
const UAF: u32 = 1 << 9;
/// What C enables by default: `no-global` and `tag`.
const DEFAULTS: u32 = 1 << 4 | 1 << 7;

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    /// The text to print before leaving.
    Help(String),
    Unknown(Vec<u8>),
}

/// The `-dM` settings, which later options add to.
pub struct Settings(u32);

impl Default for Settings {
    fn default() -> Self {
        Self(DEFAULTS)
    }
}

impl Settings {
    /// Applies what follows `-dM`: an optional poisoning byte and a list.
    pub fn apply(&mut self, text: &[u8]) -> Outcome {
        let mut rest = text;
        let (value, used) = hap_core::number::strtol(text, 0);
        if matches!(text.get(used), None | Some(b',')) {
            // Alone, or with a number, it is about poisoning.
            if text.is_empty() || value as i32 >= 0 {
                self.0 |= POISON;
            } else {
                self.0 &= !POISON;
            }
            rest = &text[used..];
        }
        let mut flags = self.0;
        for name in rest.split(|&c| c == b',').filter(|n| !n.is_empty()) {
            if name == b"help" {
                return Outcome::Help(self.help());
            }
            let found = OPTIONS
                .iter()
                .enumerate()
                .find(|(_, (set, clear, _))| name == set.as_bytes() || name == clear.as_bytes());
            let Some((bit, (set, ..))) = found else {
                return Outcome::Unknown(name.to_vec());
            };
            let mut mask = 1 << bit;
            if name == set.as_bytes() {
                if mask == UAF {
                    mask |= NO_CACHE;
                }
                flags |= mask;
            } else {
                flags &= !mask;
            }
        }
        self.0 = flags;
        Outcome::Accepted
    }

    fn help(&self) -> String {
        const RULE: &str =
            "  -----------------+-----------------+-----------------------------------------\n";
        let mut text = format!(
            "-dM alone enables memory poisonning with byte 0x50 on allocation. A numeric\n\
             value may be appended immediately after -dM to use another value (0 supported).\n\
             Then an optional list of comma-delimited keywords may be appended to set or\n\
             clear some debugging options ('*' marks the current setting):\n\n    \
             set               clear            description\n{RULE}"
        );
        for (bit, (set, clear, help)) in OPTIONS.iter().enumerate() {
            let (on, off) = match self.0 & (1 << bit) {
                0 => (' ', '*'),
                _ => ('*', ' '),
            };
            text.push_str(&format!("  {on} {set:<15}|{off} {clear:<15}| {help}\n"));
        }
        text.push_str(RULE);
        text.push_str(
            "Examples:\n  \
             Disable merging and enable poisonning with byte 'P': -dM0x50,no-merge\n  \
             Randomly fail allocations: -dMfail\n  \
             Detect out-of-bound corruptions: -dMno-merge,tag\n  \
             Detect post-free cache corruptions: -dMno-merge,cold-first,integrity,caller\n  \
             Detect all cache corruptions: -dMno-merge,cold-first,integrity,tag,caller\n  \
             Detect UAF (disables cache, very slow): -dMuaf\n  \
             Detect post-cache UAF: -dMuaf,cache,no-merge,cold-first,integrity,tag,caller\n  \
             Detect post-free cache corruptions: -dMno-merge,cold-first,integrity,caller\n",
        );
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let mut settings = Settings::default();
        assert_eq!(settings.apply(b""), Outcome::Accepted);
        assert_eq!(settings.apply(b"0x41,no-merge,,uaf"), Outcome::Accepted);
        assert_eq!(settings.apply(b"foo"), Outcome::Unknown(b"foo".to_vec()));
        let Outcome::Help(help) = settings.apply(b"help") else {
            panic!("no help");
        };
        assert!(help.contains("  * no-merge       |  merge          | disable"));
    }
}
