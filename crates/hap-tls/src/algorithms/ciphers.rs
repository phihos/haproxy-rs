//! The cipher list syntax of `ciphers`: what `SSL_CTX_set_cipher_list()`
//! accepts, selects and orders. C: ssl_ciph.c

use super::tables::CIPHERS;

/// A suite of TLS 1.2 or older.
#[derive(Debug, PartialEq, Eq)]
pub struct Cipher {
    /// The IANA number.
    pub id: u16,
    /// OpenSSL's name.
    pub name: &'static str,
    /// The name of the RFC.
    pub std: &'static str,
    pub(super) kx: u32,
    pub(super) au: u32,
    pub(super) enc: u32,
    pub(super) mac: u32,
    pub(super) min: u16,
    pub(super) strength: u32,
    pub(super) bits: u16,
}

mod kx {
    pub const RSA: u32 = 0x1;
    pub const DHE: u32 = 0x2;
    pub const ECDHE: u32 = 0x4;
    pub const PSK: u32 = 0x8;
    pub const GOST: u32 = 0x10;
    pub const SRP: u32 = 0x20;
    pub const RSAPSK: u32 = 0x40;
    pub const ECDHEPSK: u32 = 0x80;
    pub const DHEPSK: u32 = 0x100;
    pub const GOST18: u32 = 0x200;
}

mod au {
    pub const RSA: u32 = 0x1;
    pub const DSS: u32 = 0x2;
    pub const NULL: u32 = 0x4;
    pub const ECDSA: u32 = 0x8;
    pub const PSK: u32 = 0x10;
    pub const GOST01: u32 = 0x20;
    pub const SRP: u32 = 0x40;
    pub const GOST12: u32 = 0x80;
}

mod enc {
    pub const DES: u32 = 0x1;
    pub const TRIPLE_DES: u32 = 0x2;
    pub const RC4: u32 = 0x4;
    pub const RC2: u32 = 0x8;
    pub const IDEA: u32 = 0x10;
    pub const NULL: u32 = 0x20;
    pub const AES128: u32 = 0x40;
    pub const AES256: u32 = 0x80;
    pub const CAMELLIA128: u32 = 0x100;
    pub const CAMELLIA256: u32 = 0x200;
    pub const GOST89: u32 = 0x400;
    pub const SEED: u32 = 0x800;
    pub const AES128GCM: u32 = 0x1000;
    pub const AES256GCM: u32 = 0x2000;
    pub const AES128CCM: u32 = 0x4000;
    pub const AES256CCM: u32 = 0x8000;
    pub const AES128CCM8: u32 = 0x1_0000;
    pub const AES256CCM8: u32 = 0x2_0000;
    pub const GOST8912: u32 = 0x4_0000;
    pub const CHACHA20: u32 = 0x8_0000;
    pub const ARIA128GCM: u32 = 0x10_0000;
    pub const ARIA256GCM: u32 = 0x20_0000;
    pub const MAGMA: u32 = 0x40_0000;
    pub const KUZNYECHIK: u32 = 0x80_0000;
    pub const AESGCM: u32 = AES128GCM | AES256GCM;
    pub const AESCCM: u32 = AES128CCM | AES256CCM | AES128CCM8 | AES256CCM8;
    pub const AES: u32 = AES128 | AES256 | AESGCM | AESCCM;
    pub const CAMELLIA: u32 = CAMELLIA128 | CAMELLIA256;
    pub const ARIA: u32 = ARIA128GCM | ARIA256GCM;
    pub const CBC: u32 = DES | TRIPLE_DES | RC2 | IDEA | AES128 | AES256 | CAMELLIA | SEED;
}

mod mac {
    pub const MD5: u32 = 0x1;
    pub const SHA1: u32 = 0x2;
    pub const GOST94: u32 = 0x4;
    pub const GOST89: u32 = 0x8;
    pub const SHA256: u32 = 0x10;
    pub const SHA384: u32 = 0x20;
    pub const AEAD: u32 = 0x40;
    pub const GOST12_256: u32 = 0x80;
    pub const GOST89_12: u32 = 0x100;
}

mod strength {
    pub const LOW: u32 = 0x2;
    pub const MEDIUM: u32 = 0x4;
    pub const HIGH: u32 = 0x8;
    pub const FIPS: u32 = 0x10;
    pub const NOT_DEFAULT: u32 = 0x20;
    pub const STRONG_MASK: u32 = 0x1f;
    pub const DEFAULT_MASK: u32 = 0x20;
}

const TLS1: u16 = 0x301;
const TLS12: u16 = 0x303;
const SSL3: u16 = 0x300;

/// What a word of a rule selects by; a zero field selects anything.
#[derive(Clone, Copy, Default)]
struct Select {
    /// One suite.
    id: Option<u16>,
    kx: u32,
    au: u32,
    enc: u32,
    mac: u32,
    min: u16,
    strength: u32,
}

/// An alias of a group of suites.
const fn alias(name: &'static str) -> (&'static str, Select) {
    (
        name,
        Select {
            id: None,
            kx: 0,
            au: 0,
            enc: 0,
            mac: 0,
            min: 0,
            strength: 0,
        },
    )
}

macro_rules! aliases {
    ($($name:literal { $($field:ident : $value:expr),* })*) => {
        &[$((alias($name).0, Select { $($field: $value,)* ..EMPTY })),*]
    };
}

const EMPTY: Select = alias("").1;

/// `cipher_aliases`. Those of algorithms the library lacks select nothing,
/// as an unknown word does.
#[rustfmt::skip]
const ALIASES: &[(&str, Select)] = aliases![
    "ALL" { enc: !enc::NULL }
    "COMPLEMENTOFALL" { enc: enc::NULL }
    "COMPLEMENTOFDEFAULT" { strength: strength::NOT_DEFAULT }
    "kRSA" { kx: kx::RSA }
    "kEDH" { kx: kx::DHE }
    "kDHE" { kx: kx::DHE }
    "DH" { kx: kx::DHE }
    "kEECDH" { kx: kx::ECDHE }
    "kECDHE" { kx: kx::ECDHE }
    "ECDH" { kx: kx::ECDHE }
    "kPSK" { kx: kx::PSK }
    "kRSAPSK" { kx: kx::RSAPSK }
    "kECDHEPSK" { kx: kx::ECDHEPSK }
    "kDHEPSK" { kx: kx::DHEPSK }
    "kSRP" { kx: kx::SRP }
    "kGOST" { kx: kx::GOST }
    "kGOST18" { kx: kx::GOST18 }
    "aRSA" { au: au::RSA }
    "aDSS" { au: au::DSS }
    "DSS" { au: au::DSS }
    "aNULL" { au: au::NULL }
    "aECDSA" { au: au::ECDSA }
    "ECDSA" { au: au::ECDSA }
    "aPSK" { au: au::PSK }
    "aGOST01" { au: au::GOST01 }
    "aGOST12" { au: au::GOST12 }
    "aGOST" { au: au::GOST01 | au::GOST12 }
    "aSRP" { au: au::SRP }
    "EDH" { kx: kx::DHE, au: !au::NULL }
    "DHE" { kx: kx::DHE, au: !au::NULL }
    "EECDH" { kx: kx::ECDHE, au: !au::NULL }
    "ECDHE" { kx: kx::ECDHE, au: !au::NULL }
    "NULL" { enc: enc::NULL }
    "RSA" { kx: kx::RSA, au: au::RSA }
    "ADH" { kx: kx::DHE, au: au::NULL }
    "AECDH" { kx: kx::ECDHE, au: au::NULL }
    "PSK" { kx: kx::PSK | kx::RSAPSK | kx::ECDHEPSK | kx::DHEPSK }
    "SRP" { kx: kx::SRP }
    "3DES" { enc: enc::TRIPLE_DES }
    "RC4" { enc: enc::RC4 }
    "RC2" { enc: enc::RC2 }
    "IDEA" { enc: enc::IDEA }
    "SEED" { enc: enc::SEED }
    "eNULL" { enc: enc::NULL }
    "GOST" { enc: enc::GOST89 | enc::GOST8912 | enc::MAGMA | enc::KUZNYECHIK }
    "AES128" { enc: enc::AES128 | enc::AES128GCM | enc::AES128CCM | enc::AES128CCM8 }
    "AES256" { enc: enc::AES256 | enc::AES256GCM | enc::AES256CCM | enc::AES256CCM8 }
    "AES" { enc: enc::AES }
    "AESGCM" { enc: enc::AESGCM }
    "AESCCM" { enc: enc::AESCCM }
    "AESCCM8" { enc: enc::AES128CCM8 | enc::AES256CCM8 }
    "CAMELLIA128" { enc: enc::CAMELLIA128 }
    "CAMELLIA256" { enc: enc::CAMELLIA256 }
    "CAMELLIA" { enc: enc::CAMELLIA }
    "CHACHA20" { enc: enc::CHACHA20 }
    "GOST2012-GOST8912-GOST8912" { enc: enc::GOST8912 }
    "ARIA" { enc: enc::ARIA }
    "ARIAGCM" { enc: enc::ARIA }
    "ARIA128" { enc: enc::ARIA128GCM }
    "ARIA256" { enc: enc::ARIA256GCM }
    "CBC" { enc: enc::CBC }
    "MD5" { mac: mac::MD5 }
    "SHA1" { mac: mac::SHA1 }
    "SHA" { mac: mac::SHA1 }
    "GOST94" { mac: mac::GOST94 }
    "GOST89MAC" { mac: mac::GOST89 | mac::GOST89_12 }
    "SHA256" { mac: mac::SHA256 }
    "SHA384" { mac: mac::SHA384 }
    "GOST12" { mac: mac::GOST12_256 }
    "SSLv3" { min: SSL3 }
    "TLSv1" { min: TLS1 }
    "TLSv1.0" { min: TLS1 }
    "TLSv1.2" { min: TLS12 }
    "LOW" { strength: strength::LOW }
    "MEDIUM" { strength: strength::MEDIUM }
    "HIGH" { strength: strength::HIGH }
    "FIPS" { enc: !enc::NULL, strength: strength::FIPS }
    "EDH-DSS-DES-CBC3-SHA" { kx: kx::DHE, au: au::DSS, enc: enc::TRIPLE_DES, mac: mac::SHA1,
        strength: strength::HIGH | strength::FIPS }
    "EDH-RSA-DES-CBC3-SHA" { kx: kx::DHE, au: au::RSA, enc: enc::TRIPLE_DES, mac: mac::SHA1,
        strength: strength::HIGH | strength::FIPS }
];

/// The algorithms the library was built without: GOST, DES, RC2, RC4, IDEA
/// and SEED.
const DISABLED: Select = Select {
    id: None,
    kx: kx::GOST | kx::GOST18,
    au: au::GOST01 | au::GOST12,
    enc: enc::DES
        | enc::RC4
        | enc::RC2
        | enc::IDEA
        | enc::GOST89
        | enc::SEED
        | enc::GOST8912
        | enc::MAGMA
        | enc::KUZNYECHIK,
    mac: mac::GOST94 | mac::GOST89 | mac::GOST12_256 | mac::GOST89_12 | 0xe00,
    min: 0,
    strength: 0,
};

/// The list OpenSSL means by `DEFAULT`.
const DEFAULT: &[u8] = b"ALL:!COMPLEMENTOFDEFAULT:!eNULL";

impl Select {
    fn matches(&self, c: &Cipher) -> bool {
        let strong = self.strength & strength::STRONG_MASK;
        let default = self.strength & strength::DEFAULT_MASK;
        self.id.is_none_or(|id| id == c.id)
            && (self.kx == 0 || self.kx & c.kx != 0)
            && (self.au == 0 || self.au & c.au != 0)
            && (self.enc == 0 || self.enc & c.enc != 0)
            && (self.mac == 0 || self.mac & c.mac != 0)
            && (self.min == 0 || self.min == c.min)
            && (strong == 0 || strong & c.strength != 0)
            && (default == 0 || default & c.strength != 0)
    }

    /// Narrows the selection by another word joined with `+`. False when
    /// nothing can match any more.
    fn and(&mut self, word: &Select) -> bool {
        let narrow = |mine: &mut u32, other: u32| {
            if other != 0 {
                *mine = if *mine == 0 { other } else { *mine & other };
                return *mine != 0;
            }
            true
        };
        let ok = narrow(&mut self.kx, word.kx)
            && narrow(&mut self.au, word.au)
            && narrow(&mut self.enc, word.enc)
            && narrow(&mut self.mac, word.mac);
        if !ok {
            return false;
        }
        if word.strength & strength::STRONG_MASK != 0 {
            if self.strength & strength::STRONG_MASK != 0 {
                self.strength &= (word.strength & strength::STRONG_MASK) | !strength::STRONG_MASK;
                if self.strength & strength::STRONG_MASK == 0 {
                    return false;
                }
            } else {
                self.strength = word.strength & strength::STRONG_MASK;
            }
        }
        if word.strength & strength::DEFAULT_MASK != 0 {
            if self.strength & strength::DEFAULT_MASK != 0 {
                self.strength &= (word.strength & strength::DEFAULT_MASK) | !strength::DEFAULT_MASK;
                if self.strength & strength::DEFAULT_MASK == 0 {
                    return false;
                }
            } else {
                self.strength |= word.strength & strength::DEFAULT_MASK;
            }
        }
        if let Some(id) = word.id {
            // A suite named outright: its version is not part of the pattern.
            self.id = Some(id);
        } else if word.min != 0 {
            if self.min != 0 && self.min != word.min {
                return false;
            }
            self.min = word.min;
        }
        true
    }
}

/// The words of the list, suites first as OpenSSL looks them up.
fn word(name: &[u8]) -> Option<Select> {
    let suite = CIPHERS
        .iter()
        .find(|c| c.name.as_bytes() == name || c.std.as_bytes() == name);
    if let Some(c) = suite {
        return Some(Select {
            id: Some(c.id),
            kx: c.kx,
            au: c.au,
            enc: c.enc,
            mac: c.mac,
            min: c.min,
            strength: c.strength,
        });
    }
    // An alias of nothing but what is missing is not there at all.
    let there = |wanted: u32, disabled: u32| wanted == 0 || wanted & !disabled != 0;
    ALIASES
        .iter()
        .find(|(a, _)| a.as_bytes() == name)
        .map(|&(_, s)| s)
        .filter(|s| {
            there(s.kx, DISABLED.kx)
                && there(s.au, DISABLED.au)
                && there(s.enc, DISABLED.enc)
                && there(s.mac, DISABLED.mac)
        })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rule {
    Add,
    Delete,
    ToEnd,
    Kill,
    Bump,
}

/// The suites in their order of preference, each selected or not.
struct Order(Vec<(&'static Cipher, bool)>);

impl Order {
    /// `ssl_cipher_apply_rule()`: what a rule moves keeps its order, at the
    /// end for what is added, at the front for what is deleted or bumped.
    fn apply(&mut self, rule: Rule, picks: impl Fn(&Cipher) -> bool) {
        let moves = |&(c, active): &(&Cipher, bool)| {
            picks(c)
                && match rule {
                    Rule::Add => !active,
                    Rule::Delete | Rule::ToEnd | Rule::Bump => active,
                    Rule::Kill => true,
                }
        };
        let (mut moved, mut kept): (Vec<_>, Vec<_>) = self.0.iter().copied().partition(moves);
        match rule {
            Rule::Kill => {}
            Rule::Add | Rule::ToEnd => {
                moved.iter_mut().for_each(|c| c.1 = true);
                kept.append(&mut moved);
            }
            Rule::Delete | Rule::Bump => {
                if rule == Rule::Delete {
                    moved.iter_mut().for_each(|c| c.1 = false);
                }
                moved.append(&mut kept);
                kept = moved;
            }
        }
        self.0 = kept;
    }

    fn select(&mut self, rule: Rule, what: Select) {
        self.apply(rule, |c| what.matches(c));
    }

    fn by_strength(&mut self) {
        let mut strengths: Vec<u16> = self.0.iter().filter(|c| c.1).map(|c| c.0.bits).collect();
        strengths.sort_unstable_by(|a, b| b.cmp(a));
        strengths.dedup();
        for bits in strengths {
            self.apply(Rule::ToEnd, |c| c.bits == bits);
        }
    }

    /// The order every list starts from.
    fn preferred() -> Order {
        let mut order = Order(CIPHERS.iter().map(|c| (c, false)).collect());
        let kx = |kx| Select { kx, ..EMPTY };
        let enc = |enc| Select { enc, ..EMPTY };
        let au = |au| Select { au, ..EMPTY };
        order.select(
            Rule::Add,
            Select {
                au: au::ECDSA,
                ..kx(kx::ECDHE)
            },
        );
        order.select(Rule::Add, kx(kx::ECDHE));
        order.select(Rule::Delete, kx(kx::ECDHE));
        order.select(Rule::Add, enc(enc::AESGCM));
        order.select(Rule::Add, enc(enc::CHACHA20));
        order.select(Rule::Add, enc(enc::AES ^ enc::AESGCM));
        order.select(Rule::Add, EMPTY);
        order.select(
            Rule::ToEnd,
            Select {
                mac: mac::MD5,
                ..EMPTY
            },
        );
        order.select(Rule::ToEnd, au(au::NULL));
        order.select(Rule::ToEnd, kx(kx::RSA));
        order.select(Rule::ToEnd, kx(kx::PSK));
        order.select(Rule::ToEnd, enc(enc::RC4));
        order.by_strength();
        order.select(
            Rule::Bump,
            Select {
                min: TLS12,
                ..EMPTY
            },
        );
        let aead = Select {
            mac: mac::AEAD,
            ..EMPTY
        };
        order.select(Rule::Bump, aead);
        order.select(Rule::Bump, kx(kx::DHE | kx::ECDHE));
        order.select(
            Rule::Bump,
            Select {
                mac: mac::AEAD,
                ..kx(kx::DHE | kx::ECDHE)
            },
        );
        order.select(Rule::Delete, EMPTY);
        order
    }

    /// `ssl_cipher_process_rulestr()`. False on a syntax error or a bad `@`
    /// command.
    fn process(&mut self, rules: &[u8]) -> bool {
        let is_separator = |c: u8| matches!(c, b':' | b' ' | b';' | b',');
        let is_name = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'=');
        let mut ok = true;
        let mut at = 0;
        while let Some(&first) = rules.get(at) {
            let (rule, special) = match first {
                b'-' => (Rule::Delete, false),
                b'+' => (Rule::ToEnd, false),
                b'!' => (Rule::Kill, false),
                b'@' => (Rule::Add, true),
                _ => (Rule::Add, false),
            };
            if matches!(first, b'-' | b'+' | b'!' | b'@') {
                at += 1;
            } else if is_separator(first) {
                at += 1;
                continue;
            }
            let mut what = EMPTY;
            let mut found = false;
            let mut name;
            loop {
                let start = at;
                while rules.get(at).is_some_and(|&c| is_name(c)) {
                    at += 1;
                }
                name = &rules[start..at];
                if name.is_empty() {
                    return false;
                }
                if special {
                    break;
                }
                let more = rules.get(at) == Some(&b'+');
                if more {
                    at += 1;
                }
                found = word(name).is_some_and(|w| what.and(&w));
                if !found || !more {
                    break;
                }
            }
            if special {
                ok &= self.command(name);
            } else if found {
                self.select(rule, what);
            }
            if special || !found {
                while rules.get(at).is_some_and(|&c| !is_separator(c)) {
                    at += 1;
                }
            }
        }
        ok
    }

    /// `@STRENGTH` and `@SECLEVEL=n`; the level does not change what is
    /// selected.
    fn command(&mut self, name: &[u8]) -> bool {
        if name.len() == 8 && name == b"STRENGTH" {
            self.by_strength();
            return true;
        }
        name.len() == 10 && matches!(name.strip_prefix(b"SECLEVEL="), Some([b'0'..=b'5']))
    }
}

/// The lists of the NSA's Suite B, which replace whatever follows the word.
fn suite_b(rules: &[u8]) -> &[u8] {
    if rules.starts_with(b"SUITEB128ONLY") {
        b"ECDHE-ECDSA-AES128-GCM-SHA256"
    } else if rules.starts_with(b"SUITEB128C2") {
        b"ECDHE-ECDSA-AES256-GCM-SHA384"
    } else if rules.starts_with(b"SUITEB128") {
        b"ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384"
    } else if rules.starts_with(b"SUITEB192") {
        b"ECDHE-ECDSA-AES256-GCM-SHA384"
    } else {
        rules
    }
}

/// The suites a list selects, in order. `None` when OpenSSL refuses it: bad
/// syntax, a bad `@` command, or nothing selected.
pub fn parse(rules: &[u8]) -> Option<Vec<&'static Cipher>> {
    let rules = suite_b(rules);
    let mut order = Order::preferred();
    let mut ok = true;
    let mut rest = rules;
    if let Some(after) = rules.strip_prefix(b"DEFAULT") {
        ok = order.process(DEFAULT);
        rest = after.strip_prefix(b":").unwrap_or(after);
    }
    if ok && !rest.is_empty() {
        ok = order.process(rest);
    }
    let selected: Vec<_> = order.0.iter().filter(|c| c.1).map(|c| c.0).collect();
    (ok && !selected.is_empty()).then_some(selected)
}
