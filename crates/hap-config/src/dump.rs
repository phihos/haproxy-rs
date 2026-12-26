//! `-dC`: one line of the configuration as it is printed, whole or with what may be confidential hidden.
//! C: cfgparse.c: parse_cfg(), the "dump cfg" part

use hap_core::addr::AddrEnv;
use hap_core::anon::{hash_address, hash_word};
use hap_core::msg;

/// What `-dC` asks for.
#[derive(Debug, Clone, Copy)]
pub struct Dump {
    pub line_numbers: bool,
    /// The anonymizing key; 0 prints the words as they are.
    pub key: u32,
}

/// What becomes of a line, word by word.
struct Line<'a> {
    words: &'a [&'a [u8]],
    key: u32,
    env: &'a dyn AddrEnv,
    text: Vec<u8>,
}

impl<'a> Line<'a> {
    /// The word at `at`, empty past the last.
    fn word(&self, at: usize) -> &'a [u8] {
        self.words.get(at).copied().unwrap_or_default()
    }

    /// Adds `word` and a space.
    fn add(&mut self, word: &[u8]) {
        self.text.extend_from_slice(word);
        self.text.push(b' ');
    }

    /// Adds the first `count` words as they are.
    fn keep(&mut self, count: usize) {
        for at in 0..count {
            self.add(self.word(at));
        }
    }

    fn hidden(&mut self, at: usize, prefix: &str, suffix: &str) {
        let word = hash_word(self.key, self.word(at), prefix, suffix);
        self.add(&word);
    }

    fn id(&mut self, at: usize) {
        self.hidden(at, "ID(", ")");
    }

    fn path(&mut self, at: usize) {
        self.hidden(at, "PATH(", ")");
    }

    fn address(&mut self, at: usize) {
        let address = hash_address(self.key, self.word(at), true, self.env);
        self.add(&address);
    }

    /// `[...]` stands for what follows the first `shown` words, if anything does. C puts no space after it.
    fn rest(&mut self, shown: usize) {
        if self.words.len() > shown {
            self.text.extend_from_slice(b"[...]");
        }
    }

    fn anonymize(&mut self) {
        let second = self.word(1);
        match self.word(0) {
            b"" => {}
            b"anonkey" => {
                self.keep(1);
                self.text.extend_from_slice(b"[...]");
            }
            b"maxconn" | b"mode" => self.last(2),
            b"timeout" => self.last(3),
            b"stats" if matches!(second, b"timeout" | b"maxconn") => self.last(3),
            b"stats" if second == b"socket" => {
                self.keep(2);
                if self.words.len() > 2 {
                    self.address(2);
                    self.rest(3);
                }
            }
            b"stats" if second == b"auth" => {
                self.keep(2);
                self.hidden(2, "", "");
                self.trim();
            }
            b"user" => {
                self.keep(1);
                self.id(1);
                self.rest(2);
            }
            b"bind" | b"log" | b"source" => {
                self.keep(1);
                if self.word(0) == b"log" && second == b"global" {
                    self.add(second);
                } else {
                    self.address(1);
                }
                self.rest(2);
            }
            b"server" => {
                self.keep(1);
                self.id(1);
                if self.words.len() > 2 {
                    self.address(2);
                }
                self.rest(3);
            }
            b"redirect" => {
                self.keep(2);
                if matches!(second, b"prefix" | b"location") {
                    self.path(2);
                } else {
                    self.add(self.word(2));
                }
                self.rest(3);
            }
            b"acl" => {
                self.keep(1);
                self.id(1);
                self.add(self.word(2));
                self.rest(3);
            }
            b"peer" | b"nameserver" => {
                self.keep(1);
                self.id(1);
                self.address(2);
                self.rest(3);
            }
            b"use_backend" => {
                self.keep(1);
                self.id(1);
                self.rest(2);
            }
            b"default_backend" => {
                self.keep(1);
                self.id(1);
                self.trim();
            }
            b"http-request" | b"http-response" | b"http-after-response" | b"filter" => {
                self.keep(2);
                self.rest(2);
            }
            b"errorfile" => {
                self.keep(2);
                self.path(2);
                self.trim();
            }
            b"cookie" => {
                self.keep(1);
                self.id(1);
                if self.words.len() > 2 {
                    self.add(self.word(2));
                }
                self.rest(3);
            }
            _ => {
                self.keep(self.words.len().min(3));
                self.rest(3);
            }
        }
    }

    /// The first `count` words, after which the line ends without a space.
    fn last(&mut self, count: usize) {
        self.keep(count);
        self.trim();
    }

    fn trim(&mut self) {
        self.text.pop();
    }
}

/// The text of the line of `words`, which `number` precedes if asked. `section` says that the first word opens
/// one.
pub(crate) fn line(
    dump: Dump,
    number: u32,
    words: &[Vec<u8>],
    section: bool,
    env: &dyn AddrEnv,
) -> Vec<u8> {
    // C's words are strings.
    let words: Vec<&[u8]> = words
        .iter()
        .map(|w| w.split(|&c| c == 0).next().unwrap_or_default())
        .collect();
    let mut line = Line {
        words: &words,
        key: dump.key,
        env,
        text: Vec::new(),
    };
    if dump.line_numbers {
        line.text.extend(msg!("{}\t", number));
    }
    if dump.key != 0 && section {
        if words.len() >= 2 {
            line.keep(1);
            line.id(1);
            line.trim();
        } else {
            let name = line.word(0);
            line.text.extend_from_slice(name);
        }
        line.text.push(b'\n');
        return line.text;
    }
    if !section {
        line.text.push(b'\t');
    }
    if dump.key == 0 {
        line.keep(words.len());
    } else {
        line.anonymize();
    }
    line.text.push(b'\n');
    line.text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::Environment;
    use crate::global::{FakeSystem, ParserEnv};

    fn dumped(text: &str, section: bool) -> String {
        let words: Vec<Vec<u8>> = text.split_whitespace().map(|w| w.into()).collect();
        let env = Environment::default();
        let system = FakeSystem::default();
        let env = ParserEnv {
            env: &env,
            system: &system,
            gai: true,
        };
        let dump = Dump {
            line_numbers: false,
            key: 1,
        };
        String::from_utf8(line(dump, 1, &words, section, &env)).unwrap_or_default()
    }

    /// As the reference prints them with `-dC1`.
    #[test]
    fn as_the_reference_hides_them() {
        for (text, section, expected) in CASES {
            assert_eq!(dumped(text, *section), *expected, "{text}");
        }
    }

    const CASES: &[(&str, bool, &str)] = &[
        (
            "bind 10.1.1.1:8000 ssl",
            false,
            "\tbind IPV4(c53e98):8000 [...]\n",
        ),
        (
            "server s1 ipv6@2001:db8::1 check",
            false,
            "\tserver ID(6b121b) 9f071c [...]\n",
        ),
        (
            "stats socket /tmp/x mode 600",
            false,
            "\tstats socket fe3581 [...]\n",
        ),
        ("acl a src 1.2.3.4 5", false, "\tacl ID(14706f) src [...]\n"),
        (
            "redirect location /a code 301",
            false,
            "\tredirect location PATH(ae6c75) [...]\n",
        ),
        (
            "cookie SRV insert indirect",
            false,
            "\tcookie ID(f7412b) insert [...]\n",
        ),
        ("stats auth a:b", false, "\tstats auth 059628\n"),
        (
            "default_backend b1",
            false,
            "\tdefault_backend ID(062e20)\n",
        ),
        ("timeout client 5s", false, "\ttimeout client 5s\n"),
        (
            "nameserver n 10.0.0.53:53",
            false,
            "\tnameserver ID(40b9a0) IPV4(9fa63c):53 \n",
        ),
        ("log global", false, "\tlog global \n"),
        ("anonkey 4", false, "\tanonkey [...]\n"),
    ];
}
