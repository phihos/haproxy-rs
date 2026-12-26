//! What is kept of the configuration to read more of it while the process
//! runs: `add server` and its like. Nothing here prints; what would have been
//! said is returned.

use std::path::Path;

use hap_core::slots::Slots;
use hap_sample::vars::VarDesc;

use crate::cond::Facts;
use crate::diag::Diagnostics;
use crate::env::Environment;
pub use crate::global::variables::CliVariable;
use crate::global::{Global, System};
use crate::parse::{Context, ParseState, Statement};
pub use crate::proxy::dynamic::{Backend, Failure};
use crate::proxy::keywords::Line;
use crate::proxy::{Proxies, Proxy, Server};
use crate::sections::Sections;
use crate::sections::hardening::Profiles;
use crate::unserved::Unserved;

pub(crate) fn said(diag: &Diagnostics) -> Vec<Said> {
    let messages = diag.startup_log().messages();
    messages
        .filter_map(|line| {
            let text = String::from_utf8_lossy(line);
            let (label, _) = text.split_once(']')?;
            let at = line.windows(3).position(|w| w == b" : ")?;
            let label = label.trim_start_matches('[').to_string();
            // C has said the version long before.
            (label != "NOTICE").then(|| (label, line[at + 3..].to_vec()))
        })
        .collect()
}

/// What `guid_name()` calls a server.
fn server_owner(backend: &[u8], name: &[u8]) -> Vec<u8> {
    [b"server ", backend, b"/", name].concat()
}

pub struct Runtime {
    pub(crate) facts: Facts,
    pub(crate) env: Environment,
    pub(crate) global: Global,
    pub(crate) system: Box<dyn System + Send>,
    /// Without the list of the proxies, which the runtime has.
    pub(crate) proxies: Proxies,
    pub(crate) sections: Sections,
    pub(crate) unserved: Unserved,
}

/// One message: its level (`ALERT`, `WARNING`) and its text.
pub type Said = (String, Vec<u8>);

impl Runtime {
    /// `proxies` as the checks have left it; its list is dropped.
    pub fn new(
        mut proxies: Proxies,
        global: Global,
        env: Environment,
        facts: Facts,
        system: Box<dyn System + Send>,
        hardening: Profiles,
    ) -> Runtime {
        proxies.list.clear();
        proxies.sample.running = true;
        if global.tune.purge_defaults.proxies {
            proxies.purge_defaults();
        }
        Runtime {
            facts,
            env,
            global,
            system,
            proxies,
            sections: Sections {
                hardening,
                ..Sections::default()
            },
            unserved: Unserved::default(),
        }
    }

    /// The server `words` (`server <name> <address> ...`) describe in
    /// `backend`, and what was said about them.
    /// `others` are the backends `from` may name.
    pub fn server(
        &mut self,
        backend: &Proxy,
        others: &Slots<Proxy>,
        words: &[Vec<u8>],
    ) -> (Option<Server>, Vec<Said>) {
        let mut diag = Diagnostics::captured().0;
        diag.quiet = true;
        let server = self.parse_server(&mut diag, backend, others, words);
        let mut unserved = std::mem::take(&mut self.unserved);
        unserved.append(std::mem::take(&mut self.proxies.sample.unserved));
        let mut said = said(&diag);
        // What the runtime cannot serve yet refuses the server.
        let server = match unserved.settings().first() {
            // Of a refused server C's reason is all there is to say.
            Some(setting) if server.is_some() => {
                let why = [
                    b"'",
                    &setting.keyword[..],
                    b"' is not served yet by this implementation.",
                ];
                said.push(("ALERT".to_string(), why.concat()));
                None
            }
            _ => server,
        };
        (server, said)
    }

    /// The value `set var` gives a variable, and what was said of it.
    pub fn variable(
        &mut self,
        name: &[u8],
        value: &[u8],
        formatted: bool,
        declare: &mut dyn FnMut(&VarDesc) -> bool,
    ) -> (Result<CliVariable, Option<Vec<u8>>>, Vec<Said>) {
        let mut diag = Diagnostics::captured().0;
        diag.quiet = true;
        diag.diag = self.global.startup.diagnose;
        let made = self.with_context(&mut diag, |context| {
            context.file = b"CLI";
            crate::global::variables::cli_variable(context, name, value, formatted, declare)
        });
        let mut unserved = std::mem::take(&mut self.unserved);
        unserved.append(std::mem::take(&mut self.proxies.sample.unserved));
        let made = match unserved.settings().first() {
            Some(setting) => {
                let why = [
                    b"'",
                    &setting.keyword[..],
                    b"' is not served yet by this implementation.",
                ];
                Err(Some(why.concat()))
            }
            None => made,
        };
        (made, said(&diag))
    }

    /// Whether a `defaults` section is called `name`.
    pub fn has_defaults(&self, name: &[u8]) -> bool {
        self.proxies.find_defaults(name).is_some()
    }

    /// To bring up to date before a server is read.
    pub fn store_mut(&mut self) -> &mut hap_tls::store::Store {
        &mut self.global.tls.store
    }

    /// The certificates and CA files of what has been added.
    pub fn store(&self) -> &hap_tls::store::Store {
        &self.global.tls.store
    }

    /// The backend `wanted`, with what was said of it.
    pub fn backend(&mut self, wanted: &Backend) -> (Result<Proxy, Failure>, Vec<Said>) {
        let mut diag = Diagnostics::captured().0;
        diag.quiet = true;
        let made = self.make_backend(&mut diag, wanted);
        let mut unserved = std::mem::take(&mut self.unserved);
        unserved.append(std::mem::take(&mut self.proxies.sample.unserved));
        let made = match unserved.settings().first() {
            Some(setting) => {
                let why = [
                    b"'",
                    &setting.keyword[..],
                    b"' is not served yet by this implementation",
                ];
                Err(Failure::Creation(why.concat()))
            }
            None => made,
        };
        if made.is_err() {
            self.proxies
                .forget_guid(&[b"backend ", wanted.name].concat());
        }
        let mut said = said(&diag);
        // C says this of a start, not of a backend added later.
        said.retain(|(_, message)| message != b"Fatal errors found in configuration.");
        (made, said)
    }

    /// A backend of this name is gone.
    pub fn forget_backend(&mut self, name: &[u8]) {
        self.proxies.forget_guid(&[b"backend ", name].concat());
    }

    /// The server `name` of `backend` is gone, or was never made: its
    /// `guid` is free again.
    pub fn forget_server(&mut self, backend: &[u8], name: &[u8]) {
        self.proxies.forget_guid(&server_owner(backend, name));
    }

    /// A server of `backend` is called `to` now.
    pub fn rename_server(&mut self, backend: &[u8], from: &[u8], to: &[u8]) {
        let (from, to) = (server_owner(backend, from), server_owner(backend, to));
        self.proxies.rename_guid_owner(&from, to);
    }

    /// The numbers of the proxies of `log-forward` sections, which `add
    /// backend` must leave alone.
    pub fn forward_ids(&self) -> impl Iterator<Item = u32> {
        self.sections.log_forwards.list.iter().map(|f| f.proxy.uuid)
    }

    /// The names of the `defaults` sections, as declared.
    pub fn default_names(&self) -> impl Iterator<Item = &[u8]> {
        self.proxies.default_names()
    }

    /// Runs `apply` on a line of `proxy` which is in no file.
    pub(crate) fn with_line<T>(
        &mut self,
        diag: &mut Diagnostics,
        proxy: &mut Proxy,
        statement: &Statement,
        apply: &mut dyn FnMut(&mut Line) -> T,
    ) -> T {
        self.with_context(diag, |context| {
            let mut line = Line {
                context,
                proxy,
                statement,
                section: "backend",
                inherited: None,
            };
            apply(&mut line)
        })
    }

    pub(crate) fn with_context<T>(
        &mut self,
        diag: &mut Diagnostics,
        run: impl FnOnce(&mut Context) -> T,
    ) -> T {
        let (mut lua, mut state) = (None, ParseState::default());
        let mut context = Context {
            env: &mut self.env,
            diag,
            discovery: false,
            file: Path::new("").as_os_str().as_encoded_bytes(),
            line: 0,
            global: &mut self.global,
            facts: &mut self.facts,
            system: self.system.as_ref(),
            proxies: &mut self.proxies,
            sections: &mut self.sections,
            unserved: &mut self.unserved,
            after_other_section: false,
            lua: &mut lua,
            state: &mut state,
        };
        run(&mut context)
    }
}
