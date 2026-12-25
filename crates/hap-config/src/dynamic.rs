//! What is kept of the configuration to read more of it while the process
//! runs: `add server` and its like. Nothing here prints; what would have been
//! said is returned.

use std::path::Path;

use hap_core::slots::Slots;

use crate::cond::Facts;
use crate::diag::Diagnostics;
use crate::env::Environment;
use crate::global::{Global, System};
use crate::parse::{Context, Statement};
use crate::proxy::keywords::Line;
use crate::proxy::{Proxies, Proxy, Server};
use crate::sections::Sections;
use crate::unserved::Unserved;

fn said(diag: &Diagnostics) -> Vec<Said> {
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

pub struct Runtime {
    pub(crate) facts: Facts,
    pub(crate) env: Environment,
    pub(crate) global: Global,
    pub(crate) system: Box<dyn System + Send>,
    /// Without the list of the proxies, which the runtime has.
    pub(crate) proxies: Proxies,
    sections: Sections,
    unserved: Unserved,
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
    ) -> Runtime {
        proxies.list.clear();
        Runtime {
            facts,
            env,
            global,
            system,
            proxies,
            sections: Sections::default(),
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
            Some(setting) => {
                let why = [
                    b"'",
                    &setting.keyword[..],
                    b"' is not served yet by this implementation.",
                ];
                said.push(("ALERT".to_string(), why.concat()));
                None
            }
            None => server,
        };
        (server, said)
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

    /// Runs `apply` on a line of `proxy` which is in no file.
    pub(crate) fn with_line<T>(
        &mut self,
        diag: &mut Diagnostics,
        proxy: &mut Proxy,
        statement: &Statement,
        apply: &mut dyn FnMut(&mut Line) -> T,
    ) -> T {
        let mut lua = None;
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
        };
        let mut line = Line {
            context: &mut context,
            proxy,
            statement,
            section: "backend",
            inherited: None,
        };
        apply(&mut line)
    }
}
