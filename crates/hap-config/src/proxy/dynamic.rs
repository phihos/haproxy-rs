//! `add backend`: a backend made from a `defaults` section and checked while
//! the process runs.
//! C: proxy.c: cli_parse_add_backend

use super::{Caps, Mode, Proxy, ServerTarget, check_validity, misc, section};
use crate::diag::{Diagnostics, ErrorCode};
use crate::dynamic::Runtime;
use crate::filters::spoe;
use crate::parse::ParseState;
use crate::parse::Statement;

const FAILED: ErrorCode = ErrorCode::ALERT
    .union(ErrorCode::FATAL)
    .union(ErrorCode::ABORT);

/// What `add backend` asks for.
pub struct Backend<'a> {
    pub name: &'a [u8],
    /// The `defaults` section it starts from.
    pub from: &'a [u8],
    pub mode: Option<Mode>,
    pub guid: Option<&'a [u8]>,
    /// The proxy which has the name already, as messages call it.
    pub taken: Option<Vec<u8>>,
}

/// Why there is no backend: what C says after `Error during backend
/// creation : `, or a whole answer.
pub enum Failure {
    Answer(Vec<u8>),
    Creation(Vec<u8>),
}

impl Runtime {
    pub(crate) fn make_backend(
        &mut self,
        diag: &mut Diagnostics,
        wanted: &Backend,
    ) -> Result<Proxy, Failure> {
        let shown = String::from_utf8_lossy(wanted.from);
        let Some(defaults) = self.proxies.find_defaults(wanted.from) else {
            let text = format!("Cannot find default proxy '{shown}'.\n");
            return Err(Failure::Answer(text.into_bytes()));
        };
        if !defaults.explicit_mode && wanted.mode.is_none() {
            let text = format!(
                "Mode is required as '{shown}' default proxy does not explicitly defines it.\n"
            );
            return Err(Failure::Answer(text.into_bytes()));
        }
        if !matches!(defaults.mode, Mode::Tcp | Mode::Http) {
            let text = format!(
                "Dynamic backends only support TCP or HTTP mode, whereas default proxy '{shown}' \
                 uses 'mode {}'.\n",
                defaults.mode.name()
            );
            return Err(Failure::Answer(text.into_bytes()));
        }
        // The page is made of the configuration once, at the start.
        if defaults.stats_index.is_some() {
            return Err(Failure::Creation(
                b"a statistics page is not served yet by this implementation".to_vec(),
            ));
        }
        let defaults = self.proxies.find_defaults(wanted.name);
        let taken = wanted
            .taken
            .clone()
            .or_else(|| defaults.map(|_| [b"defaults ", wanted.name].concat()));
        if let Some(taken) = taken {
            let why = [b"name is already used by other proxy '", &taken[..], b"'"];
            return Err(Failure::Creation(why.concat()));
        }
        let failed = |diag: &Diagnostics| {
            Failure::Creation(match crate::dynamic::said(diag).last() {
                Some((_, message)) => message.strip_suffix(b".").unwrap_or(message).to_vec(),
                None => b"failed".to_vec(),
            })
        };
        let words: [&[u8]; 4] = [b"backend", wanted.name, b"from", wanted.from];
        let statement = Statement::from_words(words.map(<[u8]>::to_vec).to_vec());
        // What parsing a section says of how its `defaults` section has been
        // referred to does not concern a backend added at run time.
        let referred = self.proxies.take_references(wanted.from);
        let status = self.with_context(diag, |context| {
            section::open(context, &statement, "backend", Caps::BE)
        });
        self.proxies.restore_references(wanted.from, referred);
        if status.intersects(FAILED) {
            return Err(failed(diag));
        }
        self.proxies.close();
        let Some(mut proxy) = self.proxies.list.pop() else {
            return Err(failed(diag));
        };
        if let Some(mode) = wanted.mode {
            proxy.mode = mode;
            proxy.explicit_mode = true;
        }
        if let Some(guid) = wanted.guid {
            let words = vec![b"guid".to_vec(), guid.to_vec()];
            let statement = Statement::from_words(words);
            let added = self.with_line(diag, &mut proxy, &statement, &mut |line| {
                misc::guid(line).is_ok()
            });
            if !added {
                let why = match guid.len() {
                    0 | 128.. => b"invalid length".to_vec(),
                    _ => self.proxies.guid_refusal(guid),
                };
                return Err(Failure::Creation([b"GUID insertion : ", &why[..]].concat()));
            }
        }
        // It serves no server yet: rules which name one have none to find.
        if proxy
            .server_rules
            .iter()
            .any(|r| !matches!(r.target, ServerTarget::Dynamic(_)))
        {
            return Err(Failure::Creation(b"unable to find server".to_vec()));
        }
        // The checks of the whole configuration, of this proxy alone.
        self.proxies.list = vec![proxy];
        let mut global = self.global.clone();
        global.stats.sockets.clear();
        // What the start found unused is not said again for a new backend.
        global.experimental_used = true;
        // A `spoe` instance it inherits reads its file here.
        let (mut lua, mut state) = (None, ParseState::default());
        state.env = self.env.clone();
        let mut loader = spoe::Loader {
            facts: &mut self.facts,
            unserved: &mut self.unserved,
            lua: &mut lua,
            state: &mut state,
        };
        let status = check_validity(
            &mut self.proxies,
            &mut global,
            &mut self.sections,
            self.system.as_ref(),
            diag,
            &mut loader,
        );
        self.global.tls = global.tls;
        let proxy = self.proxies.list.pop();
        self.proxies.list.clear();
        match proxy {
            Some(proxy) if !status.intersects(FAILED) => Ok(proxy),
            _ => Err(failed(diag)),
        }
    }
}
