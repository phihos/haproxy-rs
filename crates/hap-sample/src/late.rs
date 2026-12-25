//! Arguments that are only resolved when the whole configuration has been
//! read: the names of proxies, tables, servers and userlists, and the regular
//! expressions that did not compile.
//! C: arg.c: arg_list_add, sample.c: smp_resolve_args

use crate::args::ArgType;
use crate::expr::ArgContext;
use hap_core::msg;

/// What the configuration declares, for resolving names.
pub trait Objects {
    fn has_frontend(&self, _name: &[u8]) -> bool {
        false
    }

    fn has_backend(&self, _name: &[u8]) -> bool {
        false
    }

    fn has_server(&self, _backend: &[u8], _server: &[u8]) -> bool {
        false
    }

    fn has_table(&self, _name: &[u8]) -> bool {
        false
    }

    fn has_userlist(&self, _name: &[u8]) -> bool {
        false
    }

    /// An argument names the server, which cannot be removed then.
    fn refers_server(&self, _backend: &[u8], _server: &[u8]) {}

    /// An argument names the proxy, which cannot be removed then.
    fn refers_proxy(&self, _name: &[u8]) {}
}

/// A configuration that declares nothing.
struct Nothing;

impl Objects for Nothing {}

/// The proxy whose arguments are resolved.
#[derive(Debug, Clone, Copy)]
pub struct Proxy<'a> {
    pub name: &'a [u8],
    /// Whether it is a `defaults` section.
    pub defaults: bool,
    pub frontend: bool,
    pub backend: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum Late {
    Regex {
        source: Vec<u8>,
        /// `None` if there is no regex at all.
        error: Option<Vec<u8>>,
    },
    Name {
        kind: ArgType,
        name: Vec<u8>,
    },
}

/// One argument to resolve. C only compiles regular expressions when the proxy
/// is complete, so their errors are due then, among the unknown names.
#[derive(Debug, Clone)]
pub struct BadRegex {
    context: ArgContext,
    fetch: &'static str,
    conv: &'static str,
    file: Vec<u8>,
    line: u32,
    arg: usize,
    what: Late,
}

/// The better name of [`BadRegex`].
pub type LateArg = BadRegex;

impl BadRegex {
    pub(crate) fn new(
        context: ArgContext,
        (fetch, conv): (&'static str, &'static str),
        (file, line): (Vec<u8>, u32),
        arg: usize,
        what: Late,
    ) -> BadRegex {
        BadRegex {
            context,
            fetch,
            conv,
            file,
            line,
            arg,
            what,
        }
    }

    pub(crate) fn set_fetch(&mut self, fetch: &'static str) {
        self.fetch = fetch;
    }

    /// The message for the proxy `proxy` in a configuration that declares
    /// nothing. Use [`BadRegex::resolve`] to take the declarations into
    /// account.
    pub fn message(&self, proxy: &[u8]) -> Vec<u8> {
        let proxy = Proxy {
            name: proxy,
            defaults: false,
            frontend: true,
            backend: true,
        };
        self.resolve(proxy, &Nothing).unwrap_or_default()
    }

    /// The message if the argument cannot be resolved (`smp_resolve_args`).
    pub fn resolve(&self, proxy: Proxy<'_>, objects: &dyn Objects) -> Option<Vec<u8>> {
        let ctx = if self.context == ArgContext::Acl {
            "ACL keyword"
        } else {
            "sample fetch keyword"
        };
        let (conv_pre, conv_pos) = if self.conv.is_empty() {
            ("", "")
        } else {
            ("conversion keyword '", "' for ")
        };
        // "in arg 1 of ... 'x' in ... proxy 'p'"
        let at = msg!(
            "arg {} of {}{}{}{} '{}' {} proxy '{}'",
            self.arg + 1,
            conv_pre,
            self.conv,
            conv_pos,
            ctx,
            self.fetch,
            self.context.place(),
            proxy.name
        );
        let (file, line) = (&self.file, self.line);
        let text = match &self.what {
            Late::Regex {
                source,
                error: Some(error),
            } => msg!("error in regex '{}' in {} : {}.", source, at, error),
            Late::Regex { error: None, .. } => msg!("missing regex in {}.", at),
            Late::Name { kind, name } => unresolved(*kind, name, &at, proxy, objects)?,
        };
        Some(msg!("parsing [{}:{}]: {}\n", file, line, text))
    }
}

/// What is wrong with the name of an object of type `kind`, if anything.
fn unresolved(
    kind: ArgType,
    name: &[u8],
    at: &[u8],
    proxy: Proxy<'_>,
    objects: &dyn Objects,
) -> Option<Vec<u8>> {
    let shown = name;
    match kind {
        ArgType::Srv => {
            if name.is_empty() {
                return Some(msg!("missing server name in {}.", at));
            }
            let (backend, server) = match name.iter().rposition(|&c| c == b'/') {
                Some(slash) => {
                    let backend = &name[..slash];
                    if !objects.has_backend(backend) {
                        return Some(msg!(
                            "unable to find proxy '{}' referenced in {}.",
                            backend,
                            at
                        ));
                    }
                    (backend, &name[slash + 1..])
                }
                None if proxy.defaults => {
                    return Some(msg!("backend name must be set in {}.", at));
                }
                None => (proxy.name, name),
            };
            if objects.has_server(backend, server) {
                objects.refers_server(backend, server);
            }
            (!objects.has_server(backend, server)).then(|| {
                msg!(
                    "unable to find server '{}' in proxy '{}', referenced in {}.",
                    server,
                    backend,
                    at
                )
            })
        }
        ArgType::Fe | ArgType::Be => {
            let (side, own) = if kind == ArgType::Fe {
                ("frontend", proxy.frontend)
            } else {
                ("backend", proxy.backend)
            };
            let found = |name| {
                if kind == ArgType::Fe {
                    objects.has_frontend(name)
                } else {
                    objects.has_backend(name)
                }
            };
            if name.is_empty() {
                (!own).then(|| {
                    msg!(
                        "proxy '{}', referenced in {}, has not {} capability.",
                        proxy.name,
                        at,
                        side
                    )
                })
            } else {
                if found(name) {
                    objects.refers_proxy(name);
                }
                (!found(name))
                    .then(|| msg!("unable to find {} '{}' referenced in {}.", side, shown, at))
            }
        }
        ArgType::Tab => {
            if name.is_empty() && proxy.defaults {
                return Some(msg!("table name must be set in {}.", at));
            }
            let name = if name.is_empty() { proxy.name } else { name };
            (!objects.has_table(name))
                .then(|| msg!("unable to find table '{}' referenced in {}.", name, at))
        }
        ArgType::Usr => {
            if name.is_empty() {
                return Some(msg!("missing userlist name in {}.", at));
            }
            (!objects.has_userlist(name))
                .then(|| msg!("unable to find userlist '{}' referenced in {}.", shown, at))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct OneList;

    impl Objects for OneList {
        fn has_userlist(&self, name: &[u8]) -> bool {
            name == b"users"
        }
    }

    fn late(kind: ArgType, name: &str) -> BadRegex {
        BadRegex::new(
            ArgContext::Acl,
            ("http_auth", ""),
            ("t.cfg".into(), 3),
            0,
            Late::Name {
                kind,
                name: name.into(),
            },
        )
    }

    #[test]
    fn userlists() {
        let proxy = Proxy {
            name: b"px",
            defaults: false,
            frontend: true,
            backend: false,
        };
        assert_eq!(late(ArgType::Usr, "users").resolve(proxy, &OneList), None);
        assert_eq!(
            late(ArgType::Usr, "no").resolve(proxy, &OneList).as_deref(),
            Some(
                &b"parsing [t.cfg:3]: unable to find userlist 'no' referenced in arg 1 of \
                 ACL keyword 'http_auth' in proxy 'px'.\n"[..]
            )
        );
        assert_eq!(
            late(ArgType::Be, "").message(b"px"),
            b"",
            "the proxy itself has both sides"
        );
    }
}
