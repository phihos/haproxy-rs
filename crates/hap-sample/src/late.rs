//! Arguments that are only resolved when the whole configuration has been
//! read: the names of proxies, tables, servers and userlists, and the regular
//! expressions that did not compile.
//! C: arg.c: arg_list_add, sample.c: smp_resolve_args

use crate::args::ArgType;
use crate::expr::ArgContext;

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
    pub name: &'a str,
    /// Whether it is a `defaults` section.
    pub defaults: bool,
    pub frontend: bool,
    pub backend: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum Late {
    Regex {
        source: String,
        /// `None` if there is no regex at all.
        error: Option<String>,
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
    file: String,
    line: u32,
    arg: usize,
    what: Late,
}

/// The better name of [`BadRegex`].
pub type LateArg = BadRegex;

fn lossy(text: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(text)
}

impl BadRegex {
    pub(crate) fn new(
        context: ArgContext,
        (fetch, conv): (&'static str, &'static str),
        (file, line): (String, u32),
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
    pub fn message(&self, proxy: &str) -> String {
        let proxy = Proxy {
            name: proxy,
            defaults: false,
            frontend: true,
            backend: true,
        };
        self.resolve(proxy, &Nothing).unwrap_or_default()
    }

    /// The message if the argument cannot be resolved (`smp_resolve_args`).
    pub fn resolve(&self, proxy: Proxy<'_>, objects: &dyn Objects) -> Option<String> {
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
        let at = format!(
            "arg {} of {conv_pre}{}{conv_pos}{ctx} '{}' {} proxy '{}'",
            self.arg + 1,
            self.conv,
            self.fetch,
            self.context.place(),
            proxy.name
        );
        let (file, line) = (&self.file, self.line);
        let text = match &self.what {
            Late::Regex {
                source,
                error: Some(error),
            } => format!("error in regex '{source}' in {at} : {error}."),
            Late::Regex { error: None, .. } => format!("missing regex in {at}."),
            Late::Name { kind, name } => unresolved(*kind, name, &at, proxy, objects)?,
        };
        Some(format!("parsing [{file}:{line}]: {text}\n"))
    }
}

/// What is wrong with the name of an object of type `kind`, if anything.
fn unresolved(
    kind: ArgType,
    name: &[u8],
    at: &str,
    proxy: Proxy<'_>,
    objects: &dyn Objects,
) -> Option<String> {
    let shown = lossy(name);
    match kind {
        ArgType::Srv => {
            if name.is_empty() {
                return Some(format!("missing server name in {at}."));
            }
            let (backend, server) = match name.iter().rposition(|&c| c == b'/') {
                Some(slash) => {
                    let backend = &name[..slash];
                    if !objects.has_backend(backend) {
                        return Some(format!(
                            "unable to find proxy '{}' referenced in {at}.",
                            lossy(backend)
                        ));
                    }
                    (backend, &name[slash + 1..])
                }
                None if proxy.defaults => {
                    return Some(format!("backend name must be set in {at}."));
                }
                None => (proxy.name.as_bytes(), name),
            };
            if objects.has_server(backend, server) {
                objects.refers_server(backend, server);
            }
            (!objects.has_server(backend, server)).then(|| {
                format!(
                    "unable to find server '{}' in proxy '{}', referenced in {at}.",
                    lossy(server),
                    lossy(backend)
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
                    format!(
                        "proxy '{}', referenced in {at}, has not {side} capability.",
                        proxy.name
                    )
                })
            } else {
                if found(name) {
                    objects.refers_proxy(name);
                }
                (!found(name))
                    .then(|| format!("unable to find {side} '{shown}' referenced in {at}."))
            }
        }
        ArgType::Tab => {
            if name.is_empty() && proxy.defaults {
                return Some(format!("table name must be set in {at}."));
            }
            let name = if name.is_empty() {
                proxy.name.as_bytes()
            } else {
                name
            };
            (!objects.has_table(name))
                .then(|| format!("unable to find table '{}' referenced in {at}.", lossy(name)))
        }
        ArgType::Usr => {
            if name.is_empty() {
                return Some(format!("missing userlist name in {at}."));
            }
            (!objects.has_userlist(name))
                .then(|| format!("unable to find userlist '{shown}' referenced in {at}."))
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
            name: "px",
            defaults: false,
            frontend: true,
            backend: false,
        };
        assert_eq!(late(ArgType::Usr, "users").resolve(proxy, &OneList), None);
        assert_eq!(
            late(ArgType::Usr, "no").resolve(proxy, &OneList).as_deref(),
            Some(
                "parsing [t.cfg:3]: unable to find userlist 'no' referenced in arg 1 of \
                 ACL keyword 'http_auth' in proxy 'px'.\n"
            )
        );
        assert_eq!(
            late(ArgType::Be, "").message("px"),
            "",
            "the proxy itself has both sides"
        );
    }
}
