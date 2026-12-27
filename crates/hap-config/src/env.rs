//! The environment as the configuration sees and changes it. It is a value, so
//! parsing never depends on, or changes, the process environment.

/// Variables in the order of C's `environ`, which suggestions and `resetenv`
/// iterate over.
#[derive(Debug, Clone, Default)]
pub struct Environment {
    /// Without a value: an entry `getenv()` never finds, having no `=` or
    /// nothing in front of it. The name then holds the whole entry.
    vars: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}

/// The entry at which `resetenv` gives up.
#[derive(Debug, PartialEq, Eq)]
pub enum Unremovable {
    /// No `=`, or a name which does not fit C's buffer.
    Invalid(Vec<u8>),
    /// One which `unsetenv()` refuses.
    Refused(Vec<u8>),
}

/// C: cfg_parse_global_env_opts copies the name into `trash`, which still has
/// its default size.
const NAME_LIMIT: usize = 16384;

/// A name `setenv()` and `unsetenv()` refuse: empty or containing `=`.
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidName;

impl Environment {
    pub fn new(vars: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>) -> Self {
        Self {
            vars: vars.into_iter().map(|(n, v)| (n, Some(v))).collect(),
        }
    }

    /// From the strings of `environ`, whatever `execve()` was given.
    pub fn from_environ(entries: impl IntoIterator<Item = Vec<u8>>) -> Self {
        let vars =
            entries
                .into_iter()
                .map(|mut entry| match entry.iter().position(|&c| c == b'=') {
                    Some(at) if at > 0 => {
                        let value = entry.split_off(at + 1);
                        entry.pop();
                        (entry, Some(value))
                    }
                    _ => (entry, None),
                });
        Self {
            vars: vars.collect(),
        }
    }

    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.entries().find(|(n, _)| *n == name).map(|(_, v)| v)
    }

    /// `setenv()`: with `overwrite` false an existing value stays.
    pub fn set(&mut self, name: &[u8], value: &[u8], overwrite: bool) -> Result<(), InvalidName> {
        Self::check(name)?;
        let found = self.vars.iter_mut().find(|(n, v)| n == name && v.is_some());
        match found {
            Some(var) if overwrite => var.1 = Some(value.to_vec()),
            Some(_) => {}
            None => self.vars.push((name.to_vec(), Some(value.to_vec()))),
        }
        Ok(())
    }

    pub fn unset(&mut self, name: &[u8]) -> Result<(), InvalidName> {
        Self::check(name)?;
        self.vars.retain(|(n, v)| n != name || v.is_none());
        Ok(())
    }

    /// Drops every variable except those named in `keep`, up to the first one
    /// which cannot be dropped.
    pub fn reset(&mut self, keep: &[&[u8]]) -> Result<(), Unremovable> {
        // C matches `name=value` against `keep=`, so a kept word may itself
        // contain `=` and reach into the value.
        let mut failed = None;
        self.vars.retain(|(n, v)| {
            if failed.is_some() {
                return true;
            }
            let entry = match v {
                Some(v) => [n.as_slice(), b"=", v.as_slice()].concat(),
                None => n.clone(),
            };
            let kept = keep
                .iter()
                .any(|k| entry.starts_with(k) && entry.get(k.len()) == Some(&b'='));
            if kept {
                return true;
            }
            failed = match v {
                Some(_) if n.len() >= NAME_LIMIT => Some(Unremovable::Invalid(entry)),
                Some(_) => None,
                None if entry.starts_with(b"=") => Some(Unremovable::Refused(entry)),
                None => Some(Unremovable::Invalid(entry)),
            };
            failed.is_some()
        });
        failed.map_or(Ok(()), Err)
    }

    /// Names and values, as `environ` lists them.
    pub fn entries(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.vars
            .iter()
            .filter_map(|(n, v)| Some((n.as_slice(), v.as_deref()?)))
    }

    /// The values of the entries with nothing before their `=`: restoring the
    /// environment of the start, `setenv()` refuses them.
    pub fn refused_names(&self) -> impl Iterator<Item = &[u8]> {
        self.vars.iter().filter_map(|(entry, value)| match value {
            None => entry.strip_prefix(b"="),
            Some(_) => None,
        })
    }

    pub fn names(&self) -> impl Iterator<Item = &[u8]> {
        self.entries().map(|(n, _)| n)
    }

    fn check(name: &[u8]) -> Result<(), InvalidName> {
        if name.is_empty() || name.contains(&b'=') {
            return Err(InvalidName);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_unset_reset() {
        let mut env = Environment::default();
        env.set(b"A", b"1", true).unwrap();
        env.set(b"B", b"2", true).unwrap();
        env.set(b"A", b"3", false).unwrap();
        assert_eq!(env.get(b"A"), Some(&b"1"[..]));
        env.set(b"A", b"3", true).unwrap();
        assert_eq!(env.get(b"A"), Some(&b"3"[..]));
        assert_eq!(env.set(b"a=b", b"", true), Err(InvalidName));
        env.reset(&[b"B"]).unwrap();
        assert_eq!(env.names().collect::<Vec<_>>(), [b"B"]);
        env.unset(b"B").unwrap();
        assert_eq!(env.get(b"B"), None);
    }

    #[test]
    fn entries_no_variable_has() {
        let environ =
            |e: &[&str]| Environment::from_environ(e.iter().map(|e| e.as_bytes().to_vec()));
        let env = &mut environ(&["A=1", "NOEQUALS", "=x"]);
        assert_eq!(env.get(b"A"), Some(&b"1"[..]));
        assert_eq!(env.names().collect::<Vec<_>>(), [b"A"]);
        assert_eq!(
            env.reset(&[b"NOEQUALS"]),
            Err(Unremovable::Invalid(b"NOEQUALS".to_vec()))
        );
        let refused = Unremovable::Refused(b"=x".to_vec());
        assert_eq!(environ(&["=x"]).reset(&[]), Err(refused));
        let long = vec![b'N'; NAME_LIMIT];
        let env = &mut Environment::new([(long, b"v".to_vec())]);
        assert!(matches!(env.reset(&[]), Err(Unremovable::Invalid(_))));
    }
}
