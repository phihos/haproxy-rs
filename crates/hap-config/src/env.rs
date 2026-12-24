//! The environment as the configuration sees and changes it. It is a value, so
//! parsing never depends on, or changes, the process environment.

/// Variables in the order of C's `environ`, which suggestions and `resetenv`
/// iterate over.
#[derive(Debug, Clone, Default)]
pub struct Environment {
    vars: Vec<(Vec<u8>, Vec<u8>)>,
}

/// A name `setenv()` and `unsetenv()` refuse: empty or containing `=`.
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidName;

impl Environment {
    pub fn new(vars: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>) -> Self {
        Self {
            vars: vars.into_iter().collect(),
        }
    }

    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.vars
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    }

    /// `setenv()`: with `overwrite` false an existing value stays.
    pub fn set(&mut self, name: &[u8], value: &[u8], overwrite: bool) -> Result<(), InvalidName> {
        Self::check(name)?;
        match self.vars.iter_mut().find(|(n, _)| n == name) {
            Some(var) if overwrite => var.1 = value.to_vec(),
            Some(_) => {}
            None => self.vars.push((name.to_vec(), value.to_vec())),
        }
        Ok(())
    }

    pub fn unset(&mut self, name: &[u8]) -> Result<(), InvalidName> {
        Self::check(name)?;
        self.vars.retain(|(n, _)| n != name);
        Ok(())
    }

    /// Drops every variable except those named in `keep`.
    pub fn reset(&mut self, keep: &[&[u8]]) {
        // C matches `name=value` against `keep=`, so a kept word may itself
        // contain `=` and reach into the value.
        self.vars.retain(|(n, v)| {
            let entry = [n.as_slice(), b"=", v.as_slice()].concat();
            keep.iter()
                .any(|k| entry.starts_with(k) && entry.get(k.len()) == Some(&b'='))
        });
    }

    /// Names and values, as `environ` lists them.
    pub fn entries(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.vars.iter().map(|(n, v)| (n.as_slice(), v.as_slice()))
    }

    pub fn names(&self) -> impl Iterator<Item = &[u8]> {
        self.vars.iter().map(|(n, _)| n.as_slice())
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
        env.reset(&[b"B"]);
        assert_eq!(env.names().collect::<Vec<_>>(), [b"B"]);
        env.unset(b"B").unwrap();
        assert_eq!(env.get(b"B"), None);
    }
}
