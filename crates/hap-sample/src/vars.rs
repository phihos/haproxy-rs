//! Variables: their names and scopes, storage and size accounting.
//! C: vars.c
//!
//! Which lists are there, by place (`get_vars`). A list which is not there has
//! no variable and no default: `var()` gives nothing, the `set-var` and
//! `unset-var` converters fail, the actions do nothing. `proc` is always there.
//!
//! | place                                           | sess | txn | req | res | check |
//! |-------------------------------------------------|------|-----|-----|-----|-------|
//! | `tcp-request connection` and `session`          | yes  | no  | no  | no  | no    |
//! | rules before a server is asked for              | yes  | yes | yes | no  | no    |
//! | from then on: response rules, logs              | yes  | yes | no  | yes | no    |
//! | the proxy's own response: after-response, logs  | yes  | yes | no  | yes | no    |
//! | the same without a response (`reject`), logs    | yes  | yes | yes | no  | no    |
//! | health and agent checks                         | yes  | no  | no  | no  | yes   |
//! | `set var` and global `set-var`                  | no   | no  | no  | no  | no    |
//! | the same with `-fmt`: a session of their own    | yes  | no  | no  | no  | no    |
//! | `get var`, `core.get_var`                       | no   | no  | no  | no  | no    |
//!
//! Lua and SPOE see what the stream has at their event. `req` and `res` are one
//! list which is one or the other ([`Vars`]).
//!
//! When a list is emptied, and its bytes leave the limits: `req` when the
//! stream turns to the response, `txn` and `res` when the stream ends, `sess`
//! when the session ends, `check` and the `sess` of a check after each run,
//! `proc` never.

use crate::sample::{Data, Sample};
use hap_core::msg;
use std::collections::HashMap;
use xxhash_rust::xxh3::xxh3_64;

/// `sizeof(struct var)` of the C build, which the size limits count.
const VAR_SIZE: u64 = 88;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Scope {
    #[default]
    Sess,
    Txn,
    Req,
    Res,
    Proc,
    Check,
}

impl Scope {
    /// The prefix of names in the scope.
    pub fn prefix(self) -> &'static str {
        match self {
            Scope::Sess => "sess.",
            Scope::Txn => "txn.",
            Scope::Req => "req.",
            Scope::Res => "res.",
            Scope::Proc => "proc.",
            Scope::Check => "check.",
        }
    }
}

/// A variable name, resolved.
#[derive(Debug, Clone, Default)]
pub struct VarDesc {
    pub scope: Scope,
    /// The variable of the parent stream (`psess.` and friends).
    pub parent: bool,
    /// The name after the scope.
    pub name: Vec<u8>,
    pub hash: u64,
}

/// Whether `name` may follow the scope: alphanumerics, `_` and `.`. The error is
/// the offset of the first other byte, or the length of an empty name.
pub fn check_name(name: &[u8]) -> Result<(), usize> {
    match name
        .iter()
        .position(|&c| !(c.is_ascii_alphanumeric() || c == b'_' || c == b'.'))
    {
        Some(at) => Err(at),
        None if name.is_empty() => Err(0),
        None => Ok(()),
    }
}

impl VarDesc {
    /// Resolves `name` (`vars_fill_desc`). The error message is missing in the
    /// cases where C leaves it unset.
    pub fn parse(full: &[u8]) -> Result<VarDesc, Option<Vec<u8>>> {
        if full.is_empty() {
            return Err(Some("Empty variable name cannot be accepted".into()));
        }
        let dot = full.iter().position(|&c| c == b'.');
        let scope = match &full[..dot.unwrap_or(full.len())] {
            b"req" => Some(Scope::Req),
            b"res" => Some(Scope::Res),
            b"txn" => Some(Scope::Txn),
            b"proc" => Some(Scope::Proc),
            b"sess" => Some(Scope::Sess),
            b"check" => Some(Scope::Check),
            _ => None,
        };
        let (scope, parent, name) = match scope {
            Some(s) => (s, false, dot.map_or(&[][..], |d| &full[d + 1..])),
            None => {
                let parents: [(&[u8], Scope); 4] = [
                    (b"psess.", Scope::Sess),
                    (b"ptxn.", Scope::Txn),
                    (b"preq.", Scope::Req),
                    (b"pres.", Scope::Res),
                ];
                let found = parents
                    .iter()
                    .find(|(p, _)| full.len() > p.len() && full.starts_with(p));
                match found {
                    Some(&(p, s)) => (s, true, &full[p.len()..]),
                    None => return Err(None),
                }
            }
        };
        if name.is_empty() {
            return Err(None);
        }
        if let Err(at) = check_name(name) {
            return Err(Some(msg!(
                "Invalid character '{}' in variable name {}",
                [name[at]],
                name
            )));
        }
        Ok(VarDesc::new(scope, parent, name))
    }

    pub fn new(scope: Scope, parent: bool, name: &[u8]) -> VarDesc {
        VarDesc {
            scope,
            parent,
            name: name.to_vec(),
            hash: xxh3_64(name),
        }
    }
}

/// The conditions of `set-var` (`VF_COND_*`) and how to create the variable.
pub mod cond {
    use hap_core::msg;

    pub const IFEXISTS: u32 = 1 << 0;
    pub const IFNOTEXISTS: u32 = 1 << 1;
    pub const IFEMPTY: u32 = 1 << 2;
    pub const IFNOTEMPTY: u32 = 1 << 3;
    pub const IFSET: u32 = 1 << 4;
    pub const IFNOTSET: u32 = 1 << 5;
    pub const IFGT: u32 = 1 << 6;
    pub const IFLT: u32 = 1 << 7;
    /// Do nothing if the variable exists.
    pub const CREATEONLY: u32 = 1 << 8;
    /// Unsetting keeps the variable.
    pub const PERMANENT: u32 = 1 << 9;

    /// The flag of a condition word.
    pub fn parse(word: &[u8]) -> Result<u32, Vec<u8>> {
        Ok(match word {
            b"ifexists" => IFEXISTS,
            b"ifnotexists" => IFNOTEXISTS,
            b"ifempty" => IFEMPTY,
            b"ifnotempty" => IFNOTEMPTY,
            b"ifset" => IFSET,
            b"ifnotset" => IFNOTSET,
            b"ifgt" => IFGT,
            b"iflt" => IFLT,
            _ => {
                return Err(msg!("unknown condition \"{}\"", word));
            }
        })
    }
}

/// The limits of `tune.vars.*-max-size`; 0 is no limit.
#[derive(Debug, Clone, Copy, Default)]
pub struct VarLimits {
    pub global: u64,
    pub proc: u64,
    pub sess: u64,
    pub txn: u64,
    pub reqres: u64,
    pub check: u64,
}

#[derive(Debug, Clone)]
struct Var {
    name: Vec<u8>,
    /// `None` when unset but kept.
    data: Option<Data>,
    permanent: bool,
}

/// The variables of one owner, and the bytes its limit counts.
#[derive(Debug, Clone, Default)]
pub struct Vars {
    map: HashMap<u64, Var>,
    size: u64,
}

impl Vars {
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The names and values, in the order C walks its four trees: by the
    /// hash's last two bits, then the hash. C seeds its hash at random, so the
    /// order means nothing.
    pub fn entries(&self) -> Vec<(&[u8], Option<&Data>)> {
        let mut all: Vec<(&u64, &Var)> = self.map.iter().collect();
        all.sort_unstable_by_key(|&(&hash, _)| (hash % 4, hash));
        all.into_iter()
            .map(|(_, v)| (&v.name[..], v.data.as_ref()))
            .collect()
    }

    /// The value of a variable that is set.
    pub fn get(&self, hash: u64) -> Option<&Data> {
        self.map.get(&hash)?.data.as_ref()
    }
}

/// Bytes a value takes besides the variable itself.
fn value_size(data: &Data) -> u64 {
    match data {
        Data::Str(b) | Data::Bin(b) => b.len() as u64,
        Data::Meth(m) => m.other.len() as u64,
        _ => 0,
    }
}

impl Vars {
    /// Makes a `proc` variable which something names exist
    /// (`vars_check_arg`), if the limits leave room for it.
    pub fn declare(&mut self, desc: &VarDesc, limits: &VarLimits) -> bool {
        // those of other scopes exist once a stream sets them
        if desc.scope != Scope::Proc {
            return true;
        }
        let mut scopes = VarScopes {
            proc: self,
            sess: None,
            txn: None,
            reqres: None,
            check: None,
        };
        scopes.set(desc, None, cond::CREATEONLY | cond::PERMANENT, limits)
    }
}

/// The variable lists reachable at a point of processing.
pub struct VarScopes<'a> {
    pub proc: &'a mut Vars,
    pub sess: Option<&'a mut Vars>,
    pub txn: Option<&'a mut Vars>,
    /// Shared by the `req` and `res` scopes.
    pub reqres: Option<&'a mut Vars>,
    /// Those of a health check.
    pub check: Option<&'a mut Vars>,
}

impl VarScopes<'_> {
    pub(crate) fn list(&mut self, scope: Scope) -> Option<&mut Vars> {
        match scope {
            Scope::Proc => Some(self.proc),
            Scope::Sess => self.sess.as_deref_mut(),
            Scope::Txn => self.txn.as_deref_mut(),
            Scope::Req | Scope::Res => self.reqres.as_deref_mut(),
            Scope::Check => self.check.as_deref_mut(),
        }
    }

    /// Adds `size` to the lists that count a variable of `scope`, unless one of
    /// their limits is in the way.
    fn reserve(&mut self, scope: Scope, size: u64, limits: &VarLimits) -> bool {
        let narrow = matches!(scope, Scope::Req | Scope::Res);
        let txn = narrow || scope == Scope::Txn;
        let sess = txn || matches!(scope, Scope::Sess | Scope::Check);
        let over = |list: &Option<&mut Vars>, limit: u64| {
            limit != 0 && list.as_ref().is_some_and(|v| v.size + size > limit)
        };
        if (narrow && over(&self.reqres, limits.reqres))
            || (txn && over(&self.txn, limits.txn))
            || (sess && over(&self.sess, limits.sess))
            || (scope == Scope::Check && over(&self.check, limits.check))
            || [limits.proc, limits.global]
                .iter()
                .any(|&limit| limit != 0 && self.proc.size + size > limit)
        {
            return false;
        }
        self.account(scope, size as i64, limits);
        true
    }

    fn account(&mut self, scope: Scope, diff: i64, limits: &VarLimits) {
        let narrow = matches!(scope, Scope::Req | Scope::Res);
        let txn = narrow || scope == Scope::Txn;
        let sess = txn || matches!(scope, Scope::Sess | Scope::Check);
        let add = |list: Option<&mut Vars>| {
            if let Some(v) = list {
                v.size = v.size.wrapping_add_signed(diff);
            }
        };
        if narrow && limits.reqres != 0 {
            add(self.reqres.as_deref_mut());
        }
        if txn && limits.txn != 0 {
            add(self.txn.as_deref_mut());
        }
        if sess && limits.sess != 0 {
            add(self.sess.as_deref_mut());
        }
        if scope == Scope::Check && limits.check != 0 {
            add(self.check.as_deref_mut());
        }
        if limits.proc != 0 || limits.global != 0 {
            add(Some(self.proc));
        }
    }

    /// The value of a variable.
    pub fn get(&mut self, desc: &VarDesc) -> Option<Data> {
        if desc.parent {
            return None;
        }
        self.list(desc.scope)?.get(desc.hash).cloned()
    }

    /// Stores `data` under the conditions `flags` (`var_set`). `None` is the
    /// value of a variable that is declared but not set. Returns whether C
    /// reports success.
    pub fn set(
        &mut self,
        desc: &VarDesc,
        data: Option<&Data>,
        flags: u32,
        limits: &VarLimits,
    ) -> bool {
        if desc.parent {
            return false;
        }
        let Some(list) = self.list(desc.scope) else {
            return false;
        };
        if list.map.contains_key(&desc.hash) {
            if flags & cond::CREATEONLY != 0 {
                return true;
            }
            if flags & cond::IFNOTEXISTS != 0 {
                return false;
            }
        } else {
            if flags & cond::IFEXISTS != 0 || !self.reserve(desc.scope, VAR_SIZE, limits) {
                return false;
            }
            if let Some(list) = self.list(desc.scope) {
                list.map.insert(
                    desc.hash,
                    Var {
                        name: desc.name.clone(),
                        data: None,
                        permanent: flags & cond::PERMANENT != 0,
                    },
                );
            }
        }
        let previous = self
            .list(desc.scope)
            .and_then(|l| l.map.get(&desc.hash))
            .and_then(|v| v.data.clone());
        if (flags & cond::IFSET != 0 && previous.is_none())
            || (flags & cond::IFNOTSET != 0 && previous.is_some())
        {
            return false;
        }
        let bytes = matches!(data, Some(Data::Str(_) | Data::Bin(_)));
        if flags & cond::IFEMPTY != 0 && data.is_some() && !bytes {
            return false;
        }
        if bytes {
            let empty = data.is_some_and(|d| d.bytes().is_empty());
            if (flags & cond::IFNOTEMPTY != 0 && empty) || (flags & cond::IFEMPTY != 0 && !empty) {
                return false;
            }
        }
        if let (Some(Data::Sint(new)), Some(Data::Sint(old))) = (data, &previous)
            && ((flags & cond::IFGT != 0 && *old <= *new)
                || (flags & cond::IFLT != 0 && *old >= *new))
        {
            return false;
        }
        let old_size = previous.as_ref().map_or(0, value_size);
        self.account(desc.scope, -(old_size as i64), limits);
        let new_size = data.map_or(0, value_size);
        let fits = new_size == 0 || self.reserve(desc.scope, new_size, limits);
        // Without room the variable becomes a boolean, which takes none.
        let value = if fits {
            data.cloned()
        } else {
            Some(Data::Bool(0))
        };
        if let Some(var) = self
            .list(desc.scope)
            .and_then(|l| l.map.get_mut(&desc.hash))
        {
            var.data = value;
        }
        fits
    }

    /// Unsets a variable (`var_unset`). Fails only if the scope is not there.
    pub fn unset(&mut self, desc: &VarDesc, limits: &VarLimits) -> bool {
        if desc.parent {
            return false;
        }
        let Some(list) = self.list(desc.scope) else {
            return false;
        };
        let Some(var) = list.map.get_mut(&desc.hash) else {
            return true;
        };
        let mut size = var.data.take().as_ref().map_or(0, value_size);
        if !var.permanent {
            list.map.remove(&desc.hash);
            size += VAR_SIZE;
        }
        self.account(desc.scope, -(size as i64), limits);
        true
    }
}

/// Fills `smp` with a variable, or with `default` as a string if it is not set
/// (`vars_get_by_desc`).
pub fn fetch(
    ctx: &mut dyn crate::Context,
    desc: &VarDesc,
    smp: &mut Sample,
    default: Option<&[u8]>,
) -> bool {
    let mut found = false;
    ctx.with_vars(&mut |scopes, _| {
        if !desc.parent && scopes.list(desc.scope).is_none() {
            return;
        }
        if let Some(data) = scopes.get(desc) {
            smp.data = data;
            found = true;
        } else if let Some(default) = default {
            smp.set_str(default);
            found = true;
        }
    });
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let ok = VarDesc::parse(b"txn.a.b_1").expect("name");
        assert_eq!((ok.scope, ok.name.as_slice()), (Scope::Txn, &b"a.b_1"[..]));
        assert!(VarDesc::parse(b"psess.x").expect("name").parent);
        assert_eq!(VarDesc::parse(b"foo.x").map(drop), Err(None));
        assert_eq!(VarDesc::parse(b"txn.").map(drop), Err(None));
        assert_eq!(
            VarDesc::parse(b"req.a-b").map(drop),
            Err(Some("Invalid character '-' in variable name a-b".into()))
        );
    }

    #[test]
    fn accounting() {
        let (mut proc, mut sess, mut txn, mut reqres) = Default::default();
        let limits = VarLimits {
            sess: 2 * VAR_SIZE + 4,
            txn: 4096,
            ..VarLimits::default()
        };
        let mut s = VarScopes {
            proc: &mut proc,
            sess: Some(&mut sess),
            txn: Some(&mut txn),
            reqres: Some(&mut reqres),
            check: None,
        };
        let a = VarDesc::parse(b"txn.a").expect("name");
        let b = VarDesc::parse(b"sess.b").expect("name");
        assert!(s.set(&a, Some(&Data::Str(b"1234".to_vec())), 0, &limits));
        assert!(!s.set(&b, Some(&Data::Str(b"x".to_vec())), 0, &limits));
        assert_eq!(s.get(&b), Some(Data::Bool(0)));
        assert!(!s.set(&a, Some(&Data::Sint(1)), cond::IFNOTEXISTS, &limits));
        assert!(s.unset(&a, &limits));
        assert_eq!(s.sess.as_ref().map(|v| v.size()), Some(VAR_SIZE));
        assert_eq!(s.txn.as_ref().map(|v| v.size()), Some(0));
    }
}
