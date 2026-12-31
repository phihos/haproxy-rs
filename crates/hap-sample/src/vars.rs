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
use std::borrow::Cow;
use std::collections::HashMap;
use std::collections::hash_map;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::{Arc, OnceLock};
use std::sync::{
    LazyLock,
    atomic::{AtomicU64, Ordering},
};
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

/// The scope of a variable name, whether it is the parent stream's, and the rest.
type Split<'a> = (Scope, bool, &'a [u8]);

/// A variable name, resolved.
#[derive(Debug, Clone, Default)]
pub struct VarDesc {
    pub scope: Scope,
    /// The variable of the parent stream (`psess.` and friends).
    pub parent: bool,
    /// The name after the scope, which every variable made from this shares.
    pub name: Arc<[u8]>,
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
        let (scope, parent, name) = VarDesc::split(full)?;
        Ok(VarDesc::new(scope, parent, name))
    }

    /// [`VarDesc::parse`] for who only reads or unsets the variable, which its
    /// hash finds: the name is left out, so that nothing is allocated.
    pub fn lookup(full: &[u8]) -> Option<VarDesc> {
        static UNNAMED: LazyLock<Arc<[u8]>> = LazyLock::new(|| Arc::from(&b""[..]));
        let (scope, parent, name) = VarDesc::split(full).ok()?;
        Some(VarDesc {
            scope,
            parent,
            name: UNNAMED.clone(),
            hash: xxh3_64(name),
        })
    }

    fn split(full: &[u8]) -> Result<Split<'_>, Option<Vec<u8>>> {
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
        Ok((scope, parent, name))
    }

    pub fn new(scope: Scope, parent: bool, name: &[u8]) -> VarDesc {
        VarDesc {
            scope,
            parent,
            name: name.into(),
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
    /// `tune.bufsize.large`: what a fetched copy may take beyond a buffer.
    pub large: u64,
}

impl VarLimits {
    /// Whether anything is counted at all. Without a limit nothing is, and
    /// setting a variable asks no more.
    fn counts(&self) -> bool {
        (self.global | self.proc | self.sess | self.txn | self.reqres | self.check) != 0
    }
}

#[derive(Debug, Clone)]
struct Var {
    /// Lost when a variable which is kept is unset (`var_clear`).
    name: Option<Arc<[u8]>>,
    /// `None` when unset but kept.
    data: Option<Data>,
    permanent: bool,
    /// The first eight bytes of C's union of values, which a boolean left in
    /// place of a value that does not fit reads.
    bits: i64,
}

/// A variable as it is dumped: its name, unless lost, its hash and its value.
pub type Entry<'a> = (Option<&'a [u8]>, u64, Option<&'a Data>);

/// A count of bytes which other lists add to and take from.
type Count = Arc<AtomicU64>;

/// The lists whose counts include the variables of a narrower one.
const TXN: usize = 0;
const SESS: usize = 1;
const PROC: usize = 2;

/// The variables of one owner, and the bytes its limit counts. Dropping a list
/// takes its variables off the counts of the wider ones (`vars_prune`).
///
/// A connection has a list and a stream two more, most of which stay empty:
/// what a list holds is made with the first of it.
#[derive(Debug, Default)]
pub struct Vars {
    held: Option<Box<Held>>,
    /// Of the list which the `req` and `res` scopes share: whether it holds
    /// the latter.
    response: bool,
}

#[derive(Debug, Default)]
struct Held {
    map: HashMap<u64, Var, Keys>,
    /// Made once something is counted.
    size: Option<Count>,
    /// What the wider lists count of this one's variables.
    owed: [Option<(Count, u64)>; 3],
    /// In the session's list of an SPOE agent's stream: the lists of the
    /// stream which asks it.
    parent: Option<Box<Parent>>,
}

/// The key of the lists' hash, drawn once: names come from scripts too, which
/// may take them from a request.
#[derive(Debug, Clone, Copy)]
struct Keys(u64);

impl Default for Keys {
    fn default() -> Keys {
        static KEY: OnceLock<u64> = OnceLock::new();
        Keys(*KEY.get_or_init(|| RandomState::new().hash_one(0_u8) | 1))
    }
}

impl BuildHasher for Keys {
    type Hasher = Folded;

    fn build_hasher(&self) -> Folded {
        Folded {
            hash: 0,
            key: self.0,
        }
    }
}

/// A keyed multiply-and-fold of a name's hash: SipHash of a number which is a
/// hash already costs several times as much.
struct Folded {
    hash: u64,
    key: u64,
}

impl Hasher for Folded {
    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|&b| self.write_u64(u64::from(b)));
    }

    fn write_u64(&mut self, value: u64) {
        let product = u128::from(self.hash ^ value) * u128::from(self.key);
        self.hash = product as u64 ^ (product >> 64) as u64;
    }

    fn finish(&self) -> u64 {
        self.hash
    }
}

/// The lists of the stream an agent's stream works for (`strm->parent`), as
/// they were when it asked. They are read only (`var_set`, `var_unset`).
#[derive(Debug, Default)]
pub struct Parent {
    sess: Vars,
    txn: Vars,
    reqres: Vars,
}

impl Drop for Held {
    fn drop(&mut self) {
        for (count, bytes) in self.owed.iter().flatten() {
            count.fetch_sub(*bytes, Ordering::Relaxed);
        }
    }
}

impl Vars {
    /// The list of the `res` variables of a stream.
    pub fn of_response() -> Vars {
        Vars {
            held: None,
            response: true,
        }
    }

    pub fn holds_response(&self) -> bool {
        self.response
    }

    /// The values alone, which count for nothing.
    pub fn snapshot(&self) -> Vars {
        let held = self.held.as_ref().filter(|held| !held.map.is_empty());
        Vars {
            held: held.map(|held| {
                let mut copy = Box::<Held>::default();
                copy.map.clone_from(&held.map);
                copy
            }),
            response: self.response,
        }
    }

    fn held(&mut self) -> &mut Held {
        self.held.get_or_insert_default()
    }

    /// The variable of `hash`, if the list has one, set or not.
    fn var(&self, hash: u64) -> Option<&Var> {
        self.held.as_ref()?.map.get(&hash)
    }

    fn var_mut(&mut self, hash: u64) -> Option<&mut Var> {
        self.held.as_mut()?.map.get_mut(&hash)
    }

    /// Makes this the session's list of a stream which has `parent`.
    pub fn set_parent(&mut self, parent: Parent) {
        self.held().parent = Some(Box::new(parent));
    }

    pub fn size(&self) -> u64 {
        let size = self.held.as_ref().and_then(|held| held.size.as_ref());
        size.map_or(0, |s| s.load(Ordering::Relaxed))
    }

    fn count(&mut self) -> &Count {
        self.held().size.get_or_insert_default()
    }

    /// Notes that `count`, of a wider list, has taken `diff` bytes of this one.
    fn owe(&mut self, which: usize, count: Count, diff: i64) {
        let (_, bytes) = self.held().owed[which].get_or_insert((count, 0));
        *bytes = bytes.wrapping_add_signed(diff);
    }

    /// The names, hashes and values, in the order C walks its four trees: by
    /// the hash's last two bits, then the hash. C seeds its hash at random, so
    /// the order means nothing.
    pub fn entries(&self) -> Vec<Entry<'_>> {
        let map = self.held.as_ref().map(|held| &held.map);
        let mut all: Vec<(&u64, &Var)> = map.into_iter().flatten().collect();
        all.sort_unstable_by_key(|&(&hash, _)| (hash % 4, hash));
        all.into_iter()
            .map(|(&hash, v)| (v.name.as_deref(), hash, v.data.as_ref()))
            .collect()
    }

    /// The value of a variable that is set.
    pub fn get(&self, hash: u64) -> Option<&Data> {
        self.var(hash)?.data.as_ref()
    }
}

/// What storing `data` leaves of the bits `old`: a string's are its length.
fn overwritten(old: i64, data: &Data) -> i64 {
    let low = |bytes: &[u8]| {
        let mut all = old.to_le_bytes();
        all.iter_mut().zip(bytes).for_each(|(a, b)| *a = *b);
        i64::from_le_bytes(all)
    };
    match data {
        Data::Bool(v) | Data::Sint(v) => *v,
        Data::Str(b) | Data::Bin(b) => b.len() as i64,
        Data::Ipv4(a) => low(&a.octets()),
        Data::Ipv6(a) => low(&a.octets()),
        Data::Meth(m) => low(&[m.method as u8]),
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
    /// Takes the lists of this point for those of a parent stream.
    pub fn as_parent(&mut self) -> Parent {
        let copy =
            |list: &Option<&mut Vars>| list.as_ref().map_or_else(Vars::default, |v| v.snapshot());
        Parent {
            sess: copy(&self.sess),
            txn: copy(&self.txn),
            reqres: copy(&self.reqres),
        }
    }

    /// Runs `f` over the lists of the parent stream, if there is one, with
    /// `desc` as a variable of its own.
    fn of_parent<R>(
        &mut self,
        desc: &VarDesc,
        f: impl FnOnce(&mut VarScopes<'_>, &VarDesc) -> R,
    ) -> Option<R> {
        let mut parent = self.sess.as_mut()?.held.as_mut()?.parent.take()?;
        let own = VarDesc {
            parent: false,
            ..desc.clone()
        };
        let mut scopes = VarScopes {
            proc: &mut *self.proc,
            sess: Some(&mut parent.sess),
            txn: Some(&mut parent.txn),
            reqres: Some(&mut parent.reqres),
            check: None,
        };
        let done = f(&mut scopes, &own);
        if let Some(sess) = self.sess.as_mut() {
            sess.held().parent = Some(parent);
        }
        Some(done)
    }

    /// The list in which `scope` is looked up, if it is there at this point
    /// (`get_vars`, and the check of the list's own scope).
    pub(crate) fn list(&mut self, scope: Scope) -> Option<&mut Vars> {
        let list = self.owner(scope)?;
        match scope {
            Scope::Req if list.response => None,
            Scope::Res if !list.response => None,
            _ => Some(list),
        }
    }

    /// The list which keeps the variables of `scope`.
    fn owner(&mut self, scope: Scope) -> Option<&mut Vars> {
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
        if !limits.counts() {
            return true;
        }
        let narrow = matches!(scope, Scope::Req | Scope::Res);
        let txn = narrow || scope == Scope::Txn;
        let sess = txn || matches!(scope, Scope::Sess | Scope::Check);
        let over = |list: &Option<&mut Vars>, limit: u64| {
            limit != 0 && list.as_ref().is_some_and(|v| v.size() + size > limit)
        };
        if (narrow && over(&self.reqres, limits.reqres))
            || (txn && over(&self.txn, limits.txn))
            || (sess && over(&self.sess, limits.sess))
            || (scope == Scope::Check && over(&self.check, limits.check))
            || [limits.proc, limits.global]
                .iter()
                .any(|&limit| limit != 0 && self.proc.size() + size > limit)
        {
            return false;
        }
        self.account(scope, size as i64, limits);
        true
    }

    /// Adds `diff` to the count of the list of `scope` and to those of the
    /// wider ones, where they have a limit (`var_accounting_diff`).
    fn account(&mut self, scope: Scope, diff: i64, limits: &VarLimits) {
        if !limits.counts() {
            return;
        }
        let narrow = matches!(scope, Scope::Req | Scope::Res);
        let own = match scope {
            Scope::Req | Scope::Res => limits.reqres,
            Scope::Txn => limits.txn,
            Scope::Sess => limits.sess,
            Scope::Check => limits.check,
            Scope::Proc => limits.proc | limits.global,
        };
        if own != 0
            && let Some(list) = self.owner(scope)
        {
            list.count().fetch_add(diff as u64, Ordering::Relaxed);
        }
        let txn = self
            .txn
            .as_deref_mut()
            .filter(|_| narrow && limits.txn != 0);
        let txn = txn.map(|v| v.count().clone());
        let below_sess = narrow || matches!(scope, Scope::Txn | Scope::Check);
        let sess = (self.sess.as_deref_mut()).filter(|_| below_sess && limits.sess != 0);
        let sess = sess.map(|v| v.count().clone());
        let proc = (scope != Scope::Proc && (limits.proc | limits.global) != 0)
            .then(|| self.proc.count().clone());
        for (which, count) in [(TXN, txn), (SESS, sess), (PROC, proc)] {
            if let Some(count) = count {
                count.fetch_add(diff as u64, Ordering::Relaxed);
                if let Some(list) = self.owner(scope) {
                    list.owe(which, count, diff);
                }
            }
        }
    }

    /// The value of a variable.
    pub fn get(&mut self, desc: &VarDesc) -> Option<Data> {
        if desc.parent {
            return self.of_parent(desc, |scopes, desc| scopes.get(desc))?;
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
        self.put(desc, data.map(Cow::Borrowed), flags, limits)
    }

    /// [`VarScopes::set`] with a value which nothing else needs: it is kept
    /// without a copy.
    pub fn set_owned(
        &mut self,
        desc: &VarDesc,
        data: Data,
        flags: u32,
        limits: &VarLimits,
    ) -> bool {
        self.put(desc, Some(Cow::Owned(data)), flags, limits)
    }

    fn put(
        &mut self,
        desc: &VarDesc,
        data: Option<Cow<'_, Data>>,
        flags: u32,
        limits: &VarLimits,
    ) -> bool {
        if desc.parent {
            return false;
        }
        if !limits.counts() {
            // Nothing to add up: the variable is looked for once.
            let Some(list) = self.list(desc.scope) else {
                return false;
            };
            let var = match list.held().map.entry(desc.hash) {
                hash_map::Entry::Occupied(_) if flags & cond::CREATEONLY != 0 => return true,
                hash_map::Entry::Occupied(_) if flags & cond::IFNOTEXISTS != 0 => return false,
                hash_map::Entry::Occupied(entry) => entry.into_mut(),
                hash_map::Entry::Vacant(_) if flags & cond::IFEXISTS != 0 => return false,
                hash_map::Entry::Vacant(entry) => entry.insert(Var::unset_one(desc, flags)),
            };
            if !allowed(var.data.as_ref(), data.as_deref(), flags) {
                return false;
            }
            var.store(data, true);
            return true;
        }
        let Some(list) = self.list(desc.scope) else {
            return false;
        };
        if list.var(desc.hash).is_some() {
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
                list.held()
                    .map
                    .insert(desc.hash, Var::unset_one(desc, flags));
            }
        }
        // What the conditions and the accounting ask of the value there is.
        let previous = self.list(desc.scope).and_then(|l| l.get(desc.hash));
        let old_size = previous.map_or(0, value_size);
        if !allowed(previous, data.as_deref(), flags) {
            return false;
        }
        self.account(desc.scope, -(old_size as i64), limits);
        let new_size = data.as_deref().map_or(0, value_size);
        let fits = new_size == 0 || self.reserve(desc.scope, new_size, limits);
        if let Some(var) = self.list(desc.scope).and_then(|l| l.var_mut(desc.hash)) {
            var.store(data, fits);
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
        let Some(var) = list.var_mut(desc.hash) else {
            return true;
        };
        let mut size = var.data.take().as_ref().map_or(0, value_size);
        var.name = None;
        if !var.permanent {
            list.held().map.remove(&desc.hash);
            size += VAR_SIZE;
        }
        self.account(desc.scope, -(size as i64), limits);
        true
    }
}

/// Whether the conditions `flags` let `data` take the place of what a variable holds.
fn allowed(previous: Option<&Data>, data: Option<&Data>, flags: u32) -> bool {
    let was_set = previous.is_some();
    if (flags & cond::IFSET != 0 && !was_set) || (flags & cond::IFNOTSET != 0 && was_set) {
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
    if let (Some(&Data::Sint(new)), Some(&Data::Sint(old))) = (data, previous)
        && ((flags & cond::IFGT != 0 && old <= new) || (flags & cond::IFLT != 0 && old >= new))
    {
        return false;
    }
    true
}

impl Var {
    /// A variable which is declared and not set yet.
    fn unset_one(desc: &VarDesc, flags: u32) -> Var {
        Var {
            name: Some(desc.name.clone()),
            data: None,
            permanent: flags & cond::PERMANENT != 0,
            bits: 0,
        }
    }

    /// Stores `data`, for which there is room if it `fits`.
    fn store(&mut self, data: Option<Cow<'_, Data>>, fits: bool) {
        // Without room the variable becomes a boolean, which takes none
        // and reads the bits which were there; a method is stored first.
        self.data = match data {
            Some(data) if !fits => {
                if matches!(*data, Data::Meth(_)) {
                    self.bits = overwritten(self.bits, &data);
                }
                Some(Data::Bool(self.bits))
            }
            Some(data) => {
                self.bits = overwritten(self.bits, &data);
                Some(kept(data))
            }
            None => None,
        };
    }
}

/// The value a variable keeps. One handed over may have room which a converter
/// left, and a variable counts its bytes, not that room.
fn kept(data: Cow<'_, Data>) -> Data {
    match data {
        Cow::Borrowed(data) => data.clone(),
        Cow::Owned(mut data) => {
            if let Some(bytes) = data.bytes_mut()
                && bytes.capacity() > bytes.len() + bytes.len() / 4 + 32
            {
                bytes.shrink_to_fit();
            }
            data
        }
    }
}

/// Whether there is a buffer for the copy C's `smp_dup` makes, which wants a byte behind a string.
fn copy_fits(data: &Data, limits: &VarLimits, bufsize: usize) -> bool {
    let large = limits.large as usize;
    match data {
        // A string one byte over a buffer goes to a large one, one which just fills it nowhere.
        Data::Str(text) if text.len() > bufsize => text.len() < large,
        Data::Str(text) => text.len() < bufsize,
        Data::Bin(bytes) => bytes.len() <= bufsize.max(large),
        _ => true,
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
    let bufsize = ctx.bufsize();
    ctx.with_vars(&mut |scopes, limits| {
        // Only the streams of SPOE agents have a parent; for any other
        // there is no list.
        let there = if desc.parent {
            scopes
                .of_parent(desc, |scopes, desc| scopes.list(desc.scope).is_some())
                .unwrap_or(false)
        } else {
            scopes.list(desc.scope).is_some()
        };
        if !there {
            return;
        }
        if let Some(data) = scopes.get(desc) {
            if !copy_fits(&data, limits, bufsize) {
                return;
            }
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

    /// A value handed over keeps no room for more than it counts.
    #[test]
    fn a_value_handed_over_loses_its_spare_room() {
        let mut long = Vec::with_capacity(4096);
        long.push(b'x');
        let Data::Str(text) = kept(Cow::Owned(Data::Str(long))) else {
            panic!("a string");
        };
        assert!(text.capacity() < 64);
    }

    #[test]
    fn a_copy_takes_a_buffer() {
        let fits = |len: usize, large: u64| {
            let limits = VarLimits {
                large,
                ..VarLimits::default()
            };
            copy_fits(&Data::Str(vec![b'x'; len]), &limits, 16384)
        };
        assert!(fits(16383, 0) && !fits(16384, 0) && !fits(20000, 0));
        assert!(!fits(16384, 65536) && fits(16385, 65536) && !fits(65536, 65536));
    }

    #[test]
    fn names() {
        let ok = VarDesc::parse(b"txn.a.b_1").expect("name");
        assert_eq!((ok.scope, &ok.name[..]), (Scope::Txn, &b"a.b_1"[..]));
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
        // What was there gives the value of such a boolean.
        assert!(!s.set(&a, Some(&Data::Str(vec![b'x'; 5000])), 0, &limits));
        assert_eq!(s.get(&a), Some(Data::Bool(4)));
        assert!(s.set(&a, Some(&Data::Str(b"1234".to_vec())), 0, &limits));
        assert!(!s.set(&a, Some(&Data::Sint(1)), cond::IFNOTEXISTS, &limits));
        assert!(s.unset(&a, &limits));
        assert_eq!(s.sess.as_ref().map(|v| v.size()), Some(VAR_SIZE));
        assert_eq!(s.txn.as_ref().map(|v| v.size()), Some(0));
    }

    #[test]
    fn a_kept_variable_loses_its_name() {
        let mut proc = Vars::default();
        let limits = VarLimits::default();
        let desc = VarDesc::parse(b"proc.a").expect("name");
        assert!(proc.declare(&desc, &limits));
        assert_eq!(proc.entries()[0].0, Some(&b"a"[..]));
        let mut s = VarScopes {
            proc: &mut proc,
            sess: None,
            txn: None,
            reqres: None,
            check: None,
        };
        assert!(s.unset(&desc, &limits));
        assert!(s.set(&desc, Some(&Data::Sint(1)), 0, &limits));
        assert_eq!(proc.entries()[0].0, None);
    }

    #[test]
    fn one_list_for_request_and_response() {
        let (mut proc, mut sess, mut txn, mut reqres) = <(Vars, Vars, Vars, Vars)>::default();
        let limits = VarLimits {
            proc: 4096,
            sess: 4096,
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
        let [req, res, kept] =
            [&b"req.a"[..], b"res.a", b"txn.a"].map(|n| VarDesc::parse(n).expect("name"));
        let value = Data::Sint(1);
        assert!(s.set(&req, Some(&value), 0, &limits));
        assert!(!s.set(&res, Some(&value), 0, &limits));
        assert!(!s.unset(&res, &limits));
        assert!(s.set(&kept, Some(&value), 0, &limits));
        reqres = Vars::of_response();
        assert_eq!(
            (txn.size(), sess.size(), proc.size()),
            (VAR_SIZE, VAR_SIZE, VAR_SIZE)
        );
        let mut s = VarScopes {
            proc: &mut proc,
            sess: Some(&mut sess),
            txn: Some(&mut txn),
            reqres: Some(&mut reqres),
            check: None,
        };
        assert_eq!(s.get(&req), None);
        assert!(s.set(&res, Some(&value), 0, &limits));
        drop((txn, reqres));
        assert_eq!((sess.size(), proc.size()), (0, 0));
    }

    #[test]
    fn parent_variables_are_read_only() {
        let limits = VarLimits::default();
        let (mut proc, mut txn) = (Vars::default(), Vars::default());
        let mine = VarDesc::parse(b"txn.a").expect("name");
        let theirs = VarDesc::parse(b"ptxn.a").expect("name");
        let mut scopes = VarScopes {
            proc: &mut proc,
            sess: None,
            txn: Some(&mut txn),
            reqres: None,
            check: None,
        };
        scopes.set(&mine, Some(&Data::Sint(1)), 0, &limits);
        assert_eq!(scopes.get(&theirs), None);
        let mut sess = Vars::default();
        sess.set_parent(scopes.as_parent());
        let mut agents = VarScopes {
            proc: &mut proc,
            sess: Some(&mut sess),
            txn: None,
            reqres: None,
            check: None,
        };
        assert!(matches!(agents.get(&theirs), Some(Data::Sint(1))));
        assert!(!agents.set(&theirs, Some(&Data::Sint(2)), 0, &limits));
        assert!(!agents.unset(&theirs, &limits));
        assert!(matches!(agents.get(&theirs), Some(Data::Sint(1))));
    }
}
