//! ACLs and conditions.
//! C: acl.c

use crate::context::Context;
use crate::expr::{Expr, ParseEnv, Words, keyword_len};
use crate::pattern::{Index, IndexKind, Match, MatchFlags, Usage};
use crate::registry;
use crate::sample::{Sample, SmpType, flag, opt};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

/// `ACL_MAX_RECURSE`.
const MAX_RECURSE: u32 = 1000;

/// An ACL keyword: a fetch with a matching method of its own.
pub struct Keyword {
    pub name: &'static str,
    pub fetch: &'static str,
    pub method: Match,
}

macro_rules! family {
    ($name:literal, $fetch:literal) => {
        [
            keyword($name, $fetch, Match::Str),
            keyword(concat!($name, "_beg"), $fetch, Match::Beg),
            keyword(concat!($name, "_dir"), $fetch, Match::Dir),
            keyword(concat!($name, "_dom"), $fetch, Match::Dom),
            keyword(concat!($name, "_end"), $fetch, Match::End),
            keyword(concat!($name, "_len"), $fetch, Match::Len),
            keyword(concat!($name, "_reg"), $fetch, Match::Reg),
            keyword(concat!($name, "_sub"), $fetch, Match::Sub),
        ]
    };
}

const fn keyword(name: &'static str, fetch: &'static str, method: Match) -> Keyword {
    Keyword {
        name,
        fetch,
        method,
    }
}

const FAMILIES: &[[Keyword; 8]] = &[
    family!("base", "base"),
    family!("cook", "req.cook"),
    family!("hdr", "req.hdr"),
    family!("path", "path"),
    family!("scook", "res.cook"),
    family!("shdr", "res.hdr"),
    family!("url", "url"),
    family!("urlp", "urlp"),
];

const OTHERS: &[Keyword] = &[
    keyword("http_auth_group", "http_auth_group", Match::Str),
    keyword("method", "method", Match::Meth),
    keyword("payload", "req.payload", Match::Bin),
    keyword("payload_lv", "req.payload_lv", Match::Bin),
    keyword("req_rdp_cookie", "req.rdp_cookie", Match::Str),
    keyword("req_rdp_cookie_cnt", "req.rdp_cookie_cnt", Match::Int),
    keyword("req_ssl_sni", "req.ssl_sni", Match::Str),
    // these two read their patterns as versions
    keyword("req_ssl_ver", "req.ssl_ver", Match::Int),
    keyword("req.ssl_ver", "req.ssl_ver", Match::Int),
    keyword("req_ver", "req.ver", Match::Str),
    keyword("ssl_fc_sni_end", "ssl_fc_sni", Match::End),
    keyword("ssl_fc_sni_reg", "ssl_fc_sni", Match::Reg),
    keyword("resp_ver", "res.ver", Match::Str),
];

/// Every ACL keyword.
pub fn keywords() -> impl Iterator<Item = &'static Keyword> {
    FAMILIES.iter().flatten().chain(OTHERS)
}

fn find_keyword(word: &[u8]) -> Option<&'static Keyword> {
    let name = &word[..keyword_len(word)];
    keywords().find(|k| k.name.as_bytes() == name)
}

/// The patterns of each list of an expression.
pub type PatternLists = Vec<Vec<Vec<u8>>>;

/// One `acl` line: an expression and the patterns its value is matched against.
#[derive(Debug)]
pub struct AclExpr {
    pub expr: Expr,
    /// The keyword, for messages.
    pub keyword: &'static str,
    pub method: Match,
    /// The type the value is converted to before matching.
    expect: SmpType,
    /// One for each `-f` file and one for the inline patterns, which keep
    /// them up to date.
    indexes: Vec<Arc<Index>>,
    /// The patterns are groups, one of which the user the value names must
    /// belong to (`pat_match_auth`).
    groups: bool,
}

impl AclExpr {
    /// The userlist an `http_auth_group` expression looks its users up in,
    /// and the groups of each of its pattern lists, all of which must exist
    /// (`acl_find_targets`). The lists are in C's order: one a `-f` file, then
    /// the inline one, which is there even when empty. C says "no groups
    /// specified" for each empty list.
    pub fn userlist_groups(&self) -> Option<(&[u8], PatternLists)> {
        use crate::args::Args;
        if self.keyword != "http_auth_group" {
            return None;
        }
        let list = self.expr.args.str_at(0).unwrap_or_default();
        let mut lists: Vec<(&Arc<Index>, Vec<Vec<u8>>)> = Vec::new();
        for index in &self.indexes {
            // a file named again is loaded again into its list
            match lists.iter_mut().find(|(i, _)| Arc::ptr_eq(i, index)) {
                Some((_, groups)) => groups.extend(index.patterns()),
                None => lists.push((index, index.patterns())),
            }
        }
        Some((list, lists.into_iter().map(|(_, groups)| groups).collect()))
    }

    fn matches(&self, smp: &Sample, ctx: &dyn Context) -> bool {
        if self.method == Match::Found {
            return true;
        }
        let mut data = smp.data.clone();
        if !data.convert(self.expect) {
            return false;
        }
        if self.method == Match::Bool {
            return data.sint() != 0;
        }
        if self.groups {
            use crate::args::Args;
            let list = self.expr.args.str_at(0).unwrap_or_default();
            // C compares the names exactly, also after `-i`
            return ctx
                .user_groups(list, data.bytes())
                .iter()
                .any(|group| self.indexes.iter().any(|i| i.has_pattern(group)));
        }
        self.indexes.iter().any(|i| i.find(&data).is_some())
    }
}

/// A named list of expressions, any of which may match.
#[derive(Debug)]
pub struct Acl {
    pub name: Vec<u8>,
    exprs: RwLock<Vec<Arc<AclExpr>>>,
    use_bits: AtomicU32,
    places: AtomicU32,
}

impl Acl {
    pub fn exprs(&self) -> Vec<Arc<AclExpr>> {
        self.read().clone()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Vec<Arc<AclExpr>>> {
        self.exprs.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// The sources its fetches read (`SMP_USE_*`).
    pub fn use_bits(&self) -> u32 {
        self.use_bits.load(Ordering::Relaxed)
    }

    /// The places where at least one of its fetches may be used (`SMP_VAL_*`).
    pub fn places(&self) -> u32 {
        self.places.load(Ordering::Relaxed)
    }

    fn add(&self, expr: AclExpr) {
        self.use_bits
            .fetch_or(expr.expr.fetch.use_bits, Ordering::Relaxed);
        self.places
            .fetch_or(expr.expr.fetch.places(), Ordering::Relaxed);
        self.exprs
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Arc::new(expr));
    }
}

/// The ACLs of a proxy, in order of declaration.
#[derive(Debug, Default)]
pub struct AclSet {
    list: Vec<Arc<Acl>>,
}

impl AclSet {
    pub fn get(&self, name: &[u8]) -> Option<&Arc<Acl>> {
        self.list.iter().find(|a| a.name == name)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<Acl>> {
        self.list.iter()
    }
}

/// The predefined ACLs, as expression words.
const DEFAULTS: &[(&str, &[&str])] = &[
    ("TRUE", &["always_true"]),
    ("FALSE", &["always_false"]),
    ("LOCALHOST", &["src", "127.0.0.1/8", "::1"]),
    ("HTTP", &["req.proto_http"]),
    ("HTTP_1.0", &["req.ver", "1.0"]),
    ("HTTP_1.1", &["req.ver", "1.1"]),
    ("HTTP_2.0", &["req.ver", "2.0"]),
    ("HTTP_3.0", &["req.ver", "3.0"]),
    ("METH_CONNECT", &["method", "CONNECT"]),
    ("METH_DELETE", &["method", "DELETE"]),
    ("METH_GET", &["method", "GET", "HEAD"]),
    ("METH_HEAD", &["method", "HEAD"]),
    ("METH_OPTIONS", &["method", "OPTIONS"]),
    ("METH_POST", &["method", "POST"]),
    ("METH_PUT", &["method", "PUT"]),
    ("METH_TRACE", &["method", "TRACE"]),
    ("HTTP_URL_ABS", &["url_reg", "^[^/:]*://"]),
    ("HTTP_URL_SLASH", &["url_beg", "/"]),
    ("HTTP_URL_STAR", &["url", "*"]),
    ("HTTP_CONTENT", &["req.hdr_val(content-length)", "gt", "0"]),
    ("RDP_COOKIE", &["req.rdp_cookie_cnt", "gt", "0"]),
    ("REQ_CONTENT", &["req.len", "gt", "0"]),
    ("WAIT_END", &["wait_end"]),
];

fn lossy(text: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(text)
}

/// `get_std_op()`.
fn operator(word: &[u8]) -> Option<&'static str> {
    ["eq", "ne", "lt", "le", "gt", "ge"]
        .into_iter()
        .find(|o| o.as_bytes() == word)
}

/// Rewrites an integer pattern given after `lt`, `le`, `gt` or `ge` as a range.
fn apply_operator(op: &str, word: &[u8]) -> Result<Vec<u8>, String> {
    let dot = word.iter().position(|&c| c == b'.').unwrap_or(word.len());
    let value = hap_core::number::parse_i64(&word[..dot]).ok_or_else(|| {
        format!(
            "'{}' is neither a number nor a supported operator",
            lossy(word)
        )
    })?;
    Ok(match op {
        "gt" => format!("{}:", value.saturating_add(1)),
        "ge" => format!("{value}:"),
        "lt" => format!(":{}", value.saturating_sub(1)),
        "le" => format!(":{value}"),
        // C has no rewriting for `ne`, so the number is taken as it is.
        _ => return Ok(word.to_vec()),
    }
    .into_bytes())
}

/// A version such as `3.1` or a range of them, as a range of integers
/// (`pat_parse_dotted_ver`).
fn dotted_version(word: &[u8]) -> Result<Vec<u8>, String> {
    /// `strl2llrc()`, which takes bytes below `0` for negative digits.
    fn number(text: &[u8]) -> Option<i64> {
        let (negative, digits) = match text.split_first()? {
            (b'-', rest) if !rest.is_empty() => (true, rest),
            (b'-', _) => return None,
            _ => (false, text),
        };
        digits.iter().try_fold(0i64, |v, &c| {
            let digit = i64::from(c as i8) - i64::from(b'0');
            if digit > 9 {
                return None;
            }
            let v = v.checked_mul(10)?;
            if negative {
                v.checked_sub(digit)
            } else {
                v.checked_add(digit)
            }
        })
    }
    fn version(text: &[u8]) -> Option<i64> {
        let dot = text.iter().position(|&c| c == b'.');
        let major = number(&text[..dot.unwrap_or(text.len())])?;
        let minor = match dot {
            Some(dot) => number(&text[dot + 1..])?,
            None => 0,
        };
        (major < 65536 && minor < 65536).then_some(major << 16 | (minor & 0xffff))
    }
    let bad = |what: &str| format!("'{}' is not {what}", lossy(word));
    let range = || bad("a valid dotted number range");
    let text = match word.iter().position(|&c| c == b':' || c == b'-') {
        None => version(word)
            .ok_or_else(|| bad("a dotted number"))?
            .to_string(),
        Some(0) if word.len() > 1 => format!(":{}", version(&word[1..]).ok_or_else(range)?),
        Some(at) if at == word.len() - 1 => {
            format!("{}:", version(&word[..at]).ok_or_else(range)?)
        }
        Some(at) => {
            let low = version(&word[..at]).ok_or_else(range)?;
            let high = version(&word[at + 1..]).ok_or_else(range)?;
            if low > high {
                return Err(range());
            }
            format!("{low}:{high}")
        }
    };
    Ok(text.into_bytes())
}

/// Parses `<subject> [<options>] [<pattern>...]` (`parse_acl_expr`). The words
/// end at the first empty one.
pub fn parse_expr(words: &[&[u8]], env: &mut ParseEnv) -> Result<AclExpr, String> {
    let end = words
        .iter()
        .position(|w| w.is_empty())
        .unwrap_or(words.len());
    let words = &words[..end];
    let subject = words.first().copied().unwrap_or_default();
    env.context = crate::expr::ArgContext::Acl;

    let keyword = find_keyword(subject);
    let fetch = keyword.and_then(|k| registry::find_fetch(k.fetch.as_bytes()));
    let (expr, converted) = if let (Some(keyword), Some(fetch)) = (keyword, fetch) {
        let len = keyword_len(subject);
        let late = env.bad_regexes.len();
        let (args, used) = Expr::fetch_args(fetch, &subject[len..], env).map_err(|e| match e {
            crate::expr::FetchArgError::Syntax(e) => {
                format!("ACL keyword '{}' : {e}", keyword.name)
            }
            crate::expr::FetchArgError::Check(e) => {
                format!("in argument to '{}', {e}", keyword.name)
            }
        })?;
        env.rename_late(late, keyword.name);
        let mut expr = Expr {
            fetch,
            args,
            convs: Vec::new(),
        };
        let mut w = Words {
            words,
            index: 0,
            spaced: false,
            partial: false,
        };
        expr.parse_converters(&mut w, len + used, env)
            .map_err(|e| format!("ACL keyword '{}' : {e}", keyword.name))?;
        let converted = !expr.convs.is_empty();
        (expr, converted)
    } else {
        let mut index = 0;
        let expr = Expr::parse(words, &mut index, env)
            .map_err(|e| format!("{e} in ACL expression '{}'", lossy(subject)))?;
        (expr, false)
    };

    let current = expr.output_type();
    let name: &'static str = match keyword {
        Some(k) if !converted => k.name,
        _ => expr.fetch.name,
    };
    let mut method = match keyword {
        Some(k) if !converted => Some(k.method),
        _ => None,
    };
    let mut expect = current;
    if method.is_none() {
        method = match current {
            SmpType::Bool => Some(Match::Bool),
            SmpType::Sint => Some(Match::Int),
            SmpType::Addr | SmpType::Ipv4 | SmpType::Ipv6 => Some(Match::Ip),
            SmpType::Str => Some(Match::Str),
            _ => None,
        };
        if let Some(m) = method {
            expect = m.expects();
        }
    }

    let mut rest = words.get(1..).unwrap_or_default();
    if method.is_some() && current != SmpType::Bool && rest.is_empty() {
        env.warn(format!(
            "parsing acl keyword '{}' :\n  no pattern to match against were provided, so this ACL will never match.\n  If this is what you intended, please add '--' to get rid of this warning.\n  If you intended to match only for existence, please use '-m found'.\n  If you wanted to force an int to match as a bool, please use '-m bool'.\n\n",
            lossy(subject)
        ));
    }

    let mut flags = MatchFlags::default();
    let mut two_columns = false;
    let mut forced = false;
    let mut indexes: Vec<Arc<Index>> = Vec::new();
    let mut loaded = false;
    let mut unique_id = None;
    let need_method = || {
        format!(
            "matching method must be specified first (using '-m') when using a sample fetch of this type ('{name}')"
        )
    };
    while let Some((&word, tail)) = rest.split_first() {
        if word.first() != Some(&b'-') {
            break;
        }
        rest = tail;
        let argument = rest.first().copied().unwrap_or_default();
        match word {
            b"-i" => flags.ignore_case = true,
            b"-n" => flags.no_dns = true,
            b"-u" => {
                unique_id = Some(env.patterns.check_id(argument)?);
                rest = rest.get(1..).unwrap_or_default();
            }
            b"-f" => {
                let m = method.ok_or_else(need_method)?;
                indexes.push(load(env, argument, m, flags, two_columns)?);
                loaded = true;
                rest = rest.get(1..).unwrap_or_default();
            }
            b"-m" => {
                if loaded {
                    return Err("'-m' must only be specified before patterns and files in parsing ACL expression".to_string());
                }
                if forced {
                    return Err("only one explicit matching method can be defined with '-m' parameter. if migrating from an old version, just keep the last one".to_string());
                }
                let m = Match::from_name(argument).ok_or_else(|| {
                    format!(
                        "unknown matching method '{}' when parsing ACL expression",
                        lossy(argument)
                    )
                })?;
                if m != Match::Found && current.cast_to(m.expects()) == crate::sample::Cast::No {
                    return Err(format!(
                        "matching method '{}' cannot be used with fetch keyword '{name}'",
                        lossy(argument)
                    ));
                }
                method = Some(m);
                expect = m.expects();
                forced = true;
                rest = rest.get(1..).unwrap_or_default();
            }
            b"-M" => two_columns = true,
            b"--" => break,
            _ => {
                return Err(format!(
                    "'{}' is not a valid ACL option. Please use '--' before any pattern beginning with a '-'",
                    lossy(word)
                ));
            }
        }
    }
    let method = method.ok_or_else(need_method)?;
    // `-m` and converters replace the keyword's own matching
    let own = keyword.is_some_and(|k| k.name == "http_auth_group");
    let groups = own && !forced && !converted;

    if let Some(k) = keyword {
        let positional = matches!(
            k.method,
            Match::Beg
                | Match::Dir
                | Match::Dom
                | Match::End
                | Match::Len
                | Match::Reg
                | Match::Sub
        );
        // these two have a matching function of their own
        let replaced = match k.name {
            "http_auth_group" => !groups,
            "method" => method != k.method,
            _ => positional && method != k.method,
        };
        if replaced {
            env.warn(format!(
                "parsing [{}:{}] : original matching method '{}' was overwritten and will not be applied as expected.\n",
                env.file, env.line, k.name
            ));
        }
    }

    let file = env.patterns.inline();
    if let Some(id) = unique_id {
        env.patterns.use_id(&file, id);
    }
    file.inline_of(name, &env.file, env.line);
    let kind = IndexKind {
        method,
        flags,
        values: None,
    };
    indexes.push(file.index(kind, env.parser()).map_err(|e| e.message)?);
    let mut op = "eq";
    for &word in rest {
        let mut pattern = std::borrow::Cow::Borrowed(word);
        let versions = matches!(name, "req_ssl_ver" | "req.ssl_ver") && !forced;
        if versions {
            pattern = dotted_version(word)?.into();
        } else if matches!(method, Match::Int | Match::Len) {
            if let Some(found) = operator(word) {
                op = found;
                continue;
            }
            if op != "eq" && !word.iter().any(|&c| c == b':' || c == b'-') {
                pattern = apply_operator(op, word)?.into();
            }
        }
        file.add(&pattern, None, env.parser())?;
        check_pattern(env, &pattern);
    }

    Ok(AclExpr {
        expr,
        keyword: name,
        method,
        expect,
        indexes,
        groups,
    })
}

/// Patterns that look like something else was meant.
fn check_pattern(env: &mut ParseEnv, word: &[u8]) {
    let len = keyword_len(word);
    let what = if matches!(word, b"&&" | b"and" | b"||" | b"or") {
        "looks like a failed attempt at using an operator inside a pattern list"
    } else if matches!(word, b"#" | b"//") {
        "looks like a failed attempt at commenting an end of line"
    } else if find_keyword(word).is_some() {
        "suspiciously looks like a known acl keyword"
    } else if len > 0 && env.keywords_of_scripts.find_fetch(&word[..len]).is_some() {
        "suspiciously looks like a known sample fetch keyword"
    } else {
        return;
    };
    env.diag(format!(
        "parsing [{}:{}] : pattern '{}' {what}\n",
        env.file,
        env.line,
        lossy(word)
    ));
}

/// The patterns of a `-f` file.
fn load(
    env: &mut ParseEnv<'_>,
    name: &[u8],
    method: Match,
    flags: MatchFlags,
    two_columns: bool,
) -> Result<Arc<Index>, String> {
    let file = env.patterns.load(name, two_columns, env.read_file)?;
    let usage = Usage {
        map: two_columns,
        acl: true,
    };
    file.used_by(usage, name, &env.file, env.line);
    let kind = IndexKind {
        method,
        flags,
        values: None,
    };
    file.index(kind, env.parser())
        .map_err(|e| format!("{} at line {} of file '{}'", e.message, e.line, lossy(name)))
}

/// Whether using `expr` in `acl` would make `acl` depend on itself.
fn recursion(acl: &Arc<Acl>, expr: &AclExpr, mut left: u32) -> Result<u32, String> {
    if expr.expr.fetch.name != "acl" {
        return Ok(left);
    }
    left -= 1;
    let too_deep = || "too deep acl() tree".to_string();
    if left == 0 {
        return Err(too_deep());
    }
    let Some(crate::args::Arg::Acls(condition)) = expr.expr.args.first() else {
        return Ok(left);
    };
    for term in condition.suites.iter().flatten() {
        if Arc::ptr_eq(&term.acl, acl) {
            return Err("have a recursive loop".to_string());
        }
        for e in term.acl.exprs() {
            left = recursion(acl, &e, left)?;
            if left == 0 {
                return Err(too_deep());
            }
        }
    }
    Ok(left)
}

impl AclSet {
    /// Parses `<name> <subject> ...` and adds the expression to the ACL of that
    /// name, creating it if needed (`parse_acl`). An empty name is an anonymous
    /// ACL.
    pub fn parse(words: &[&[u8]], env: &mut ParseEnv) -> Result<Arc<Acl>, String> {
        let name = words.first().copied().unwrap_or_default();
        if let Some(&c) = name
            .iter()
            .find(|c| !(c.is_ascii_alphanumeric() || b".:_-".contains(c)))
        {
            return Err(format!(
                "invalid character in ACL name : '{}'",
                char::from(c)
            ));
        }
        let expr = parse_expr(words.get(1..).unwrap_or_default(), env)?;
        let at = |i: usize| words.get(i).copied().unwrap_or_default();
        if !at(1).contains(&b'(') && at(2).first() == Some(&b'(') {
            env.warn(format!(
                "parsing acl '{}' :\n  matching '{}' for pattern '{}' is likely a mistake and probably\n  not what you want. Maybe you need to remove the extraneous space before '('.\n  If you are really sure this is not an error, please insert '--' between the\n  match and the pattern to make this warning message disappear.\n",
                lossy(name),
                lossy(at(1)),
                lossy(at(2))
            ));
        }
        let known = (!name.is_empty())
            .then(|| env.acls.get(name).cloned())
            .flatten();
        let acl = match known {
            Some(acl) => {
                recursion(&acl, &expr, MAX_RECURSE)?;
                acl
            }
            None => env.acls.create(name),
        };
        acl.add(expr);
        Ok(acl)
    }

    fn create(&mut self, name: &[u8]) -> Arc<Acl> {
        let acl = Arc::new(Acl {
            name: name.to_vec(),
            exprs: RwLock::new(Vec::new()),
            use_bits: AtomicU32::new(0),
            places: AtomicU32::new(0),
        });
        self.list.push(acl.clone());
        acl
    }
}

/// The ACL called `name`, declaring the predefined one if needed.
pub(crate) fn find_or_default(name: &[u8], env: &mut ParseEnv) -> Result<Arc<Acl>, String> {
    if let Some(acl) = env.acls.get(name) {
        return Ok(acl.clone());
    }
    let Some((_, words)) = DEFAULTS.iter().find(|(n, _)| n.as_bytes() == name) else {
        return Err(format!("no such ACL : '{}'", lossy(name)));
    };
    let words: Vec<&[u8]> = words.iter().map(|w| w.as_bytes()).collect();
    let context = env.context;
    let expr = parse_expr(&words, env);
    env.context = context;
    let expr = expr?;
    let acl = env.acls.create(name);
    acl.add(expr);
    Ok(acl)
}

/// A negatable reference to an ACL.
#[derive(Debug, Clone)]
pub struct Term {
    pub acl: Arc<Acl>,
    pub negated: bool,
}

/// The result of a condition (`ACL_TEST_*`). Or is the maximum, and the minimum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Test {
    Fail,
    /// Cannot tell before more data arrives.
    Miss,
    Pass,
}

impl std::ops::Not for Test {
    type Output = Test;

    fn not(self) -> Test {
        match self {
            Test::Fail => Test::Pass,
            Test::Miss => Test::Miss,
            Test::Pass => Test::Fail,
        }
    }
}

/// Alternatives of conjunctions of terms.
#[derive(Debug, Clone, Default)]
pub struct Condition {
    pub suites: Vec<Vec<Term>>,
    /// Whether it follows `unless`.
    pub unless: bool,
    pub use_bits: u32,
    pub places: u32,
    pub file: String,
    pub line: u32,
}

impl Condition {
    /// Parses terms joined by `or`, `||` or nothing (`parse_acl_cond`).
    pub fn parse(words: &[&[u8]], env: &mut ParseEnv) -> Result<Condition, String> {
        let mut out = Condition {
            file: env.file.clone(),
            line: env.line,
            ..Condition::default()
        };
        let mut suite_places = !0u32;
        let mut open = false;
        let mut negated = false;
        let mut i = 0;
        let at = |i: usize| words.get(i).copied().unwrap_or_default();
        while !at(i).is_empty() {
            let mut word = at(i);
            while let Some(rest) = word.strip_prefix(b"!") {
                negated = !negated;
                word = rest;
            }
            if word.is_empty() {
                i += 1;
                continue;
            }
            if word.eq_ignore_ascii_case(b"or") || word == b"||" {
                out.places |= suite_places;
                suite_places = !0;
                open = false;
                negated = false;
                i += 1;
                continue;
            }
            let acl = if word == b"{" {
                let mut end = i + 1;
                while !at(end).is_empty() && at(end) != b"}" {
                    end += 1;
                }
                if at(end).is_empty() {
                    return Err("missing closing '}' in condition".to_string());
                }
                let mut inner: Vec<&[u8]> = vec![b""];
                inner.extend_from_slice(&words[i + 1..end]);
                i = end;
                AclSet::parse(&inner, env)?
            } else {
                find_or_default(word, env)?
            };
            out.use_bits |= acl.use_bits();
            suite_places &= acl.places();
            if !open {
                out.suites.push(Vec::new());
                open = true;
            }
            if let Some(suite) = out.suites.last_mut() {
                suite.push(Term { acl, negated });
            }
            negated = false;
            i += 1;
        }
        out.places |= suite_places;
        Ok(out)
    }

    /// Parses a condition that starts with `if` or `unless`
    /// (`build_acl_cond`).
    pub fn build(words: &[&[u8]], env: &mut ParseEnv) -> Result<Condition, String> {
        let unless = match words.first().copied() {
            Some(b"if") => false,
            Some(b"unless") => true,
            _ => return Err("conditions must start with either 'if' or 'unless'".to_string()),
        };
        let mut out = Condition::parse(&words[1..], env)?;
        out.unless = unless;
        Ok(out)
    }

    /// Evaluates the terms (`acl_exec_cond`), without the polarity of `unless`.
    pub fn test(&self, opt_bits: u32, ctx: &mut dyn Context) -> Test {
        let opt_bits = opt_bits | opt::ITERATE;
        let mut result = Test::Fail;
        for suite in &self.suites {
            let mut all = Test::Pass;
            for term in suite {
                let mut any = test_acl(&term.acl, opt_bits, ctx);
                if term.negated {
                    any = !any;
                }
                all = all.min(any);
                if all != Test::Pass {
                    break;
                }
            }
            result = result.max(all);
            if result == Test::Pass {
                break;
            }
        }
        result
    }

    /// Whether the rule guarded by the condition applies. `None` while more
    /// data is needed.
    pub fn holds(&self, opt_bits: u32, ctx: &mut dyn Context) -> Option<bool> {
        match self.test(opt_bits, ctx) {
            Test::Miss => None,
            result => Some((result == Test::Pass) != self.unless),
        }
    }

    /// An ACL that cannot be evaluated at any of the places `places`
    /// (`acl_cond_conflicts`).
    pub fn conflict(&self, places: u32) -> Option<&Acl> {
        self.suites
            .iter()
            .flatten()
            .map(|t| &*t.acl)
            .find(|a| a.places() & places == 0)
    }

    /// The first ACL and keyword that are useless at `places`
    /// (`acl_cond_kw_conflicts`).
    pub fn keyword_conflict(&self, places: u32) -> Option<(&Acl, &'static str)> {
        self.suites.iter().flatten().find_map(|t| {
            let expr = t
                .acl
                .exprs()
                .into_iter()
                .find(|e| e.expr.fetch.places() & places == 0)?;
            Some((&*t.acl, expr.keyword))
        })
    }

    /// The first ACL and keyword reading `use_bits` whose match makes the
    /// condition true (`acl_cond_find_positive_use`).
    pub fn positive_use(&self, use_bits: u32) -> Option<(&Acl, &'static str)> {
        self.suites
            .iter()
            .flatten()
            .filter(|t| t.negated == self.unless && t.acl.use_bits() & use_bits != 0)
            .find_map(|t| {
                let expr = t
                    .acl
                    .exprs()
                    .into_iter()
                    .find(|e| e.expr.fetch.use_bits & use_bits != 0)?;
                Some((&*t.acl, expr.keyword))
            })
    }
}

/// Whether any expression of the ACL matches any occurrence of its value.
fn test_acl(acl: &Acl, opt_bits: u32, ctx: &mut dyn Context) -> Test {
    let mut result = Test::Fail;
    let exprs = acl.read();
    for e in exprs.iter() {
        let mut smp = Sample::new(opt_bits);
        loop {
            let may_wait =
                |smp: &Sample| smp.flags & flag::MAY_CHANGE != 0 && opt_bits & opt::FINAL == 0;
            if !e.expr.process(&mut smp, ctx) {
                if may_wait(&smp) {
                    result = result.max(Test::Miss);
                }
                break;
            }
            if e.matches(&smp, ctx) {
                return Test::Pass;
            }
            if smp.flags & flag::NOT_LAST == 0 {
                if may_wait(&smp) {
                    result = result.max(Test::Miss);
                }
                break;
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use hap_http::message::{Block, Field, LineFlags, Message, RequestLine};
    use hap_http::method::Method;

    /// A request with credentials that are always right, from a user of one
    /// group.
    struct Member {
        request: Message,
        group: &'static str,
    }

    impl Context for Member {
        fn message(&self, _: crate::Direction) -> Option<&Message> {
            Some(&self.request)
        }

        fn check_user(&mut self, _: &[u8], _: &[u8], _: &[u8]) -> bool {
            true
        }

        fn user_groups(&self, _: &[u8], _: &[u8]) -> Vec<Vec<u8>> {
            vec![self.group.into()]
        }
    }

    fn member(group: &'static str) -> Member {
        let mut request = Message::new(16000);
        let line = RequestLine {
            flags: LineFlags::default(),
            method: Method::Get,
            name: b"GET".to_vec(),
            uri: b"/".to_vec(),
            version: b"HTTP/1.1".to_vec(),
        };
        request.push(Block::Request(line)).expect("room");
        let credentials = Field {
            name: b"authorization".to_vec(),
            // user:pass
            value: b"Basic dXNlcjpwYXNz".to_vec(),
        };
        request.push(Block::Header(credentials)).expect("room");
        request.push(Block::EndOfHeaders).expect("room");
        Member { request, group }
    }

    #[test]
    fn group_names_are_compared_exactly() {
        let resolve = &|_: &[u8]| None;
        let read = &|_: &[u8]| Ok(b"Operators\n".to_vec());
        let mut env = ParseEnv::new(resolve, &read);
        let inline: [&[u8]; 4] = [b"inline", b"http_auth_group(l)", b"-i", b"Admins"];
        let file: [&[u8]; 5] = [b"file", b"http_auth_group(l)", b"-i", b"-f", b"groups"];
        for (words, equal, other_case) in [
            (&inline[..], "Admins", "admins"),
            (&file[..], "Operators", "operators"),
        ] {
            let acl = AclSet::parse(words, &mut env).expect("acl");
            for (group, expected) in [(equal, Test::Pass), (other_case, Test::Fail)] {
                let result = test_acl(&acl, opt::FINAL, &mut member(group));
                assert_eq!(result, expected, "{group}");
            }
        }
    }

    #[test]
    fn group_lists() {
        let resolve = &|_: &[u8]| None;
        let read = &|_: &[u8]| Ok(b"a\nb\n".to_vec());
        let mut env = ParseEnv::new(resolve, &read);
        let words: [&[u8]; 5] = [b"http_auth_group(l)", b"-f", b"g", b"-f", b"g"];
        let expr = parse_expr(&words, &mut env).expect("acl");
        let (list, groups) = expr.userlist_groups().expect("groups");
        assert_eq!(list, b"l");
        // the file twice in one list, and the empty inline list
        let file: Vec<Vec<u8>> = [b"a", b"b", b"a", b"b"].map(|g| g.to_vec()).into();
        assert_eq!(groups, [file, Vec::new()]);
    }
}
