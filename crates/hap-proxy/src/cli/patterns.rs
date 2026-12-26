//! `show`, `get`, `set`, `add`, `del`, `clear`, `prepare` and `commit` of maps
//! and ACLs.
//! C: map.c

use std::net::Ipv4Addr;
use std::sync::Arc;

use hap_config::bind::AccessLevel;
use hap_core::number::read_uint;
use hap_sample::Data;
use hap_sample::pattern::{
    File, Listing, Match, Parser, Retired, SetError, lookup, reference_id, reference_text,
};
use tokio::task::{spawn_local, yield_now};

use super::command::{Answer, Args, Client, Command, Dump, Reply, error, info};

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["add", "acl"],
        "add acl [@<ver>] <acl> <pattern>        : add an acl entry",
        add,
    ),
    Command::new(
        &["clear", "acl"],
        "clear acl [@<ver>] <acl>                : clear the contents of this acl",
        clear,
    ),
    Command::new(
        &["commit", "acl"],
        "commit acl @<ver> <acl>                 : commit the ACL at this version",
        commit,
    ),
    Command::new(
        &["del", "acl"],
        "del acl <acl> [<key>|#<ref>]            : delete acl entries matching <key>",
        del,
    ),
    Command::new(
        &["get", "acl"],
        "get acl <acl> <value>                   : report the patterns matching a sample for an ACL",
        get,
    ),
    Command::new(
        &["prepare", "acl"],
        "prepare acl <acl>                       : prepare a new version for atomic ACL \
         replacement",
        prepare,
    ),
    Command::new(
        &["show", "acl"],
        "show acl [@<ver>] <acl>                 : report available acls or dump an acl's contents",
        show,
    ),
    Command::new(
        &["add", "map"],
        "add map [@<ver>] <map> <key> <val>      : add a map entry (payload supported instead of \
         key/val)",
        add,
    ),
    Command::new(
        &["clear", "map"],
        "clear map [@<ver>] <map>                : clear the contents of this map",
        clear,
    ),
    Command::new(
        &["commit", "map"],
        "commit map @<ver> <map>                 : commit the map at this version",
        commit,
    ),
    Command::new(
        &["del", "map"],
        "del map <map> [<key>|#<ref>]            : delete map entries matching <key>",
        del,
    ),
    Command::new(
        &["get", "map"],
        "get map <map> <value>                   : report the keys and values matching a sample \
         for a map",
        get,
    ),
    Command::new(
        &["prepare", "map"],
        "prepare map <map>                       : prepare a new version for atomic map \
         replacement",
        prepare,
    ),
    Command::new(
        &["set", "map"],
        "set map <map> [<key>|#<ref>] <value>    : modify a map entry",
        set,
    ),
    Command::new(
        &["show", "map"],
        "show map [@<ver>] [map]                 : report available maps or dump a map's contents",
        show,
    ),
];

/// Which of the two families a command is of.
#[derive(Clone, Copy)]
struct Family {
    map: bool,
}

impl Family {
    /// The family of an admin's command.
    fn of(client: &Client, args: &Args<'_>) -> Result<Family, Reply> {
        client.require(AccessLevel::Admin)?;
        Ok(Family {
            map: args.get(1) == b"map",
        })
    }

    fn name(self) -> &'static str {
        if self.map { "map" } else { "ACL" }
    }

    fn unknown(self) -> Reply {
        let what = self.name();
        error(format!(
            "Unknown {what} identifier. Please use #<id> or <file>.\n"
        ))
    }

    fn has(self, file: &File) -> bool {
        if self.map {
            file.is_map()
        } else {
            file.is_acl()
        }
    }

    /// The file `name` names, whatever uses it.
    fn any(self, client: &Client, name: &[u8]) -> Result<Arc<File>, Reply> {
        lookup(&client.shared.patterns, name)
            .cloned()
            .ok_or_else(|| self.unknown())
    }

    /// The file `name` names among those of this family.
    fn own(self, client: &Client, name: &[u8]) -> Result<Arc<File>, Reply> {
        lookup(&client.shared.patterns, name)
            .filter(|file| self.has(file))
            .cloned()
            .ok_or_else(|| self.unknown())
    }
}

/// The `@<ver>` which may be the third word, and where the words after it are.
fn version(args: &Args<'_>) -> (Option<u32>, usize) {
    match args.get(2).strip_prefix(b"@") {
        Some(number) => (Some(read_uint(number).0), 3),
        None => (None, 2),
    }
}

/// A buffer of `tune.bufsize` to which pieces are added whole or not at all
/// (`chunk_appendf`).
struct Chunk {
    text: Vec<u8>,
    size: usize,
}

impl Chunk {
    fn new(size: usize) -> Chunk {
        Chunk {
            text: Vec::new(),
            size,
        }
    }

    fn append(&mut self, piece: &[u8]) {
        if piece.len() < self.size - self.text.len() {
            self.text.extend_from_slice(piece);
        }
    }
}

fn bufsize(client: &Client) -> usize {
    client.shared.global.tune.bufsize as usize
}

/// `show map` and `show acl` without a name.
fn list(family: Family, client: &Client) -> Reply {
    let mut files: Vec<_> = client
        .shared
        .patterns
        .iter()
        .filter(|file| family.has(file))
        .collect();
    files.sort_by_key(|file| file.id());
    let mut out = b"# id (file) description\n".to_vec();
    for file in files {
        let (current, next) = file.versions();
        let mut line = Chunk::new(bufsize(client));
        line.append(
            &[
                format!("{} (", file.id()).as_bytes(),
                &file.name,
                b") ",
                &file.display(),
                format!(
                    ". curr_ver={current} next_ver={next} entry_cnt={}\n",
                    file.entry_count()
                )
                .as_bytes(),
            ]
            .concat(),
        );
        out.extend(line.text);
    }
    Reply::Output(out)
}

fn show(client: &mut Client, args: &Args<'_>) -> Answer {
    let family = Family::of(client, args)?;
    if args.get(2).is_empty() {
        return Ok(list(family, client));
    }
    let (version, at) = version(args);
    let file = family.own(client, args.get(at))?;
    let mut listing = Listing::new(version.unwrap_or_else(|| file.versions().0));
    let size = bufsize(client);
    // Entries are read as the client takes them, not all at once.
    Ok(Reply::Dump(Dump::new(move |out| {
        file.list(&mut listing, |id, entry| {
            if out.len() >= size {
                return false;
            }
            let mut line = reference_text(id).into_bytes();
            line.push(b' ');
            line.extend_from_slice(&entry.key);
            if let Some(value) = &entry.value {
                line.push(b' ');
                line.extend_from_slice(value);
            }
            line.push(b'\n');
            // One that does not fit a buffer is not shown.
            if line.len() < size {
                out.extend(line);
            }
            true
        })
    })))
}

/// The name `get` gives a matching method.
fn method_name(method: Match) -> &'static str {
    match method {
        Match::Found => "found",
        Match::Bool => "bool",
        Match::Int => "int",
        Match::Ip => "ip",
        Match::Bin => "bin",
        Match::Len => "len",
        Match::Str => "str",
        Match::Beg => "beg",
        Match::Sub => "sub",
        Match::Dir => "dir",
        Match::Dom => "dom",
        Match::End => "end",
        Match::Reg => "reg",
        Match::Regm => "regm",
        // C has no name for this one and prints where its function is.
        Match::Meth => "unknown(0x55d000000000)",
    }
}

fn get(client: &mut Client, args: &Args<'_>) -> Answer {
    let family = Family::of(client, args)?;
    let (name, value) = (args.get(2), args.get(3));
    if name.is_empty() || value.is_empty() {
        let what = family.name();
        return Err(error(format!("Missing {what} identifier and/or key.\n")));
    }
    let file = family.any(client, name)?;
    let mut out = Vec::new();
    for index in file.matchers() {
        let mut line = Chunk::new(bufsize(client));
        line.append(format!("type={}", method_name(index.method())).as_bytes());
        line.append(if index.ignores_case() {
            b", case=insensitive"
        } else {
            b", case=sensitive"
        });
        let mut data = Data::Str(value.to_vec());
        let hit = (index.method() != Match::Found && data.convert(index.method().expects()))
            .then(|| index.explain(&data))
            .flatten();
        let found = if family.map { "found" } else { "match" };
        let Some(hit) = hit else {
            line.append(format!(", {found}=no").as_bytes());
            line.append(b"\n");
            out.extend(line.text);
            continue;
        };
        line.append(format!(", {found}=yes").as_bytes());
        line.append(if hit.tree {
            b", idx=tree"
        } else {
            b", idx=list"
        });
        let label = if family.map { "key" } else { "pattern" };
        match hit.id.and_then(|id| file.key_of(id)) {
            Some(key) => line.append(&[b", ", label.as_bytes(), b"=\"", &key, b"\""].concat()),
            None => line.append(format!(", {label}=unknown").as_bytes()),
        }
        if family.map {
            let value = hit.id.and_then(|id| file.value_of(id));
            match hit.data.as_ref().zip(value) {
                Some((data, value)) => {
                    let kind = data.kind().name();
                    line.append(
                        &[
                            &b", value=\""[..],
                            &value,
                            b"\", type=\"",
                            kind.as_bytes(),
                            b"\"",
                        ]
                        .concat(),
                    );
                }
                None => line.append(b", value=none"),
            }
        }
        line.append(b"\n");
        out.extend(line.text);
    }
    Ok(Reply::Output(out))
}

fn add(client: &mut Client, args: &Args<'_>) -> Answer {
    let family = Family::of(client, args)?;
    let map = family.map;
    let (version, at) = version(args);
    let missing = |offset: usize| args.get(at + offset).is_empty();
    if map {
        let short = match args.payload {
            None => missing(0) || missing(1) || missing(2),
            Some(_) => missing(0),
        };
        if short {
            return Err(error(
                "'add map' expects three parameters (map identifier, key and value) or one \
                 parameter (map identifier) and a payload\n",
            ));
        }
    } else if missing(0) || missing(1) {
        return Err(error(
            "'add acl' expects two parameters: ACL identifier and pattern.\n",
        ));
    }
    let file = family.any(client, args.get(at))?;
    if version.is_some_and(|v| v.wrapping_sub(file.versions().1) as i32 > 0) {
        let what = if map { "map" } else { "acl" };
        return Err(error(format!(
            "Version number in the future, please use 'prepare {what}' before.\n"
        )));
    }
    if !map && file.two_columns {
        return Err(error(
            "This ACL is shared with a map containing samples. You must use the command 'add map' \
             to add values.\n",
        ));
    }
    // Names are not looked up while serving.
    let resolve = |_: &[u8]| -> Option<Ipv4Addr> { None };
    let parser = Parser {
        bufsize: bufsize(client),
        resolve: &resolve,
        deferred: false,
    };
    let add = |key: &[u8], value: Option<&[u8]>| {
        match version {
            Some(version) => file.add_to(version, key, value, parser),
            None => file.add(key, value, parser),
        }
        .map(drop)
        .map_err(|message| error([&message[..], b".\n"].concat()))
    };
    let Some(payload) = args.payload else {
        add(args.get(at + 1), map.then(|| args.get(at + 2)))?;
        return Ok(Reply::Silent);
    };
    let blank = |c: u8| c == b' ' || c == b'\t';
    for line in payload.split_inclusive(|&c| c == b'\n') {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let end = line.iter().position(|&c| blank(c)).unwrap_or(line.len());
        let (key, rest) = line.split_at(end);
        if !map {
            add(key, None)?;
            continue;
        }
        if rest.is_empty() {
            return Err(error([b"Missing value for key '", key, b"'.\n"].concat()));
        }
        let from = rest.iter().position(|&c| !blank(c)).unwrap_or(rest.len());
        add(key, Some(&rest[from..]))?;
    }
    Ok(Reply::Silent)
}

/// The entry `#0x...` names, which C takes for its address. `None` if the word
/// is a key.
fn entry(word: &[u8]) -> Option<Result<Option<u64>, Reply>> {
    let digits = word.strip_prefix(b"#0x")?;
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Some(Err(error(
            "Malformed identifier. Please use #<id> or <file>.\n",
        )));
    }
    let address = digits.iter().fold(0u64, |n, &c| {
        let digit = char::from(c).to_digit(16).unwrap_or(0);
        n.saturating_mul(16).saturating_add(digit.into())
    });
    Some(Ok(reference_id(address)))
}

fn del(client: &mut Client, args: &Args<'_>) -> Answer {
    let family = Family::of(client, args)?;
    let (name, key) = (args.get(2), args.get(3));
    if name.is_empty() || key.is_empty() {
        let what = family.name();
        return Err(error(format!(
            "This command expects two parameters: {what} identifier and key.\n"
        )));
    }
    let file = family.own(client, name)?;
    let deleted = match entry(key) {
        Some(id) => id?.is_some_and(|id| file.delete(id)),
        None => file.delete_key(key),
    };
    if !deleted {
        return Err(error("Key not found.\n"));
    }
    Ok(Reply::Silent)
}

fn set(client: &mut Client, args: &Args<'_>) -> Answer {
    let family = Family::of(client, args)?;
    let (name, key, value) = (args.get(2), args.get(3), args.get(4));
    if name.is_empty() || key.is_empty() || value.is_empty() {
        return Err(error(
            "'set map' expects three parameters: map identifier, key and value.\n",
        ));
    }
    let file = family.any(client, name)?;
    let (result, absent) = match entry(key) {
        Some(id) => {
            let result = match id? {
                Some(id) => file.set_value_of(id, value),
                None => Err(SetError::NotFound),
            };
            (result, "key or pattern not found.\n")
        }
        None => (file.set_value(key, value), "entry not found.\n"),
    };
    match result {
        Ok(()) => Ok(Reply::Silent),
        Err(SetError::NotFound) => Err(error(absent)),
        Err(SetError::Value(message)) => Err(error([&message[..], b".\n"].concat())),
    }
}

/// Frees what was taken out of a file, a part at a time so that the thread's
/// connections are served meanwhile. Then C gives the memory back.
fn free(mut retired: Retired) {
    if retired.free(1000) {
        spawn_local(async move {
            while retired.free(1000) {
                yield_now().await;
            }
            hap_net::trim_heap();
        });
    } else {
        hap_net::trim_heap();
    }
}

fn prepare(client: &mut Client, args: &Args<'_>) -> Answer {
    let family = Family::of(client, args)?;
    let file = family.own(client, args.get(2))?;
    Ok(info(format!("New version created: {}\n", file.prepare())))
}

fn clear(client: &mut Client, args: &Args<'_>) -> Answer {
    let family = Family::of(client, args)?;
    let (version, at) = version(args);
    if args.get(at).is_empty() {
        return Err(error(format!("Missing {} identifier.\n", family.name())));
    }
    let file = family.own(client, args.get(at))?;
    free(file.clear(version.unwrap_or_else(|| file.versions().0)));
    Ok(Reply::Silent)
}

fn commit(client: &mut Client, args: &Args<'_>) -> Answer {
    let family = Family::of(client, args)?;
    let (Some(version), at) = version(args) else {
        return Err(error("Missing version number.\n"));
    };
    if args.get(at).is_empty() {
        return Err(error(format!("Missing {} identifier.\n", family.name())));
    }
    let file = family.own(client, args.get(at))?;
    let Some(retired) = file.commit(version) else {
        return Err(error("Version number out of range.\n"));
    };
    free(retired);
    Ok(Reply::Silent)
}
