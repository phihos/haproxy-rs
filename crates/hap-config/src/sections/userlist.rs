//! `userlist` sections: users, groups and passwords.
//! C: cfgparse.c: cfg_parse_users(), auth.c: userlist_postinit()

use hap_core::msg;
use std::time::Instant;

use hap_core::crypt::crypt;
use hap_core::text::invalid_name_char;

use super::too_many_args;
use crate::diag::{Diagnostics, ErrorCode};
use crate::parse::{Context, Section, Statement};

pub const SECTION: Section = Section {
    name: "userlist",
    parse,
    post: None,
};

/// The keywords of the section, as `-dKcfg` lists them.
pub const KEYWORDS: &[&str] = &["group", "user"];

/// A check taking this long is warned about, in milliseconds.
const SLOW_HASH: u64 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub name: Vec<u8>,
    /// The `crypt(3)` hash, or the password itself if `insecure`.
    pub password: Option<Vec<u8>>,
    pub insecure: bool,
    /// Positions in [`Userlist::groups`] of the groups the user is in.
    pub groups: Vec<usize>,
    /// The `groups` option as written.
    wanted_groups: Option<Vec<u8>>,
}

impl User {
    /// A user of no group.
    pub fn new(name: Vec<u8>, password: Option<Vec<u8>>, insecure: bool) -> User {
        User {
            name,
            password,
            insecure,
            groups: Vec::new(),
            wanted_groups: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub name: Vec<u8>,
    /// The `users` option as written.
    wanted_users: Option<Vec<u8>>,
}

impl Group {
    pub fn new(name: Vec<u8>) -> Group {
        Group {
            name,
            wanted_users: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Userlist {
    pub name: Vec<u8>,
    pub users: Vec<User>,
    pub groups: Vec<Group>,
}

#[derive(Debug, Default)]
pub struct Userlists {
    pub lists: Vec<Userlist>,
}

impl Userlists {
    /// `auth_find_userlist()`
    pub fn find(&self, name: &[u8]) -> Option<&Userlist> {
        self.lists.iter().find(|l| l.name == name)
    }

    /// Turns the names in `users` and `groups` options into memberships
    /// (`userlist_postinit()`). The first unknown name ends it.
    pub fn resolve(&mut self, diag: &mut Diagnostics) -> ErrorCode {
        // C keeps each list newest first and reports in that order.
        for list in self.lists.iter_mut().rev() {
            if let Err(message) = list.resolve() {
                diag.alert(message);
                return ErrorCode::ALERT_FATAL;
            }
        }
        ErrorCode::empty()
    }
}

fn split(names: &[u8]) -> impl Iterator<Item = &[u8]> {
    names.split(|&c| c == b',').filter(|n| !n.is_empty())
}

impl Userlist {
    /// Whether there is a group of that name.
    pub fn group(&self, name: &[u8]) -> Option<usize> {
        self.groups.iter().position(|g| g.name == name)
    }

    fn resolve(&mut self) -> Result<(), Vec<u8>> {
        let missing = |list: &[u8], what: &str, name: &[u8], kind: &str, of: &[u8]| {
            [
                b"userlist '",
                list,
                b"': no such ",
                what.as_bytes(),
                b" '",
                name,
                b"' specified in ",
                kind.as_bytes(),
                b" '",
                of,
                b"'",
            ]
            .concat()
        };
        for at in (0..self.users.len()).rev() {
            let Some(wanted) = self.users[at].wanted_groups.take() else {
                continue;
            };
            let mut groups = Vec::new();
            for name in split(&wanted) {
                let group = self.group(name).ok_or_else(|| {
                    missing(&self.name, "group", name, "user", &self.users[at].name)
                })?;
                groups.push(group);
            }
            self.users[at].groups = groups;
        }
        for (at, group) in self.groups.iter_mut().enumerate().rev() {
            let Some(wanted) = group.wanted_users.take() else {
                continue;
            };
            for name in split(&wanted) {
                let user = self.users.iter_mut().rfind(|u| u.name == name);
                let user =
                    user.ok_or_else(|| missing(&self.name, "user", name, "group", &group.name))?;
                user.groups.push(at);
            }
        }
        Ok(())
    }
}

/// How many milliseconds it takes to check a password against `setting`,
/// `None` if `crypt()` refuses it.
fn verification_time(setting: &[u8]) -> Option<u64> {
    let before = Instant::now();
    crypt(b"", setting)?;
    Some(u64::try_from(before.elapsed().as_millis()).unwrap_or(u64::MAX))
}

/// A word as C keeps it: up to its first NUL byte.
fn word(statement: &Statement, at: usize) -> &[u8] {
    let word = statement.arg(at);
    word.split(|&c| c == 0).next().unwrap_or_default()
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    match word(statement, 0) {
        b"userlist" => header(context, statement),
        b"group" => group(context, statement),
        b"user" => user(context, statement),
        keyword => {
            context.alert(&[b": unknown keyword '", keyword, b"' in 'userlist' section"]);
            ErrorCode::ALERT_FATAL
        }
    }
}

fn header(context: &mut Context, statement: &Statement) -> ErrorCode {
    let (keyword, name) = (word(statement, 0), word(statement, 1));
    if name.is_empty() {
        context.alert(&[b": '", keyword, b"' expects <name> as arguments."]);
        return ErrorCode::ALERT_FATAL;
    }
    if let Some(status) = too_many_args(context, statement, 1, 0) {
        return status;
    }
    if let Some(bad) = invalid_name_char(name) {
        context.alert(&[
            b": character '",
            name.get(bad..=bad).unwrap_or_default(),
            b"' is not permitted in '",
            keyword,
            b"' name '",
            name,
            b"'.",
        ]);
        return ErrorCode::ALERT_FATAL;
    }
    // The lines of an ignored section go to the last list that was made.
    if context.sections.userlists.find(name).is_some() {
        context.warning(&[b": ignoring duplicated userlist '", name, b"'."]);
        return ErrorCode::WARN;
    }
    context.sections.userlists.lists.push(Userlist {
        name: name.to_vec(),
        users: Vec::new(),
        groups: Vec::new(),
    });
    ErrorCode::empty()
}

/// `group <name> [users <user>[,...]]`
fn group(context: &mut Context, statement: &Statement) -> ErrorCode {
    let (keyword, name) = (word(statement, 0), word(statement, 1));
    if name.is_empty() {
        context.alert(&[b": '", keyword, b"' expects <name> as arguments."]);
        return ErrorCode::ALERT_FATAL;
    }
    if let Some(bad) = invalid_name_char(name) {
        context.alert(&[
            b": character '",
            name.get(bad..=bad).unwrap_or_default(),
            b"' is not permitted in '",
            keyword,
            b"' name '",
            name,
            b"'.",
        ]);
        return ErrorCode::ALERT_FATAL;
    }
    let Some(list) = context.sections.userlists.lists.last() else {
        return ErrorCode::empty();
    };
    if list.group(name).is_some() {
        let list = list.name.clone();
        context.warning(&[
            b": ignoring duplicated group '",
            name,
            b"' in userlist '",
            &list,
            b"'.",
        ]);
        return ErrorCode::ALERT;
    }
    let mut users = None;
    for at in (2..).step_by(2) {
        match word(statement, at) {
            [] => break,
            b"users" if users.is_none() => users = Some(word(statement, at + 1).to_vec()),
            b"users" => {
                context.alert(&[
                    b": 'users' option already defined in '",
                    keyword,
                    b"' name '",
                    name,
                    b"'.",
                ]);
                return ErrorCode::ALERT_FATAL;
            }
            _ => {
                context.alert(&[b": '", keyword, b"' only supports 'users' option."]);
                return ErrorCode::ALERT_FATAL;
            }
        }
    }
    if let Some(list) = context.sections.userlists.lists.last_mut() {
        list.groups.push(Group {
            name: name.to_vec(),
            wanted_users: users,
        });
    }
    ErrorCode::empty()
}

/// `user <name> [password|insecure-password <word>] [groups <group>[,...]]`
fn user(context: &mut Context, statement: &Statement) -> ErrorCode {
    let (keyword, name) = (word(statement, 0), word(statement, 1));
    if name.is_empty() {
        context.alert(&[b": '", keyword, b"' expects <name> as arguments."]);
        return ErrorCode::ALERT_FATAL;
    }
    let Some(list) = context.sections.userlists.lists.last() else {
        return ErrorCode::empty();
    };
    if list.users.iter().any(|u| u.name == name) {
        let list = list.name.clone();
        context.warning(&[
            b": ignoring duplicated user '",
            name,
            b"' in userlist '",
            &list,
            b"'.",
        ]);
        return ErrorCode::ALERT;
    }
    // The user is known even if the rest of the line is rejected.
    let mut user = User {
        name: name.to_vec(),
        password: None,
        insecure: false,
        groups: Vec::new(),
        wanted_groups: None,
    };
    let status = options(context, statement, &mut user);
    if let Some(list) = context.sections.userlists.lists.last_mut() {
        list.users.push(user);
    }
    status
}

fn options(context: &mut Context, statement: &Statement, user: &mut User) -> ErrorCode {
    let mut status = ErrorCode::empty();
    for at in (2..).step_by(2) {
        let value = word(statement, at + 1);
        match word(statement, at) {
            [] => break,
            b"password" => {
                let Some(milliseconds) = verification_time(value) else {
                    context.alert(&[
                        b": the encrypted password used for user '",
                        &user.name,
                        b"' is not supported by crypt(3).",
                    ]);
                    return status | ErrorCode::ALERT_FATAL;
                };
                if milliseconds >= SLOW_HASH {
                    let message = msg!(
                        ": the hash algorithm used for this password takes {} \
                         milliseconds to verify, which can have devastating performance and \
                         stability impacts. Please hash this password using a lighter algorithm \
                         (one that is compatible with web usage).",
                        milliseconds
                    );
                    context.warning(&[message.as_slice()]);
                    status |= ErrorCode::WARN;
                }
                user.password = Some(value.to_vec());
            }
            b"insecure-password" => {
                user.password = Some(value.to_vec());
                user.insecure = true;
            }
            b"groups" => user.wanted_groups = Some(value.to_vec()),
            _ => {
                context.alert(&[
                    b": '",
                    word(statement, 0),
                    b"' only supports 'password', 'insecure-password' and 'groups' options.",
                ]);
                return status | ErrorCode::ALERT_FATAL;
            }
        }
    }
    status
}
