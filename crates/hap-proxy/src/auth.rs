//! Who may authenticate: the `userlist` sections and the accounts of `stats
//! auth`.
//! C: auth.c: check_user(), pat_match_auth(); uri_auth.c: stats_add_auth()

use hap_config::proxy::StatsPage;
use hap_config::proxy::stats::STATS_USERLIST;
use hap_config::sections::userlist::{User, Userlist, Userlists};
use hap_core::crypt::crypt;

/// The userlists of the configuration.
#[derive(Debug, Default)]
pub(crate) struct Accounts {
    lists: Userlists,
}

/// Whether `given` is `stored`, in a time which depends on the length of
/// `given` and not on what `stored` holds.
pub(crate) fn same(given: &[u8], stored: &[u8]) -> bool {
    let mut difference = u8::from(given.len() != stored.len());
    for (i, byte) in given.iter().enumerate() {
        let other = stored.get(i % stored.len().max(1)).copied().unwrap_or(0);
        difference |= byte ^ other;
    }
    std::hint::black_box(difference) == 0
}

/// Whether `password` is the one of `user`. A hashed password takes as long as
/// its method, on the thread which asks, as in C.
fn verifies(user: &User, password: &[u8]) -> bool {
    let Some(stored) = user.password.as_deref() else {
        return false;
    };
    if user.insecure {
        return same(password, stored);
    }
    let hashed = crypt(password, stored);
    // Some hashes are slow by design: what comes next reads the clock anew.
    crate::clock::renew();
    hashed.is_some_and(|hash| same(&hash, stored))
}

/// The accounts of the page, if `list` names them and it has some.
fn of_page<'a>(list: &[u8], page: Option<&'a StatsPage>) -> Option<&'a StatsPage> {
    page.filter(|page| list == STATS_USERLIST && !page.users.is_empty())
}

/// Whether `password` is the one of `name` among the accounts of `stats auth`.
pub(crate) fn page_account(page: &StatsPage, name: &[u8], password: &[u8]) -> bool {
    let account = page.users.iter().find(|(user, _)| user == name);
    account.is_some_and(|(_, stored)| same(password, stored))
}

impl Accounts {
    pub(crate) fn new(lists: Userlists) -> Accounts {
        Accounts { lists }
    }

    pub(crate) fn has_list(&self, name: &[u8]) -> bool {
        self.lists.find(name).is_some()
    }

    /// `check_user()`: whether the userlist `list` has a user `name` whose
    /// password is `password`. `page` is the statistics page of the proxy
    /// whose rules ask.
    pub(crate) fn check(
        &self,
        list: &[u8],
        page: Option<&StatsPage>,
        name: &[u8],
        password: &[u8],
    ) -> bool {
        if let Some(page) = of_page(list, page) {
            return page_account(page, name, password);
        }
        let user = self.user(list, name);
        user.is_some_and(|(_, user)| verifies(user, password))
    }

    fn user(&self, list: &[u8], name: &[u8]) -> Option<(&Userlist, &User)> {
        let list = self.lists.find(list)?;
        let user = list.users.iter().find(|u| u.name == name)?;
        Some((list, user))
    }

    /// The groups of the user, for `http_auth_group`. The accounts of a page
    /// are in none.
    pub(crate) fn groups(
        &self,
        list: &[u8],
        page: Option<&StatsPage>,
        name: &[u8],
    ) -> Vec<Vec<u8>> {
        if of_page(list, page).is_some() {
            return Vec::new();
        }
        let Some((list, user)) = self.user(list, name) else {
            return Vec::new();
        };
        let groups = user.groups.iter().filter_map(|&at| list.groups.get(at));
        groups.map(|group| group.name.clone()).collect()
    }
}

#[cfg(test)]
mod tests;
