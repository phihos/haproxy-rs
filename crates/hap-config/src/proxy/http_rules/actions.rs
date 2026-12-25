//! Which parser an action has, and what parsers work with. Nothing here
//! depends on which rule sets there are: parsers ask the set for the places
//! and the argument context, so that other rule sets can register them.
//! C: the `action_kw_list` tables of http_act.c, tcp_act.c and vars.c

use hap_sample::acl::Condition;
use hap_sample::expr::{ArgContext, Expr};
use hap_sample::logformat::{self, LogFormat, options};
use hap_sample::place::source_names;

use super::{Action, RuleSet, headers, misc, redirect, reply, state};
use crate::filters::bwlim;
use crate::parse::Context;
use crate::proxy::Proxy;
use crate::proxy::sample::with_env;
use crate::proxy::tcp_rules::{counters, stream};

/// The words of a rule from the action on, and where its parser stands.
pub(crate) struct Args<'p, 'c, 'w> {
    pub context: &'p mut Context<'c>,
    pub proxy: &'p mut Proxy,
    pub set: RuleSet,
    pub words: &'p [&'w [u8]],
    /// The next word to take.
    pub at: usize,
    /// Something to say about a rule that is accepted.
    pub warning: Option<Vec<u8>>,
    /// The condition, for the parsers which read it themselves.
    pub condition: Option<Condition>,
}

pub(crate) type Parsed = Result<Action, Vec<u8>>;

/// The parser of one action.
pub(crate) struct ActionKeyword {
    pub parse: fn(&mut Args) -> Parsed,
    /// Accepts `no-warn` and is warned about after unreliable conditions.
    pub access_control: bool,
    /// Needs `expose-experimental-directives`.
    pub experimental: bool,
}

/// The parser of the registered action `name`, if there is one.
pub(crate) fn keyword(name: &str) -> Option<ActionKeyword> {
    let parse: fn(&mut Args) -> Parsed = match name {
        "add-acl" | "del-acl" | "del-map" | "set-map" => state::update_map,
        "add-header" | "early-hint" | "set-header" => headers::set_header,
        "add-headers-bin" | "set-headers-bin" => headers::set_headers_bin,
        "allow" => |_| Ok(Action::Allow),
        "attach-srv" => stream::attach_server,
        "auth" => misc::auth,
        "cache-store" => misc::cache_store,
        "cache-use" => misc::cache_use,
        "capture" => state::capture,
        "del-header" => headers::del_header,
        "del-headers-bin" => headers::del_headers_bin,
        "deny" => reply::deny,
        "disable-l7-retry" => |_| Ok(Action::DisableL7Retry),
        "do-log" => misc::do_log,
        "do-ocsp-request" => misc::do_ocsp_request,
        "do-resolve" => misc::do_resolve,
        "normalize-uri" => misc::normalize_uri,
        "pause" => misc::pause,
        "redirect" => redirect::action,
        "reject" => |_| Ok(Action::Reject),
        "replace-header" | "replace-value" => headers::replace_header,
        "replace-path" | "replace-pathq" | "replace-uri" => headers::replace_line,
        "return" => reply::respond,
        "sc-add-gpc" => counters::add_gpc,
        "sc-inc-gpc" | "sc-inc-gpc0" | "sc-inc-gpc1" => counters::inc_gpc,
        "sc-set-gpt" | "sc-set-gpt0" => counters::set_gpt,
        "send-spoe-group" => misc::send_spoe_group,
        "set-bandwidth-limit" => bwlim::action,
        "set-bc-mark" | "set-fc-mark" | "set-mark" => misc::set_mark,
        "set-bc-tos" | "set-fc-tos" | "set-tos" => misc::set_tos,
        "set-dst" | "set-dst-port" | "set-src" | "set-src-port" => misc::set_address,
        "set-log-level" => stream::set_log_level,
        "set-method" | "set-path" | "set-pathq" | "set-query" | "set-uri" => headers::set_line,
        "set-nice" => stream::set_nice,
        "set-priority-class" | "set-priority-offset" => stream::set_priority,
        "set-retries" => stream::set_retries,
        "set-status" => misc::set_status,
        "set-timeout" => misc::set_timeout,
        "set-var" | "set-var-fmt" | "unset-var" => state::variable,
        "set-vars-from-map" => state::variables_from_map,
        "silent-drop" => misc::silent_drop,
        "strict-mode" => misc::strict_mode,
        "switch-mode" => stream::switch_mode,
        "tarpit" => reply::tarpit,
        "track-sc" => counters::track,
        "use-service" => stream::use_service,
        "wait-for-body" => misc::wait_for_body,
        "wait-for-handshake" => |_| Ok(Action::WaitForHandshake),
        _ => return None,
    };
    Some(ActionKeyword {
        parse,
        access_control: matches!(name, "auth" | "deny" | "reject" | "tarpit" | "silent-drop"),
        experimental: name == "normalize-uri",
    })
}

/// The parser of an action a script has registered for `set` (`action_register_lua`).
pub(crate) fn lua_keyword(context: &Context, set: RuleSet, word: &[u8]) -> Option<ActionKeyword> {
    let name = word.strip_prefix(b"lua.")?;
    context.lua.as_ref()?.action(set.lua_kind()?, name)?;
    Some(ActionKeyword {
        parse: lua_action,
        access_control: false,
        experimental: false,
    })
}

fn lua_action(a: &mut Args) -> Parsed {
    let name = a.action().strip_prefix(b"lua.").unwrap_or_default();
    let count = a
        .context
        .lua
        .as_ref()
        .and_then(|states| states.action(a.set.lua_kind()?, name));
    let count = count.unwrap_or(0);
    let mut args = Vec::new();
    for _ in 0..count {
        let word = a.peek(0);
        if word.is_empty() {
            return Err(format!("expect {count} arguments").into_bytes());
        }
        args.push(word.to_vec());
        a.at += 1;
    }
    Ok(Action::Lua {
        name: name.to_vec(),
        args,
    })
}

impl<'w> Args<'_, '_, 'w> {
    /// Word `i`, empty past the last one.
    pub fn word(&self, i: usize) -> &'w [u8] {
        self.words.get(i).copied().unwrap_or_default()
    }

    /// The word `ahead` of the next one.
    pub fn peek(&self, ahead: usize) -> &'w [u8] {
        self.word(self.at + ahead)
    }

    /// The word which named the action.
    pub fn action(&self) -> &'w [u8] {
        self.word(0)
    }

    /// The first word of the line.
    pub fn first_word(&self) -> &'w [u8] {
        self.set.first_word(self.action())
    }

    /// Whether the rule ends here: nothing but a condition follows.
    pub fn ends(&self, ahead: usize) -> bool {
        matches!(self.peek(ahead), b"" | b"if" | b"unless")
    }

    /// Compiles a log-format word of the rule.
    pub fn format(&mut self, text: &[u8], forced: u32) -> Result<Box<LogFormat>, Vec<u8>> {
        let places = self.set.places(self.proxy.caps);
        let arguments = self.set.arguments();
        with_env(self.context, self.proxy, arguments, |env| {
            logformat::compile(text, env, forced, places)
        })
        .map(Box::new)
        .map_err(String::into_bytes)
    }

    /// A log-format word in the HTTP encoding.
    pub fn http_format(&mut self, text: &[u8]) -> Result<Box<LogFormat>, Vec<u8>> {
        self.format(text, options::HTTP)
    }

    /// Parses the sample expression that starts at the next word.
    pub fn expression(&mut self) -> Result<Box<Expr>, Vec<u8>> {
        // C: most action parsers set no context, so late messages name what
        // the proxy's last expression was in: `Acl` leaves that as it is.
        self.expression_in(ArgContext::Acl)
    }

    /// The same where late messages call the place `arguments`.
    fn expression_in(&mut self, arguments: ArgContext) -> Result<Box<Expr>, Vec<u8>> {
        let (words, mut at) = (self.words, self.at);
        let parsed = with_env(self.context, self.proxy, arguments, |env| {
            Expr::parse(words, &mut at, env)
        });
        self.at = at;
        parsed.map(Box::new).map_err(String::into_bytes)
    }

    /// An expression which must be available at one of `places`. The message
    /// calls it `name`, by default its last word.
    pub fn expression_at(
        &mut self,
        places: u32,
        name: Option<&[u8]>,
    ) -> Result<Box<Expr>, Vec<u8>> {
        self.expression_of(ArgContext::Acl, places, name)
    }

    /// [`Args::expression_at`] where late messages call the place `arguments`.
    pub fn expression_of(
        &mut self,
        arguments: ArgContext,
        places: u32,
        name: Option<&[u8]>,
    ) -> Result<Box<Expr>, Vec<u8>> {
        let expr = self.expression_in(arguments)?;
        if expr.fetch.places() & places == 0 {
            let name = name.unwrap_or_else(|| self.word(self.at.saturating_sub(1)));
            let tail = format!(
                "' extracts information from '{}', none of which is available here",
                source_names(expr.fetch.use_bits)
            );
            return Err([b"fetch method '", name, tail.as_bytes()].concat());
        }
        Ok(expr)
    }
}
