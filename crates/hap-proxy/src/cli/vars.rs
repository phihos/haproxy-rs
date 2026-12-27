//! `get var` and `set var`, on the variables of the process.
//! C: vars.c: vars_parse_cli_get_var(), vars_parse_cli_set_var()

use std::sync::Arc;
use std::sync::atomic::Ordering;

use hap_config::bind::AccessLevel;
use hap_config::proxy::Caps;
use hap_config::proxy::http_rules::VarValue;
use hap_sample::logformat::{Counts, LogContext};
use hap_sample::vars::{VarDesc, VarLimits, VarScopes};
use hap_sample::{
    Context, Data, LocalTime, Measure, Names, Objects, ProxyValue, Sample, ServerValue, SmpType,
    opt,
};
use hap_stick::Table;

use super::command::{Answer, Args, Client, Command, Reply, Restriction, error, info};
use crate::balance::info::{self, Asking};
use crate::runtime::{Shared, current_thread};

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["get", "var"],
        "get var <name>                          : retrieve contents of a process-wide variable",
        get,
    ),
    Command {
        words: &["set", "var"],
        usage: "set var <name> [fmt|expr] {<fmt>|<expr>}: set variable from an expression or a format",
        restriction: Restriction::Experimental,
        run: set,
    },
];

const NO_NAME: &str = "Missing process-wide variable identifier.\n";

/// What an expression of the command line sees: the process, and no stream.
struct CommandLine<'a> {
    shared: &'a Shared,
    /// `%rt`: a line which is formatted without a stream counts as a request.
    request: u32,
    /// The `sess` variables of the session C makes for a format string.
    session: Option<hap_sample::vars::Vars>,
}

impl Context for CommandLine<'_> {
    fn debug_event(&mut self, sink: &[u8], line: &[u8]) {
        let logs = &self.shared.logs;
        logs.event(sink, line, self.shared.local_time);
    }

    fn table(&self, name: &[u8]) -> Option<Arc<Table>> {
        self.shared.tables.named(name).cloned()
    }

    fn ticks(&self) -> u32 {
        crate::stick::now(self.shared.clock)
    }

    fn jwt(&self) -> Option<&hap_tls::jose::Jwt> {
        Some(&self.shared.jwt)
    }

    fn bufsize(&self) -> usize {
        self.shared.global.tune.bufsize as usize
    }

    fn local_time(&self, seconds: i64) -> LocalTime {
        (self.shared.local_time)(seconds)
    }

    fn random(&mut self) -> u32 {
        crate::runtime::random()
    }

    fn env_var(&self, name: &[u8]) -> Option<&[u8]> {
        self.shared.env.get(name)
    }

    fn hostname(&self) -> &[u8] {
        &self.shared.hostname
    }

    fn thread(&self) -> (i64, i64) {
        let thread = current_thread();
        (thread.index as i64, thread.group as i64 + 1)
    }

    fn uptime(&self) -> i64 {
        self.shared.started.elapsed().as_secs() as i64
    }

    fn stopping(&self) -> bool {
        self.shared.stopping()
    }

    /// C's stand-in proxy is called `CLI`.
    fn names(&self) -> Names<'_> {
        let cli = Some((&b"CLI"[..], 0));
        Names {
            frontend: cli,
            backend: cli,
            server: None,
            listener: None,
        }
    }

    fn proxy_value(&self, name: &[u8], what: ProxyValue) -> Option<i64> {
        info::proxy_value(self.asking(), name, what)
    }

    fn server_value(&self, backend: &[u8], server: &[u8], what: ServerValue) -> Option<i64> {
        info::server_value(self.asking(), backend, server, what)
    }

    fn measure(&self, what: Measure) -> Option<i64> {
        self.shared.measure(what)
    }

    fn process_uuid(&self, master: bool) -> Option<&[u8]> {
        if master {
            return self.shared.master_id.as_deref();
        }
        Some(&self.shared.worker_id[..])
    }

    fn with_vars(&mut self, f: &mut dyn FnMut(&mut VarScopes<'_>, &VarLimits)) {
        let mut scopes = VarScopes {
            proc: &mut self.shared.proc_vars.lock(),
            sess: self.session.as_mut(),
            txn: None,
            reqres: None,
            check: None,
        };
        f(&mut scopes, &self.shared.var_limits);
    }

    fn as_log(&mut self) -> Option<&mut dyn LogContext> {
        Some(self)
    }
}

/// The session C makes for a format string (`session_new`).
impl LogContext for CommandLine<'_> {
    fn counts(&self) -> Counts {
        Counts {
            connections: i64::from(self.shared.connections.load(Ordering::Relaxed)),
            request: self.request,
            ..Counts::default()
        }
    }

    fn logs_early(&self) -> bool {
        true
    }
}

impl<'a> CommandLine<'a> {
    fn asking(&self) -> Asking<'a> {
        Asking {
            shared: self.shared,
            backend: 0,
            frontend: 0,
        }
    }
}

impl Objects for CommandLine<'_> {
    fn has_userlist(&self, name: &[u8]) -> bool {
        self.shared.accounts.has_list(name)
    }

    fn has_frontend(&self, name: &[u8]) -> bool {
        self.proxy(name, Caps::FE).is_some()
    }

    fn has_backend(&self, name: &[u8]) -> bool {
        self.proxy(name, Caps::BE).is_some()
    }

    fn has_server(&self, backend: &[u8], server: &[u8]) -> bool {
        self.proxy(backend, Caps::BE).is_some_and(|at| {
            let servers = &self.shared.proxies[at].servers;
            servers.live().any(|(_, s)| s.name == server)
        })
    }

    fn has_table(&self, name: &[u8]) -> bool {
        self.shared.tables.named(name).is_some()
    }
}

impl CommandLine<'_> {
    fn proxy(&self, name: &[u8], caps: Caps) -> Option<usize> {
        let mut proxies = self.shared.proxies.live();
        proxies
            .find(|(_, p)| p.caps.contains(caps) && p.name == name)
            .map(|(at, _)| at)
    }
}

/// `indent_msg()`: one line loses its end, several are set in.
fn indented(text: &[u8], by: usize) -> Vec<u8> {
    let lines: Vec<&[u8]> = text
        .split(|&c| c == b'\n')
        .filter(|l| !l.is_empty())
        .collect();
    match lines[..] {
        [] => Vec::new(),
        [line] if !text.starts_with(b"\n") => line.to_vec(),
        _ => lines
            .iter()
            .flat_map(|line| [b"\n", " ".repeat(by).as_bytes(), line].concat())
            .collect(),
    }
}

fn get(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    let name = args.get(2);
    if name.is_empty() {
        return Ok(error(NO_NAME));
    }
    // The variables of other scopes are those of no stream here.
    let found = VarDesc::parse(name).ok().and_then(|desc| {
        if desc.scope != hap_sample::vars::Scope::Proc || desc.parent {
            return None;
        }
        client.shared.proc_vars.lock().get(desc.hash).cloned()
    });
    let Some(mut data) = found else {
        return Ok(error("Variable not found.\n"));
    };
    let bufsize = client.shared.global.tune.bufsize as usize;
    let mut out = [name, b": type=", data.kind().name().as_bytes(), b" value="].concat();
    if data.convert(SmpType::Str) {
        out.push(b'<');
        // One byte of the buffer is for the end of C's string.
        for &c in data.bytes() {
            if out.len() + 1 >= bufsize {
                break;
            }
            out.push(if c.is_ascii_graphic() || c == b' ' {
                c
            } else {
                b'.'
            });
        }
        for c in *b">\n" {
            if out.len() + 1 < bufsize {
                out.push(c);
            }
        }
    } else {
        out.extend_from_slice(b"(undisplayable)\n");
    }
    out.truncate(bufsize - 1);
    Ok(info(out))
}

fn set(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    let (name, first, second) = (args.get(2), args.get(3), args.get(4));
    if name.is_empty() {
        return Ok(error(NO_NAME));
    }
    if first.is_empty() {
        return Ok(error("Missing either 'expr', 'fmt' or expression.\n"));
    }
    let formatted = first == b"fmt" && !second.is_empty();
    if !second.is_empty() && first != b"fmt" && first != b"expr" {
        let text = [
            b"'set var': arg type must be either 'expr' or 'fmt' but got '",
            first,
            b"'.\n",
        ];
        return Ok(error(text.concat()));
    }
    let value = if second.is_empty() { first } else { second };
    let shared = client.shared.clone();
    let failed = |why: Option<Vec<u8>>| match why {
        Some(mut why) => {
            why.push(b'\n');
            error(why)
        }
        // What C has when nothing has said why.
        None => error("Out of memory.\n"),
    };
    let mut declare = |desc: &VarDesc| shared.proc_vars.lock().declare(desc, &shared.var_limits);
    let (made, said) = match shared.runtime.lock().as_mut() {
        Some(runtime) => runtime.variable(name, value, formatted, &mut declare),
        None => return Ok(error("Out of memory.\n")),
    };
    for (level, message) in said {
        crate::usermsgs::say(&level, b"", &message, shared.quiet);
    }
    let made = match made {
        Ok(made) => made,
        Err(why) => return Ok(failed(why)),
    };
    for desc in &made.mentioned {
        declare(desc);
    }
    let mut context = CommandLine {
        shared: &shared,
        request: 0,
        session: None,
    };
    let cli = hap_sample::Proxy {
        name: b"CLI",
        defaults: false,
        frontend: false,
        backend: false,
    };
    let unresolved: Vec<u8> = made
        .late
        .iter()
        .filter_map(|late| late.resolve(cli, &context))
        .flatten()
        .collect();
    if !unresolved.is_empty() {
        return Ok(failed(Some(indented(&unresolved, 2))));
    }
    let bufsize = context.bufsize();
    let data = match &made.value {
        VarValue::Format(format) => {
            // Its session counts as a connection, its line as a request.
            shared.totals.lock().connections += 1;
            // Of no proxy a lock criteria could name.
            let traced = || crate::trace::session::internal(&made, usize::MAX);
            crate::trace::session::opened(&shared, traced);
            crate::trace::session::closed(&shared, traced);
            context.session = Some(Default::default());
            context.request = shared.logs.requests.fetch_add(1, Ordering::Relaxed);
            Some(Data::Str(format.render(&mut context, bufsize)))
        }
        VarValue::Expression(expr) => {
            let mut sample = Sample::new(opt::DIR_REQ | opt::FINAL);
            expr.process(&mut sample, &mut context)
                .then_some(sample.data)
        }
    };
    if let Some(data) = data {
        context.with_vars(&mut |scopes, limits| {
            scopes.set(&made.var, Some(&data), made.conditions, limits);
        });
    }
    Ok(Reply::Silent)
}

#[cfg(test)]
mod tests {
    use super::indented;

    #[test]
    fn one_message_loses_its_end_and_two_are_set_in() {
        assert_eq!(indented(b"a b\n", 2), b"a b");
        assert_eq!(indented(b"a\nb\n", 2), b"\n  a\n  b");
    }
}
