//! `trace` and `show trace`.
//! C: trace.c: cli_parse_trace(), cli_parse_show_trace()

use hap_config::bind::AccessLevel;
use hap_config::sections::traces::{Run, Said, Traces};

use super::command::{Answer, Args, Client, Command, Reply, Severity, error};
use crate::trace::Running;

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["trace"],
        "trace [<module>|0] [cmd [args...]]      : manage live tracing (empty to list, 0 to stop all)",
        trace,
    ),
    Command::new(
        &["show", "trace"],
        "show trace [<module>]                   : show live tracing state",
        show_trace,
    ),
];

fn trace(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    let logs = &client.shared.logs;
    let mut sinks = Running(&logs.sinks);
    let said = logs
        .trace
        .change(|traces| traces.statement(|at| args.get(at), &mut sinks));
    let (severity, text) = match said {
        None => return Ok(Reply::Silent),
        Some(Said::Notice(text)) => (Severity::Notice, text),
        Some(Said::Warning(text)) => (Severity::Warning, text),
        Some(Said::Error(text)) => (Severity::Err, text),
    };
    Ok(Reply::Message(severity, text))
}

fn mark(on: bool) -> char {
    if on { '+' } else { '-' }
}

fn show_trace(client: &mut Client, args: &Args<'_>) -> Answer {
    let name = args.get(2);
    let logs = &client.shared.logs;
    // The sink's name and the lines it has lost.
    let sink = |at: Option<usize>| match at.and_then(|at| logs.sinks.get(at)) {
        Some(sink) => (String::from_utf8_lossy(&sink.name), sink.dropped()),
        None => ("none".into(), 0),
    };
    if name.is_empty() {
        let mut out = String::from(
            "Supported trace sources and states (.=stopped, w=waiting, R=running) :\n",
        );
        logs.trace.change(|traces| {
            for (source, settings) in Traces::sources().iter().zip(&traces.settings) {
                let state = match settings.run {
                    Run::Running => 'R',
                    Run::Waiting => 'w',
                    Run::Stopped => '.',
                };
                let (sink, dropped) = sink(settings.sink);
                out += &format!(
                    " [{state}] {:<10} -> {sink} [drp {dropped}]  [{}]\n",
                    source.name, source.desc
                );
            }
        });
        return Ok(Reply::Message(Severity::Info, out.into_bytes()));
    }
    client.require(AccessLevel::Operator)?;
    let Some(at) = Traces::find(name) else {
        return Err(error("No such trace source"));
    };
    let source = &Traces::sources()[at];
    let settings = logs.trace.change(|traces| traces.settings[at].clone());
    let (sink, dropped) = sink(settings.sink);
    let mut out = format!(
        "Trace status for {}:\n  - sink: {sink} [{dropped} dropped]\n  \
         - event name   :     report    start    stop    pause\n",
        source.name
    );
    let [report, start, pause, stop] = settings.events;
    for (bit, (event, _)) in source.events.iter().enumerate() {
        let on = |events: u64| mark(events & 1 << bit != 0);
        out += &format!(
            "    {event:<12} :        {}        {}        {}       {}\n",
            on(report),
            on(start),
            on(stop),
            on(pause)
        );
    }
    Ok(Reply::Message(Severity::Warning, out.into_bytes()))
}
