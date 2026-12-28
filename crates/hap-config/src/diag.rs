//! All diagnostics of start-up, in C's format. Nothing else reports problems.

use hap_core::msg;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io::Write;
use std::rc::Rc;

/// What C's buffer for the file, line and server in front of a message holds
/// after the `config : ` which it puts there first.
pub(crate) const CONTEXT_MAX: usize = 4095 - "config : ".len();

bitflags::bitflags! {
    /// What parsing a part of the configuration resulted in.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct ErrorCode: u32 {
        const WARN = 1;
        const ALERT = 2;
        /// Parsing may go on, the process will not start.
        const FATAL = 4;
        /// Stop as soon as possible.
        const ABORT = 8;
    }
}

impl ErrorCode {
    pub const ALERT_FATAL: Self = Self::ALERT.union(Self::FATAL);
}

/// C's `STARTUP_LOG_SIZE`.
const STARTUP_LOG_SIZE: usize = 65536;

/// The messages emitted while starting, kept for `show startup-logs`. The
/// oldest are dropped when full.
#[derive(Debug, Default)]
pub struct StartupLog {
    messages: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl StartupLog {
    fn push(&mut self, message: Vec<u8>) {
        if message.len() > STARTUP_LOG_SIZE {
            return;
        }
        self.bytes += message.len();
        self.messages.push_back(message);
        while self.bytes > STARTUP_LOG_SIZE {
            let Some(old) = self.messages.pop_front() else {
                break;
            };
            self.bytes -= old.len();
        }
    }

    pub fn messages(&self) -> impl Iterator<Item = &[u8]> {
        self.messages.iter().map(Vec::as_slice)
    }

    /// The log of the messages `records`, each ended by a NUL, which is what
    /// [`Diagnostics::share`] writes.
    pub fn from_records(records: &[u8]) -> StartupLog {
        let mut log = StartupLog::default();
        for record in records.split_inclusive(|&c| c == 0) {
            if let Some(message) = record.strip_suffix(&[0]) {
                log.push(message.to_vec());
            }
        }
        log
    }
}

/// A buffer to write diagnostics to in place of a terminal.
#[derive(Clone, Default)]
pub struct Capture(Rc<RefCell<Vec<u8>>>);

impl Capture {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.borrow()).into_owned()
    }
}

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The message writer and the modes of the command line that affect it.
pub struct Diagnostics {
    stdout: Box<dyn Write>,
    stderr: Box<dyn Write>,
    /// What scripts have logged while there were no loggers to take it yet, with the level of each line.
    pub held_logs: Vec<(u8, Vec<u8>)>,
    /// Path of the executable, named once before the first problem.
    exec_path: Option<Vec<u8>>,
    /// `-q`
    pub quiet: bool,
    /// `-V`
    pub verbose: bool,
    /// `-dD`
    pub diag: bool,
    /// `-dW`
    pub zero_warning: bool,
    /// Put before messages while the configuration is read.
    pub prefix: Option<&'static str>,
    /// What goes in front of the next message only (`usermsgs_ctx`).
    context: Option<Vec<u8>>,
    exec_path_shown: Rc<Cell<bool>>,
    /// What an [`Aside`] has said, which the log has not taken yet.
    said_aside: Rc<RefCell<Vec<Vec<u8>>>>,
    /// The message being written has no newline.
    unterminated: bool,
    warned: bool,
    warnings: u32,
    log: StartupLog,
    /// Where messages are copied for other processes to read.
    shared: Option<Box<dyn Write>>,
    /// What waits for [`Diagnostics::say_held`].
    held: Option<Vec<One>>,
}

/// What was said while the diagnostics were held.
pub struct Held(Vec<One>);

enum One {
    Message {
        label: &'static str,
        prefix: Option<&'static str>,
        message: Vec<u8>,
        unterminated: bool,
        /// C names the executable before it.
        problem: bool,
    },
    Out(Vec<u8>),
    Err(Vec<u8>),
}

impl Diagnostics {
    pub fn new(stdout: Box<dyn Write>, stderr: Box<dyn Write>, exec_path: Option<Vec<u8>>) -> Self {
        Self {
            stdout,
            stderr,
            exec_path,
            quiet: false,
            verbose: false,
            diag: false,
            zero_warning: false,
            prefix: None,
            context: None,
            exec_path_shown: Rc::default(),
            said_aside: Rc::default(),
            unterminated: false,
            held_logs: Vec::new(),
            warned: false,
            warnings: 0,
            log: StartupLog::default(),
            shared: None,
            held: None,
        }
    }

    /// Keeps what is said from now on, for what C says in between to come first.
    pub fn hold(&mut self) {
        self.held = Some(Vec::new());
    }

    /// Takes what has been kept since [`Diagnostics::hold`]; from now on messages are said again.
    pub fn take_held(&mut self) -> Held {
        Held(self.held.take().unwrap_or_default())
    }

    /// Says what [`Diagnostics::take_held`] took.
    pub fn say_held(&mut self, held: Held) {
        for one in held.0 {
            match one {
                One::Message {
                    label,
                    prefix,
                    message,
                    unterminated,
                    problem,
                } => {
                    if problem {
                        self.show_exec_path();
                    }
                    self.unterminated = unterminated;
                    self.emit(label, prefix, &message);
                }
                One::Out(text) => self.print_out(text),
                One::Err(text) => self.print_err(text),
            }
        }
    }

    /// Says what is still kept.
    pub fn release(&mut self) {
        let held = self.take_held();
        self.say_held(held);
    }

    /// One writing into buffers, and those buffers: stdout, then stderr.
    pub fn captured() -> (Self, Capture, Capture) {
        let (out, err) = (Capture::default(), Capture::default());
        let diag = Self::new(Box::new(out.clone()), Box::new(err.clone()), None);
        (diag, out, err)
    }

    /// Whether any warning or diagnostic warning was emitted.
    pub fn warned(&self) -> bool {
        self.warned
    }

    pub fn startup_log(&self) -> &StartupLog {
        &self.log
    }

    /// Writes every message from now on to `sink` too, ended by a NUL, in one
    /// call each so that processes appending to the same file do not mix.
    pub fn share(&mut self, sink: Box<dyn Write>) {
        self.shared = Some(sink);
    }

    /// Ends [`Diagnostics::share`], and takes `log` as what has been said.
    pub fn unshare(&mut self, log: StartupLog) {
        self.shared = None;
        self.log = log;
    }

    /// Puts `context` in front of the next message, whatever it is about. C
    /// leaves such a context behind when it gives up on a server's checks.
    pub fn set_context(&mut self, mut context: Vec<u8>) {
        context.truncate(CONTEXT_MAX);
        self.context = Some(context);
    }

    fn silent(&self) -> bool {
        self.quiet && !self.verbose
    }

    /// C's `ha_alert()`. Messages are passed without their final newline.
    pub fn alert(&mut self, message: impl AsRef<[u8]>) {
        self.show_exec_path();
        self.print("ALERT", message.as_ref());
    }

    /// How many warnings there have been (`tot_warnings`).
    pub fn warnings(&self) -> u32 {
        self.warnings
    }

    pub fn warning(&mut self, message: impl AsRef<[u8]>) {
        self.warned = true;
        self.warnings += 1;
        self.show_exec_path();
        self.print("WARNING", message.as_ref());
    }

    pub fn notice(&mut self, message: impl AsRef<[u8]>) {
        self.print("NOTICE", message.as_ref());
    }

    /// A warning without a line feed of its own, as some of C's are.
    pub fn warning_unterminated(&mut self, message: impl AsRef<[u8]>) {
        self.warned = true;
        self.warnings += 1;
        self.show_exec_path();
        self.unterminated = true;
        self.print("WARNING", message.as_ref());
    }

    /// A notice after which the next output goes on the same line.
    /// An alert which lost its line feed, as one does whose text holds a NUL.
    pub fn alert_unterminated(&mut self, message: impl AsRef<[u8]>) {
        self.show_exec_path();
        self.unterminated = true;
        self.print("ALERT", message.as_ref());
    }

    pub fn notice_unterminated(&mut self, message: impl AsRef<[u8]>) {
        self.unterminated = true;
        self.notice(message);
    }

    /// Emitted with `-dD` only, and counts as a warning.
    pub fn diag_warning(&mut self, message: impl AsRef<[u8]>) {
        if self.diag {
            self.warned = true;
            self.show_exec_path();
            self.print("DIAG", message.as_ref());
        }
    }

    /// Emitted with `-dD` only.
    pub fn diag_notice(&mut self, message: impl AsRef<[u8]>) {
        if self.diag {
            self.print("DIAG", message.as_ref());
        }
    }

    /// C's `qfprintf()` to standard output: dropped in quiet mode.
    pub fn say(&mut self, text: impl AsRef<[u8]>) {
        if !self.silent() {
            self.print_out(text);
        }
    }

    /// Plain output to standard output, such as keyword lists.
    pub fn print_out(&mut self, text: impl AsRef<[u8]>) {
        if let Some(held) = &mut self.held {
            held.push(One::Out(text.as_ref().to_vec()));
            return;
        }
        // A closed pipe is no reason to stop.
        let _ = self.stdout.write_all(text.as_ref());
        let _ = self.stdout.flush();
    }

    /// Plain output to standard error, such as the usage text.
    pub fn print_err(&mut self, text: impl AsRef<[u8]>) {
        if let Some(held) = &mut self.held {
            held.push(One::Err(text.as_ref().to_vec()));
            return;
        }
        let _ = self.stderr.write_all(text.as_ref());
        let _ = self.stderr.flush();
    }

    fn show_exec_path(&mut self) {
        // What is kept names it when it is said, unless something came first.
        if self.held.is_some() {
            return;
        }
        if self.exec_path_shown.replace(true) {
            return;
        }
        let notices: Vec<_> = exec_path_notices(self.exec_path.as_deref()).collect();
        for message in notices {
            self.print_bare("NOTICE", &message);
        }
    }

    /// Where what else speaks during start-up, while these diagnostics are lent out, says it.
    pub fn aside(&self) -> Aside {
        Aside {
            shown: self.exec_path_shown.clone(),
            said: self.said_aside.clone(),
            exec_path: self.exec_path.clone(),
            silent: self.silent(),
        }
    }

    /// Takes into the log what an [`Aside`] has said.
    pub fn settle(&mut self) {
        for line in self.said_aside.take() {
            self.log.push(line);
        }
    }

    fn print(&mut self, label: &'static str, message: &[u8]) {
        match self.context.take() {
            Some(mut all) => {
                all.extend_from_slice(message);
                self.emit(label, self.prefix, &all);
            }
            None => self.emit(label, self.prefix, message),
        }
    }

    fn print_bare(&mut self, label: &'static str, message: &[u8]) {
        self.emit(label, None, message);
    }

    fn emit(&mut self, label: &'static str, prefix: Option<&'static str>, message: &[u8]) {
        if let Some(held) = &mut self.held {
            held.push(One::Message {
                label,
                prefix,
                message: message.to_vec(),
                unterminated: std::mem::take(&mut self.unterminated),
                problem: !matches!(label, "NOTICE" | "DIAG"),
            });
            return;
        }
        self.settle();
        let tag = format!("[{label}]");
        // Asked each time: daemon mode writes from a forked process.
        let pid = std::process::id();
        let mut line = format!("{tag:<10} ({pid}) : ").into_bytes();
        if let Some(prefix) = prefix {
            line.extend_from_slice(prefix.as_bytes());
            line.extend_from_slice(b" : ");
        }
        // A 0 that `%c` put there ends the line, newline and all.
        let text = message.split(|&c| c == 0).next().unwrap_or_default();
        line.extend_from_slice(text);
        self.log.push(line.clone());
        if let Some(sink) = &mut self.shared {
            let record = [&line[..], b"\0"].concat();
            // A log which cannot be kept is no reason to stop.
            let _ = sink.write_all(&record);
        }
        let unterminated = std::mem::take(&mut self.unterminated) || text.len() < message.len();
        if !self.silent() {
            if !unterminated {
                line.push(b'\n');
            }
            self.print_err(line);
        }
    }
}

fn exec_path_notices(exec_path: Option<&[u8]>) -> impl Iterator<Item = Vec<u8>> {
    let version = msg!("haproxy version is {}", hap_core::version::version());
    let path = exec_path.map(|path| [&b"path to executable is "[..], path].concat());
    std::iter::once(version.as_slice().to_vec()).chain(path)
}

/// `print_message()` while starting, for what has no hold of [`Diagnostics`]: the same notices before the
/// first message, on the standard error, and into the same log.
#[derive(Debug)]
pub struct Aside {
    shown: Rc<Cell<bool>>,
    said: Rc<RefCell<Vec<Vec<u8>>>>,
    exec_path: Option<Vec<u8>>,
    silent: bool,
}

impl Aside {
    /// Says `message`, without its line feed, as a `label` of `ALERT`, `WARNING` or `NOTICE`.
    pub fn say(&self, label: &str, message: &[u8]) {
        if label != "NOTICE" && !self.shown.replace(true) {
            for notice in exec_path_notices(self.exec_path.as_deref()) {
                self.line("NOTICE", &notice);
            }
        }
        self.line(label, message);
    }

    fn line(&self, label: &str, message: &[u8]) {
        let tag = format!("[{label}]");
        let pid = std::process::id();
        let mut line = format!("{tag:<10} ({pid}) : ").into_bytes();
        line.extend_from_slice(message);
        self.said.borrow_mut().push(line.clone());
        if !self.silent {
            line.push(b'\n');
            // Without a standard error there is nobody to tell.
            let _ = std::io::stderr().lock().write_all(&line);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_and_version_notice() {
        let (mut diag, _, err) = Diagnostics::captured();
        diag.prefix = Some("config");
        diag.notice("n");
        diag.alert("a");
        diag.warning("w");
        let pid = std::process::id();
        let version = hap_core::version::version();
        assert_eq!(
            err.text(),
            format!(
                "[NOTICE]   ({pid}) : config : n\n\
                 [NOTICE]   ({pid}) : haproxy version is {version}\n\
                 [ALERT]    ({pid}) : config : a\n\
                 [WARNING]  ({pid}) : config : w\n"
            )
        );
        assert!(diag.warned());
        assert_eq!(diag.startup_log().messages().count(), 4);
    }

    #[test]
    fn quiet_keeps_the_log() {
        let (mut diag, out, err) = Diagnostics::captured();
        diag.quiet = true;
        diag.alert("a");
        diag.say("x");
        assert_eq!((out.text(), err.text()), (String::new(), String::new()));
        assert_eq!(diag.startup_log().messages().count(), 2);
        diag.verbose = true;
        diag.say("x");
        assert_eq!(out.text(), "x");
    }
}
