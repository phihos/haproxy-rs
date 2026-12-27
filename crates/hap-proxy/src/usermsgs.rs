//! What `ha_alert`, `ha_warning` and `ha_notice` say while running, and what
//! each thread keeps of it for the CLI commands which answer with it.
//! C: errors.c: print_message(), usermsgs_clr(), usermsgs_put()
//!
//! As in C the messages of a thread gather until one of the commands which
//! answer with them clears them; one of these commands
//! (`del backend`) does not clear first. Some of them also mark the messages
//! of the thread as those of the CLI until they have answered with them: one
//! which fails or answers otherwise leaves the mark.

use std::cell::RefCell;
use std::io::Write as _;

use hap_config::diag::Aside;

/// `USER_MESSAGES_BUFSIZE`: a message which has no room left is not kept.
const SIZE: usize = 1024;

#[derive(Default)]
struct Messages {
    kept: Vec<u8>,
    /// What is printed is prefixed `CLI : `.
    cli: bool,
}

thread_local! {
    static MESSAGES: RefCell<Messages> = RefCell::default();
    static STARTING: RefCell<Option<Aside>> = const { RefCell::new(None) };
}

/// While `register_init` runs, what is said goes the way of start-up's messages; `None` ends that.
pub(crate) fn starting(aside: Option<Aside>) {
    STARTING.set(aside);
}

/// Whether the messages of this thread are marked as the CLI's.
pub(crate) fn marked() -> bool {
    MESSAGES.with_borrow(|m| m.cli)
}

/// `usermsgs_clr()`: forgets the messages of this thread; `cli` is whether the
/// ones to come are the CLI's.
pub(crate) fn clear(cli: bool) {
    MESSAGES.with_borrow_mut(|m| {
        m.kept.clear();
        m.cli = cli;
    });
}

/// What a command answers with (`cli_umsg`), which ends the CLI's mark.
pub(crate) fn take() -> Vec<u8> {
    MESSAGES.with_borrow_mut(|m| {
        m.cli = false;
        std::mem::take(&mut m.kept)
    })
}

/// Says one message: keeps it, and prints it unless `quiet`. `label` is
/// without its brackets; `context` is printed only.
pub(crate) fn say(label: &str, context: &[u8], message: &[u8], quiet: bool) {
    put(label, context, message, b"\n", quiet);
}

/// `say` for a message which C ends with no line feed: the next one follows on
/// the same line.
pub(crate) fn say_unterminated(label: &str, context: &[u8], message: &[u8], quiet: bool) {
    put(label, context, message, b"", quiet);
}

fn put(label: &str, context: &[u8], message: &[u8], end: &[u8], quiet: bool) {
    let cli = MESSAGES.with_borrow_mut(|m| {
        if SIZE - m.kept.len() > message.len() + end.len() {
            m.kept.extend_from_slice(message);
            m.kept.extend_from_slice(end);
        }
        m.cli
    });
    if STARTING.with_borrow(|starting| {
        starting
            .as_ref()
            .inspect(|a| a.say(label, message))
            .is_some()
    }) {
        return;
    }
    if quiet {
        return;
    }
    let mut line = format!("{:<11}({}) : ", format!("[{label}]"), std::process::id()).into_bytes();
    if cli {
        line.extend_from_slice(b"CLI : ");
    }
    line.extend_from_slice(context);
    line.extend_from_slice(message);
    line.extend_from_slice(end);
    // Without a standard error there is nobody to tell.
    let _ = std::io::stderr().lock().write_all(&line);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_without_room_is_left_out() {
        clear(false);
        say("NOTICE", b"", &[b'a'; 1000], true);
        say("NOTICE", b"", &[b'b'; 40], true);
        say("NOTICE", b"", b"c", true);
        let kept = take();
        assert_eq!(kept.len(), 1003);
        assert!(kept.ends_with(b"a\nc\n"));
        assert!(take().is_empty());
    }
}
