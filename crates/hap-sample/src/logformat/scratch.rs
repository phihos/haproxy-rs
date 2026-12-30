//! C makes the line of a stream in `logline`, and `send_log()` formats its
//! message there too. A message which is said while the line is made, as by a
//! Lua fetch of the line, is written over the start of what the line holds,
//! with its line feed and the zero which ends it. C: log.c: send_log()

use std::cell::RefCell;

thread_local! {
    /// What was said since [`listen`] began, `None` while nobody listens.
    static SAID: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

/// Notes that `message` was formatted for a log of its own, in room for
/// `size` bytes.
pub fn said(message: &[u8], size: usize) {
    SAID.with_borrow_mut(|said| {
        let Some(said) = said else {
            return;
        };
        let mut text = [message, b"\n"].concat();
        text.truncate(size.saturating_sub(1));
        text.push(0);
        // A longer one before it stays beyond the end of this one.
        overwrite(said, &text);
        said.extend_from_slice(&text[said.len().min(text.len())..]);
    });
}

/// Runs `make` and gives with it what was said meanwhile, to be written
/// with [`overwrite`].
pub fn listen<T>(make: impl FnOnce() -> T) -> (T, Vec<u8>) {
    let before = SAID.replace(Some(Vec::new()));
    let made = make();
    let said = SAID.replace(before).unwrap_or_default();
    (made, said)
}

/// What was said since it was last taken.
pub(super) fn take() -> Vec<u8> {
    SAID.with_borrow_mut(|said| said.as_mut().map(std::mem::take).unwrap_or_default())
}

/// Writes `said` over the start of `line`, which keeps its length: what
/// comes later is written where the line had got to.
pub fn overwrite(line: &mut [u8], said: &[u8]) {
    let len = line.len().min(said.len());
    line[..len].copy_from_slice(&said[..len]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_later_message_lies_over_an_earlier_one() {
        let ((), text) = listen(|| {
            said(b"a long one", 1024);
            said(b"hi", 1024);
        });
        assert_eq!(text, b"hi\n\0ng one\n\0");
        let mut line = b"0123456".to_vec();
        overwrite(&mut line, &text);
        assert_eq!(line, b"hi\n\0ng ");
    }

    #[test]
    fn nobody_listens() {
        said(b"lost", 1024);
        assert_eq!(listen(|| said(b"cut here", 4)).1, b"cut\0");
    }
}
