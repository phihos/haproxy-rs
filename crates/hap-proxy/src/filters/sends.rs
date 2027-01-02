//! What C's stream task sends of a filtered body in one go. It writes to each side at most twice per wake
//! and leaves what a third analysis forwards for the next one (`sc_sync_send`), so that two parts go out
//! together.
//! C: sc_strm.h: sc_sync_send

use hap_http::message::{Block, Message};

#[derive(Default)]
pub(crate) struct Sends {
    /// How often something was given out since the filters last had nothing to move.
    count: u8,
    /// The first wake has one write more: C's first write to a new connection found it not yet open, and
    /// what it has subscribed to writes once more after that wake. C: h1_wake_stream_for_send
    spare: bool,
    /// The wake is one which the stream has asked for itself, for what was held back.
    asked: bool,
    /// What waits for the next wake.
    left: Option<Message>,
    /// The data passed on last starts where a block does, so it does not join what waits.
    starts: bool,
    /// A wake has ended with its writes used up, which has happened once at least.
    ended: Ended,
}

/// How far the first wake which used up its writes has been told of.
#[derive(Default, PartialEq)]
enum Ended {
    #[default]
    None,
    Now,
    Told,
}

impl Sends {
    /// True once: behind the first wake which has used up its writes.
    pub fn first_wake_over(&mut self) -> bool {
        let now = self.ended == Ended::Now;
        if now {
            self.ended = Ended::Told;
        }
        now
    }

    fn end_wake(&mut self) {
        (self.count, self.asked) = (0, true);
        if self.ended == Ended::None {
            self.ended = Ended::Now;
        }
    }

    /// The writes go to a connection which is new.
    pub fn fresh(&mut self) {
        self.spare = true;
    }

    /// The wake ends: there is nothing to move.
    pub fn rest(&mut self) {
        (self.count, self.spare, self.asked) = (0, false, false);
    }

    /// Whether the wake is one which the stream has asked for.
    pub fn asked(&self) -> bool {
        self.asked
    }

    /// Says of what [`Sends::pace`] is given next whether its first data is a block of its own.
    pub fn starts_block(&mut self, starts: bool) {
        self.starts = starts;
    }

    /// Whether something waits for the next wake.
    pub fn holds(&self) -> bool {
        self.left.is_some()
    }

    /// Whether what is given next waits for the next wake.
    pub fn would_hold(&self) -> bool {
        self.count == 2 && !self.spare
    }

    /// The bytes of the body which wait.
    pub fn waiting(&self) -> usize {
        self.left.as_ref().map_or(0, |left| {
            left.blocks()
                .map(|block| match block {
                    Block::Data(data) => data.len(),
                    _ => 0,
                })
                .sum()
        })
    }

    /// Takes what the filters have passed on and gives what is to be written now. True if they are to be
    /// called again, because something is or will be written. With `last` nothing is kept back.
    ///
    /// The stream wakes itself for what is held back, and in such a wake C's analysers run at every turn,
    /// whether or not anything has happened: after what was written there is a look which finds nothing
    /// and another one. `idle` says that the filters would do nothing at that one, which is then spared.
    /// `partial` says that part of a trailer field has been passed, of which nothing can be written yet:
    /// it takes a turn all the same, and may wait with it for the rest.
    pub fn pace(
        &mut self,
        mut passed: Message,
        last: bool,
        idle: bool,
        partial: bool,
    ) -> (Message, bool) {
        if let Some(mut left) = self.left.take() {
            append(&mut left, &mut passed, self.starts);
            passed = left;
        }
        if passed.is_empty() && !passed.eom() && !(partial && self.count == 2) {
            let again = self.count > 0 && std::mem::take(&mut self.asked) && !idle && !last;
            if !again {
                self.rest();
            }
            return (passed, again);
        }
        if self.count == 2 && std::mem::take(&mut self.spare) {
            // It ends the wake. The one which follows is the stream's own too.
            self.end_wake();
            return (passed, true);
        }
        if self.count == 2 && !last {
            self.end_wake();
            let room = Message::new(u32::MAX as usize);
            self.left = Some(passed);
            return (room, true);
        }
        self.count += 1;
        (passed, true)
    }
}

/// Puts the blocks of `from` behind those of `to`. The first data joins that of `to`, unless it `starts` a
/// block.
fn append(to: &mut Message, from: &mut Message, mut starts: bool) {
    let eom = from.eom();
    while let Some(block) = from.pop_front() {
        // Neither has a limit which could be reached.
        match block {
            Block::Data(data) if !std::mem::replace(&mut starts, true) => {
                to.push_data(&data, false);
            }
            block => {
                let _ = to.push(block);
            }
        }
    }
    if eom {
        to.set_eom();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(data: &[u8]) -> Message {
        let mut message = Message::new(100);
        message.push_data(data, false);
        message
    }

    fn sent(message: &Message) -> Vec<Block> {
        message.blocks().cloned().collect()
    }

    #[test]
    fn the_third_part_of_a_wake_goes_with_the_fourth() {
        let mut sends = Sends::default();
        let mut out = Vec::new();
        for data in [b"a", b"b", b"c", b"d", b"e"] {
            let (now, again) = sends.pace(part(data), false, true, false);
            assert!(again);
            out.push(sent(&now));
        }
        let data = |d: &[u8]| vec![Block::Data(d.to_vec())];
        assert_eq!(
            out,
            [data(b"a"), data(b"b"), vec![], data(b"cd"), data(b"e")]
        );
        // Nothing to move ends the wake, and the count with it.
        assert!(!sends.pace(Message::new(100), false, true, false).1);
        assert_eq!(sends.count, 0);
    }

    #[test]
    fn the_wake_asked_for_has_one_look_more() {
        let mut sends = Sends::default();
        let nothing = || Message::new(100);
        for data in [b"a", b"b", b"c"] {
            assert!(sends.pace(part(data), false, false, false).1);
        }
        // The wake for what was held: a write, then two looks which find nothing.
        assert!(sends.pace(nothing(), false, false, false).1);
        assert!(sends.pace(nothing(), false, false, false).1);
        assert!(!sends.pace(nothing(), false, false, false).1);
        // Another wake has one.
        assert!(sends.pace(part(b"d"), false, false, false).1);
        assert!(!sends.pace(nothing(), false, false, false).1);
    }

    #[test]
    fn the_wake_after_a_new_connections_one_write_more_has_two_looks() {
        let mut sends = Sends::default();
        sends.fresh();
        let nothing = || Message::new(100);
        for data in [b"a", b"b", b"c", b"d"] {
            assert!(sends.pace(part(data), false, false, false).1);
        }
        assert!(sends.pace(nothing(), false, false, false).1);
        assert!(!sends.pace(nothing(), false, false, false).1);
    }
}
