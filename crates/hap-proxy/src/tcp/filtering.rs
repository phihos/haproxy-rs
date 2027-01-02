//! The filters of a `mode tcp` stream: what they are told and the bytes they let through.
//! C: filters.c: flt_start_analyze, flt_xfer_data, flt_end_analyze

use std::time::Duration;

use hap_sample::Direction;
use tokio::time::Instant;

use super::pipe::{Pipe, Side};
use crate::filters::analysers as ana;
use crate::filters::{self, Failed, Filters, Step, Which};
use crate::lua::pipe_side;
use crate::stream::Stream;

const TICK: Duration = Duration::from_millis(1);

/// What a direction had when its filters were last called.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Seen {
    received: u64,
    written: u64,
    ended: bool,
}

fn seen(pipe: &Pipe, side: Side) -> Seen {
    let other = match side {
        Side::Client => Side::Server,
        Side::Server => Side::Client,
    };
    Seen {
        received: pipe.total(side),
        written: pipe.written(other),
        ended: pipe.ended(side),
    }
}

/// The end of a stream whose filter has failed, in `phase`.
fn failed(stream: &mut Stream<'_>, failed: &Failed, phase: u8) {
    let cause = match failed {
        // No cause is noted for a `mode tcp` stream.
        Failed::Error => b'-',
        _ => b'L',
    };
    stream.end(&[cause, phase]);
    if let Some(pipe) = &mut stream.pipe {
        pipe.abort();
    }
}

/// Holds the stream for a filter which answered `filter.WAIT`.
async fn wait(stream: &mut Stream<'_>, direction: Direction) -> bool {
    let wake = stream.filters.as_ref().and_then(|f| f.wake(direction));
    let poke = stream.filters.as_ref().map(|f| f.poke());
    let Some(pipe) = &mut stream.pipe else {
        return false;
    };
    tokio::select! {
        biased;
        _ = pipe.step(wake) => {}
        () = filters::poked(poke) => {}
    }
    let open = !pipe.closed(Side::Client);
    if !open && let Some(filters) = stream.filters.clone() {
        filters.interrupt(stream);
    }
    open
}

/// What the filters do before the analyser `bit` (`flt_pre_analyze`). False if
/// the stream ends here.
pub(super) async fn pre_analyze(stream: &mut Stream<'_>, bit: u32) -> bool {
    let (direction, phase) = match ana::side_of(bit) {
        0 => (Direction::Request, b'R'),
        _ => (Direction::Response, b'D'),
    };
    while let Some(chain) = stream.filters.clone() {
        match chain.pre_analyze(bit, stream) {
            Ok(Step::Done) => break,
            Ok(Step::Wait) => {
                if !wait(stream, direction).await {
                    return false;
                }
            }
            Err(error) => {
                failed(stream, &error, phase);
                return false;
            }
        }
    }
    true
}

/// `channel_start_analyze` of `which`, until no filter waits. False if the stream ends here.
async fn analyse(stream: &mut Stream<'_>, which: Which) -> bool {
    let (direction, phase) = match which {
        Which::Response => (Direction::Response, b'D'),
        _ => (Direction::Request, b'R'),
    };
    while let Some(chain) = stream.filters.clone() {
        match chain.start(which, stream) {
            Ok(Step::Done) => break,
            Ok(Step::Wait) => {
                if !wait(stream, direction).await {
                    return false;
                }
            }
            Err(error) => {
                failed(stream, &error, phase);
                return false;
            }
        }
    }
    true
}

/// The frontend's filters come with the stream (`flt_stream_init`).
pub(super) async fn start(stream: &mut Stream<'_>) -> bool {
    let shared = stream.shared;
    let frontend = stream.session.frontend;
    match filters::attach(shared, frontend, stream) {
        Ok(chain) => stream.filters = chain,
        Err(_) => {
            stream.end(b"IC");
            return false;
        }
    }
    receive_first(stream).await;
    analyse(stream, Which::Frontend).await
}

/// C receives before the analysers, a moment after the connection was taken.
/// Where a filter looks at what has come by then and nothing has, one tick of
/// the clock is waited for it.
async fn receive_first(stream: &mut Stream<'_>) {
    if !stream.filters.as_ref().is_some_and(|f| f.receives_first()) {
        return;
    }
    let Some(pipe) = stream.pipe.as_deref_mut() else {
        return;
    };
    if pipe.total(Side::Client) == 0 {
        pipe.step(Some(Instant::now() + TICK)).await;
        pipe.sync_receive(Side::Client);
    }
}

/// The backend is chosen: its filters join (`flt_set_stream_backend`).
pub(super) async fn set_backend(stream: &mut Stream<'_>) -> bool {
    let shared = stream.shared;
    let (frontend, backend) = (stream.session.frontend, stream.backend);
    let mut chain = stream.filters.take();
    let attached = filters::attach_backend(shared, &mut chain, frontend, backend, stream);
    stream.filters = chain;
    if attached.is_err() {
        stream.end(b"IC");
        return false;
    }
    if let Some(filters) = &stream.filters {
        filters.switched();
    }
    backend == frontend || analyse(stream, Which::Backend).await
}

/// Has the filters of `direction` look at what has come, and sends on what they let through.
fn pass(stream: &mut Stream<'_>, chain: &Filters, direction: Direction) -> Result<usize, Failed> {
    let side = pipe_side(direction);
    let Some(pipe) = &stream.pipe else {
        return Ok(0);
    };
    let held = (pipe.received(side).len(), pipe.ended(side));
    let count = chain.tcp_payload(direction, stream, held)?;
    if let Some(pipe) = &mut stream.pipe {
        pipe.forward(side, count);
        pipe.hold_end(side, chain.holds_end(direction));
    }
    Ok(count)
}

/// Before the server is connected: what the request's data filters see already (`flt_xfer_data`). False if
/// the stream ends here.
pub(super) async fn request(stream: &mut Stream<'_>) -> bool {
    let Some(chain) = stream.filters.clone() else {
        return true;
    };
    if let Some(pipe) = &mut stream.pipe {
        // Whatever comes now waits for the response's filters too.
        pipe.hold_response();
        if !chain.filters_data(Direction::Request) {
            return true;
        }
        pipe.filter(Side::Client);
    }
    let passed = match pass(stream, &chain, Direction::Request) {
        Ok(passed) => passed,
        Err(error) => {
            failed(stream, &error, b'R');
            return false;
        }
    };
    // What has been passed on makes room, which C reads into while it connects: the filters see it with the
    // next look, once the first part is written.
    if passed > 0
        && let Some(pipe) = &mut stream.pipe
    {
        pipe.sync_receive(Side::Client);
    }
    true
}

/// A server is connected: the filters see the response begin, before its
/// content rules. False if the stream ends here.
pub(super) async fn response(stream: &mut Stream<'_>) -> bool {
    let Some(chain) = stream.filters.clone() else {
        return true;
    };
    chain.connected();
    // What went to the server with its connection has made room.
    let sent = stream
        .pipe
        .as_ref()
        .is_some_and(|pipe| pipe.written(Side::Server) > 0);
    if sent && chain.filters_data(Direction::Request) {
        match pass(stream, &chain, Direction::Request) {
            Ok(0) => {}
            // What this passes on is written too, after which they are asked once more.
            Ok(_) => chain.looked_again(),
            Err(error) => {
                failed(stream, &error, b'D');
                return false;
            }
        }
    }
    analyse(stream, Which::Response).await && pre_analyze(stream, ana::RES_INSPECT).await
}

/// Which directions C's `process_stream` would look at again: those whose channel has had an event, or
/// which the end of the other has woken (`CF_WAKE_ONCE`).
struct Wakes {
    last: [Option<Seen>; 2],
    once: [bool; 2],
}

impl Wakes {
    /// What has come of the request and has been passed on was looked at before the server's filters.
    fn new(pipe: Option<&Pipe>) -> Wakes {
        let request = pipe
            .filter(|p| p.received(Side::Client).is_empty() && !p.ended(Side::Client))
            .map(|p| seen(p, Side::Client));
        Wakes {
            last: [request, None],
            once: [false; 2],
        }
    }

    fn take(&mut self, at: usize, now: Seen) -> bool {
        let changed = self.last[at].replace(now) != Some(now);
        std::mem::take(&mut self.once[at]) || changed
    }
}

/// What the filters still held of `side` once they are no longer asked goes on as it is, and so does its
/// end; where the other connection takes nothing, it is dropped. Without this nothing would ever move it, and
/// no timer is left for the stream. C: process_stream takes the payload analysers off after an error or a
/// timeout, and the channel forwards by itself.
fn abandon(stream: &mut Stream<'_>, side: Side) {
    if let Some(pipe) = &mut stream.pipe {
        let held = pipe.received(side).len();
        pipe.forward(side, held);
        pipe.hold_end(side, false);
    }
}

/// What one side of a stream has, as far as anything could still move it.
#[derive(Clone, Copy)]
struct Kept {
    /// What its filters have not sent on and what is not written yet.
    held: usize,
    /// What is on its way out of that, or of a script.
    output: usize,
    ended: bool,
    /// The most that may be held.
    limit: usize,
}

fn kept(pipe: &Pipe, side: Side) -> Kept {
    Kept {
        held: pipe.received(side).len(),
        output: pipe.output(side),
        ended: pipe.ended(side),
        limit: pipe.limit(side),
    }
}

/// Whether nothing of the two connections can change while filters still hold some of what came. Only after
/// an error or a timeout, as C takes the payload analysers off then.
fn stuck(failed: bool, sides: [Kept; 2]) -> bool {
    failed
        && sides.iter().any(|side| side.held > 0)
        && sides
            .iter()
            .all(|side| side.output == 0 && (side.ended || side.held >= side.limit))
}

/// From there to the end of the stream. The request goes first, as in C.
pub(super) async fn run(stream: &mut Stream<'_>, chain: Filters) {
    let directions = [Direction::Request, Direction::Response];
    // The request is looked at once more, at the wake after the response's first.
    let mut later = chain.take_looked_again();
    let mut wakes = Wakes::new(stream.pipe.as_deref());
    if let Some(pipe) = &mut stream.pipe {
        if chain.filters_data(Direction::Response) {
            pipe.filter(Side::Server);
        }
        pipe.release_response();
    }
    let mut over = [false; 2];
    loop {
        let mut again = false;
        // Some of the response has been written, behind which its filters are asked before more is read.
        let mut wrote = false;
        for (at, direction) in directions.into_iter().enumerate() {
            let side = pipe_side(direction);
            let Some(pipe) = &stream.pipe else {
                return;
            };
            if over[at] {
                wakes.once[at] = false;
                continue;
            }
            // After an error or a timeout nothing but the ends is left.
            if pipe.closed(Side::Client) && pipe.cause().is_some() {
                wakes.once[at] = false;
                abandon(stream, side);
                continue;
            }
            let due = chain
                .wake(direction)
                .is_some_and(crate::runtime::timer::is_over);
            if chain.filters_data(direction) && (wakes.take(at, seen(pipe, side)) || due) {
                if let Err(error) = pass(stream, &chain, direction) {
                    failed(stream, &error, b'D');
                    return;
                }
                // What goes out at once makes room.
                again = true;
                wrote |= at == 1
                    && stream
                        .pipe
                        .as_mut()
                        .is_some_and(|pipe| pipe.sync_send(side));
            }
            let Some(pipe) = &stream.pipe else {
                return;
            };
            // Nothing more will come, and all of it is out.
            if pipe.ended(side) && pipe.received(side).is_empty() && !chain.holds_end(direction) {
                over[at] = true;
                if let Ok(Step::Done) = chain.end_analyze(direction, stream) {
                    chain.close(direction);
                }
                wakes.once = [true; 2];
                again = true;
            }
        }
        if std::mem::take(&mut later) {
            wakes.once[0] = true;
            again = true;
        }
        let wake = directions
            .into_iter()
            .filter_map(|direction| chain.wake(direction))
            .min();
        // Neither side is read any more, having ended or filled its buffer, nothing is on its way out and no
        // filter has a time of its own: no event is left which would have the filters asked again.
        if !again
            && wake.is_none()
            && over != [true; 2]
            && stream.pipe.as_ref().is_some_and(|pipe| {
                let sides = [kept(pipe, Side::Client), kept(pipe, Side::Server)];
                stuck(pipe.cause().is_some(), sides)
            })
        {
            for side in [Side::Client, Side::Server] {
                abandon(stream, side);
            }
            over = [true; 2];
            continue;
        }
        let counted_by = stream.count_piped();
        let Some(pipe) = &mut stream.pipe else {
            return;
        };
        // The end of the response has woken the request, which looks before anything more is read.
        if wrote || (wakes.once[0] && !over[0] && chain.filters_data(Direction::Request)) {
            continue;
        }
        if pipe.finished() {
            return;
        }
        let wake = wake.into_iter().chain(counted_by).min();
        let until = if again { Some(Instant::now()) } else { wake };
        pipe.note_passed(&stream.kill);
        pipe.step(until).await;
    }
}

#[cfg(test)]
mod tests {
    use super::{Kept, Seen, Wakes, stuck};

    #[test]
    fn a_direction_is_looked_at_on_an_event_of_its_own_or_when_woken() {
        let mut wakes = Wakes::new(None);
        let quiet = Seen {
            received: 2,
            written: 0,
            ended: false,
        };
        assert!(wakes.take(0, quiet));
        assert!(!wakes.take(0, quiet));
        wakes.once[0] = true;
        assert!(wakes.take(0, quiet));
        assert!(!wakes.take(0, quiet));
        assert!(wakes.take(
            0,
            Seen {
                written: 2,
                ..quiet
            }
        ));
    }

    #[test]
    fn a_held_stream_which_nothing_can_move_is_stuck_after_a_failure() {
        let ended = Kept {
            held: 3,
            output: 0,
            ended: true,
            limit: 8,
        };
        let full = Kept {
            held: 8,
            ended: false,
            ..ended
        };
        let empty = Kept { held: 0, ..ended };
        assert!(stuck(true, [ended, empty]));
        assert!(stuck(true, [full, ended]));
        // Without a failure the filters are still asked.
        assert!(!stuck(false, [ended, empty]));
        // Nothing is held.
        assert!(!stuck(true, [empty, empty]));
        // Something is on its way out, or more can be read.
        assert!(!stuck(true, [Kept { output: 1, ..ended }, empty]));
        assert!(!stuck(true, [Kept { held: 7, ..full }, empty]));
        assert!(!stuck(
            true,
            [
                ended,
                Kept {
                    ended: false,
                    ..empty
                }
            ]
        ));
    }
}
