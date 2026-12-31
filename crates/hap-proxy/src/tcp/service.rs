//! A `mode tcp` stream whose client a service answers, in place of a server (`use-service` in `tcp-request
//! content`).

use tokio::task::yield_now;
use tokio::time::Instant;

use super::pipe::{Pipe, Side};
use super::stream::ServiceRules;
use crate::log;
use crate::service::{Io, Service, Step};
use crate::stream::Stream;

/// Moves what the client has sent to the service, as far as it holds it, unless it is held up and asks for none.
fn receive(pipe: &mut Pipe, io: &mut Io) {
    let received = pipe.received(Side::Client);
    let count = received
        .len()
        .min(io.limit.saturating_sub(io.input().len()));
    if count != 0 && !io.leaves_input() {
        io.receive(&received[..count]);
        pipe.consume(count);
    }
    io.input_ended = pipe.ended(Side::Client) && pipe.received(Side::Client).is_empty();
}

/// Takes what the client has sent off the stream.
fn discard(pipe: &mut Pipe) {
    let count = pipe.received(Side::Client).len();
    pipe.consume(count);
}

/// Lets what the service has written out, as far as the client takes it.
async fn flush(pipe: &mut Pipe) {
    while pipe.output(Side::Server) != 0 && pipe.takes_from(Side::Server) {
        pipe.step(None).await;
    }
}

/// Runs `service` over the client of `stream` to the end of the stream.
pub(super) async fn run(stream: &mut Stream<'_>, mut service: Box<dyn Service>) {
    let bufsize = stream.shared.global.tune.bufsize as usize;
    let mut io = Io::new(false, bufsize, 0);
    stream.record.request = stream.elapsed();
    stream.record.queue = stream.record.request;
    stream.record.connect = stream.record.request;
    if let Some(pipe) = &mut stream.pipe {
        pipe.serve();
        // C's applet is run after the request has been read into the buffer the rules leave free.
        pipe.sync_receive(Side::Client);
    }
    stream.count_service();
    log::connect_step(stream);
    log::server_connected(stream);
    let mut rules = ServiceRules::default();
    if let Some(pipe) = &mut stream.pipe {
        pipe.hold_response();
    }
    if !rules.judge(stream, false) {
        return;
    }
    if rules.done
        && let Some(pipe) = &mut stream.pipe
    {
        pipe.release_response();
        pipe.forward(Side::Server, usize::MAX);
    }
    // Whether it has said something in its last run.
    let mut spoke;
    let done = loop {
        let Some(pipe) = &mut stream.pipe else {
            return;
        };
        receive(pipe, &mut io);
        io.room =
            bufsize.saturating_sub(pipe.output(Side::Server) + pipe.received(Side::Server).len());
        io.held_up = false;
        let step = service.run(&mut io, stream);
        let Some(pipe) = &mut stream.pipe else {
            return;
        };
        spoke = !io.output.is_empty();
        if spoke {
            if rules.done {
                pipe.produce(&io.output);
            } else {
                pipe.offer(&io.output);
            }
            io.output.clear();
        }
        if !rules.done {
            if !rules.judge(stream, step == Step::Done || step == Step::Failed) {
                return;
            }
            // What they held goes on once they accept.
            if rules.done
                && let Some(pipe) = &mut stream.pipe
            {
                pipe.release_response();
                pipe.forward(Side::Server, usize::MAX);
            }
        }
        let held = rules.deadline.filter(|_| !rules.done);
        let Some(pipe) = &mut stream.pipe else {
            return;
        };
        match step {
            Step::Done => break true,
            Step::Failed => break false,
            Step::Yield => {
                crate::lua::turn().await;
                pipe.step(Some(Instant::now())).await;
            }
            // Progress of either direction is what it may wait for.
            // A read which has just started again is given what the stream holds by now.
            Step::Wait(_)
                if !io.leaves_input()
                    && !io.input_full()
                    && !pipe.received(Side::Client).is_empty() =>
            {
                yield_now().await;
            }
            Step::Wait(until) => {
                let signal = stream.lua_signal.clone();
                let Some(pipe) = &mut stream.pipe else {
                    return;
                };
                let until = until.into_iter().chain(held).min();
                tokio::select! {
                    _ = pipe.step(until) => {}
                    () = crate::lua::signalled(signal) => {}
                }
            }
        }
        // A client which failed, or takes no more, ends the service.
        let Some(pipe) = &mut stream.pipe else {
            return;
        };
        if pipe.closed(Side::Client) || !pipe.takes_from(Side::Server) {
            let cause = pipe.cause().unwrap_or(b'C');
            stream.end(&[cause, b'D']);
            return;
        }
    };
    drop(service);
    let Some(pipe) = &mut stream.pipe else {
        return;
    };
    flush(pipe).await;
    // C: the applet of a service which has ended discards what it holds of the request and what comes after.
    // If it has said something in its last run, the stream takes what the client still sends for the failure
    // of the applet (`sc_applet_process`).
    let unread = |pipe: &Pipe| !pipe.received(Side::Client).is_empty();
    let mut failed = !done || (spoke && unread(pipe));
    if !failed {
        discard(pipe);
        pipe.end_sending();
        while !pipe.closed(Side::Client) && !pipe.ended(Side::Client) && !failed {
            pipe.step(None).await;
            failed = spoke && unread(pipe);
            if !failed {
                discard(pipe);
            }
        }
    }
    // A client which failed or was silent says so itself.
    let cause = pipe.cause();
    if let Some(cause) = cause {
        stream.end(&[cause, b'D']);
    } else if failed {
        stream.end(b"SD");
    }
}
