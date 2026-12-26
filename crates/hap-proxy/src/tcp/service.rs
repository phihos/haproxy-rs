//! A `mode tcp` stream whose client a service answers, in place of a server (`use-service` in `tcp-request
//! content`).

use tokio::task::yield_now;
use tokio::time::Instant;

use super::pipe::{Pipe, Side};
use crate::log;
use crate::service::{Io, Service, Step};
use crate::stream::Stream;

/// Moves what the client has sent to the service, as far as it holds it.
fn receive(pipe: &mut Pipe, io: &mut Io) {
    let received = pipe.received(Side::Client);
    let count = received
        .len()
        .min(io.limit.saturating_sub(io.input().len()));
    if count != 0 {
        io.receive(&received[..count]);
        pipe.consume(count);
    }
    io.input_ended = pipe.ended(Side::Client) && pipe.received(Side::Client).is_empty();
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
        pipe.release_request();
    }
    stream.count_service();
    log::connect_step(stream);
    log::server_connected(stream);
    if !super::stream::judge_service(stream) {
        return;
    }
    let done = loop {
        let Some(pipe) = &mut stream.pipe else {
            return;
        };
        receive(pipe, &mut io);
        io.room = bufsize.saturating_sub(pipe.output(Side::Server));
        let step = service.run(&mut io, stream);
        let Some(pipe) = &mut stream.pipe else {
            return;
        };
        if !io.output.is_empty() {
            pipe.produce(&io.output);
            io.output.clear();
        }
        match step {
            Step::Done => break true,
            Step::Failed => break false,
            Step::Yield => {
                yield_now().await;
                pipe.step(Some(Instant::now())).await;
            }
            // Progress of either direction is what it may wait for.
            Step::Wait(until) => {
                let signal = stream.lua_signal.clone();
                let Some(pipe) = &mut stream.pipe else {
                    return;
                };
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
    // What nobody has read of the client makes it a failure, then or later.
    let unread =
        |pipe: &Pipe, io: &Io| !io.input().is_empty() || !pipe.received(Side::Client).is_empty();
    let mut failed = !done || unread(pipe, &io);
    if !failed {
        pipe.end_sending();
        while !pipe.closed(Side::Client) && !pipe.ended(Side::Client) && !failed {
            pipe.step(None).await;
            failed = unread(pipe, &io);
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
