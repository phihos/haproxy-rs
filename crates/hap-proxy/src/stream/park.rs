//! A stream which goes on once the future which made it has ended: a tunnel is
//! run on its own, without the room an exchange takes (`stream::standing`).

/// Declares [`super::Stream`] and what is left of one without the two things it borrows of its
/// connection, from one list of the fields.
macro_rules! parkable_stream {
    ($($(#[$doc:meta])* $vis:vis $name:ident: $type:ty,)*) => {
        /// The state of one transaction.
        pub struct Stream<'a> {
            /// The connection's: a count of its own would be taken and given back
            /// wherever the stream is lent on beside it.
            pub shared: &'a Arc<Shared>,
            pub session: &'a mut Session,
            $($(#[$doc])* $vis $name: $type,)*
        }

        /// A [`Stream`] which has been set aside, with the same number and all it holds.
        pub(crate) struct Parked {
            $($name: $type,)*
        }

        impl<'a> Stream<'a> {
            pub(crate) fn park(self) -> Parked {
                let Stream { shared: _, session: _, $($name,)* } = self;
                Parked { $($name,)* }
            }
        }

        impl Parked {
            /// The stream again, on the connection it was made on.
            pub(crate) fn resume<'a>(
                self,
                shared: &'a Arc<Shared>,
                session: &'a mut Session,
            ) -> Stream<'a> {
                let Parked { $($name,)* } = self;
                Stream { shared, session, $($name,)* }
            }
        }
    };
}

/// Runs `$served` to its end, or until a change of a server ends the stream `$me`, whose
/// [`crate::server::shutdown::Kill`] is `$kill`: `Err` has the cause then. `$served` is pinned
/// where it is made: a function which took it would hold it twice.
macro_rules! supervised {
    ($me:ident, $kill:ident, $served:expr) => {{
        // A server's connection which goes with a stream that is ended is reset
        // (`SC_FL_NOLINGER`).
        let mut reset = None;
        // Its close comes behind the line of the log all the same.
        let mut held = None;
        let ran = {
            let mut served = std::pin::pin!($served);
            let told = std::pin::pin!(async {
                tokio::select! {
                    outcome = &mut served => Ok(outcome),
                    cause = $kill.told() => Err(cause),
                }
            });
            let ran = counted(&$kill, told).await;
            if ran.is_err() {
                reset = Some(hap_net::ResetDropped::new());
                held = Some(hap_net::HoldDropped::new());
            }
            ran
        };
        drop(reset);
        if let Some(held) = held {
            $me.keep_open(held.take());
        }
        ran
    }};
}

/// What follows the exchange of the stream `$me`, or its tunnel, up to the log and the closing
/// of the server's connection: how the connection goes on. `$ran` is how it ended, or what has
/// cut it short. A macro, as [`supervised!`] is: a function of its own would be one more future
/// around the end of every request.
macro_rules! ending {
    ($me:ident, $client:ident, $ran:expr) => {{
        let outcome = match $ran {
            Ok(outcome) => outcome,
            Err(cause) => {
                $me.shut_down(cause);
                // With the response through, the rest of the request is the
                // connection's to read, which then serves on.
                use crate::stream::client::Response as _;
                let (through, left) = {
                    let (request, response) = $client.split();
                    let through = response.complete() && !response.is_tunnel();
                    (through, through && !request.complete())
                };
                // A transaction a script has left goes on to the connection's next one, as if
                // it had ended by itself.
                let script = $me.left_by_script || $me.abandoned[1];
                if left && $client.drains() && $client.keeps_alive() {
                    $me.unread = true;
                    Outcome::KeepAlive
                } else if through && !left && script && $client.keeps_alive() {
                    Outcome::KeepAlive
                } else {
                    Outcome::Close
                }
            }
        };
        $client.served_by($me.backend);
        if $me.filters.is_some()
            && let Some(from) = filtering::end_at_once(&mut $me)
        {
            rarely::rarely(filtering::end_waiting(&mut $me, from)).await;
        }
        // What came for a tunnel which did not stand was still received.
        let early = $client.split().0.early().min($me.request.free_data());
        $me.record.bytes_in += early as u64;
        let client_first = matches!($me.termination[0], b'C' | b'c');
        debug::ended(&$me, client_first);
        $me.count_end();
        $me.release_backend();
        let closes = !matches!(outcome, Outcome::KeepAlive);
        let request_complete = {
            use crate::stream::client::Request as _;
            $client.split().0.complete()
        };
        if matches!(outcome, Outcome::Close) && request_complete {
            read_behind_body(&mut $client.split().0).await;
        }
        ends::conclude(&mut $me, request_complete, closes);
        if !$me.unlogged {
            log::stream_ended(&mut $me);
        }
        $me.count_stream(false);
        $me.close_server_connection();
        // Before what is left of the request is read.
        $me.lua = None;
        outcome
    }};
}
