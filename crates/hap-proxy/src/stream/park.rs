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
