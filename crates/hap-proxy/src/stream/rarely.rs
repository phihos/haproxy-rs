//! Waits which few streams make: the answers of the proxy's own, what follows
//! a failure, filters. Each has a box of its own and is reached through a
//! virtual call, so that neither its state nor its code is part of the futures
//! which every request runs.

use std::future::Future;
use std::pin::Pin;

/// A wait in a box of its own.
pub(crate) type Rare<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Puts `wait`, an `async` block, into its box.
#[cold]
#[inline(never)]
pub(crate) fn rarely<'a, F: Future + 'a>(wait: F) -> Rare<'a, F::Output> {
    Box::pin(wait)
}
