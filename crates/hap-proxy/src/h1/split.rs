//! The two directions of an HTTP/1 connection, which stays on its thread while they are apart.
//! tokio's `split` guards the connection with a mutex: two locked instructions for every read and
//! write of each request.

use std::cell::RefCell;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The direction which is read.
pub struct ReadHalf<T>(Rc<RefCell<T>>);

/// The direction which is written.
pub struct WriteHalf<T>(Rc<RefCell<T>>);

/// The two directions of `connection`.
pub(crate) fn split<T: AsyncRead + AsyncWrite + Unpin>(
    connection: T,
) -> (ReadHalf<T>, WriteHalf<T>) {
    let shared = Rc::new(RefCell::new(connection));
    (ReadHalf(shared.clone()), WriteHalf(shared))
}

impl<T> ReadHalf<T> {
    /// The connection again, from its two directions.
    pub(crate) fn unsplit(self, writer: WriteHalf<T>) -> T {
        assert!(
            Rc::ptr_eq(&self.0, &writer.0),
            "the halves of one connection"
        );
        drop(writer);
        match Rc::try_unwrap(self.0) {
            Ok(connection) => connection.into_inner(),
            // There are two holders, and one has just gone.
            Err(_) => unreachable!("a half held twice"),
        }
    }
}

// Each call borrows for itself alone: a connection does not come back to its own halves from one.
impl<T: AsyncRead + Unpin> AsyncRead for ReadHalf<T> {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_read(context, buffer)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for WriteHalf<T> {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_write(context, data)
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_shutdown(context)
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_write_vectored(context, data)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.borrow().is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn both_directions_are_of_one_connection() {
        let (near, mut far) = tokio::io::duplex(64);
        let (mut reader, mut writer) = split(near);
        writer.write_all(b"out").await.ok();
        far.write_all(b"in").await.ok();
        let (mut sent, mut got) = ([0; 3], [0; 2]);
        assert!(far.read_exact(&mut sent).await.is_ok());
        assert!(reader.read_exact(&mut got).await.is_ok());
        assert_eq!((&sent, &got), (b"out", b"in"));
        let mut whole = reader.unsplit(writer);
        assert!(whole.write_all(b"end").await.is_ok());
    }
}
