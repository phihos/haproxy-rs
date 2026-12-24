//! Descriptors passed over a UNIX socket, one with each two-byte message.

use std::io::{self, IoSlice, IoSliceMut};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};

/// The most descriptors one message carries.
const SCM_MAX_FD: usize = 253;

/// `send_fd_uxst()`.
pub fn send_fd(channel: RawFd, fd: &impl AsRawFd) -> io::Result<()> {
    let data = [0u8; 2];
    let fds = [fd.as_raw_fd()];
    let sent = sendmsg::<()>(
        channel,
        &[IoSlice::new(&data)],
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::empty(),
        None,
    )?;
    match sent {
        2 => Ok(()),
        _ => Err(io::ErrorKind::WriteZero.into()),
    }
}

/// `recv_fd_uxst()`: the next descriptor, `None` if the message carried none
/// or the other side is gone.
pub fn recv_fd(channel: RawFd) -> io::Result<Option<OwnedFd>> {
    let mut data = [0u8; 2];
    // Room for all the kernel can pass, so that none is cut off and lost.
    let mut control = nix::cmsg_space!([RawFd; SCM_MAX_FD]);
    let mut iov = [IoSliceMut::new(&mut data)];
    let message = loop {
        match recvmsg::<()>(channel, &mut iov, Some(&mut control), MsgFlags::empty()) {
            Err(nix::errno::Errno::EINTR) => continue,
            result => break result?,
        }
    };
    let mut received = Vec::new();
    for part in message.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = part {
            received.extend(fds.into_iter().map(|fd| {
                // SAFETY: the kernel has just created this descriptor for us,
                // nothing else knows of it.
                unsafe { OwnedFd::from_raw_fd(fd) }
            }));
        }
    }
    // Those beyond the first are closed here.
    Ok(received.into_iter().next())
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    use super::*;

    #[test]
    fn surplus_descriptors_are_closed() {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let (mut watched, passed) = UnixStream::pair().expect("pair");
        let fds = [passed.as_raw_fd(); 3];
        sendmsg::<()>(
            ours.as_raw_fd(),
            &[IoSlice::new(&[0; 2])],
            &[ControlMessage::ScmRights(&fds)],
            MsgFlags::empty(),
            None,
        )
        .expect("send");
        let first = recv_fd(theirs.as_raw_fd()).expect("receive");
        assert!(first.is_some());
        drop((first, passed));
        // The end of the stream shows that no copy is left open.
        watched.set_nonblocking(true).expect("nonblocking");
        assert_eq!(watched.read(&mut [0; 1]).expect("closed"), 0);
    }
}
