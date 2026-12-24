//! Descriptors passed over a UNIX socket, one with each two-byte message.

use std::io::{self, IoSlice, IoSliceMut};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};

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
    let mut control = nix::cmsg_space!(RawFd);
    let mut iov = [IoSliceMut::new(&mut data)];
    let message = loop {
        match recvmsg::<()>(channel, &mut iov, Some(&mut control), MsgFlags::empty()) {
            Err(nix::errno::Errno::EINTR) => continue,
            result => break result?,
        }
    };
    for part in message.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = part {
            let mut fds = fds.into_iter().map(|fd| {
                // SAFETY: the kernel has just created this descriptor for us,
                // nothing else knows of it.
                unsafe { OwnedFd::from_raw_fd(fd) }
            });
            return Ok(fds.next());
        }
    }
    Ok(None)
}
