//! One end of the socket pair. Each `send` and `recv` moves one whole frame.

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::time::Duration;

use crate::MAX_FRAME;

/// One end of a connected `SOCK_SEQPACKET` pair. The caller checks the socket type.
#[derive(Debug)]
pub struct Channel {
    socket: UnixDatagram,
}

impl Channel {
    /// Wraps a connected packet socket. `recv` and `send` on it keep packet boundaries.
    pub fn new(fd: OwnedFd) -> Self {
        Self {
            socket: UnixDatagram::from(fd),
        }
    }

    /// Bounds each `recv` and `send`. A peer that stops reading or answering then fails the call.
    pub fn set_timeouts(&self, recv: Option<Duration>, send: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(recv)?;
        self.socket.set_write_timeout(send)
    }

    /// Sends one frame. A frame over [`MAX_FRAME`] is refused here.
    pub fn send(&self, frame: &[u8]) -> io::Result<()> {
        if frame.is_empty() || frame.len() > MAX_FRAME {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame size"));
        }
        let sent = self.socket.send(frame)?;
        if sent != frame.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short frame"));
        }
        Ok(())
    }

    /// Receives one frame. `None` when the peer closed. A packet over [`MAX_FRAME`] comes back
    /// one byte longer than the bound, so the decoder refuses it as oversized.
    pub fn recv(&self) -> io::Result<Option<Vec<u8>>> {
        let mut buf = vec![0u8; MAX_FRAME + 1];
        loop {
            match self.socket.recv(&mut buf) {
                Ok(0) => return Ok(None),
                Ok(n) => {
                    buf.truncate(n);
                    return Ok(Some(buf));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
}
