//! Async wrapper around `shared::ipc::IpcChannel`, for the pipes the
//! proxy reads without a request to match: the supervisor and
//! vauban-web. The pipe to vauban-access is correlated and has its
//! own reader ([`crate::access::AccessClient`]).

use shared::ipc::IpcChannel;
use shared::messages::Message;
use std::io;
use std::os::unix::io::RawFd;
use thiserror::Error;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC connection closed")]
    ConnectionClosed,
    #[error("IPC receive failed: {0}")]
    ReceiveFailed(String),
    #[error("IPC send failed: {0}")]
    SendFailed(String),
}

impl From<shared::ipc::IpcError> for IpcError {
    fn from(value: shared::ipc::IpcError) -> Self {
        match value {
            shared::ipc::IpcError::ConnectionClosed => IpcError::ConnectionClosed,
            other => IpcError::ReceiveFailed(other.to_string()),
        }
    }
}

pub type IpcResult<T> = Result<T, IpcError>;

/// Async wrapper for IPC channel using tokio's AsyncFd.
pub struct AsyncIpcChannel {
    inner: IpcChannel,
    read_async_fd: AsyncFd<RawFd>,
}

impl AsyncIpcChannel {
    pub fn new(channel: IpcChannel) -> io::Result<Self> {
        let read_fd = channel.read_fd();
        set_nonblocking(read_fd)?;
        // SAFETY: `read_fd` is the read end owned by `channel`. `RawFd::as_raw_fd`
        // returns that same integer for the whole `AsyncFd` lifetime, and this
        // field is dropped before `inner`, so the descriptor stays open.
        let read_async_fd = unsafe { AsyncFd::register(read_fd)? };
        Ok(Self {
            inner: channel,
            read_async_fd,
        })
    }

    pub fn send(&self, msg: &Message) -> IpcResult<()> {
        self.inner
            .send(msg)
            .map_err(|e| IpcError::SendFailed(e.to_string()))
    }

    pub async fn recv(&self) -> IpcResult<Message> {
        loop {
            let mut guard = self
                .read_async_fd
                .ready(Interest::READABLE)
                .await
                .map_err(|e| IpcError::ReceiveFailed(e.to_string()))?;
            match self.inner.try_recv() {
                Ok(msg) => return Ok(msg),
                Err(shared::ipc::IpcError::Io(ref e)) if e.kind() == io::ErrorKind::WouldBlock => {
                    guard.clear_ready();
                    continue;
                }
                Err(shared::ipc::IpcError::ConnectionClosed) => {
                    return Err(IpcError::ConnectionClosed);
                }
                Err(e) => return Err(IpcError::ReceiveFailed(e.to_string())),
            }
        }
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    use libc::{F_GETFL, F_SETFL, O_NONBLOCK, fcntl};
    unsafe {
        let flags = fcntl(fd, F_GETFL);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
