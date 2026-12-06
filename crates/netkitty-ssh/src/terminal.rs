//! What every kind of terminal session has in common, so that a client drives an SSH
//! shell, a Telnet connection and a serial port the same way.

use async_trait::async_trait;

use crate::{Result, ShellHandle};

/// The input side of a terminal: bytes in, resize, close. Output arrives as
/// [`crate::ShellEvent`]s on the session's event stream.
#[async_trait]
pub trait TerminalInput: Send + Sync + core::fmt::Debug {
    async fn write(&self, bytes: &[u8]) -> Result<()>;
    /// A session with no notion of size, such as a serial port, ignores this.
    async fn resize(&self, cols: u32, rows: u32) -> Result<()>;
    /// Ends the session. Its event stream ends with [`crate::ShellEvent::Closed`].
    async fn close(&self) -> Result<()>;
}

#[async_trait]
impl TerminalInput for ShellHandle {
    async fn write(&self, bytes: &[u8]) -> Result<()> {
        ShellHandle::write(self, bytes).await
    }

    async fn resize(&self, cols: u32, rows: u32) -> Result<()> {
        ShellHandle::resize(self, cols, rows).await
    }

    async fn close(&self) -> Result<()> {
        ShellHandle::close(self).await
    }
}

/// What a local echo shows for typed bytes: Enter, a lone CR, also moves to a new line.
pub fn local_echo(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + 1);
    for (index, &byte) in input.iter().enumerate() {
        out.push(byte);
        if byte == b'\r' && input.get(index + 1) != Some(&b'\n') {
            out.push(b'\n');
        }
    }
    out
}
