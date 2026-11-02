use core::fmt;
use std::sync::Arc;
use std::time::Duration;

use russh::client::Msg;
use russh::{Channel, ChannelMsg, ChannelWriteHalf, Pty};
use tokio::sync::{Notify, mpsc};

use crate::session::within;
use crate::{Result, Session, SshError};

/// Output events queued for the terminal widget before the reader stops pulling from the
/// server, which pushes back through the SSH window.
const OUTPUT_QUEUE: usize = 256;
/// How long a closing shell waits for the server's close before ending the stream anyway.
const CLOSE_GRACE: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyOptions {
    /// The `TERM` value, for example `xterm-256color`.
    pub term: String,
    pub cols: u32,
    pub rows: u32,
    pub pixel_width: u32,
    pub pixel_height: u32,
}

impl PtyOptions {
    pub fn new(cols: u32, rows: u32) -> Self {
        Self {
            term: "xterm-256color".to_owned(),
            cols,
            rows,
            pixel_width: 0,
            pixel_height: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellEvent {
    /// Bytes for the terminal, stdout and stderr together.
    Output(Vec<u8>),
    /// The shell ended. This is the last event.
    Closed { exit_status: Option<u32> },
}

/// A PTY shell as byte streams: write, resize and close through [`ShellHandle`], and read
/// [`ShellEvent`]s here.
#[derive(Debug)]
pub struct ShellSession {
    handle: ShellHandle,
    events: mpsc::Receiver<ShellEvent>,
}

/// The input side of a shell. Clones share one channel.
#[derive(Clone)]
pub struct ShellHandle {
    writer: Arc<ChannelWriteHalf<Msg>>,
    closing: Arc<Notify>,
}

impl fmt::Debug for ShellHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShellHandle").finish_non_exhaustive()
    }
}

/// Waits for the answer to a request sent with `want_reply`. A server may already send
/// output before answering, and that output belongs to the terminal.
pub(crate) async fn await_reply(
    channel: &mut Channel<Msg>,
    early: &mut Vec<Vec<u8>>,
) -> Result<()> {
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return Ok(()),
            Some(ChannelMsg::Failure) => return Err(SshError::Refused),
            Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                early.push(data.to_vec());
            }
            Some(ChannelMsg::Close) | None => return Err(SshError::SessionClosed),
            Some(_) => {}
        }
    }
}

impl Session {
    /// Opens a PTY and starts the user's shell. Fails with [`SshError::Refused`] if the
    /// server declines either request, and [`SshError::ChannelTimeout`] if it ignores one.
    pub async fn open_shell(&self, options: &PtyOptions) -> Result<ShellSession> {
        let mut early = Vec::new();
        let channel = within(self.channel_timeout, async {
            let mut channel = self.handle.channel_open_session().await?;
            channel
                .request_pty(
                    true,
                    &options.term,
                    options.cols,
                    options.rows,
                    options.pixel_width,
                    options.pixel_height,
                    &[(Pty::TTY_OP_END, 0)],
                )
                .await?;
            await_reply(&mut channel, &mut early).await?;
            channel.request_shell(true).await?;
            await_reply(&mut channel, &mut early).await?;
            Ok(channel)
        })
        .await?;

        let (mut reader, writer) = channel.split();
        let (events_tx, events) = mpsc::channel(OUTPUT_QUEUE);
        let closing = Arc::new(Notify::new());
        let close_requested = closing.clone();
        tokio::spawn(async move {
            for output in early {
                if events_tx.send(ShellEvent::Output(output)).await.is_err() {
                    return;
                }
            }
            let mut exit_status = None;
            let mut closing = false;
            loop {
                let message = if closing {
                    tokio::time::timeout(CLOSE_GRACE, reader.wait())
                        .await
                        .unwrap_or_default()
                } else {
                    tokio::select! {
                        message = reader.wait() => message,
                        () = close_requested.notified() => {
                            closing = true;
                            continue;
                        }
                    }
                };
                let Some(message) = message else {
                    break;
                };
                let output = match message {
                    ChannelMsg::Data { data } => data.to_vec(),
                    ChannelMsg::ExtendedData { data, .. } => data.to_vec(),
                    ChannelMsg::ExitStatus { exit_status: code } => {
                        exit_status = Some(code);
                        continue;
                    }
                    ChannelMsg::Close => break,
                    _ => continue,
                };
                if events_tx.send(ShellEvent::Output(output)).await.is_err() {
                    return;
                }
            }
            let _ = events_tx.send(ShellEvent::Closed { exit_status }).await;
        });
        Ok(ShellSession {
            handle: ShellHandle {
                writer: Arc::new(writer),
                closing,
            },
            events,
        })
    }
}

impl ShellSession {
    /// The next output, or `None` after [`ShellEvent::Closed`] has been delivered.
    pub async fn next_event(&mut self) -> Option<ShellEvent> {
        self.events.recv().await
    }

    pub fn handle(&self) -> ShellHandle {
        self.handle.clone()
    }

    /// Splits off the event stream, for forwarding to a delegate.
    pub fn into_parts(self) -> (ShellHandle, mpsc::Receiver<ShellEvent>) {
        (self.handle, self.events)
    }

    pub async fn write(&self, bytes: &[u8]) -> Result<()> {
        self.handle.write(bytes).await
    }

    pub async fn resize(&self, cols: u32, rows: u32) -> Result<()> {
        self.handle.resize(cols, rows).await
    }

    pub async fn close(&self) -> Result<()> {
        self.handle.close().await
    }
}

impl ShellHandle {
    pub async fn write(&self, bytes: &[u8]) -> Result<()> {
        self.writer.data_bytes(bytes.to_vec()).await?;
        Ok(())
    }

    pub async fn resize(&self, cols: u32, rows: u32) -> Result<()> {
        self.writer.window_change(cols, rows, 0, 0).await?;
        Ok(())
    }

    /// Ends the shell. The event stream finishes once the server confirms, or after a
    /// short grace period if it never does.
    pub async fn close(&self) -> Result<()> {
        self.closing.notify_one();
        self.writer.eof().await?;
        self.writer.close().await?;
        Ok(())
    }
}
