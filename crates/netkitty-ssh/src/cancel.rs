//! Cancelling transfers and connects, and what connects are timed by.

use core::fmt;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::future::Future;
use std::io;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;

/// Cancels a transfer or a connect. Clones share one flag, so one can be held by the UI.
/// Once cancelled it stays cancelled, so each operation takes a new one.
#[derive(Debug, Clone)]
pub struct CancelToken(watch::Sender<bool>);

impl Default for CancelToken {
    fn default() -> Self {
        Self(watch::channel(false).0)
    }
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    /// Completes once cancelled.
    pub async fn cancelled(&self) {
        // `self` keeps a sender alive, so waiting cannot fail.
        let _ = self.0.subscribe().wait_for(|cancelled| *cancelled).await;
    }
}

/// The connect timeout, which only runs while waiting for the network. A human deciding
/// about a host key can take as long as they like.
#[derive(Debug, Clone)]
pub(crate) struct HandshakeClock(watch::Sender<usize>);

impl Default for HandshakeClock {
    fn default() -> Self {
        Self(watch::channel(0).0)
    }
}

/// Stops the clock for as long as it is held.
pub(crate) struct ClockPause(HandshakeClock);

impl Drop for ClockPause {
    fn drop(&mut self) {
        (self.0).0.send_modify(|pauses| *pauses -= 1);
    }
}

impl HandshakeClock {
    pub(crate) fn pause(&self) -> ClockPause {
        self.0.send_modify(|pauses| *pauses += 1);
        ClockPause(self.clone())
    }

    /// Completes after `limit` of unpaused time.
    pub(crate) async fn expired(&self, limit: Duration) {
        let mut pauses = self.0.subscribe();
        let mut left = limit;
        loop {
            // `self` keeps a sender alive, so neither wait can fail.
            let _ = pauses.wait_for(|pauses| *pauses == 0).await;
            let started = Instant::now();
            tokio::select! {
                () = tokio::time::sleep(left) => return,
                _ = pauses.wait_for(|pauses| *pauses > 0) => {
                    left = left.saturating_sub(started.elapsed());
                }
            }
        }
    }
}

/// The socket of one connect attempt, which fails as soon as the attempt is abandoned.
///
/// russh runs a session in a task of its own and keeps the only handle to it. During key
/// exchange that task listens to nothing but the socket, so dropping the futures around
/// it does not end it: with a silent server it would keep the socket and the handler for
/// ever. Failing its reads is the one way in.
pub(crate) struct AttemptStream<S> {
    stream: S,
    attempt: CancelToken,
    abandoned: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl<S> fmt::Debug for AttemptStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttemptStream").finish_non_exhaustive()
    }
}

impl<S> AttemptStream<S> {
    pub(crate) fn new(stream: S, attempt: CancelToken) -> Self {
        let abandoned = {
            let attempt = attempt.clone();
            Box::pin(async move { attempt.cancelled().await })
        };
        Self {
            stream,
            attempt,
            abandoned,
        }
    }

    /// Registers the task to be woken by the attempt being abandoned. `abandoned` is only
    /// polled while the flag is down, so never again after it has finished.
    fn check(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.attempt.is_cancelled() || self.abandoned.as_mut().poll(cx).is_ready() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for AttemptStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check(cx)?;
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AttemptStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check(cx)?;
        Pin::new(&mut this.stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}
