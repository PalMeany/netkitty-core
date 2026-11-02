use std::sync::Arc;

use futures::FutureExt;
use futures::channel::oneshot;
use uuid::Uuid;

use crate::error::ApiCode;
use crate::store::SyncStore;
use crate::transport::{EventFrame, LiveTransport, MaybeSendSync};
use crate::wire::{EventAuth, ServerEvent};
use crate::{Result, SyncEngine, SyncError, SyncReport};

/// With the socket down, clients poll at most once a minute.
pub const POLL_INTERVAL_MS: u64 = 60_000;

const CLOSE_UNAUTHORIZED: u16 = 4401;
/// A `Retry-After` beyond this is treated as this, so that a server cannot park a client.
const MAX_RATE_LIMIT_WAIT_MS: u64 = 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveMode {
    /// The socket is up and events arrive.
    Connected,
    /// The socket is down, so the client polls.
    Polling,
}

/// Receives what the live loop does. Called on the loop's task, so it must not block.
pub trait SyncListener: MaybeSendSync {
    fn synced(&self, report: &SyncReport);
    fn sync_failed(&self, error: &SyncError);
    fn mode_changed(&self, mode: LiveMode);
}

type Stop = futures::future::Fuse<oneshot::Receiver<()>>;

/// How long to hold off after a sync the server rate limited, if it was. Everything the
/// sync finished is stored, so this is only a pause.
fn rate_limit_wait(result: &Result<SyncReport>) -> Option<u64> {
    let report = result.as_ref().ok().filter(|report| report.rate_limited)?;
    let wait = report
        .retry_after_secs
        .map_or(POLL_INTERVAL_MS, |seconds| seconds.saturating_mul(1000));
    Some(wait.min(MAX_RATE_LIMIT_WAIT_MS))
}

enum SocketEnd {
    Stopped,
    /// Close code `4401`: the token is bad, the auth timed out, or the session was revoked.
    Unauthorized,
    /// Any other end, which includes `1013` for too many sockets on the account. All of
    /// them wait out a poll interval before reconnecting, so none can become a tight loop.
    Down,
}

/// Keeps a vault current: syncs on start, then on each `vault_changed` hint, and falls
/// back to polling whenever the socket is down.
pub struct LiveSync<S> {
    engine: Arc<SyncEngine<S>>,
    transport: Arc<dyn LiveTransport>,
    listener: Arc<dyn SyncListener>,
}

impl<S> core::fmt::Debug for LiveSync<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LiveSync").finish_non_exhaustive()
    }
}

impl<S: SyncStore> LiveSync<S> {
    pub fn new(
        engine: Arc<SyncEngine<S>>,
        transport: Arc<dyn LiveTransport>,
        listener: Arc<dyn SyncListener>,
    ) -> Self {
        Self {
            engine,
            transport,
            listener,
        }
    }

    /// Runs until `stop` fires or the session ends.
    pub async fn run(self, stop: oneshot::Receiver<()>) {
        let mut stop = stop.fuse();
        let mut mode = None;
        // A fresh token that is refused again must wait, or this would spin on the server.
        let mut refused_after_refresh = false;
        loop {
            if self.sync_once(&mut stop).await {
                return;
            }
            match self
                .socket_session(&mut stop, &mut mode, &mut refused_after_refresh)
                .await
            {
                SocketEnd::Stopped => return,
                SocketEnd::Unauthorized => {
                    let refreshed = self.engine.api().refresh().await;
                    if let Err(error) = &refreshed {
                        self.listener.sync_failed(error);
                        if matches!(error, SyncError::SessionExpired | SyncError::NotSignedIn) {
                            return;
                        }
                    }
                    if refreshed.is_err() || refused_after_refresh {
                        self.announce(&mut mode, LiveMode::Polling);
                        if self.wait_poll_interval(&mut stop).await {
                            return;
                        }
                    }
                    refused_after_refresh = true;
                }
                SocketEnd::Down => {
                    self.announce(&mut mode, LiveMode::Polling);
                    if self.wait_poll_interval(&mut stop).await {
                        return;
                    }
                }
            }
        }
    }

    fn announce(&self, current: &mut Option<LiveMode>, next: LiveMode) {
        if *current != Some(next) {
            *current = Some(next);
            self.listener.mode_changed(next);
        }
    }

    /// Returns true when the loop should end.
    async fn sync_once(&self, stop: &mut Stop) -> bool {
        loop {
            let result = self.engine.sync_all().await;
            let wait = rate_limit_wait(&result);
            if self.report(result) {
                return true;
            }
            let Some(wait) = wait else {
                return false;
            };
            if self.wait(wait, stop).await {
                return true;
            }
        }
    }

    fn report(&self, result: Result<SyncReport>) -> bool {
        match result {
            Ok(report) => {
                self.listener.synced(&report);
                false
            }
            Err(error) => {
                self.listener.sync_failed(&error);
                matches!(error, SyncError::SessionExpired | SyncError::NotSignedIn)
            }
        }
    }

    async fn wait_poll_interval(&self, stop: &mut Stop) -> bool {
        self.wait(POLL_INTERVAL_MS, stop).await
    }

    /// Returns true when stopped during the wait.
    async fn wait(&self, milliseconds: u64, stop: &mut Stop) -> bool {
        let mut sleep = std::pin::pin!(self.transport.sleep_ms(milliseconds).fuse());
        futures::select! {
            _ = sleep => false,
            _ = &mut *stop => true,
        }
    }

    async fn socket_session(
        &self,
        stop: &mut Stop,
        mode: &mut Option<LiveMode>,
        refused_after_refresh: &mut bool,
    ) -> SocketEnd {
        let url = self.engine.api().server().events_url();
        let Ok(mut connection) = self.transport.connect(&url).await else {
            return SocketEnd::Down;
        };
        let Some(token) = self.engine.api().access_token() else {
            return SocketEnd::Unauthorized;
        };
        let auth = serde_json::to_string(&EventAuth {
            kind: "auth",
            access_token: &token,
        });
        let Ok(auth) = auth else {
            return SocketEnd::Down;
        };
        if connection
            .send_text(zeroize::Zeroizing::new(auth))
            .await
            .is_err()
        {
            return SocketEnd::Down;
        }

        loop {
            let frame = {
                let mut next = std::pin::pin!(connection.next_frame().fuse());
                futures::select! {
                    frame = next => frame,
                    _ = &mut *stop => return SocketEnd::Stopped,
                }
            };
            match frame {
                EventFrame::Closed(Some(CLOSE_UNAUTHORIZED)) => return SocketEnd::Unauthorized,
                EventFrame::Closed(_) => return SocketEnd::Down,
                EventFrame::Text(text) => match serde_json::from_str(&text) {
                    Ok(ServerEvent::Ready) => {
                        *refused_after_refresh = false;
                        self.announce(mode, LiveMode::Connected);
                        // Anything that changed between the last sync and now would
                        // otherwise wait for the next event.
                        if self.sync_once(stop).await {
                            return SocketEnd::Stopped;
                        }
                    }
                    Ok(ServerEvent::VaultChanged { vault_id, .. }) => {
                        if self.sync_changed(&vault_id, stop).await {
                            return SocketEnd::Stopped;
                        }
                    }
                    // Events are hints: an unknown or malformed one is safe to ignore.
                    Ok(ServerEvent::Unknown) | Err(_) => {}
                },
            }
        }
    }

    async fn sync_changed(&self, vault_id: &Uuid, stop: &mut Stop) -> bool {
        let result = self.engine.sync_vault(vault_id).await;
        let wait = rate_limit_wait(&result);
        // An event for a vault this device has not added yet needs the full sync.
        match result {
            Err(SyncError::Store(_)) => self.sync_once(stop).await,
            Err(error) if matches!(&error, SyncError::Api(api) if api.code == ApiCode::NotFound) => {
                self.sync_once(stop).await
            }
            other => {
                if self.report(other) {
                    return true;
                }
                let Some(wait) = wait else {
                    return false;
                };
                self.wait(wait, stop).await || self.sync_once(stop).await
            }
        }
    }
}
