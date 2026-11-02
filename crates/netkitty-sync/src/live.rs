use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use futures::channel::{mpsc, oneshot};
use futures::future::FusedFuture;
use futures::{FutureExt, StreamExt};
use uuid::Uuid;

use crate::error::ApiCode;
use crate::store::SyncStore;
use crate::transport::{EventFrame, LiveTransport, MaybeSendSync};
use crate::wire::{EventAuth, ServerEvent};
use crate::{Result, SyncEngine, SyncError, SyncReport};

/// With the socket down, clients poll at most once a minute.
pub const POLL_INTERVAL_MS: u64 = 60_000;

const CLOSE_UNAUTHORIZED: u16 = 4401;
/// How long local writes must stop before they go up, so that typing does not mean a sync
/// per keystroke.
pub const PUSH_DEBOUNCE_MS: u64 = 2_000;
/// Writes that never stop still go up, after this many debounce intervals.
const MAX_DEBOUNCE_ROUNDS: usize = 5;
/// A `Retry-After` beyond this is treated as this, so that a server cannot park a client.
const MAX_RATE_LIMIT_WAIT_MS: u64 = 60 * 60 * 1000;
/// A `Retry-After` below this is treated as this, so that `0` cannot make a client spin.
const MIN_RATE_LIMIT_WAIT_MS: u64 = 1_000;
/// With the socket up and nothing happening, how often to see if a daily pull has come round.
/// Nothing else would run it on a quiet connected device.
const IDLE_CHECK_MS: u64 = 60 * 60 * 1000;
/// A sync that failed with the socket up is tried again after this, doubling each time.
const RETRY_FIRST_MS: u64 = 5_000;
const RETRY_LONGEST_MS: u64 = 5 * 60 * 1000;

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
type Writes = mpsc::UnboundedReceiver<()>;

/// Tells a running [`LiveSync`] that the local store changed, so that it pushes.
#[derive(Debug, Clone)]
pub struct LocalWrites(mpsc::UnboundedSender<()>);

impl LocalWrites {
    pub fn noted(&self) {
        // Nothing is listening once live sync has ended, and the next sync pushes anyway.
        let _ = self.0.unbounded_send(());
    }
}

/// How long to hold off after a sync the server rate limited, if it was. Everything the
/// sync finished is stored, so this is only a pause.
fn rate_limit_wait(result: &Result<SyncReport>) -> Option<u64> {
    let report = result.as_ref().ok().filter(|report| report.rate_limited)?;
    let wait = report
        .retry_after_secs
        .map_or(POLL_INTERVAL_MS, |seconds| seconds.saturating_mul(1000));
    Some(wait.clamp(MIN_RATE_LIMIT_WAIT_MS, MAX_RATE_LIMIT_WAIT_MS))
}

/// How long the socket can stay quiet before the loop does something on its own.
fn idle_wait(failures: u32) -> u64 {
    match failures {
        0 => IDLE_CHECK_MS,
        failures => RETRY_FIRST_MS
            .saturating_mul(1 << (failures - 1).min(16))
            .min(RETRY_LONGEST_MS),
    }
}

/// Whether `stop` has fired, for the places that do not wait on it. A sync runs to its end
/// rather than being cut off, since a refresh cut off would cost the session, and this is how
/// the loop finds out afterwards.
fn stopped(stop: &mut Stop) -> bool {
    stop.is_terminated() || (&mut *stop).now_or_never().is_some()
}

/// Everything already noted goes up with the next sync, so it needs no sync of its own.
fn drain(writes: &mut Writes) {
    while writes.try_recv().is_ok() {}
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
    writes_in: LocalWrites,
    writes: Option<Writes>,
    /// Syncs that failed in a row.
    failures: AtomicU32,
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
        let (sender, writes) = mpsc::unbounded();
        Self {
            engine,
            transport,
            listener,
            writes_in: LocalWrites(sender),
            writes: Some(writes),
            failures: AtomicU32::new(0),
        }
    }

    /// The handle for telling this loop about local writes.
    pub fn local_writes(&self) -> LocalWrites {
        self.writes_in.clone()
    }

    /// Runs until `stop` fires or the session ends.
    pub async fn run(mut self, stop: oneshot::Receiver<()>) {
        let mut stop = stop.fuse();
        let Some(mut writes) = self.writes.take() else {
            return;
        };
        let writes = &mut writes;
        let mut mode = None;
        // A fresh token that is refused again must wait, or this would spin on the server.
        let mut refused_after_refresh = false;
        loop {
            if self.sync_once(&mut stop).await {
                return;
            }
            match self
                .socket_session(&mut stop, writes, &mut mode, &mut refused_after_refresh)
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
                        if self.wait_poll_interval(&mut stop, writes).await {
                            return;
                        }
                    }
                    refused_after_refresh = true;
                }
                SocketEnd::Down => {
                    self.announce(&mut mode, LiveMode::Polling);
                    if self.wait_poll_interval(&mut stop, writes).await {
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
            if self.report(result) || stopped(stop) {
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
                self.failures.store(0, Ordering::Relaxed);
                self.listener.synced(&report);
                false
            }
            Err(error) => {
                self.failures.fetch_add(1, Ordering::Relaxed);
                self.listener.sync_failed(&error);
                matches!(error, SyncError::SessionExpired | SyncError::NotSignedIn)
            }
        }
    }

    /// Waits out a poll interval. A local write ends the wait early, and the sync that
    /// follows pushes it. Returns true when stopped.
    async fn wait_poll_interval(&self, stop: &mut Stop, writes: &mut Writes) -> bool {
        let wrote = {
            let mut sleep = std::pin::pin!(self.transport.sleep_ms(POLL_INTERVAL_MS).fuse());
            futures::select! {
                _ = sleep => false,
                _ = writes.select_next_some() => true,
                _ = &mut *stop => return true,
            }
        };
        wrote && self.settle_writes(stop, writes).await
    }

    /// Waits for writes to stop for a moment. Returns true when stopped.
    async fn settle_writes(&self, stop: &mut Stop, writes: &mut Writes) -> bool {
        for _ in 0..MAX_DEBOUNCE_ROUNDS {
            drain(writes);
            let mut sleep = std::pin::pin!(self.transport.sleep_ms(PUSH_DEBOUNCE_MS).fuse());
            futures::select! {
                _ = sleep => return false,
                _ = writes.select_next_some() => {}
                _ = &mut *stop => return true,
            }
        }
        drain(writes);
        false
    }

    /// With the socket quiet: tries a failed sync again, and runs a daily pull that came
    /// round. Whatever else wakes the loop syncs anyway, so this timer can start over then.
    async fn idle_sync(&self, stop: &mut Stop) -> bool {
        let retry = self.failures.load(Ordering::Relaxed) > 0;
        let due = retry || self.engine.full_pull_waiting().unwrap_or(false);
        due && self.sync_once(stop).await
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
        writes: &mut Writes,
        mode: &mut Option<LiveMode>,
        refused_after_refresh: &mut bool,
    ) -> SocketEnd {
        let url = self.engine.api().server().events_url();
        let connected = {
            let mut connecting = std::pin::pin!(self.transport.connect(&url).fuse());
            futures::select! {
                connected = connecting => connected,
                _ = &mut *stop => return SocketEnd::Stopped,
            }
        };
        let Ok(mut connection) = connected else {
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
                loop {
                    let wait = idle_wait(self.failures.load(Ordering::Relaxed));
                    let mut idle = std::pin::pin!(self.transport.sleep_idle_ms(wait).fuse());
                    futures::select! {
                        frame = next => break frame,
                        _ = idle => {
                            if self.idle_sync(stop).await {
                                return SocketEnd::Stopped;
                            }
                        }
                        _ = writes.select_next_some() => {
                            if self.settle_writes(stop, writes).await
                                || self.sync_once(stop).await
                            {
                                return SocketEnd::Stopped;
                            }
                        }
                        _ = &mut *stop => return SocketEnd::Stopped,
                    }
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
                if self.report(other) || stopped(stop) {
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
