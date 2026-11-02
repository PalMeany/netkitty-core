use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard};

use futures::lock::Mutex as AsyncMutex;
use netkitty_crypto::VaultKey;
use netkitty_model::{Hlc, Item, ItemRecord, ModelError, open_item};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ApiCode;
use crate::store::{RemoteVault, SyncStore, VaultUpload};
use crate::wire::{BatchItem, BatchStatus, ChangesResponse, RemoteItem};
use crate::{ApiClient, Result, SyncError};

/// Conflicts resolve in one extra round each, so this only guards against a server that
/// keeps inventing them.
const MAX_PUSH_ROUNDS: usize = 8;
/// How often each vault is pulled from `0`. A server restored from a backup reuses `seq`
/// values and cannot always tell, so items can land below a device's cursor with every sync
/// looking clean. This is what finds them. One such pull moves every item in the vault.
const FULL_PULL_INTERVAL_MS: u64 = 24 * 60 * 60 * 1000;

/// Why an incoming version was not applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalReason {
    /// Its HLC is older than the version already held, so this could be a rollback.
    Replay,
    /// The envelope did not open: tampered, swapped between items, or truncated.
    Tampered,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedItem {
    pub vault_id: Uuid,
    pub item_id: Uuid,
    pub reason: RefusalReason,
}

/// What a sync did. Refusals are not errors, because one bad item must not stop the rest,
/// but they are surfaced: a non-empty list means the server misbehaved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Remote versions stored locally.
    pub pulled: usize,
    /// Local versions accepted by the server.
    pub pushed: usize,
    /// Conflicts the local version won. The remote version is in `conflicts`.
    pub conflicts_local_won: usize,
    /// Conflicts the remote version won. The local version is in `conflicts`.
    pub conflicts_remote_won: usize,
    pub refused: Vec<RefusedItem>,
    /// Items above `max_item_bytes`, left pending.
    pub oversized: Vec<Uuid>,
    /// Items the server refused with `400 invalid_request` when sent alone, left pending.
    /// The rest of their batch went through.
    pub rejected: Vec<Uuid>,
    /// The account quota stopped the push. What fit went through, and the rest is pending.
    pub quota_exceeded: bool,
    /// The server answered `410 resync_required` and the vault was refetched from `0`.
    pub resynced: bool,
    /// Local items the server no longer had after a resync, queued for upload again.
    pub reuploaded: usize,
    /// This was the vault's periodic pull from `0`.
    pub reconciled: bool,
    /// That pull did not finish. It carries on from where it stopped on a later sync.
    pub full_pull_unfinished: bool,
    /// Rows in `changes` too broken to tell which item they were for. Like `refused`, a
    /// non-zero count means the server misbehaved.
    pub unreadable_rows: usize,
    /// Rows in `GET /v1/vaults` that would not parse or whose key did not open. The other
    /// vaults sync, and no new vault is made in their place.
    pub vaults_refused: usize,
    /// The server answered `429 rate_limited`. This is not a failure: what finished is
    /// stored, the rest is still pending, and a later sync carries on.
    pub rate_limited: bool,
    /// The server's `Retry-After`, in seconds, when it sent one.
    pub retry_after_secs: Option<u64>,
}

impl SyncReport {
    fn absorb(&mut self, other: SyncReport) {
        self.pulled += other.pulled;
        self.pushed += other.pushed;
        self.conflicts_local_won += other.conflicts_local_won;
        self.conflicts_remote_won += other.conflicts_remote_won;
        self.refused.extend(other.refused);
        self.oversized.extend(other.oversized);
        self.rejected.extend(other.rejected);
        self.quota_exceeded |= other.quota_exceeded;
        self.resynced |= other.resynced;
        self.reuploaded += other.reuploaded;
        self.reconciled |= other.reconciled;
        self.full_pull_unfinished |= other.full_pull_unfinished;
        self.unreadable_rows += other.unreadable_rows;
        self.vaults_refused += other.vaults_refused;
        self.rate_limited |= other.rate_limited;
        self.retry_after_secs = self.retry_after_secs.max(other.retry_after_secs);
    }

    /// Records a rate limit, and hands any other error back.
    fn stopped_by(&mut self, error: SyncError) -> Result<()> {
        match error {
            SyncError::Api(api) if api.code == ApiCode::RateLimited => {
                self.rate_limited = true;
                self.retry_after_secs = api.retry_after;
                Ok(())
            }
            other => Err(other),
        }
    }
}

/// Why a vault is being pulled from `0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum FullPullKind {
    /// There is no cursor yet, and nothing to reconcile.
    First,
    /// The server lost history. The cursor restarts from what this finds.
    Resync,
    /// The periodic check. The cursor is fine and stays where it is.
    Daily,
}

/// A pull from `0` that got this far, kept in the store between attempts. Without it, a link
/// that drops every few pages would never get through a large vault.
#[derive(Debug, Serialize, Deserialize)]
struct FullPull {
    kind: FullPullKind,
    since: u64,
    /// What the server returned so far, for the reconcile at the end.
    seen: HashSet<Uuid>,
}

impl FullPull {
    fn new(kind: FullPullKind) -> Self {
        Self {
            kind,
            since: 0,
            seen: HashSet::new(),
        }
    }
}

/// A failure that says nothing about the data, only that this attempt did not get through.
fn unreachable_for_now(error: &SyncError) -> bool {
    match error {
        SyncError::Transport(_) => true,
        SyncError::Api(api) => api.status >= 500,
        _ => false,
    }
}

/// A pull that failed like this does not stop the push. A dead session or a rate limit does.
fn worth_pushing_after(error: &SyncError) -> bool {
    unreachable_for_now(error) || matches!(error, SyncError::Protocol(_))
}

/// How an opened remote version compares with the stored one.
enum Verdict {
    /// Store it. `keep_local` is set when a pending local write loses to it.
    Apply { keep_local: Option<ItemRecord> },
    /// The stored version is the same one, so only sync metadata moves.
    SameVersion,
    /// A pending local write is newer and stays pending, on the remote revision. The
    /// remote version is a real edit from another device, so it is kept as a conflict.
    LocalWins,
    /// The stored version is newer and nothing local is pending: a rollback attempt.
    Replay,
    /// A pending write is newer, and this is the version it was based on or an older one,
    /// under a newer revision. Nobody edited anything, so it is no conflict: it is a replay,
    /// and keeping it would let a restore bring it back.
    ReplayUnderEdit,
}

/// The pull and push engine for one account.
pub struct SyncEngine<S> {
    api: Arc<ApiClient>,
    store: Arc<Mutex<S>>,
    /// One sync at a time, so that two pushes never race on the same `base_rev`.
    running: AsyncMutex<()>,
}

impl<S> core::fmt::Debug for SyncEngine<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SyncEngine").finish_non_exhaustive()
    }
}

fn store_error(error: String) -> SyncError {
    SyncError::Store(error)
}

fn record_from(remote: &RemoteItem, deleted: bool) -> ItemRecord {
    ItemRecord {
        id: remote.id,
        rev: remote.rev,
        seq: remote.seq,
        deleted,
        payload: remote.payload.clone(),
        updated_at: remote.updated_at.clone(),
        dirty: false,
    }
}

impl<S: SyncStore> SyncEngine<S> {
    pub fn new(api: Arc<ApiClient>, store: Arc<Mutex<S>>) -> Self {
        Self {
            api,
            store,
            running: AsyncMutex::new(()),
        }
    }

    pub fn api(&self) -> &Arc<ApiClient> {
        &self.api
    }

    fn store(&self) -> MutexGuard<'_, S> {
        self.store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Brings every vault in line with the server: creates or uploads vaults the server
    /// lacks, adds vaults this device lacks, then pulls and pushes each one.
    pub async fn sync_all(&self) -> Result<SyncReport> {
        let _running = self.running.lock().await;
        let mut report = SyncReport::default();
        let vault_ids = match self.reconcile_vaults(&mut report).await {
            Ok(vault_ids) => vault_ids,
            Err(error) => {
                report.stopped_by(error)?;
                return Ok(report);
            }
        };
        for vault_id in vault_ids {
            report.absorb(self.sync_vault_locked(&vault_id).await?);
            if report.rate_limited {
                break;
            }
        }
        Ok(report)
    }

    /// Pulls and pushes one vault, for a `vault_changed` event.
    pub async fn sync_vault(&self, vault_id: &Uuid) -> Result<SyncReport> {
        let _running = self.running.lock().await;
        self.sync_vault_locked(vault_id).await
    }

    async fn reconcile_vaults(&self, report: &mut SyncReport) -> Result<Vec<Uuid>> {
        let remote = self.api.vaults().await?;
        report.vaults_refused += remote.malformed.len();
        let remote_ids: HashSet<Uuid> = remote
            .vaults
            .iter()
            .map(|vault| vault.id)
            .chain(remote.malformed.iter().copied().flatten())
            .collect();
        let known: HashSet<Uuid> = self
            .store()
            .vault_ids()
            .map_err(store_error)?
            .into_iter()
            .collect();

        for summary in remote.vaults {
            if !known.contains(&summary.id) {
                let added = self
                    .store()
                    .add_vault(RemoteVault { summary })
                    .map_err(store_error)?;
                if !added {
                    report.vaults_refused += 1;
                }
            }
        }

        let uploads = self.store().vaults_to_upload().map_err(store_error)?;
        for upload in uploads {
            if remote_ids.contains(&upload.id) {
                self.store()
                    .mark_vault_on_server(&upload.id)
                    .map_err(store_error)?;
            } else {
                self.upload_vault(&upload).await?;
            }
        }

        let mut ids = self.store().vault_ids().map_err(store_error)?;
        // Vaults that exist but could not be read are not a reason to start another.
        if ids.is_empty() && report.vaults_refused == 0 {
            let upload = self.store().create_personal_vault().map_err(store_error)?;
            self.upload_vault(&upload).await?;
            ids.push(upload.id);
        }
        Ok(ids)
    }

    async fn upload_vault(&self, upload: &VaultUpload) -> Result<()> {
        let created = self
            .api
            .create_vault(upload.id, &upload.wrapped_vault_key, &upload.wrapped_meta)
            .await;
        match created {
            Ok(()) => {}
            // An earlier attempt got through but its response was lost.
            Err(error) if error.is_code(&ApiCode::Conflict) => {}
            Err(error) => return Err(error),
        }
        self.store()
            .mark_vault_on_server(&upload.id)
            .map_err(store_error)
    }

    async fn sync_vault_locked(&self, vault_id: &Uuid) -> Result<SyncReport> {
        if !self.api.limits_known() {
            // Best effort: batches split on their own if the defaults turn out too high.
            let _ = self.api.instance().await;
        }
        let mut report = SyncReport::default();
        let key = self.store().vault_key(vault_id).map_err(store_error)?;
        let pulled = match self.pull(vault_id, &key, &mut report).await {
            Ok(()) => match self.daily_pull(vault_id, &key, &mut report).await {
                // New changes came through, so this waits for a later sync, from where it stopped.
                Err(error) if unreachable_for_now(&error) => {
                    report.full_pull_unfinished = true;
                    Ok(())
                }
                other => other,
            },
            failed => failed,
        };
        // Writes go up even if the pull failed, or a link that cannot finish a pull would
        // keep them here for good. The server sorts out any `base_rev` that fell behind.
        let may_push = pulled.as_ref().err().is_none_or(worth_pushing_after);
        if may_push && let Err(error) = self.push(vault_id, &key, &mut report).await {
            report.stopped_by(error)?;
        }
        if let Err(error) = pulled {
            report.stopped_by(error)?;
        }
        Ok(report)
    }

    /// Whether this vault's periodic pull from `0` has come round. A clock now behind the
    /// last one counts, or a clock that was once wrong would put it off for good.
    fn full_pull_due(&self, vault_id: &Uuid) -> Result<bool> {
        let store = self.store();
        let now = store.now_ms();
        let last = store.last_full_pull_ms(vault_id).map_err(store_error)?;
        Ok(now < last || now - last >= FULL_PULL_INTERVAL_MS)
    }

    /// Whether any vault has a periodic pull from `0` waiting, for a loop that would
    /// otherwise have no reason to sync.
    pub fn full_pull_waiting(&self) -> Result<bool> {
        let vault_ids = self.store().vault_ids().map_err(store_error)?;
        for vault_id in vault_ids {
            if self.full_pull_due(&vault_id)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn saved_full_pull(&self, vault_id: &Uuid) -> Result<Option<FullPull>> {
        let saved = self
            .store()
            .full_pull_progress(vault_id)
            .map_err(store_error)?;
        // It only saves time, so one that does not parse just means starting again.
        Ok(saved.and_then(|saved| serde_json::from_str(&saved).ok()))
    }

    fn save_full_pull(&self, vault_id: &Uuid, state: &FullPull) -> Result<()> {
        let saved = serde_json::to_string(state)
            .map_err(|_| SyncError::Store("the pull could not be saved".to_owned()))?;
        self.store()
            .set_full_pull_progress(vault_id, Some(&saved))
            .map_err(store_error)
    }

    /// Fetches what changed since the cursor, which is also how a first pull and a pull
    /// after a server lost history start.
    async fn pull(&self, vault_id: &Uuid, key: &VaultKey, report: &mut SyncReport) -> Result<()> {
        let cursor = self.store().cursor(vault_id).map_err(store_error)?;
        let high_water = cursor.max(self.store().max_seq(vault_id).map_err(store_error)?);
        // A refetch is what the cursor is waiting for, so it comes before anything else.
        let saved = self
            .saved_full_pull(vault_id)?
            .filter(|saved| saved.kind != FullPullKind::Daily);
        if let Some(state) = saved {
            return self.full_pull(vault_id, key, state, report).await;
        }
        if cursor == 0 {
            let state = FullPull::new(FullPullKind::First);
            return self.full_pull(vault_id, key, state, report).await;
        }

        let mut since = cursor;
        loop {
            let page = match self.api.changes(vault_id, since, None).await {
                Ok(page) => page,
                Err(error) if error.is_code(&ApiCode::ResyncRequired) => {
                    let state = FullPull::new(FullPullKind::Resync);
                    return self.full_pull(vault_id, key, state, report).await;
                }
                Err(error) => return Err(error),
            };
            // A `seq` past the end means the server lost history, as after a database
            // restore. It answers with an empty page rather than an error, so without this
            // check the device would silently stop receiving changes. The check covers this
            // device's own pushes too, since the cursor only moves on a pull.
            if page.latest_seq < high_water {
                let state = FullPull::new(FullPullKind::Resync);
                return self.full_pull(vault_id, key, state, report).await;
            }
            self.take_page(vault_id, key, &page, &mut HashSet::new(), report)?;
            if !page.has_more {
                since = since.max(page.next_since);
                break;
            }
            if page.next_since <= since {
                return Err(SyncError::Protocol("changes did not advance"));
            }
            since = page.next_since;
        }

        // The cursor moves only once every page has been processed, as the spec requires.
        self.store()
            .set_cursor(vault_id, since)
            .map_err(store_error)
    }

    /// The periodic pull from `0`, once the changes since the cursor are in. It is a check
    /// on top of a sync, so it leaves the cursor alone and picks up where it stopped.
    async fn daily_pull(
        &self,
        vault_id: &Uuid,
        key: &VaultKey,
        report: &mut SyncReport,
    ) -> Result<()> {
        let saved = self.saved_full_pull(vault_id)?;
        if saved.is_none() && !self.full_pull_due(vault_id)? {
            return Ok(());
        }
        let state = saved.unwrap_or_else(|| FullPull::new(FullPullKind::Daily));
        self.full_pull(vault_id, key, state, report).await
    }

    /// Pulls a vault from `0`, or from where an earlier attempt stopped. Every page is
    /// stored as it arrives, so the saved point only moves past work that is finished.
    async fn full_pull(
        &self,
        vault_id: &Uuid,
        key: &VaultKey,
        mut state: FullPull,
        report: &mut SyncReport,
    ) -> Result<()> {
        let cursor = self.store().cursor(vault_id).map_err(store_error)?;
        let high_water = cursor.max(self.store().max_seq(vault_id).map_err(store_error)?);
        let mut started_over = false;
        let end = loop {
            report.resynced |= state.kind == FullPullKind::Resync;
            report.reconciled |= state.kind == FullPullKind::Daily;
            let page = match self.api.changes(vault_id, state.since, None).await {
                Ok(page) => page,
                // A resume point can fall behind what the server has collected.
                Err(error) if error.is_code(&ApiCode::ResyncRequired) => {
                    if state.since == 0 || started_over {
                        return Err(SyncError::Protocol("resync_required for since=0"));
                    }
                    started_over = true;
                    state = FullPull::new(FullPullKind::Resync);
                    continue;
                }
                Err(error) => return Err(error),
            };
            let expected = match state.kind {
                FullPullKind::Resync => state.since,
                _ => high_water.max(state.since),
            };
            if !started_over && page.latest_seq < expected {
                started_over = true;
                state = FullPull::new(FullPullKind::Resync);
                continue;
            }
            self.take_page(vault_id, key, &page, &mut state.seen, report)?;
            if !page.has_more {
                break match state.kind {
                    FullPullKind::Resync => page.next_since,
                    _ => state.since.max(page.next_since),
                };
            }
            if page.next_since <= state.since {
                return Err(SyncError::Protocol("changes did not advance"));
            }
            state.since = page.next_since;
            self.save_full_pull(vault_id, &state)?;
        };

        if state.kind != FullPullKind::Daily {
            self.store()
                .set_cursor(vault_id, end)
                .map_err(store_error)?;
        }
        if state.kind != FullPullKind::First {
            self.reconcile_missing(vault_id, &state.seen, report)?;
        }
        let mut store = self.store();
        let now = store.now_ms();
        store
            .set_last_full_pull_ms(vault_id, now)
            .map_err(store_error)?;
        store
            .set_full_pull_progress(vault_id, None)
            .map_err(store_error)
    }

    fn take_page(
        &self,
        vault_id: &Uuid,
        key: &VaultKey,
        page: &ChangesResponse,
        seen: &mut HashSet<Uuid>,
        report: &mut SyncReport,
    ) -> Result<()> {
        for remote in &page.items {
            seen.insert(remote.id);
            self.receive(vault_id, key, remote, report)?;
        }
        for row in &page.malformed {
            let Some(item_id) = *row else {
                report.unreadable_rows += 1;
                continue;
            };
            seen.insert(item_id);
            report.refused.push(RefusedItem {
                vault_id: *vault_id,
                item_id,
                reason: RefusalReason::Tampered,
            });
        }
        Ok(())
    }

    /// After a full refetch, an item this device holds but the server did not return is
    /// not deleted: only a plaintext tombstone may delete, so a server cannot erase items
    /// by forcing a resync and omitting them. The item goes back up as a create instead.
    fn reconcile_missing(
        &self,
        vault_id: &Uuid,
        seen: &HashSet<Uuid>,
        report: &mut SyncReport,
    ) -> Result<()> {
        let mut store = self.store();
        for id in store.item_ids(vault_id).map_err(store_error)? {
            if seen.contains(&id) {
                continue;
            }
            let Some(record) = store.record(vault_id, &id).map_err(store_error)? else {
                continue;
            };
            // A write never pushed is already queued as a create, and a settled deletion
            // that the server collected has nothing left to say.
            if (record.dirty && record.rev == 0) || (record.deleted && !record.dirty) {
                continue;
            }
            store.mark_for_upload(vault_id, &id).map_err(store_error)?;
            report.reuploaded += 1;
        }
        Ok(())
    }

    /// Decides what to do with a remote version.
    fn judge(
        &self,
        local: &ItemRecord,
        local_item: Option<&Item>,
        base: Option<&Hlc>,
        remote_hlc: &Hlc,
        remote_rev: u64,
    ) -> Verdict {
        let Some(local_item) = local_item else {
            // The local copy is unreadable, so it can neither be compared nor protected.
            return Verdict::Apply { keep_local: None };
        };
        match remote_hlc.cmp(&local_item.hlc) {
            core::cmp::Ordering::Greater => Verdict::Apply {
                keep_local: local.dirty.then(|| local.clone()),
            },
            core::cmp::Ordering::Equal => Verdict::SameVersion,
            core::cmp::Ordering::Less if local.dirty => {
                let replayed = base.is_some_and(|base| remote_hlc <= base);
                if replayed && remote_rev > local.rev {
                    Verdict::ReplayUnderEdit
                } else {
                    Verdict::LocalWins
                }
            }
            core::cmp::Ordering::Less => Verdict::Replay,
        }
    }

    /// Handles one version from `changes` or from a push conflict. Deletion comes from
    /// the decrypted plaintext; `remote.deleted` is not consulted.
    fn receive(
        &self,
        vault_id: &Uuid,
        key: &VaultKey,
        remote: &RemoteItem,
        report: &mut SyncReport,
    ) -> Result<()> {
        let mut store = self.store();
        let local = store.record(vault_id, &remote.id).map_err(store_error)?;

        if local
            .as_ref()
            .is_some_and(|local| local.payload == remote.payload)
        {
            // This device's own write coming back. It may have been accepted with the
            // response lost, in which case this also clears `dirty`.
            store
                .mark_pushed(
                    vault_id,
                    &remote.id,
                    &remote.payload,
                    remote.rev,
                    remote.seq,
                )
                .map_err(store_error)?;
            return Ok(());
        }

        let opened = match open_item(key, vault_id, &remote.id, &remote.payload) {
            Ok(item) => Some(item),
            // The envelope is authentic but this build cannot parse the plaintext. It
            // came from a client holding the vault key, so it is preserved opaquely.
            Err(ModelError::Malformed(_)) => None,
            Err(_) => {
                report.refused.push(RefusedItem {
                    vault_id: *vault_id,
                    item_id: remote.id,
                    reason: RefusalReason::Tampered,
                });
                return Ok(());
            }
        };

        let deleted = opened.as_ref().is_some_and(|item| item.deleted);
        let verdict = match (&local, &opened) {
            (None, _) => Verdict::Apply { keep_local: None },
            (Some(local), Some(item)) => {
                let local_item = open_item(key, vault_id, &local.id, &local.payload).ok();
                let base = store.edit_base(vault_id, &local.id).map_err(store_error)?;
                self.judge(
                    local,
                    local_item.as_ref(),
                    base.as_ref(),
                    &item.hlc,
                    remote.rev,
                )
            }
            (Some(local), None) => Verdict::Apply {
                keep_local: local.dirty.then(|| local.clone()),
            },
        };

        match verdict {
            Verdict::Apply { keep_local } => {
                if let Some(loser) = keep_local {
                    store
                        .save_conflict(vault_id, &loser, remote.rev)
                        .map_err(store_error)?;
                    report.conflicts_remote_won += 1;
                }
                store
                    .apply_remote(vault_id, &record_from(remote, deleted), opened)
                    .map_err(store_error)?;
                report.pulled += 1;
            }
            Verdict::SameVersion => {
                store
                    .rebase(vault_id, &remote.id, remote.rev, remote.seq)
                    .map_err(store_error)?;
            }
            Verdict::LocalWins => {
                // A revision already rebased onto has been seen and kept.
                let seen = local.as_ref().is_some_and(|local| local.rev >= remote.rev);
                if !seen {
                    store
                        .save_conflict(vault_id, &record_from(remote, deleted), remote.rev)
                        .map_err(store_error)?;
                }
                store
                    .rebase(vault_id, &remote.id, remote.rev, remote.seq)
                    .map_err(store_error)?;
                report.conflicts_local_won += 1;
            }
            // The write stays pending, and goes up on top of what the server now serves.
            Verdict::ReplayUnderEdit => {
                store
                    .rebase(vault_id, &remote.id, remote.rev, remote.seq)
                    .map_err(store_error)?;
                report.refused.push(RefusedItem {
                    vault_id: *vault_id,
                    item_id: remote.id,
                    reason: RefusalReason::Replay,
                });
            }
            // A full pull is where a server that lost history shows, so the older version is
            // still refused, and this device's newer one goes back up on top of it.
            Verdict::Replay if report.resynced || report.reconciled => {
                store
                    .mark_for_upload(vault_id, &remote.id)
                    .map_err(store_error)?;
                store
                    .rebase(vault_id, &remote.id, remote.rev, remote.seq)
                    .map_err(store_error)?;
                report.reuploaded += 1;
                // Only a resync comes with the server's word that it lost something. The pull
                // from the cursor may have reported this one already.
                let reported = report.refused.iter().any(|item| item.item_id == remote.id);
                if !report.resynced && !reported {
                    report.refused.push(RefusedItem {
                        vault_id: *vault_id,
                        item_id: remote.id,
                        reason: RefusalReason::Replay,
                    });
                }
            }
            Verdict::Replay => report.refused.push(RefusedItem {
                vault_id: *vault_id,
                item_id: remote.id,
                reason: RefusalReason::Replay,
            }),
        }
        Ok(())
    }

    fn batch_items(
        &self,
        vault_id: &Uuid,
        skip: &HashSet<Uuid>,
        report: &mut SyncReport,
    ) -> Result<Vec<BatchItem>> {
        let limit = self.api.limits().max_item_bytes;
        let pending = self.store().pending(vault_id).map_err(store_error)?;
        let mut items = Vec::with_capacity(pending.len());
        for record in pending {
            if skip.contains(&record.id) {
                continue;
            }
            // One oversized item would fail its whole batch, so it stays behind here.
            if limit > 0 && record.payload.len() as u64 > limit {
                if !report.oversized.contains(&record.id) {
                    report.oversized.push(record.id);
                }
                continue;
            }
            items.push(BatchItem {
                id: record.id,
                base_rev: record.rev,
                deleted: record.deleted,
                payload: record.payload,
            });
        }
        Ok(items)
    }

    async fn push(&self, vault_id: &Uuid, key: &VaultKey, report: &mut SyncReport) -> Result<()> {
        let batch_size = (self.api.limits().max_batch_items as usize).max(1);
        // Items whose `current` was refused stay pending for a later sync, not this one.
        let mut skip = HashSet::new();
        for _round in 0..MAX_PUSH_ROUNDS {
            let items = self.batch_items(vault_id, &skip, report)?;
            if items.is_empty() {
                return Ok(());
            }
            // The server rejects a whole batch for one bad item, before writing anything,
            // so a rejected batch is split until the item responsible stands alone.
            let mut work: Vec<&[BatchItem]> = items.chunks(batch_size).rev().collect();
            while let Some(chunk) = work.pop() {
                let pushed = self
                    .push_chunk(vault_id, key, chunk, &mut skip, report)
                    .await;
                let Err(error) = pushed else {
                    continue;
                };
                let quota = error.is_code(&ApiCode::QuotaExceeded);
                if !quota && !error.is_code(&ApiCode::InvalidRequest) {
                    return Err(error);
                }
                if chunk.len() > 1 {
                    let (first, second) = chunk.split_at(chunk.len() / 2);
                    work.push(second);
                    work.push(first);
                } else if quota {
                    // Nothing else will fit either, so this is the end of this push.
                    report.quota_exceeded = true;
                    return Ok(());
                } else {
                    report.rejected.push(chunk[0].id);
                    skip.insert(chunk[0].id);
                }
            }
        }
        Err(SyncError::Protocol("push conflicts did not settle"))
    }

    async fn push_chunk(
        &self,
        vault_id: &Uuid,
        key: &VaultKey,
        chunk: &[BatchItem],
        skip: &mut HashSet<Uuid>,
        report: &mut SyncReport,
    ) -> Result<()> {
        let response = self.api.push_batch(vault_id, chunk).await?;
        if response.results.len() != chunk.len() {
            return Err(SyncError::Protocol("batch result count mismatch"));
        }
        for (sent, result) in chunk.iter().zip(&response.results) {
            if result.status != BatchStatus::Malformed && sent.id != result.id {
                return Err(SyncError::Protocol("batch results out of order"));
            }
            // The rest of the batch may be applied already, so a row that says nothing
            // useful costs this item its turn and nothing else.
            let refuse = |report: &mut SyncReport, skip: &mut HashSet<Uuid>| {
                skip.insert(sent.id);
                report.refused.push(RefusedItem {
                    vault_id: *vault_id,
                    item_id: sent.id,
                    reason: RefusalReason::Tampered,
                });
            };
            match result.status {
                BatchStatus::Malformed => refuse(report, skip),
                BatchStatus::Ok => {
                    let (Some(rev), Some(seq)) = (result.rev, result.seq) else {
                        refuse(report, skip);
                        continue;
                    };
                    self.store()
                        .mark_pushed(vault_id, &sent.id, &sent.payload, rev, seq)
                        .map_err(store_error)?;
                    report.pushed += 1;
                }
                BatchStatus::Conflict => {
                    self.resolve_conflict(
                        vault_id,
                        key,
                        sent,
                        result.current.as_ref(),
                        skip,
                        report,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn resolve_conflict(
        &self,
        vault_id: &Uuid,
        key: &VaultKey,
        sent: &BatchItem,
        current: Option<&RemoteItem>,
        skip: &mut HashSet<Uuid>,
        report: &mut SyncReport,
    ) -> Result<()> {
        let Some(current) = current else {
            // `current: null`: the server no longer holds the item, for example a collected
            // tombstone. That is not a deletion, and there is nothing to lose to, so it goes
            // up again as a create.
            self.store()
                .rebase(vault_id, &sent.id, 0, 0)
                .map_err(store_error)?;
            return Ok(());
        };
        if current.id != sent.id {
            return Err(SyncError::Protocol("conflict for a different item"));
        }
        let refused_before = report.refused.len();
        self.receive(vault_id, key, current, report)?;
        // A replay under a pending edit moves the edit onto it, so that one goes up now.
        let moved = self
            .store()
            .record(vault_id, &sent.id)
            .map_err(store_error)?
            .is_some_and(|record| record.rev == current.rev);
        if report.refused.len() > refused_before && !moved {
            skip.insert(sent.id);
        }
        Ok(())
    }
}
