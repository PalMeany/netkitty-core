use netkitty_crypto::VaultKey;
use netkitty_model::{Hlc, Item, ItemRecord};
use uuid::Uuid;

use crate::transport::MaybeSend;

pub type StoreResult<T> = core::result::Result<T, String>;

/// A vault to add from `GET /v1/vaults`.
#[derive(Debug, Clone)]
pub struct RemoteVault {
    pub summary: crate::VaultSummary,
}

/// What `POST /v1/vaults` needs.
#[derive(Clone)]
#[allow(missing_debug_implementations)]
pub struct VaultUpload {
    pub id: Uuid,
    pub wrapped_vault_key: Vec<u8>,
    pub wrapped_meta: Vec<u8>,
}

/// The engine's view of a local store: envelopes, cursors and conflicts. Both
/// `netkitty_store::Store` and [`crate::MemoryStore`] implement it. Implementations are
/// synchronous, and the engine never holds one across an await.
///
/// Errors are strings because they only ever reach the user as text.
pub trait SyncStore: MaybeSend {
    fn vault_ids(&self) -> StoreResult<Vec<Uuid>>;
    /// Vaults created locally that the server has not seen yet.
    fn vaults_to_upload(&self) -> StoreResult<Vec<VaultUpload>>;
    fn mark_vault_on_server(&mut self, vault: &Uuid) -> StoreResult<()>;
    /// Adds a vault from the server. `Ok(false)` means its wrapped key does not open, so it
    /// was left out.
    fn add_vault(&mut self, vault: RemoteVault) -> StoreResult<bool>;
    /// Creates a fresh personal vault, for an account that has none yet.
    fn create_personal_vault(&mut self) -> StoreResult<VaultUpload>;
    fn vault_key(&self, vault: &Uuid) -> StoreResult<VaultKey>;

    /// The time, in the store's own clock.
    fn now_ms(&self) -> u64;
    /// When a pull from `0` last finished for this vault, or `0` if none has.
    fn last_full_pull_ms(&self, vault: &Uuid) -> StoreResult<u64>;
    fn set_last_full_pull_ms(&mut self, vault: &Uuid, at_ms: u64) -> StoreResult<()>;

    /// Where an unfinished pull from `0` got to, in the engine's own format, so that a link
    /// that keeps dropping still gets through it. Survives restarts.
    fn full_pull_progress(&self, vault: &Uuid) -> StoreResult<Option<String>>;
    fn set_full_pull_progress(&mut self, vault: &Uuid, progress: Option<&str>) -> StoreResult<()>;

    fn cursor(&self, vault: &Uuid) -> StoreResult<u64>;
    fn set_cursor(&mut self, vault: &Uuid, cursor: u64) -> StoreResult<()>;
    /// The highest `seq` of any stored item, which includes this device's own pushes.
    fn max_seq(&self, vault: &Uuid) -> StoreResult<u64>;

    fn record(&self, vault: &Uuid, item: &Uuid) -> StoreResult<Option<ItemRecord>>;
    fn item_ids(&self, vault: &Uuid) -> StoreResult<Vec<Uuid>>;
    fn pending(&self, vault: &Uuid) -> StoreResult<Vec<ItemRecord>>;
    /// The version a pending edit was based on, if there is one.
    fn edit_base(&self, vault: &Uuid, item: &Uuid) -> StoreResult<Option<Hlc>>;

    /// Stores a server version as clean. `item` is `None` when the envelope opened but
    /// this build cannot parse the plaintext.
    fn apply_remote(
        &mut self,
        vault: &Uuid,
        record: &ItemRecord,
        item: Option<Item>,
    ) -> StoreResult<()>;
    /// Moves a pending write onto a newer revision.
    fn rebase(&mut self, vault: &Uuid, item: &Uuid, rev: u64, seq: u64) -> StoreResult<()>;
    fn mark_pushed(
        &mut self,
        vault: &Uuid,
        item: &Uuid,
        pushed_payload: &[u8],
        rev: u64,
        seq: u64,
    ) -> StoreResult<()>;
    /// Queues an item the server no longer has for upload as a create.
    fn mark_for_upload(&mut self, vault: &Uuid, item: &Uuid) -> StoreResult<()>;
    fn save_conflict(
        &mut self,
        vault: &Uuid,
        loser: &ItemRecord,
        winning_rev: u64,
    ) -> StoreResult<()>;

    // Team vaults (`docs/teams.md`). A store without them keeps no team vaults.

    /// Vaults this account holds as a team member rather than as their owner.
    fn team_vault_ids(&self) -> StoreResult<Vec<Uuid>> {
        Ok(Vec::new())
    }
    /// The highest key epoch accepted for a team vault, or `0`.
    fn team_epoch(&self, _vault: &Uuid) -> StoreResult<u64> {
        Ok(0)
    }
    fn set_team_epoch(&mut self, _vault: &Uuid, _epoch: u64) -> StoreResult<()> {
        Err(NO_TEAMS.to_owned())
    }
    /// Seals everything held for the vault again under the key in `wrapped_vault_key`, and
    /// starts its pull again from `0`.
    fn rekey_vault(&mut self, _vault: &Uuid, _wrapped_vault_key: &[u8]) -> StoreResult<()> {
        Err(NO_TEAMS.to_owned())
    }
    /// Records this member's role in a team vault, `editor` or `viewer`.
    fn set_vault_role(&mut self, _vault: &Uuid, _role: &str) -> StoreResult<()> {
        Ok(())
    }
    /// Forgets a team vault this account is no longer a member of.
    fn remove_vault(&mut self, _vault: &Uuid) -> StoreResult<()> {
        Err(NO_TEAMS.to_owned())
    }
}

const NO_TEAMS: &str = "this store does not keep team vaults";
