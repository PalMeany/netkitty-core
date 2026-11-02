use core::fmt;
use std::collections::{BTreeMap, HashMap};

use netkitty_crypto::{AccountKey, KdfParams, KdfPin, VaultKey, b64, random_uuid};
use netkitty_model::{
    ConflictRecord, Hlc, HlcClock, Item, ItemData, ItemRecord, VaultMeta, VaultSession, open_item,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::store::{RemoteVault, StoreResult, SyncStore, VaultUpload};

#[derive(Serialize, Deserialize)]
struct SavedVault {
    id: Uuid,
    #[serde(with = "b64::serde_bytes")]
    wrapped_vault_key: Vec<u8>,
    #[serde(with = "b64::serde_bytes")]
    wrapped_meta: Vec<u8>,
    role: String,
    cursor: u64,
    on_server: bool,
    #[serde(default)]
    last_full_pull_ms: u64,
    #[serde(default)]
    full_pull_progress: Option<String>,
    items: Vec<SavedItem>,
    conflicts: Vec<SavedConflict>,
}

#[derive(Serialize, Deserialize)]
struct SavedItem {
    id: Uuid,
    rev: u64,
    seq: u64,
    deleted: bool,
    #[serde(with = "b64::serde_bytes")]
    payload: Vec<u8>,
    updated_at: Option<String>,
    dirty: bool,
    #[serde(default)]
    base_hlc: Option<Hlc>,
}

#[derive(Serialize, Deserialize)]
struct SavedConflict {
    conflict_id: i64,
    item_id: Uuid,
    base_rev: u64,
    winning_rev: u64,
    #[serde(with = "b64::serde_bytes")]
    payload: Vec<u8>,
    recorded_at_ms: u64,
    /// States from before this say nothing, and most of them were this device's own write.
    #[serde(default = "local_lost_by_default")]
    local_lost: bool,
}

fn local_lost_by_default() -> bool {
    true
}

/// A serializable snapshot of a [`MemoryStore`]: envelopes and cursors only, so the web
/// client may keep it in IndexedDB. Contains no keys and no plaintext.
#[derive(Serialize, Deserialize)]
pub struct MemoryStoreState {
    account_id: Uuid,
    device_id: Uuid,
    vaults: Vec<SavedVault>,
    #[serde(default)]
    kdf_pin: Option<KdfPin>,
}

impl MemoryStoreState {
    /// The device this state belongs to, reused when a session resumes from it.
    pub fn device_id(&self) -> Uuid {
        self.device_id
    }

    /// What this device remembers of the account's KDF, to check at the next sign-in.
    pub fn kdf_pin(&self) -> Option<&KdfPin> {
        self.kdf_pin.as_ref()
    }
}

impl fmt::Debug for MemoryStoreState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryStoreState")
            .field("account_id", &self.account_id)
            .finish_non_exhaustive()
    }
}

struct Vault {
    wrapped_vault_key: Vec<u8>,
    wrapped_meta: Vec<u8>,
    role: String,
    cursor: u64,
    on_server: bool,
    last_full_pull_ms: u64,
    full_pull_progress: Option<String>,
    records: BTreeMap<Uuid, ItemRecord>,
    /// The version each pending edit was based on.
    edit_bases: HashMap<Uuid, Hlc>,
    conflicts: Vec<ConflictRecord>,
    session: VaultSession,
}

/// The local store where SQLite is not available: the web client, and tests. It follows
/// the same rules as `netkitty_store::Store`. Keys and decrypted items live here for the
/// session, and [`MemoryStore::lock`] is simply dropping the value.
pub struct MemoryStore {
    account_id: Uuid,
    device_id: Uuid,
    account_key: AccountKey,
    clock: HlcClock,
    vaults: HashMap<Uuid, Vault>,
    next_conflict: i64,
    now_ms: fn() -> u64,
    kdf_pin: Option<KdfPin>,
}

impl fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryStore")
            .field("account_id", &self.account_id)
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

fn err(error: impl fmt::Display) -> String {
    error.to_string()
}

impl MemoryStore {
    pub fn new(
        account_id: Uuid,
        device_id: Uuid,
        account_key: AccountKey,
        now_ms: fn() -> u64,
    ) -> Self {
        Self {
            account_id,
            device_id,
            account_key,
            clock: HlcClock::new(device_id.to_string()),
            vaults: HashMap::new(),
            next_conflict: 1,
            now_ms,
            kdf_pin: None,
        }
    }

    /// Restores a snapshot. Replay protection carries across sessions this way: items
    /// decrypt back into memory, so their HLCs are known again before any pull.
    pub fn restore(
        state: MemoryStoreState,
        account_key: AccountKey,
        now_ms: fn() -> u64,
    ) -> StoreResult<Self> {
        let mut store = Self::new(state.account_id, state.device_id, account_key, now_ms);
        store.kdf_pin = state.kdf_pin;
        for saved in state.vaults {
            let key = store
                .account_key
                .unwrap_vault_key(&store.account_id, &saved.id, &saved.wrapped_vault_key)
                .map_err(err)?;
            let mut session = VaultSession::new(saved.id, key);
            let mut records = BTreeMap::new();
            let mut edit_bases = HashMap::new();
            for item in saved.items {
                if let Some(base) = item.base_hlc {
                    edit_bases.insert(item.id, base);
                }
                let record = ItemRecord {
                    id: item.id,
                    rev: item.rev,
                    seq: item.seq,
                    deleted: item.deleted,
                    payload: item.payload,
                    updated_at: item.updated_at,
                    dirty: item.dirty,
                };
                session.load(&record, &mut store.clock);
                records.insert(record.id, record);
            }
            let conflicts: Vec<ConflictRecord> = saved
                .conflicts
                .into_iter()
                .map(|conflict| ConflictRecord {
                    conflict_id: conflict.conflict_id,
                    item_id: conflict.item_id,
                    base_rev: conflict.base_rev,
                    winning_rev: conflict.winning_rev,
                    payload: conflict.payload,
                    recorded_at_ms: conflict.recorded_at_ms,
                    local_lost: conflict.local_lost,
                })
                .collect();
            let highest = conflicts.iter().map(|c| c.conflict_id).max().unwrap_or(0);
            store.next_conflict = store.next_conflict.max(highest + 1);
            store.vaults.insert(
                saved.id,
                Vault {
                    wrapped_vault_key: saved.wrapped_vault_key,
                    wrapped_meta: saved.wrapped_meta,
                    role: saved.role,
                    cursor: saved.cursor,
                    on_server: saved.on_server,
                    last_full_pull_ms: saved.last_full_pull_ms,
                    full_pull_progress: saved.full_pull_progress,
                    records,
                    edit_bases,
                    conflicts,
                    session,
                },
            );
        }
        Ok(store)
    }

    /// Takes a snapshot of the envelopes and cursors.
    pub fn export(&self) -> MemoryStoreState {
        let vaults = self
            .vaults
            .iter()
            .map(|(id, vault)| SavedVault {
                id: *id,
                wrapped_vault_key: vault.wrapped_vault_key.clone(),
                wrapped_meta: vault.wrapped_meta.clone(),
                role: vault.role.clone(),
                cursor: vault.cursor,
                on_server: vault.on_server,
                last_full_pull_ms: vault.last_full_pull_ms,
                full_pull_progress: vault.full_pull_progress.clone(),
                items: vault
                    .records
                    .values()
                    .map(|record| SavedItem {
                        id: record.id,
                        rev: record.rev,
                        seq: record.seq,
                        deleted: record.deleted,
                        payload: record.payload.clone(),
                        updated_at: record.updated_at.clone(),
                        dirty: record.dirty,
                        base_hlc: vault.edit_bases.get(&record.id).cloned(),
                    })
                    .collect(),
                conflicts: vault
                    .conflicts
                    .iter()
                    .map(|conflict| SavedConflict {
                        conflict_id: conflict.conflict_id,
                        item_id: conflict.item_id,
                        base_rev: conflict.base_rev,
                        winning_rev: conflict.winning_rev,
                        payload: conflict.payload.clone(),
                        recorded_at_ms: conflict.recorded_at_ms,
                        local_lost: conflict.local_lost,
                    })
                    .collect(),
            })
            .collect();
        MemoryStoreState {
            account_id: self.account_id,
            device_id: self.device_id,
            vaults,
            kdf_pin: self.kdf_pin.clone(),
        }
    }

    pub fn kdf_pin(&self) -> Option<&KdfPin> {
        self.kdf_pin.as_ref()
    }

    pub fn set_kdf_pin(&mut self, pin: KdfPin) {
        self.kdf_pin = Some(pin);
    }

    /// Adds parameters this device is about to put in force.
    pub fn expect_kdf(&mut self, kdf: KdfParams) {
        if let Some(pin) = &mut self.kdf_pin {
            pin.expect(kdf);
        }
    }

    pub fn account_id(&self) -> Uuid {
        self.account_id
    }

    pub fn device_id(&self) -> Uuid {
        self.device_id
    }

    /// A copy of the account key, for a password change.
    pub fn account_key_copy(&self) -> AccountKey {
        self.account_key.duplicate()
    }

    /// Where new items go: the same choice as `netkitty_store::Store::primary_vault`. Reads
    /// have to cover every vault, because vaults do not merge.
    pub fn primary_vault_id(&self) -> Option<Uuid> {
        let owned = self
            .vaults
            .iter()
            .filter(|(_, vault)| vault.role == "owner")
            .map(|(id, _)| *id)
            .min();
        owned.or_else(|| self.vaults.keys().min().copied())
    }

    /// The vault holding an item, if any.
    pub fn vault_holding(&self, item: &Uuid) -> Option<Uuid> {
        self.sorted_vault_ids()
            .into_iter()
            .find(|id| self.vaults[id].records.contains_key(item))
    }

    /// The vault a kept conflict belongs to, if any.
    pub fn vault_of_conflict(&self, conflict_id: i64) -> Option<Uuid> {
        self.sorted_vault_ids().into_iter().find(|id| {
            self.vaults[id]
                .conflicts
                .iter()
                .any(|kept| kept.conflict_id == conflict_id)
        })
    }

    /// Every vault, in the order they are read.
    pub fn sorted_vault_ids(&self) -> Vec<Uuid> {
        let mut ids: Vec<Uuid> = self.vaults.keys().copied().collect();
        ids.sort();
        ids
    }

    pub fn session(&self, vault: &Uuid) -> StoreResult<&VaultSession> {
        Ok(&self.vault(vault)?.session)
    }

    fn vault(&self, vault: &Uuid) -> StoreResult<&Vault> {
        self.vaults
            .get(vault)
            .ok_or_else(|| "no such vault".to_owned())
    }

    fn vault_mut(&mut self, vault: &Uuid) -> StoreResult<&mut Vault> {
        self.vaults
            .get_mut(vault)
            .ok_or_else(|| "no such vault".to_owned())
    }

    fn stamp(&mut self) -> Hlc {
        let now = (self.now_ms)();
        self.clock.tick(now)
    }

    fn commit(&mut self, vault: &Uuid, record: ItemRecord, item: Item) -> StoreResult<Uuid> {
        let id = record.id;
        let target = self
            .vaults
            .get_mut(vault)
            .ok_or_else(|| "no such vault".to_owned())?;
        // The first edit since the last clean version sets this, and later ones keep it.
        if target.records.get(&id).is_some_and(|known| !known.dirty) {
            match target.session.get(&id) {
                Some(held) => target.edit_bases.insert(id, held.hlc.clone()),
                None => target.edit_bases.remove(&id),
            };
        }
        target.records.insert(id, record);
        target.session.accept(id, Some(item), &mut self.clock);
        Ok(id)
    }

    fn current(&self, vault: &Uuid, item: &Uuid) -> StoreResult<ItemRecord> {
        self.vault(vault)?
            .records
            .get(item)
            .cloned()
            .ok_or_else(|| "no such item".to_owned())
    }

    pub fn insert(&mut self, vault: &Uuid, data: &ItemData) -> StoreResult<Uuid> {
        let id = random_uuid().map_err(err)?;
        let hlc = self.stamp();
        let (record, item) = self
            .vault(vault)?
            .session
            .prepare_insert(id, data, hlc)
            .map_err(err)?;
        self.commit(vault, record, item)
    }

    pub fn update(&mut self, vault: &Uuid, item: &Uuid, data: &ItemData) -> StoreResult<()> {
        let current = self.current(vault, item)?;
        let hlc = self.stamp();
        let (record, opened) = self
            .vault(vault)?
            .session
            .prepare_update(&current, data, hlc)
            .map_err(err)?;
        self.commit(vault, record, opened).map(|_| ())
    }

    pub fn delete(&mut self, vault: &Uuid, item: &Uuid) -> StoreResult<()> {
        let current = self.current(vault, item)?;
        let hlc = self.stamp();
        let (record, opened) = self
            .vault(vault)?
            .session
            .prepare_delete(&current, hlc)
            .map_err(err)?;
        self.commit(vault, record, opened).map(|_| ())
    }

    pub fn conflicts(&self, vault: &Uuid) -> StoreResult<&[ConflictRecord]> {
        Ok(&self.vault(vault)?.conflicts)
    }

    /// Decrypts the version kept for a conflict.
    pub fn open_conflict(&self, vault: &Uuid, conflict: &ConflictRecord) -> StoreResult<Item> {
        let session = self.session(vault)?;
        open_item(session.key(), vault, &conflict.item_id, &conflict.payload).map_err(err)
    }

    pub fn dismiss_conflict(&mut self, vault: &Uuid, conflict_id: i64) -> StoreResult<()> {
        let conflicts = &mut self.vault_mut(vault)?.conflicts;
        let before = conflicts.len();
        conflicts.retain(|conflict| conflict.conflict_id != conflict_id);
        if conflicts.len() == before {
            return Err("no such conflict".to_owned());
        }
        Ok(())
    }

    /// Makes the kept version current again as a new write, then discards the conflict.
    pub fn restore_conflict(&mut self, vault: &Uuid, conflict_id: i64) -> StoreResult<()> {
        let conflict = self
            .conflicts(vault)?
            .iter()
            .find(|conflict| conflict.conflict_id == conflict_id)
            .cloned()
            .ok_or_else(|| "no such conflict".to_owned())?;
        let restored = self.open_conflict(vault, &conflict)?;
        let current = self.current(vault, &conflict.item_id)?;
        let hlc = self.stamp();
        let (record, item) = self
            .vault(vault)?
            .session
            .prepare_restore(&current, &restored, hlc)
            .map_err(err)?;
        self.commit(vault, record, item)?;
        self.dismiss_conflict(vault, conflict_id)
    }

    fn create_vault_entry(&mut self) -> StoreResult<VaultUpload> {
        let id = random_uuid().map_err(err)?;
        let key = VaultKey::generate().map_err(err)?;
        let wrapped_vault_key = self
            .account_key
            .wrap_vault_key(&self.account_id, &id, &key)
            .map_err(err)?;
        let meta = VaultMeta::personal().encode().map_err(err)?;
        let wrapped_meta = key.seal_meta(&id, &meta).map_err(err)?;
        self.vaults.insert(
            id,
            Vault {
                wrapped_vault_key: wrapped_vault_key.clone(),
                wrapped_meta: wrapped_meta.clone(),
                role: "owner".to_owned(),
                cursor: 0,
                on_server: false,
                last_full_pull_ms: 0,
                full_pull_progress: None,
                records: BTreeMap::new(),
                edit_bases: HashMap::new(),
                conflicts: Vec::new(),
                session: VaultSession::new(id, key),
            },
        );
        Ok(VaultUpload {
            id,
            wrapped_vault_key,
            wrapped_meta,
        })
    }
}

impl SyncStore for MemoryStore {
    fn vault_ids(&self) -> StoreResult<Vec<Uuid>> {
        let mut ids: Vec<Uuid> = self.vaults.keys().copied().collect();
        ids.sort();
        Ok(ids)
    }

    fn vaults_to_upload(&self) -> StoreResult<Vec<VaultUpload>> {
        Ok(self
            .vaults
            .iter()
            .filter(|(_, vault)| !vault.on_server)
            .map(|(id, vault)| VaultUpload {
                id: *id,
                wrapped_vault_key: vault.wrapped_vault_key.clone(),
                wrapped_meta: vault.wrapped_meta.clone(),
            })
            .collect())
    }

    fn mark_vault_on_server(&mut self, vault: &Uuid) -> StoreResult<()> {
        self.vault_mut(vault)?.on_server = true;
        Ok(())
    }

    fn add_vault(&mut self, vault: RemoteVault) -> StoreResult<bool> {
        let summary = vault.summary;
        let key = self.account_key.unwrap_vault_key(
            &self.account_id,
            &summary.id,
            &summary.wrapped_vault_key,
        );
        let Ok(key) = key else {
            return Ok(false);
        };
        self.vaults.insert(
            summary.id,
            Vault {
                wrapped_vault_key: summary.wrapped_vault_key,
                wrapped_meta: summary.wrapped_meta,
                role: summary.role,
                cursor: 0,
                on_server: true,
                last_full_pull_ms: 0,
                full_pull_progress: None,
                records: BTreeMap::new(),
                edit_bases: HashMap::new(),
                conflicts: Vec::new(),
                session: VaultSession::new(summary.id, key),
            },
        );
        Ok(true)
    }

    fn create_personal_vault(&mut self) -> StoreResult<VaultUpload> {
        self.create_vault_entry()
    }

    fn vault_key(&self, vault: &Uuid) -> StoreResult<VaultKey> {
        Ok(self.vault(vault)?.session.key().duplicate())
    }

    fn now_ms(&self) -> u64 {
        (self.now_ms)()
    }

    fn last_full_pull_ms(&self, vault: &Uuid) -> StoreResult<u64> {
        Ok(self.vault(vault)?.last_full_pull_ms)
    }

    fn set_last_full_pull_ms(&mut self, vault: &Uuid, at_ms: u64) -> StoreResult<()> {
        self.vault_mut(vault)?.last_full_pull_ms = at_ms;
        Ok(())
    }

    fn full_pull_progress(&self, vault: &Uuid) -> StoreResult<Option<String>> {
        Ok(self.vault(vault)?.full_pull_progress.clone())
    }

    fn set_full_pull_progress(&mut self, vault: &Uuid, progress: Option<&str>) -> StoreResult<()> {
        self.vault_mut(vault)?.full_pull_progress = progress.map(str::to_owned);
        Ok(())
    }

    fn cursor(&self, vault: &Uuid) -> StoreResult<u64> {
        Ok(self.vault(vault)?.cursor)
    }

    fn set_cursor(&mut self, vault: &Uuid, cursor: u64) -> StoreResult<()> {
        self.vault_mut(vault)?.cursor = cursor;
        Ok(())
    }

    fn max_seq(&self, vault: &Uuid) -> StoreResult<u64> {
        let records = self.vault(vault)?.records.values();
        Ok(records.map(|record| record.seq).max().unwrap_or(0))
    }

    fn record(&self, vault: &Uuid, item: &Uuid) -> StoreResult<Option<ItemRecord>> {
        Ok(self.vault(vault)?.records.get(item).cloned())
    }

    fn item_ids(&self, vault: &Uuid) -> StoreResult<Vec<Uuid>> {
        Ok(self.vault(vault)?.records.keys().copied().collect())
    }

    fn pending(&self, vault: &Uuid) -> StoreResult<Vec<ItemRecord>> {
        Ok(self
            .vault(vault)?
            .records
            .values()
            .filter(|record| record.dirty)
            .cloned()
            .collect())
    }

    fn edit_base(&self, vault: &Uuid, item: &Uuid) -> StoreResult<Option<Hlc>> {
        Ok(self.vault(vault)?.edit_bases.get(item).cloned())
    }

    fn apply_remote(
        &mut self,
        vault: &Uuid,
        record: &ItemRecord,
        item: Option<Item>,
    ) -> StoreResult<()> {
        let target = self
            .vaults
            .get_mut(vault)
            .ok_or_else(|| "no such vault".to_owned())?;
        target.edit_bases.remove(&record.id);
        target.records.insert(record.id, record.clone());
        target.session.accept(record.id, item, &mut self.clock);
        Ok(())
    }

    fn rebase(&mut self, vault: &Uuid, item: &Uuid, rev: u64, seq: u64) -> StoreResult<()> {
        if let Some(record) = self.vault_mut(vault)?.records.get_mut(item) {
            record.rev = rev;
            record.seq = seq;
        }
        Ok(())
    }

    fn mark_pushed(
        &mut self,
        vault: &Uuid,
        item: &Uuid,
        pushed_payload: &[u8],
        rev: u64,
        seq: u64,
    ) -> StoreResult<()> {
        let target = self.vault_mut(vault)?;
        if let Some(record) = target.records.get_mut(item) {
            record.rev = rev;
            record.seq = seq;
            if record.payload == pushed_payload {
                record.dirty = false;
                target.edit_bases.remove(item);
            }
        }
        Ok(())
    }

    fn mark_for_upload(&mut self, vault: &Uuid, item: &Uuid) -> StoreResult<()> {
        let target = self.vault_mut(vault)?;
        if let Some(record) = target.records.get_mut(item) {
            record.rev = 0;
            record.seq = 0;
            record.dirty = true;
            if let Some(held) = target.session.get(item) {
                target
                    .edit_bases
                    .entry(*item)
                    .or_insert_with(|| held.hlc.clone());
            }
        }
        Ok(())
    }

    fn save_conflict(
        &mut self,
        vault: &Uuid,
        loser: &ItemRecord,
        winning_rev: u64,
    ) -> StoreResult<()> {
        let conflict_id = self.next_conflict;
        self.next_conflict += 1;
        let recorded_at_ms = (self.now_ms)();
        self.vault_mut(vault)?.conflicts.push(ConflictRecord {
            conflict_id,
            item_id: loser.id,
            base_rev: loser.rev,
            winning_rev,
            payload: loser.payload.clone(),
            recorded_at_ms,
            local_lost: loser.dirty,
        });
        Ok(())
    }
}
