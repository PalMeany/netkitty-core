use netkitty_crypto::VaultKey;
use netkitty_model::{Hlc, Item, ItemRecord};
use netkitty_store::{Store, VaultRow};
use uuid::Uuid;

use crate::store::{RemoteVault, StoreResult, SyncStore, VaultUpload};

fn err(error: netkitty_store::StoreError) -> String {
    error.to_string()
}

impl SyncStore for Store {
    fn vault_ids(&self) -> StoreResult<Vec<Uuid>> {
        Ok(self
            .vaults()
            .map_err(err)?
            .into_iter()
            .map(|row| row.id)
            .collect())
    }

    fn vaults_to_upload(&self) -> StoreResult<Vec<VaultUpload>> {
        Ok(self
            .vaults()
            .map_err(err)?
            .into_iter()
            .filter(|row| !row.on_server)
            .map(|row| VaultUpload {
                id: row.id,
                wrapped_vault_key: row.wrapped_vault_key,
                wrapped_meta: row.wrapped_meta,
            })
            .collect())
    }

    fn mark_vault_on_server(&mut self, vault: &Uuid) -> StoreResult<()> {
        Store::mark_vault_on_server(self, vault).map_err(err)
    }

    fn add_vault(&mut self, vault: RemoteVault) -> StoreResult<bool> {
        let summary = vault.summary;
        let added = Store::add_vault(
            self,
            &VaultRow {
                id: summary.id,
                wrapped_vault_key: summary.wrapped_vault_key,
                wrapped_meta: summary.wrapped_meta,
                role: summary.role,
                cursor: 0,
                on_server: true,
            },
        );
        match added {
            Ok(()) => Ok(true),
            Err(netkitty_store::StoreError::Crypto(_)) => Ok(false),
            Err(error) => Err(err(error)),
        }
    }

    fn create_personal_vault(&mut self) -> StoreResult<VaultUpload> {
        let row = Store::create_personal_vault(self).map_err(err)?;
        Ok(VaultUpload {
            id: row.id,
            wrapped_vault_key: row.wrapped_vault_key,
            wrapped_meta: row.wrapped_meta,
        })
    }

    fn vault_key(&self, vault: &Uuid) -> StoreResult<VaultKey> {
        Ok(self.session(vault).map_err(err)?.key().duplicate())
    }

    fn now_ms(&self) -> u64 {
        Store::now_ms(self)
    }

    fn last_full_pull_ms(&self, vault: &Uuid) -> StoreResult<u64> {
        Store::last_full_pull_ms(self, vault).map_err(err)
    }

    fn set_last_full_pull_ms(&mut self, vault: &Uuid, at_ms: u64) -> StoreResult<()> {
        Store::set_last_full_pull_ms(self, vault, at_ms).map_err(err)
    }

    fn full_pull_progress(&self, vault: &Uuid) -> StoreResult<Option<String>> {
        Store::full_pull_progress(self, vault).map_err(err)
    }

    fn set_full_pull_progress(&mut self, vault: &Uuid, progress: Option<&str>) -> StoreResult<()> {
        Store::set_full_pull_progress(self, vault, progress).map_err(err)
    }

    fn cursor(&self, vault: &Uuid) -> StoreResult<u64> {
        Store::cursor(self, vault).map_err(err)
    }

    fn set_cursor(&mut self, vault: &Uuid, cursor: u64) -> StoreResult<()> {
        Store::set_cursor(self, vault, cursor).map_err(err)
    }

    fn max_seq(&self, vault: &Uuid) -> StoreResult<u64> {
        Store::max_seq(self, vault).map_err(err)
    }

    fn record(&self, vault: &Uuid, item: &Uuid) -> StoreResult<Option<ItemRecord>> {
        Store::record(self, vault, item).map_err(err)
    }

    fn item_ids(&self, vault: &Uuid) -> StoreResult<Vec<Uuid>> {
        Ok(self
            .records(vault)
            .map_err(err)?
            .into_iter()
            .map(|record| record.id)
            .collect())
    }

    fn pending(&self, vault: &Uuid) -> StoreResult<Vec<ItemRecord>> {
        Store::pending(self, vault).map_err(err)
    }

    fn edit_base(&self, vault: &Uuid, item: &Uuid) -> StoreResult<Option<Hlc>> {
        Store::edit_base(self, vault, item).map_err(err)
    }

    fn apply_remote(
        &mut self,
        vault: &Uuid,
        record: &ItemRecord,
        item: Option<Item>,
    ) -> StoreResult<()> {
        Store::apply_remote(self, vault, record, item).map_err(err)
    }

    fn rebase(&mut self, vault: &Uuid, item: &Uuid, rev: u64, seq: u64) -> StoreResult<()> {
        Store::rebase(self, vault, item, rev, seq).map_err(err)
    }

    fn mark_pushed(
        &mut self,
        vault: &Uuid,
        item: &Uuid,
        pushed_payload: &[u8],
        rev: u64,
        seq: u64,
    ) -> StoreResult<()> {
        Store::mark_pushed(self, vault, item, pushed_payload, rev, seq).map_err(err)
    }

    fn mark_for_upload(&mut self, vault: &Uuid, item: &Uuid) -> StoreResult<()> {
        Store::mark_for_upload(self, vault, item).map_err(err)
    }

    fn save_conflict(
        &mut self,
        vault: &Uuid,
        loser: &ItemRecord,
        winning_rev: u64,
    ) -> StoreResult<()> {
        Store::save_conflict(self, vault, loser, winning_rev).map_err(err)
    }

    fn team_vault_ids(&self) -> StoreResult<Vec<Uuid>> {
        Ok(self
            .vaults()
            .map_err(err)?
            .into_iter()
            .filter(|row| row.role != "owner")
            .map(|row| row.id)
            .collect())
    }

    fn team_epoch(&self, vault: &Uuid) -> StoreResult<u64> {
        Store::team_epoch(self, vault).map_err(err)
    }

    fn set_team_epoch(&mut self, vault: &Uuid, epoch: u64) -> StoreResult<()> {
        Store::set_team_epoch(self, vault, epoch).map_err(err)
    }

    fn rekey_vault(&mut self, vault: &Uuid, wrapped_vault_key: &[u8]) -> StoreResult<()> {
        Store::rekey_vault(self, vault, wrapped_vault_key).map_err(err)
    }

    fn set_vault_role(&mut self, vault: &Uuid, role: &str) -> StoreResult<()> {
        Store::set_vault_role(self, vault, role).map_err(err)
    }

    fn remove_vault(&mut self, vault: &Uuid) -> StoreResult<()> {
        Store::remove_vault(self, vault).map_err(err)
    }
}
