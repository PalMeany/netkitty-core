//! Team vaults on this device: a new key after a rotation, the highest key epoch seen, and
//! removal once the account is no longer a member (`docs/teams.md`).

use netkitty_model::VaultSession;
use rusqlite::params;
use uuid::Uuid;

use super::{KEY_FULL_PULL_PREFIX, KEY_FULL_PULL_PROGRESS_PREFIX, Store};
use crate::{Result, StoreError};

const KEY_TEAM_EPOCH_PREFIX: &str = "team_epoch:";

impl Store {
    /// The highest key epoch this device accepted for a team vault, or `0`.
    pub fn team_epoch(&self, vault_id: &Uuid) -> Result<u64> {
        let value = self.meta_get(&format!("{KEY_TEAM_EPOCH_PREFIX}{vault_id}"))?;
        Ok(value.and_then(|value| value.parse().ok()).unwrap_or(0))
    }

    pub fn set_team_epoch(&mut self, vault_id: &Uuid, epoch: u64) -> Result<()> {
        self.meta_set(
            &format!("{KEY_TEAM_EPOCH_PREFIX}{vault_id}"),
            &epoch.to_string(),
        )
    }

    /// Replaces a vault's key after a rotation. Every local envelope, pending writes and kept
    /// conflicts included, is opened under the old key and sealed again under the new one,
    /// and the vault is pulled again from `0`. An envelope that did not open before stays as
    /// it is. `wrapped_vault_key` is the new key under this account's key, and must open.
    pub fn rekey_vault(&mut self, vault_id: &Uuid, wrapped_vault_key: &[u8]) -> Result<()> {
        let (old_key, new_key) = {
            let state = self.state()?;
            let new_key = state.account_key.unwrap_vault_key(
                &state.account_id,
                vault_id,
                wrapped_vault_key,
            )?;
            (self.session(vault_id)?.key().duplicate(), new_key)
        };
        let records = self.load_records(vault_id)?;
        let conflicts = self.conflicts(vault_id)?;

        let tx = self.conn.unchecked_transaction()?;
        let vault = vault_id.to_string();
        for record in &records {
            let Ok(plaintext) = old_key.open_item(vault_id, &record.id, &record.payload) else {
                continue;
            };
            let payload = if record.deleted {
                new_key.seal_tombstone(vault_id, &record.id, &plaintext)?
            } else {
                new_key.seal_item(vault_id, &record.id, &plaintext)?
            };
            tx.execute(
                "UPDATE items SET payload = ?3 WHERE vault_id = ?1 AND id = ?2",
                params![vault, record.id.to_string(), payload],
            )?;
        }
        for kept in &conflicts {
            let Ok(plaintext) = old_key.open_item(vault_id, &kept.item_id, &kept.payload) else {
                continue;
            };
            let payload = new_key.seal_item(vault_id, &kept.item_id, &plaintext)?;
            tx.execute(
                "UPDATE conflicts SET payload = ?2 WHERE id = ?1",
                params![kept.conflict_id, payload],
            )?;
        }
        tx.execute(
            "UPDATE vaults SET wrapped_vault_key = ?2, cursor = 0 WHERE id = ?1",
            params![vault, wrapped_vault_key],
        )?;
        tx.execute(
            "DELETE FROM meta WHERE key IN (?1, ?2)",
            params![
                format!("{KEY_FULL_PULL_PREFIX}{vault_id}"),
                format!("{KEY_FULL_PULL_PROGRESS_PREFIX}{vault_id}"),
            ],
        )?;
        tx.commit()?;
        self.reload_session(vault_id, new_key)
    }

    fn reload_session(&mut self, vault_id: &Uuid, key: netkitty_crypto::VaultKey) -> Result<()> {
        let records = self.load_records(vault_id)?;
        let state = self.state_mut()?;
        let mut session = VaultSession::new(*vault_id, key);
        for record in &records {
            session.load(record, &mut state.clock);
        }
        state.vaults.insert(*vault_id, session);
        Ok(())
    }

    /// Drops a vault and everything in it from this device, for a team the account left or
    /// was removed from. Personal vaults are refused.
    pub fn remove_vault(&mut self, vault_id: &Uuid) -> Result<()> {
        let row = self
            .vaults()?
            .into_iter()
            .find(|row| row.id == *vault_id)
            .ok_or(StoreError::UnknownVault)?;
        if row.role == "owner" {
            return Err(StoreError::UnknownVault);
        }
        let vault = vault_id.to_string();
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM items WHERE vault_id = ?1", [&vault])?;
        tx.execute("DELETE FROM conflicts WHERE vault_id = ?1", [&vault])?;
        tx.execute("DELETE FROM vaults WHERE id = ?1", [&vault])?;
        tx.execute(
            "DELETE FROM meta WHERE key IN (?1, ?2, ?3)",
            params![
                format!("{KEY_FULL_PULL_PREFIX}{vault_id}"),
                format!("{KEY_FULL_PULL_PROGRESS_PREFIX}{vault_id}"),
                format!("{KEY_TEAM_EPOCH_PREFIX}{vault_id}"),
            ],
        )?;
        tx.commit()?;
        if let Some(state) = self.unlocked.as_mut() {
            state.vaults.remove(vault_id);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use netkitty_crypto::{AccountKey, VaultKey};
    use netkitty_model::{Host, ItemData, Visibility};

    use super::*;
    use crate::VaultRow;

    fn team_vault(store: &mut Store, key: &VaultKey) -> Uuid {
        let account_key = store.account_key().unwrap();
        let account_id = store.account_id().unwrap().unwrap();
        let id = netkitty_crypto::random_uuid().unwrap();
        store
            .add_vault(&VaultRow {
                id,
                wrapped_vault_key: account_key.wrap_vault_key(&account_id, &id, key).unwrap(),
                wrapped_meta: key
                    .seal_meta(&id, b"{\"schema\":1,\"name\":\"Ops\"}")
                    .unwrap(),
                role: "editor".to_owned(),
                cursor: 7,
                on_server: true,
            })
            .unwrap();
        id
    }

    fn label(store: &Store, vault: &Uuid, id: &Uuid) -> Option<String> {
        let session = store.session(vault).unwrap();
        let item = session.get(id)?;
        if item.visibility() != Visibility::Visible {
            return None;
        }
        match item.typed() {
            Ok(Some(ItemData::Host(host))) => Some(host.label.clone()),
            _ => None,
        }
    }

    #[test]
    fn rekeying_re_seals_everything_and_restarts_the_pull() {
        let mut store = Store::open_in_memory().unwrap();
        store
            .create_local(&AccountKey::generate().unwrap())
            .unwrap();
        let old_key = VaultKey::generate().unwrap();
        let vault = team_vault(&mut store, &old_key);
        let kept = store
            .insert(&vault, &ItemData::Host(Host::new("db", "192.0.2.1")))
            .unwrap();
        let gone = store
            .insert(&vault, &ItemData::Host(Host::new("old", "192.0.2.2")))
            .unwrap();
        store.delete(&vault, &gone).unwrap();
        store.set_cursor(&vault, 9).unwrap();

        let new_key = VaultKey::generate().unwrap();
        let account_key = store.account_key().unwrap();
        let account_id = store.account_id().unwrap().unwrap();
        let wrapped = account_key
            .wrap_vault_key(&account_id, &vault, &new_key)
            .unwrap();
        store.rekey_vault(&vault, &wrapped).unwrap();

        assert_eq!(store.cursor(&vault).unwrap(), 0);
        assert_eq!(label(&store, &vault, &kept).as_deref(), Some("db"));
        for record in store.records(&vault).unwrap() {
            assert!(
                new_key
                    .open_item(&vault, &record.id, &record.payload)
                    .is_ok()
            );
            assert!(
                old_key
                    .open_item(&vault, &record.id, &record.payload)
                    .is_err()
            );
            assert!(record.dirty, "local writes stay pending");
        }
        // The new key survives a lock.
        store.lock();
        store.unlock(&account_key).unwrap();
        assert_eq!(label(&store, &vault, &kept).as_deref(), Some("db"));

        // A key that does not open under this account is refused, and nothing changes.
        let stranger = AccountKey::generate().unwrap();
        let bad = stranger
            .wrap_vault_key(&account_id, &vault, &VaultKey::generate().unwrap())
            .unwrap();
        assert!(store.rekey_vault(&vault, &bad).is_err());
        assert_eq!(label(&store, &vault, &kept).as_deref(), Some("db"));
    }

    #[test]
    fn team_vaults_can_be_removed_and_personal_ones_cannot() {
        let mut store = Store::open_in_memory().unwrap();
        let local = store
            .create_local(&AccountKey::generate().unwrap())
            .unwrap();
        let key = VaultKey::generate().unwrap();
        let vault = team_vault(&mut store, &key);
        store
            .insert(&vault, &ItemData::Host(Host::new("db", "192.0.2.1")))
            .unwrap();
        store.set_team_epoch(&vault, 3).unwrap();
        assert_eq!(store.team_epoch(&vault).unwrap(), 3);

        assert!(store.remove_vault(&local.vault_id).is_err());
        store.remove_vault(&vault).unwrap();
        assert!(store.session(&vault).is_err());
        assert!(store.vaults().unwrap().iter().all(|row| row.id != vault));
        assert_eq!(store.team_epoch(&vault).unwrap(), 0);
        assert!(store.records(&vault).unwrap().is_empty());
    }
}
