//! Team vaults on this device: a new key after a rotation, the highest key epoch seen, and
//! removal once the account is no longer a member (`docs/teams.md`).

use netkitty_model::{ItemData, VaultSession};
use rusqlite::params;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{KEY_FULL_PULL_PREFIX, KEY_FULL_PULL_PROGRESS_PREFIX, Store};
use crate::{Result, StoreError};

const KEY_TEAM_EPOCH_PREFIX: &str = "team_epoch:";
/// On a personal host: the team copies made of it, as `{ "vault_id", "item_id" }` objects.
pub const SHARED_COPIES_FIELD: &str = "shared_copies";

/// What [`Store::share_host`] made in the team vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedHost {
    pub host_id: Uuid,
    pub identity_id: Option<Uuid>,
    pub ssh_key_id: Option<Uuid>,
}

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

    /// Records a team member's current role in a vault, `editor` or `viewer`, after it
    /// changed on the server. A personal vault is refused.
    pub fn set_vault_role(&mut self, vault_id: &Uuid, role: &str) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE vaults SET role = ?2 WHERE id = ?1 AND role <> 'owner'",
            params![vault_id.to_string(), role],
        )?;
        if changed == 0 {
            return Err(StoreError::UnknownVault);
        }
        Ok(())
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

    fn typed(&self, vault_id: &Uuid, item_id: &Uuid) -> Result<Option<ItemData>> {
        let session = self.session(vault_id)?;
        match session.get(item_id) {
            Some(item) if !item.deleted => Ok(item.typed()?),
            _ => Ok(None),
        }
    }

    /// Copies a host into a team vault (`docs/teams.md`, Share a host), with its identity and
    /// that identity's SSH key as new items. Without credentials, the identity keeps only its
    /// label and username, and the proxy loses its password. References into the personal
    /// vault (group, jump hosts, startup snippet) are left out. The personal host records the
    /// copy under `shared_copies`; the copy is an ordinary team item from then on.
    pub fn share_host(
        &mut self,
        host_id: &Uuid,
        team_vault: &Uuid,
        with_credentials: bool,
    ) -> Result<SharedHost> {
        let from = self
            .vault_holding(host_id)?
            .ok_or(StoreError::UnknownItem)?;
        self.session(team_vault)?;
        let Some(ItemData::Host(mut original)) = self.typed(&from, host_id)? else {
            return Err(StoreError::UnknownItem);
        };
        let mut copy = original.clone();
        copy.group_id = None;
        copy.jump_host_ids.clear();
        copy.startup_snippet_id = None;
        copy.extra.remove(SHARED_COPIES_FIELD);
        if !with_credentials && let Some(proxy) = copy.proxy.as_mut() {
            proxy.password = None;
        }

        let identity = match original.identity_id {
            Some(id) => match self.typed(&from, &id)? {
                Some(ItemData::Identity(identity)) => Some(identity),
                _ => None,
            },
            None => None,
        };
        let mut shared = SharedHost {
            host_id: Uuid::nil(),
            identity_id: None,
            ssh_key_id: None,
        };
        copy.identity_id = None;
        if let Some(mut identity) = identity {
            let key = match identity.ssh_key_id.filter(|_| with_credentials) {
                Some(id) => match self.typed(&from, &id)? {
                    Some(ItemData::SshKey(key)) => Some(key),
                    _ => None,
                },
                None => None,
            };
            identity.ssh_key_id = None;
            if let Some(key) = key {
                let id = self.insert(team_vault, &ItemData::SshKey(key))?;
                identity.ssh_key_id = Some(id);
                shared.ssh_key_id = Some(id);
            }
            if !with_credentials {
                identity.password = None;
            }
            let id = self.insert(team_vault, &ItemData::Identity(identity))?;
            copy.identity_id = Some(id);
            shared.identity_id = Some(id);
        }
        shared.host_id = self.insert(team_vault, &ItemData::Host(copy))?;

        let link = json!({ "vault_id": team_vault, "item_id": shared.host_id });
        match original.extra.get_mut(SHARED_COPIES_FIELD) {
            Some(Value::Array(copies)) => copies.push(link),
            _ => {
                original
                    .extra
                    .insert(SHARED_COPIES_FIELD.to_owned(), Value::Array(vec![link]));
            }
        }
        self.update(&from, host_id, &ItemData::Host(original))?;
        Ok(shared)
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
    fn sharing_a_host_copies_what_it_needs_and_links_back() {
        use netkitty_model::{HostProxy, Identity, SshKey};

        let mut store = Store::open_in_memory().unwrap();
        let local = store
            .create_local(&AccountKey::generate().unwrap())
            .unwrap();
        let personal = local.vault_id;
        let team = team_vault(&mut store, &VaultKey::generate().unwrap());
        let key_id = store
            .insert(
                &personal,
                &ItemData::SshKey(SshKey {
                    label: "deploy".into(),
                    algorithm: "ed25519".into(),
                    public_openssh: "ssh-ed25519 AAAA".into(),
                    private_openssh: "-----BEGIN OPENSSH PRIVATE KEY-----".into(),
                    passphrase: None,
                    fingerprint_sha256: "SHA256:x".into(),
                    certificate_openssh: None,
                    extra: Default::default(),
                }),
            )
            .unwrap();
        let identity_id = store
            .insert(
                &personal,
                &ItemData::Identity(Identity {
                    label: "ops".into(),
                    username: "root".into(),
                    password: Some("hunter2".into()),
                    ssh_key_id: Some(key_id),
                    extra: Default::default(),
                }),
            )
            .unwrap();
        let mut host = Host::new("db", "192.0.2.1");
        host.identity_id = Some(identity_id);
        host.group_id = Some(Uuid::from_u128(9));
        host.jump_host_ids = vec![Uuid::from_u128(10)];
        host.proxy = Some(Box::new(HostProxy {
            kind: "socks5".into(),
            host: "proxy".into(),
            port: 1080,
            username: Some("u".into()),
            password: Some("p".into()),
            extra: Default::default(),
        }));
        let host_id = store.insert(&personal, &ItemData::Host(host)).unwrap();

        let typed =
            |store: &Store, vault: &Uuid, id: &Uuid| store.typed(vault, id).unwrap().unwrap();

        let bare = store.share_host(&host_id, &team, false).unwrap();
        assert!(bare.ssh_key_id.is_none());
        let ItemData::Host(copy) = typed(&store, &team, &bare.host_id) else {
            panic!()
        };
        assert_eq!(copy.label, "db");
        assert_eq!(copy.identity_id, bare.identity_id);
        assert!(copy.group_id.is_none() && copy.jump_host_ids.is_empty());
        assert!(copy.proxy.as_ref().unwrap().password.is_none());
        let ItemData::Identity(identity) = typed(&store, &team, &bare.identity_id.unwrap()) else {
            panic!()
        };
        assert_eq!(identity.username, "root");
        assert!(identity.password.is_none() && identity.ssh_key_id.is_none());

        let full = store.share_host(&host_id, &team, true).unwrap();
        let ItemData::Identity(identity) = typed(&store, &team, &full.identity_id.unwrap()) else {
            panic!()
        };
        assert_eq!(identity.password.as_deref(), Some("hunter2"));
        assert_eq!(identity.ssh_key_id, full.ssh_key_id);
        let ItemData::SshKey(key) = typed(&store, &team, &full.ssh_key_id.unwrap()) else {
            panic!()
        };
        assert_eq!(key.label, "deploy");
        let ItemData::Host(copy) = typed(&store, &team, &full.host_id) else {
            panic!()
        };
        assert_eq!(copy.proxy.as_ref().unwrap().password.as_deref(), Some("p"));
        assert!(!copy.extra.contains_key(SHARED_COPIES_FIELD));

        let ItemData::Host(original) = typed(&store, &personal, &host_id) else {
            panic!()
        };
        let links = original.extra[SHARED_COPIES_FIELD].as_array().unwrap();
        assert_eq!(links.len(), 2);
        assert_eq!(links[1]["item_id"], full.host_id.to_string());
        assert_eq!(links[1]["vault_id"], team.to_string());
        assert_eq!(
            original.group_id,
            Some(Uuid::from_u128(9)),
            "the original is untouched"
        );

        assert!(
            store.share_host(&identity_id, &team, true).is_err(),
            "only hosts"
        );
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
        store.set_vault_role(&vault, "viewer").unwrap();
        let role = |store: &Store, id: &Uuid| {
            store
                .vaults()
                .unwrap()
                .into_iter()
                .find(|row| row.id == *id)
                .unwrap()
                .role
        };
        assert_eq!(role(&store, &vault), "viewer");
        assert!(store.set_vault_role(&local.vault_id, "viewer").is_err());
        assert_eq!(role(&store, &local.vault_id), "owner");

        assert!(store.remove_vault(&local.vault_id).is_err());
        store.remove_vault(&vault).unwrap();
        assert!(store.session(&vault).is_err());
        assert!(store.vaults().unwrap().iter().all(|row| row.id != vault));
        assert_eq!(store.team_epoch(&vault).unwrap(), 0);
        assert!(store.records(&vault).unwrap().is_empty());
    }
}
