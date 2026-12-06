use core::fmt;
use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use netkitty_crypto::{AccountKey, CryptoError, KdfPin, VaultKey, random_uuid};
use netkitty_model::{
    ConflictRecord, HlcClock, Item, ItemData, ItemRecord, Result as ModelResult, VaultMeta,
    VaultSession, open_item,
};
use rusqlite::{Connection, OptionalExtension, Row, params};
use uuid::Uuid;

use crate::{Result, StoreError, schema};

const KEY_DEVICE: &str = "device_id";
const KEY_ACCOUNT: &str = "account_id";
const KEY_REGISTERED: &str = "registered";
const KEY_SERVER: &str = "server_url";
const KEY_EMAIL: &str = "email";
const KEY_KDF_PIN: &str = "kdf_pin";
const KEY_FULL_PULL_PREFIX: &str = "full_pull:";
const KEY_FULL_PULL_PROGRESS_PREFIX: &str = "full_pull_progress:";

const ITEM_COLUMNS: &str = "id, rev, seq, deleted, payload, updated_at, dirty";

/// IDs created for a first-run local vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalAccount {
    pub account_id: Uuid,
    pub vault_id: Uuid,
}

/// A vault as stored: all opaque, the same bytes the server holds.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultRow {
    pub id: Uuid,
    pub wrapped_vault_key: Vec<u8>,
    pub wrapped_meta: Vec<u8>,
    pub role: String,
    pub cursor: u64,
    /// The server knows this vault. False for a local vault before the first upload.
    pub on_server: bool,
}

impl fmt::Debug for VaultRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultRow")
            .field("id", &self.id)
            .field("role", &self.role)
            .field("cursor", &self.cursor)
            .field("on_server", &self.on_server)
            .finish_non_exhaustive()
    }
}

struct Unlocked {
    account_id: Uuid,
    account_key: AccountKey,
    clock: HlcClock,
    vaults: HashMap<Uuid, VaultSession>,
}

/// The local vault database. See the crate documentation.
pub struct Store {
    conn: Connection,
    device_id: Uuid,
    unlocked: Option<Unlocked>,
    now_ms: fn() -> u64,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store")
            .field("device_id", &self.device_id)
            .field("unlocked", &self.unlocked.is_some())
            .finish_non_exhaustive()
    }
}

/// Conflict IDs as a JSON array, for a query that keeps only these.
fn kept_ids(conflicts: &[(i64, Vec<u8>)]) -> String {
    let ids: Vec<String> = conflicts.iter().map(|(id, _)| id.to_string()).collect();
    format!("[{}]", ids.join(","))
}

fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

fn parse_uuid(text: &str) -> Result<Uuid> {
    text.parse()
        .map_err(|_| StoreError::Corrupt("invalid uuid"))
}

fn record_from_row(row: &Row<'_>) -> rusqlite::Result<(String, ItemRecord)> {
    let id: String = row.get(0)?;
    Ok((
        id,
        ItemRecord {
            id: Uuid::nil(),
            rev: row.get::<_, i64>(1)? as u64,
            seq: row.get::<_, i64>(2)? as u64,
            deleted: row.get(3)?,
            payload: row.get(4)?,
            updated_at: row.get(5)?,
            dirty: row.get(6)?,
        },
    ))
}

fn finish_record((id, mut record): (String, ItemRecord)) -> Result<ItemRecord> {
    record.id = parse_uuid(&id)?;
    Ok(record)
}

impl Store {
    /// Opens or creates the database at `path`, readable by the owner only.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Self::with_connection(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::with_connection(Connection::open_in_memory()?)
    }

    fn with_connection(mut conn: Connection) -> Result<Self> {
        schema::migrate(&mut conn)?;
        let stored: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                [KEY_DEVICE],
                |row| row.get(0),
            )
            .optional()?;
        let device_id = match stored {
            Some(text) => parse_uuid(&text)?,
            None => {
                let id = random_uuid()?;
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES (?1, ?2)",
                    params![KEY_DEVICE, id.to_string()],
                )?;
                id
            }
        };
        Ok(Self {
            conn,
            device_id,
            unlocked: None,
            now_ms: system_now_ms,
        })
    }

    /// Replaces the wall clock used for HLCs, for tests.
    pub fn set_clock(&mut self, now_ms: fn() -> u64) {
        self.now_ms = now_ms;
    }

    pub fn now_ms(&self) -> u64 {
        (self.now_ms)()
    }

    /// When a pull from `0` last finished for a vault, or `0` if none has.
    pub fn last_full_pull_ms(&self, vault_id: &Uuid) -> Result<u64> {
        let text = self.meta_get(&format!("{KEY_FULL_PULL_PREFIX}{vault_id}"))?;
        Ok(text.and_then(|text| text.parse().ok()).unwrap_or(0))
    }

    pub fn set_last_full_pull_ms(&mut self, vault_id: &Uuid, at_ms: u64) -> Result<()> {
        self.meta_set(
            &format!("{KEY_FULL_PULL_PREFIX}{vault_id}"),
            &at_ms.to_string(),
        )
    }

    /// Where an unfinished pull from `0` got to.
    pub fn full_pull_progress(&self, vault_id: &Uuid) -> Result<Option<String>> {
        self.meta_get(&format!("{KEY_FULL_PULL_PROGRESS_PREFIX}{vault_id}"))
    }

    pub fn set_full_pull_progress(
        &mut self,
        vault_id: &Uuid,
        progress: Option<&str>,
    ) -> Result<()> {
        let key = format!("{KEY_FULL_PULL_PROGRESS_PREFIX}{vault_id}");
        match progress {
            Some(progress) => self.meta_set(&key, progress),
            None => {
                self.conn
                    .execute("DELETE FROM meta WHERE key = ?1", [key])?;
                Ok(())
            }
        }
    }

    fn meta_get(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
                row.get(0)
            })
            .optional()?)
    }

    fn meta_set(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// This install's device ID, used in HLCs and as `device.id` on the server.
    pub fn device_id(&self) -> Uuid {
        self.device_id
    }

    pub fn account_id(&self) -> Result<Option<Uuid>> {
        self.meta_get(KEY_ACCOUNT)?
            .map(|text| parse_uuid(&text))
            .transpose()
    }

    /// True once this store belongs to an account known to a server.
    pub fn is_registered(&self) -> Result<bool> {
        Ok(self.meta_get(KEY_REGISTERED)?.as_deref() == Some("1"))
    }

    pub fn server_url(&self) -> Result<Option<String>> {
        self.meta_get(KEY_SERVER)
    }

    /// Remembers a server URL the user chose, before any account exists on it.
    pub fn set_server_url(&mut self, server_url: &str) -> Result<()> {
        self.meta_set(KEY_SERVER, server_url)
    }

    pub fn email(&self) -> Result<Option<String>> {
        self.meta_get(KEY_EMAIL)
    }

    /// Refuses when this vault belongs to an account a server knows, whether or not it is
    /// signed in. Registering reuses the vault's account ID, which that server already
    /// holds, so the user has to remove the vault from this device first. Only a sign-in
    /// or registration records the email, and deleting the account clears it again.
    pub fn check_can_register(&self) -> Result<()> {
        match self.email()? {
            Some(_) => Err(StoreError::LocalVaultExists),
            None => Ok(()),
        }
    }

    /// Records the account's server after registering or signing in. Nothing about the
    /// local vault changes: the same keys and envelopes stay in place.
    pub fn mark_registered(&mut self, server_url: &str, email: &str) -> Result<()> {
        self.meta_set(KEY_SERVER, server_url)?;
        self.meta_set(KEY_EMAIL, email)?;
        self.meta_set(KEY_REGISTERED, "1")
    }

    /// What this device remembers of the account's KDF. Signing out keeps it, because the
    /// next sign-in is what it protects.
    pub fn kdf_pin(&self) -> Result<Option<KdfPin>> {
        self.meta_get(KEY_KDF_PIN)?
            .map(|text| {
                serde_json::from_str(&text).map_err(|_| StoreError::Corrupt("unreadable KDF pin"))
            })
            .transpose()
    }

    pub fn set_kdf_pin(&mut self, pin: &KdfPin) -> Result<()> {
        let text =
            serde_json::to_string(pin).map_err(|_| StoreError::Corrupt("unwritable KDF pin"))?;
        self.meta_set(KEY_KDF_PIN, &text)
    }

    /// Forgets the pin, so that the next sign-in takes what the server offers. This is the
    /// user's call, after they confirm a change they made elsewhere.
    pub fn clear_kdf_pin(&mut self) -> Result<()> {
        self.conn
            .execute("DELETE FROM meta WHERE key = ?1", [KEY_KDF_PIN])?;
        Ok(())
    }

    /// Records a sign-out. The vault stays usable offline, and signing in again resumes.
    pub fn mark_signed_out(&mut self) -> Result<()> {
        self.conn
            .execute("DELETE FROM meta WHERE key = ?1", [KEY_REGISTERED])?;
        Ok(())
    }

    /// Forgets everything about the server after the account was deleted there. The
    /// local vault keeps working, and registering again uploads all of it as new.
    pub fn detach_from_server(&mut self) -> Result<()> {
        self.conn.execute_batch(
            "UPDATE vaults SET on_server = 0, cursor = 0;
             UPDATE items SET rev = 0, seq = 0, dirty = 1;",
        )?;
        self.conn.execute(
            "DELETE FROM meta WHERE substr(key, 1, ?1) = ?2",
            params![
                KEY_FULL_PULL_PROGRESS_PREFIX.len() as i64,
                KEY_FULL_PULL_PROGRESS_PREFIX
            ],
        )?;
        self.conn
            .execute("DELETE FROM meta WHERE key = ?1", [KEY_SERVER])?;
        self.conn
            .execute("DELETE FROM meta WHERE key = ?1", [KEY_EMAIL])?;
        self.clear_kdf_pin()?;
        self.mark_signed_out()
    }

    /// Leaves the account behind and keeps the items, for a vault stranded on a server: its
    /// address was mistyped, verification lapsed, or the account was deleted elsewhere.
    /// Afterwards this is a local vault that can register again.
    ///
    /// The old account ID stays taken on the server and each wrapped key binds it, so this
    /// is a new ID with every vault key wrapped again. A vault the server has seen also gets
    /// a new ID, since the old one may still exist there, and each item binds its vault, so
    /// those items are sealed again. Deletions go, because nothing is left to tell.
    /// `account_key` stays the same. Needs the store unlocked.
    pub fn detach_keeping_vault(&mut self) -> Result<()> {
        let account_key = self.state()?.account_key.duplicate();
        let account_id = random_uuid()?;
        let mut moved = Vec::new();
        for row in self.vaults()? {
            let key = self.session(&row.id)?.key().duplicate();
            let new_id = if row.on_server {
                random_uuid()?
            } else {
                row.id
            };
            let mut items = Vec::new();
            for record in self.load_records(&row.id)? {
                if record.deleted {
                    continue;
                }
                if let Ok(plaintext) = key.open_item(&row.id, &record.id, &record.payload) {
                    let payload = key.seal_item(&new_id, &record.id, &plaintext)?;
                    items.push((record.id, payload));
                }
            }
            let mut conflicts = Vec::new();
            for kept in self.conflicts(&row.id)? {
                if let Ok(plaintext) = key.open_item(&row.id, &kept.item_id, &kept.payload) {
                    let payload = key.seal_item(&new_id, &kept.item_id, &plaintext)?;
                    conflicts.push((kept.conflict_id, payload));
                }
            }
            let meta = key.open_meta(&row.id, &row.wrapped_meta)?;
            let upload = VaultRow {
                id: new_id,
                wrapped_vault_key: account_key.wrap_vault_key(&account_id, &new_id, &key)?,
                wrapped_meta: key.seal_meta(&new_id, &meta)?,
                role: row.role,
                cursor: 0,
                on_server: false,
            };
            moved.push((row.id, upload, items, conflicts));
        }

        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM items", [])?;
        for (old_id, row, items, conflicts) in &moved {
            let (old, new) = (old_id.to_string(), row.id.to_string());
            if old_id != &row.id {
                tx.execute(
                    "INSERT INTO vaults (id, wrapped_vault_key, wrapped_meta, role, cursor,
                                         on_server)
                     VALUES (?1, ?2, ?3, ?4, 0, 0)",
                    params![new, row.wrapped_vault_key, row.wrapped_meta, row.role],
                )?;
                tx.execute(
                    "UPDATE conflicts SET vault_id = ?1 WHERE vault_id = ?2",
                    params![new, old],
                )?;
                tx.execute("DELETE FROM vaults WHERE id = ?1", [old])?;
            } else {
                tx.execute(
                    "UPDATE vaults SET wrapped_vault_key = ?1, wrapped_meta = ?2, cursor = 0
                     WHERE id = ?3",
                    params![row.wrapped_vault_key, row.wrapped_meta, new],
                )?;
            }
            for (item_id, payload) in items {
                tx.execute(
                    "INSERT INTO items (vault_id, id, rev, seq, deleted, payload, dirty)
                     VALUES (?1, ?2, 0, 0, 0, ?3, 1)",
                    params![new, item_id.to_string(), payload],
                )?;
            }
            tx.execute(
                "DELETE FROM conflicts WHERE vault_id = ?1 AND id NOT IN
                 (SELECT value FROM json_each(?2))",
                params![new, kept_ids(conflicts)],
            )?;
            for (conflict_id, payload) in conflicts {
                tx.execute(
                    "UPDATE conflicts SET payload = ?1 WHERE id = ?2",
                    params![payload, conflict_id],
                )?;
            }
        }
        tx.execute(
            "DELETE FROM meta WHERE key NOT IN (?1, ?2)",
            params![KEY_DEVICE, KEY_SERVER],
        )?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)",
            params![KEY_ACCOUNT, account_id.to_string()],
        )?;
        tx.commit()?;
        self.unlock(&account_key)
    }

    /// First run for a user with no account: creates a personal vault under
    /// `account_key`, which the caller keeps in the `SecretStore`, and unlocks it.
    pub fn create_local(&mut self, account_key: &AccountKey) -> Result<LocalAccount> {
        self.create_local_as(random_uuid()?, account_key)
    }

    /// [`Self::create_local`] under an ID chosen earlier, for a registration that only
    /// creates anything once it has gone through.
    pub fn create_local_as(
        &mut self,
        account_id: Uuid,
        account_key: &AccountKey,
    ) -> Result<LocalAccount> {
        if self.account_id()?.is_some() && !self.account_is_unused()? {
            return Err(StoreError::AlreadyInitialized);
        }
        self.meta_set(KEY_ACCOUNT, &account_id.to_string())?;
        self.unlock(account_key)?;
        let vault = self.create_personal_vault()?;
        Ok(LocalAccount {
            account_id,
            vault_id: vault.id,
        })
    }

    /// Creates a personal vault under the unlocked account, not yet on any server.
    pub fn create_personal_vault(&mut self) -> Result<VaultRow> {
        let state = self.state()?;
        let id = random_uuid()?;
        let key = VaultKey::generate()?;
        let wrapped_vault_key = state
            .account_key
            .wrap_vault_key(&state.account_id, &id, &key)?;
        let wrapped_meta = key.seal_meta(&id, &VaultMeta::personal().encode()?)?;
        let row = VaultRow {
            id,
            wrapped_vault_key,
            wrapped_meta,
            role: "owner".to_owned(),
            cursor: 0,
            on_server: false,
        };
        self.insert_vault_row(&row)?;
        self.state_mut()?
            .vaults
            .insert(id, VaultSession::new(id, key));
        Ok(row)
    }

    /// Takes on an existing account after a sign-in, and unlocks. A device with a
    /// local-only vault under a different account refuses, since accepting would orphan
    /// that vault; the caller has to resolve that with the user first.
    pub fn adopt_account(&mut self, account_id: Uuid, account_key: &AccountKey) -> Result<()> {
        self.check_can_adopt(account_id)?;
        if self.account_id()? != Some(account_id) {
            self.meta_set(KEY_ACCOUNT, &account_id.to_string())?;
        }
        self.unlock(account_key)
    }

    /// What [`Self::adopt_account`] would refuse, for flows that must know before they
    /// change anything on the server. A vault that never left this device still has its
    /// own account ID, so it counts as another account.
    pub fn check_can_adopt(&self, account_id: Uuid) -> Result<()> {
        match self.account_id()? {
            Some(existing) if existing != account_id && !self.account_is_unused()? => {
                Err(StoreError::LocalVaultExists)
            }
            _ => Ok(()),
        }
    }

    /// An account ID with no vault and no server, which is what a sign-in that failed
    /// before keeping its key used to leave. Nothing was ever encrypted under it, so a new
    /// local vault or another account may take its place.
    pub fn account_is_unused(&self) -> Result<bool> {
        Ok(self.account_id()?.is_some() && !self.is_registered()? && self.vaults()?.is_empty())
    }

    /// Unlocks with the `account_key` from the `SecretStore`, decrypting every item into
    /// memory. Items that do not open stay on disk and are reported as unreadable.
    pub fn unlock(&mut self, account_key: &AccountKey) -> Result<()> {
        let account_id = self.account_id()?.ok_or(StoreError::NotInitialized)?;
        let mut clock = HlcClock::new(self.device_id.to_string());
        let mut vaults = HashMap::new();
        for row in self.vaults()? {
            let key = account_key
                .unwrap_vault_key(&account_id, &row.id, &row.wrapped_vault_key)
                .map_err(|error| match error {
                    CryptoError::Decrypt => StoreError::WrongKey,
                    other => other.into(),
                })?;
            let mut session = VaultSession::new(row.id, key);
            for record in self.load_records(&row.id)? {
                session.load(&record, &mut clock);
            }
            vaults.insert(row.id, session);
        }
        self.unlocked = Some(Unlocked {
            account_id,
            account_key: account_key.duplicate(),
            clock,
            vaults,
        });
        Ok(())
    }

    /// Drops every decrypted item and key from memory.
    pub fn lock(&mut self) {
        self.unlocked = None;
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    fn state(&self) -> Result<&Unlocked> {
        self.unlocked.as_ref().ok_or(StoreError::Locked)
    }

    fn state_mut(&mut self) -> Result<&mut Unlocked> {
        self.unlocked.as_mut().ok_or(StoreError::Locked)
    }

    /// The unlocked account key, to wrap for the server at registration.
    pub fn account_key(&self) -> Result<AccountKey> {
        Ok(self.state()?.account_key.duplicate())
    }

    pub fn session(&self, vault_id: &Uuid) -> Result<&VaultSession> {
        self.state()?
            .vaults
            .get(vault_id)
            .ok_or(StoreError::UnknownVault)
    }

    fn insert_vault_row(&self, row: &VaultRow) -> Result<()> {
        self.conn.execute(
            "INSERT INTO vaults (id, wrapped_vault_key, wrapped_meta, role, cursor, on_server)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (id) DO UPDATE SET
                 wrapped_vault_key = excluded.wrapped_vault_key,
                 wrapped_meta = excluded.wrapped_meta,
                 role = excluded.role,
                 on_server = excluded.on_server",
            params![
                row.id.to_string(),
                row.wrapped_vault_key,
                row.wrapped_meta,
                row.role,
                row.cursor as i64,
                row.on_server,
            ],
        )?;
        Ok(())
    }

    /// Adds a vault received from the server. The key must open before anything is stored,
    /// so a substituted wrapped key is refused here.
    pub fn add_vault(&mut self, row: &VaultRow) -> Result<()> {
        let key = {
            let state = self.state()?;
            state.account_key.unwrap_vault_key(
                &state.account_id,
                &row.id,
                &row.wrapped_vault_key,
            )?
        };
        self.insert_vault_row(row)?;
        let records = self.load_records(&row.id)?;
        let state = self.state_mut()?;
        let mut session = VaultSession::new(row.id, key);
        for record in &records {
            session.load(record, &mut state.clock);
        }
        state.vaults.insert(row.id, session);
        Ok(())
    }

    pub fn mark_vault_on_server(&mut self, vault_id: &Uuid) -> Result<()> {
        self.conn.execute(
            "UPDATE vaults SET on_server = 1 WHERE id = ?1",
            [vault_id.to_string()],
        )?;
        Ok(())
    }

    pub fn vaults(&self) -> Result<Vec<VaultRow>> {
        let mut statement = self.conn.prepare(
            "SELECT id, wrapped_vault_key, wrapped_meta, role, cursor, on_server
             FROM vaults ORDER BY id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, bool>(5)?,
            ))
        })?;
        rows.map(|row| {
            let (id, wrapped_vault_key, wrapped_meta, role, cursor, on_server) = row?;
            Ok(VaultRow {
                id: parse_uuid(&id)?,
                wrapped_vault_key,
                wrapped_meta,
                role,
                cursor: cursor as u64,
                on_server,
            })
        })
        .collect()
    }

    /// Where new items go: the lowest ID among the vaults the account owns, so that every
    /// device picks the same one. An account usually has one vault, and has two when a
    /// second device signed in before the first had uploaded. Vaults do not merge, so
    /// reads have to cover all of them.
    pub fn primary_vault(&self) -> Result<VaultRow> {
        let vaults = self.vaults()?;
        let owned = vaults.iter().position(|vault| vault.role == "owner");
        vaults
            .into_iter()
            .nth(owned.unwrap_or(0))
            .ok_or(StoreError::UnknownVault)
    }

    /// The vault holding an item, if any.
    pub fn vault_holding(&self, item_id: &Uuid) -> Result<Option<Uuid>> {
        for vault in self.vaults()? {
            if self.record(&vault.id, item_id)?.is_some() {
                return Ok(Some(vault.id));
            }
        }
        Ok(None)
    }

    /// The vault a kept conflict belongs to, if any.
    pub fn vault_of_conflict(&self, conflict_id: i64) -> Result<Option<Uuid>> {
        for vault in self.vaults()? {
            let conflicts = self.conflicts(&vault.id)?;
            if conflicts.iter().any(|kept| kept.conflict_id == conflict_id) {
                return Ok(Some(vault.id));
            }
        }
        Ok(None)
    }

    pub fn cursor(&self, vault_id: &Uuid) -> Result<u64> {
        self.conn
            .query_row(
                "SELECT cursor FROM vaults WHERE id = ?1",
                [vault_id.to_string()],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .map(|cursor| cursor as u64)
            .ok_or(StoreError::UnknownVault)
    }

    pub fn set_cursor(&mut self, vault_id: &Uuid, cursor: u64) -> Result<()> {
        self.conn.execute(
            "UPDATE vaults SET cursor = ?2 WHERE id = ?1",
            params![vault_id.to_string(), cursor as i64],
        )?;
        Ok(())
    }

    /// The highest `seq` of any stored item, which includes this device's own pushes.
    pub fn max_seq(&self, vault_id: &Uuid) -> Result<u64> {
        let seq: Option<i64> = self.conn.query_row(
            "SELECT MAX(seq) FROM items WHERE vault_id = ?1",
            [vault_id.to_string()],
            |row| row.get(0),
        )?;
        Ok(seq.unwrap_or(0) as u64)
    }

    fn load_records(&self, vault_id: &Uuid) -> Result<Vec<ItemRecord>> {
        let mut statement = self.conn.prepare(&format!(
            "SELECT {ITEM_COLUMNS} FROM items WHERE vault_id = ?1 ORDER BY id"
        ))?;
        let rows = statement.query_map([vault_id.to_string()], record_from_row)?;
        rows.map(|row| finish_record(row?)).collect()
    }

    pub fn record(&self, vault_id: &Uuid, item_id: &Uuid) -> Result<Option<ItemRecord>> {
        self.conn
            .query_row(
                &format!("SELECT {ITEM_COLUMNS} FROM items WHERE vault_id = ?1 AND id = ?2"),
                [vault_id.to_string(), item_id.to_string()],
                record_from_row,
            )
            .optional()?
            .map(finish_record)
            .transpose()
    }

    pub fn records(&self, vault_id: &Uuid) -> Result<Vec<ItemRecord>> {
        self.load_records(vault_id)
    }

    /// Local writes the server has not accepted yet.
    pub fn pending(&self, vault_id: &Uuid) -> Result<Vec<ItemRecord>> {
        let mut statement = self.conn.prepare(&format!(
            "SELECT {ITEM_COLUMNS} FROM items WHERE vault_id = ?1 AND dirty = 1 ORDER BY id"
        ))?;
        let rows = statement.query_map([vault_id.to_string()], record_from_row)?;
        rows.map(|row| finish_record(row?)).collect()
    }

    fn write_record(
        &self,
        vault_id: &Uuid,
        record: &ItemRecord,
        base_hlc: Option<&str>,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO items (vault_id, id, rev, seq, deleted, payload, updated_at, dirty,
                                base_hlc)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT (vault_id, id) DO UPDATE SET
                 rev = excluded.rev,
                 seq = excluded.seq,
                 deleted = excluded.deleted,
                 payload = excluded.payload,
                 updated_at = excluded.updated_at,
                 dirty = excluded.dirty,
                 base_hlc = excluded.base_hlc",
            params![
                vault_id.to_string(),
                record.id.to_string(),
                record.rev as i64,
                record.seq as i64,
                record.deleted,
                record.payload,
                record.updated_at,
                record.dirty,
                base_hlc,
            ],
        )?;
        Ok(())
    }

    fn stored_base(&self, vault_id: &Uuid, item_id: &Uuid) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT base_hlc FROM items WHERE vault_id = ?1 AND id = ?2",
                [vault_id.to_string(), item_id.to_string()],
                |row| row.get(0),
            )
            .optional()?
            .flatten())
    }

    /// The HLC of the version now in memory, as text for `base_hlc`.
    fn held_hlc(&self, vault_id: &Uuid, item_id: &Uuid) -> Result<Option<String>> {
        let hlc = self
            .session(vault_id)?
            .get(item_id)
            .map(|item| serde_json::to_string(&item.hlc))
            .transpose()
            .map_err(|_| StoreError::Corrupt("unwritable HLC"))?;
        Ok(hlc)
    }

    /// The version a pending edit was based on: the first edit since the last clean version
    /// sets it, and later ones keep it.
    fn base_for_edit(&self, vault_id: &Uuid, item_id: &Uuid) -> Result<Option<String>> {
        match self.record(vault_id, item_id)? {
            Some(current) if current.dirty => self.stored_base(vault_id, item_id),
            Some(_) => self.held_hlc(vault_id, item_id),
            None => Ok(None),
        }
    }

    /// What a pending edit was based on, if there is one.
    pub fn edit_base(
        &self,
        vault_id: &Uuid,
        item_id: &Uuid,
    ) -> Result<Option<netkitty_model::Hlc>> {
        let base = self.stored_base(vault_id, item_id)?;
        Ok(base.and_then(|text| serde_json::from_str(&text).ok()))
    }

    fn stamp(&mut self) -> Result<netkitty_model::Hlc> {
        let now = (self.now_ms)();
        Ok(self.state_mut()?.clock.tick(now))
    }

    fn commit_write(
        &mut self,
        vault_id: &Uuid,
        prepared: ModelResult<(ItemRecord, Item)>,
    ) -> Result<Uuid> {
        let (record, item) = prepared?;
        let base = self.base_for_edit(vault_id, &record.id)?;
        self.write_record(vault_id, &record, base.as_deref())?;
        let state = self.state_mut()?;
        let session = state
            .vaults
            .get_mut(vault_id)
            .ok_or(StoreError::UnknownVault)?;
        session.accept(record.id, Some(item), &mut state.clock);
        Ok(record.id)
    }

    fn stored(&self, vault_id: &Uuid, item_id: &Uuid) -> Result<ItemRecord> {
        self.record(vault_id, item_id)?
            .ok_or(StoreError::UnknownItem)
    }

    /// Adds a new item. It stays dirty until a sync pushes it.
    pub fn insert(&mut self, vault_id: &Uuid, data: &ItemData) -> Result<Uuid> {
        let id = random_uuid()?;
        let hlc = self.stamp()?;
        let prepared = self.session(vault_id)?.prepare_insert(id, data, hlc);
        self.commit_write(vault_id, prepared)
    }

    /// Replaces an item's data. Unknown fields carried by `data` are kept, and an item
    /// from a newer schema refuses the write.
    pub fn update(&mut self, vault_id: &Uuid, item_id: &Uuid, data: &ItemData) -> Result<()> {
        let current = self.stored(vault_id, item_id)?;
        let hlc = self.stamp()?;
        let prepared = self.session(vault_id)?.prepare_update(&current, data, hlc);
        self.commit_write(vault_id, prepared).map(|_| ())
    }

    /// Replaces the item with a deletion, which syncs like any other write.
    pub fn delete(&mut self, vault_id: &Uuid, item_id: &Uuid) -> Result<()> {
        let current = self.stored(vault_id, item_id)?;
        let hlc = self.stamp()?;
        let prepared = self.session(vault_id)?.prepare_delete(&current, hlc);
        self.commit_write(vault_id, prepared).map(|_| ())
    }

    /// Stores a version accepted from the server: replaces the envelope, clears `dirty`
    /// and updates memory. `item` is `None` for an envelope this build cannot parse.
    pub fn apply_remote(
        &mut self,
        vault_id: &Uuid,
        record: &ItemRecord,
        item: Option<Item>,
    ) -> Result<()> {
        self.write_record(vault_id, record, None)?;
        let state = self.state_mut()?;
        let session = state
            .vaults
            .get_mut(vault_id)
            .ok_or(StoreError::UnknownVault)?;
        session.accept(record.id, item, &mut state.clock);
        Ok(())
    }

    /// Moves a pending write onto a newer server revision after the local version won.
    pub fn rebase(&mut self, vault_id: &Uuid, item_id: &Uuid, rev: u64, seq: u64) -> Result<()> {
        self.conn.execute(
            "UPDATE items SET rev = ?3, seq = ?4 WHERE vault_id = ?1 AND id = ?2",
            params![
                vault_id.to_string(),
                item_id.to_string(),
                rev as i64,
                seq as i64
            ],
        )?;
        Ok(())
    }

    /// Records a server acceptance. If the item was edited again while the push was in
    /// flight it stays dirty, now based on the new revision.
    pub fn mark_pushed(
        &mut self,
        vault_id: &Uuid,
        item_id: &Uuid,
        pushed_payload: &[u8],
        rev: u64,
        seq: u64,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE items SET rev = ?3, seq = ?4,
                 base_hlc = CASE WHEN payload = ?5 THEN NULL ELSE base_hlc END,
                 dirty = CASE WHEN payload = ?5 THEN 0 ELSE dirty END
             WHERE vault_id = ?1 AND id = ?2",
            params![
                vault_id.to_string(),
                item_id.to_string(),
                rev as i64,
                seq as i64,
                pushed_payload
            ],
        )?;
        Ok(())
    }

    /// Marks an item for upload as new, for reconciling after `410 resync_required`.
    pub fn mark_for_upload(&mut self, vault_id: &Uuid, item_id: &Uuid) -> Result<()> {
        let held = self.held_hlc(vault_id, item_id)?;
        self.conn.execute(
            "UPDATE items SET rev = 0, seq = 0, dirty = 1, base_hlc = COALESCE(base_hlc, ?3)
             WHERE vault_id = ?1 AND id = ?2",
            params![vault_id.to_string(), item_id.to_string(), held],
        )?;
        Ok(())
    }

    /// Keeps a local version that lost a conflict.
    pub fn save_conflict(
        &mut self,
        vault_id: &Uuid,
        loser: &ItemRecord,
        winning_rev: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO conflicts (vault_id, item_id, base_rev, winning_rev, payload, recorded_at,
                                    local_lost)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                vault_id.to_string(),
                loser.id.to_string(),
                loser.rev as i64,
                winning_rev as i64,
                loser.payload,
                (self.now_ms)() as i64,
                loser.dirty,
            ],
        )?;
        Ok(())
    }

    pub fn conflicts(&self, vault_id: &Uuid) -> Result<Vec<ConflictRecord>> {
        let mut statement = self.conn.prepare(
            "SELECT id, item_id, base_rev, winning_rev, payload, recorded_at, local_lost
             FROM conflicts WHERE vault_id = ?1 ORDER BY id",
        )?;
        let rows = statement.query_map([vault_id.to_string()], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Vec<u8>>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, bool>(6)?,
            ))
        })?;
        rows.map(|row| {
            let (conflict_id, item_id, base_rev, winning_rev, payload, recorded_at, local_lost) =
                row?;
            Ok(ConflictRecord {
                conflict_id,
                item_id: parse_uuid(&item_id)?,
                base_rev: base_rev as u64,
                winning_rev: winning_rev as u64,
                payload,
                recorded_at_ms: recorded_at as u64,
                local_lost,
            })
        })
        .collect()
    }

    /// Decrypts the version kept for a conflict, to show or restore it.
    pub fn open_conflict(&self, vault_id: &Uuid, conflict: &ConflictRecord) -> Result<Item> {
        let session = self.session(vault_id)?;
        Ok(open_item(
            session.key(),
            vault_id,
            &conflict.item_id,
            &conflict.payload,
        )?)
    }

    /// Discards a kept conflict version.
    pub fn dismiss_conflict(&mut self, conflict_id: i64) -> Result<()> {
        let removed = self
            .conn
            .execute("DELETE FROM conflicts WHERE id = ?1", [conflict_id])?;
        if removed == 0 {
            return Err(StoreError::UnknownConflict);
        }
        Ok(())
    }

    /// Makes the kept version current again as a new write, then discards the conflict.
    pub fn restore_conflict(&mut self, vault_id: &Uuid, conflict_id: i64) -> Result<()> {
        let conflict = self
            .conflicts(vault_id)?
            .into_iter()
            .find(|conflict| conflict.conflict_id == conflict_id)
            .ok_or(StoreError::UnknownConflict)?;
        let restored = self.open_conflict(vault_id, &conflict)?;
        let current = self.stored(vault_id, &conflict.item_id)?;
        let hlc = self.stamp()?;
        let prepared = self
            .session(vault_id)?
            .prepare_restore(&current, &restored, hlc);
        self.commit_write(vault_id, prepared)?;
        self.dismiss_conflict(conflict_id)
    }

    /// Deletes everything in the database except the device ID, for "remove this account
    /// from this device". The caller clears the `SecretStore`.
    pub fn wipe(&mut self) -> Result<()> {
        self.unlocked = None;
        self.conn.execute_batch(
            "DELETE FROM conflicts;
             DELETE FROM items;
             DELETE FROM vaults;",
        )?;
        self.conn
            .execute("DELETE FROM meta WHERE key <> ?1", [KEY_DEVICE])?;
        Ok(())
    }
}

#[path = "team_vaults.rs"]
mod team_vaults;
pub use team_vaults::{SHARED_COPIES_FIELD, SharedHost};
