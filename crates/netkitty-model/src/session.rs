use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use netkitty_crypto::VaultKey;
use uuid::Uuid;

use crate::{Hlc, HlcClock, Item, ItemData, ItemRecord, ModelError, Result, Visibility, seal_item};

/// One unlocked vault: its key and its decrypted items. It exists only between unlock and
/// lock, and both local stores build on it, so the write rules live in one place.
///
/// The `prepare_*` methods stamp and seal a new version without changing the session.
/// Callers persist the returned record first and then hand the item to
/// [`VaultSession::accept`], so a failed write never leaves memory ahead of the disk.
pub struct VaultSession {
    vault_id: Uuid,
    key: VaultKey,
    items: BTreeMap<Uuid, Item>,
    unreadable: BTreeSet<Uuid>,
}

impl fmt::Debug for VaultSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSession")
            .field("vault_id", &self.vault_id)
            .field("items", &self.items.len())
            .field("unreadable", &self.unreadable.len())
            .finish_non_exhaustive()
    }
}

impl VaultSession {
    pub fn new(vault_id: Uuid, key: VaultKey) -> Self {
        Self {
            vault_id,
            key,
            items: BTreeMap::new(),
            unreadable: BTreeSet::new(),
        }
    }

    pub fn vault_id(&self) -> Uuid {
        self.vault_id
    }

    pub fn key(&self) -> &VaultKey {
        &self.key
    }

    /// Decrypts a stored record into memory. A record that does not open stays on disk
    /// untouched, is counted in [`VaultSession::unreadable`], and is never dropped.
    pub fn load(&mut self, record: &ItemRecord, clock: &mut HlcClock) {
        match crate::open_item(&self.key, &self.vault_id, &record.id, &record.payload) {
            Ok(item) => self.accept(record.id, Some(item), clock),
            Err(_) => {
                self.items.remove(&record.id);
                self.unreadable.insert(record.id);
            }
        }
    }

    /// Takes a new version into memory. `None` marks an envelope that opened but whose
    /// plaintext this build cannot parse: it is stored opaquely and not shown.
    pub fn accept(&mut self, id: Uuid, item: Option<Item>, clock: &mut HlcClock) {
        match item {
            Some(item) => {
                clock.observe(&item.hlc);
                self.unreadable.remove(&id);
                self.items.insert(id, item);
            }
            None => {
                self.items.remove(&id);
                self.unreadable.insert(id);
            }
        }
    }

    pub fn get(&self, id: &Uuid) -> Option<&Item> {
        self.items.get(id)
    }

    /// Every decrypted item, including hidden kinds and deletions.
    pub fn iter(&self) -> impl Iterator<Item = (&Uuid, &Item)> {
        self.items.iter()
    }

    /// Items a client may show: normal items, and read-only ones from a newer schema.
    pub fn visible(&self) -> impl Iterator<Item = (&Uuid, &Item)> {
        self.items.iter().filter(|(_, item)| {
            matches!(
                item.visibility(),
                Visibility::Visible | Visibility::ReadOnly
            )
        })
    }

    /// IDs of stored items that could not be decrypted or parsed.
    pub fn unreadable(&self) -> &BTreeSet<Uuid> {
        &self.unreadable
    }

    fn seal(&self, id: Uuid, item: Item, base: Option<&ItemRecord>) -> Result<(ItemRecord, Item)> {
        let record = ItemRecord {
            id,
            rev: base.map_or(0, |record| record.rev),
            seq: base.map_or(0, |record| record.seq),
            deleted: item.deleted,
            payload: seal_item(&self.key, &self.vault_id, &id, &item)?,
            updated_at: base.and_then(|record| record.updated_at.clone()),
            dirty: true,
        };
        Ok((record, item))
    }

    pub fn prepare_insert(
        &self,
        id: Uuid,
        data: &ItemData,
        hlc: Hlc,
    ) -> Result<(ItemRecord, Item)> {
        self.seal(id, Item::new(data, hlc)?, None)
    }

    pub fn prepare_update(
        &self,
        current: &ItemRecord,
        data: &ItemData,
        hlc: Hlc,
    ) -> Result<(ItemRecord, Item)> {
        let existing = self.get(&current.id).ok_or(ModelError::NotFound)?;
        if existing.kind != data.kind() {
            return Err(ModelError::WrongKind);
        }
        self.seal(current.id, existing.with_data(data, hlc)?, Some(current))
    }

    pub fn prepare_delete(&self, current: &ItemRecord, hlc: Hlc) -> Result<(ItemRecord, Item)> {
        let existing = self.get(&current.id).ok_or(ModelError::NotFound)?;
        self.seal(current.id, existing.tombstone(hlc)?, Some(current))
    }

    /// Re-saves an item version kept in `conflicts`, as a new write that wins over the
    /// current one. A newer `schema` stays read-only, so nothing downgrades it.
    pub fn prepare_restore(
        &self,
        current: &ItemRecord,
        restored: &Item,
        hlc: Hlc,
    ) -> Result<(ItemRecord, Item)> {
        if restored.is_read_only() {
            return Err(ModelError::ReadOnly);
        }
        let mut item = restored.clone();
        item.hlc = hlc;
        self.seal(current.id, item, Some(current))
    }
}
