use netkitty_crypto::VaultKey;
use uuid::Uuid;

use crate::{Item, Result};

/// Serializes, pads and encrypts an item.
pub fn seal_item(key: &VaultKey, vault_id: &Uuid, item_id: &Uuid, item: &Item) -> Result<Vec<u8>> {
    let plaintext = item.encode()?;
    let sealed = if item.deleted {
        key.seal_tombstone(vault_id, item_id, &plaintext)
    } else {
        key.seal_item(vault_id, item_id, &plaintext)
    };
    Ok(sealed?)
}

/// Decrypts and parses an item. A [`crate::ModelError::Crypto`] means the envelope is not
/// this item's: tampered, swapped, or for another key. Only that error, never the
/// server's `deleted` flag, may be read as a statement about the envelope's authenticity.
pub fn open_item(key: &VaultKey, vault_id: &Uuid, item_id: &Uuid, envelope: &[u8]) -> Result<Item> {
    let plaintext = key.open_item(vault_id, item_id, envelope)?;
    Item::decode(&plaintext)
}
