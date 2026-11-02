use core::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::{Hlc, ItemData, KNOWN_KINDS, ModelError, Result};

/// The schema version this build writes.
pub const CURRENT_SCHEMA: u32 = 1;

/// How a client treats an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visibility {
    /// A normal, editable item of a known kind.
    Visible,
    /// Written with a higher `schema`: shown read-only, with a prompt to update.
    ReadOnly,
    /// A deletion. Kept so that the deletion keeps syncing, but not shown.
    Deleted,
    /// An unknown kind: stored and synced, never shown.
    Hidden,
}

/// The lossless plaintext of an encrypted item. Unknown top-level fields stay in `extra`,
/// and `data` stays raw JSON, so nothing a newer client wrote is lost by parsing.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    pub schema: u32,
    pub kind: String,
    pub hlc: Hlc,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default = "empty_object")]
    pub data: Value,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

fn empty_object() -> Value {
    Value::Object(Map::new())
}

impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Item")
            .field("schema", &self.schema)
            .field("kind", &self.kind)
            .field("hlc", &self.hlc)
            .field("deleted", &self.deleted)
            .finish_non_exhaustive()
    }
}

impl Drop for Item {
    fn drop(&mut self) {
        scrub_value(&mut self.data);
        for value in self.extra.values_mut() {
            scrub_value(value);
        }
    }
}

/// Best-effort wipe of decrypted strings when an item leaves memory. `serde_json` may have
/// reallocated while parsing, so this narrows the window rather than closing it.
fn scrub_value(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(scrub_value),
        Value::Object(map) => map.values_mut().for_each(scrub_value),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

impl Item {
    /// A new item of a known kind at the current schema.
    pub fn new(data: &ItemData, hlc: Hlc) -> Result<Self> {
        Ok(Self {
            schema: CURRENT_SCHEMA,
            kind: data.kind().to_owned(),
            hlc,
            deleted: false,
            data: data.to_value()?,
            extra: Map::new(),
        })
    }

    pub fn decode(plaintext: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(plaintext)?)
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(serde_json::to_vec(self)?))
    }

    pub fn is_known_kind(&self) -> bool {
        KNOWN_KINDS.contains(&self.kind.as_str())
    }

    /// A higher `schema` means this build may not understand the item, so it never writes.
    pub fn is_read_only(&self) -> bool {
        self.schema > CURRENT_SCHEMA
    }

    pub fn visibility(&self) -> Visibility {
        if !self.is_known_kind() {
            Visibility::Hidden
        } else if self.deleted {
            Visibility::Deleted
        } else if self.is_read_only() {
            Visibility::ReadOnly
        } else {
            Visibility::Visible
        }
    }

    /// The typed view. `Ok(None)` for a deletion or an unknown kind. `Err` for a known
    /// kind whose data does not parse, which can happen under a higher `schema`; such an
    /// item is still preserved and synced.
    pub fn typed(&self) -> Result<Option<ItemData>> {
        if self.deleted || !self.is_known_kind() {
            return Ok(None);
        }
        ItemData::from_parts(&self.kind, &self.data).map(Some)
    }

    /// A new version of this item with edited data. Unknown top-level fields carry over;
    /// unknown `data` fields are carried by the typed value's own `extra` map.
    pub fn with_data(&self, data: &ItemData, hlc: Hlc) -> Result<Self> {
        self.ensure_writable()?;
        Ok(Self {
            schema: self.schema,
            kind: data.kind().to_owned(),
            hlc,
            deleted: false,
            data: data.to_value()?,
            extra: self.extra.clone(),
        })
    }

    /// The deletion of this item: same `kind`, new `hlc`, `deleted: true`, `data: {}`.
    pub fn tombstone(&self, hlc: Hlc) -> Result<Self> {
        self.ensure_writable()?;
        Ok(Self {
            schema: self.schema,
            kind: self.kind.clone(),
            hlc,
            deleted: true,
            data: empty_object(),
            extra: self.extra.clone(),
        })
    }

    fn ensure_writable(&self) -> Result<()> {
        if self.is_read_only() {
            return Err(ModelError::ReadOnly);
        }
        Ok(())
    }
}
