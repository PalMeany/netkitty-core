use core::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::{CURRENT_SCHEMA, Result};

/// What `wrapped_meta` decrypts to.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct VaultMeta {
    pub schema: u32,
    pub name: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl fmt::Debug for VaultMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultMeta")
            .field("schema", &self.schema)
            .finish_non_exhaustive()
    }
}

impl VaultMeta {
    pub fn personal() -> Self {
        Self {
            schema: CURRENT_SCHEMA,
            name: "Personal".to_owned(),
            extra: Map::new(),
        }
    }

    pub fn decode(plaintext: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(plaintext)?)
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(serde_json::to_vec(self)?))
    }
}
