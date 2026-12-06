//! Decrypted item formats, as specified in `docs/vault-schema.md`.
//!
//! [`Item`] is the lossless form: it keeps everything a newer client wrote, so an older
//! client can sync, store and re-save an item without destroying data. Typed views in
//! [`ItemData`] are derived from it on demand.
//!
//! Item contents are secret. `Debug` output here never includes field values, and error
//! messages never quote the JSON that failed to parse.

mod error;
mod hlc;
mod item;
mod kinds;
mod meta;
mod record;
mod sealed;
mod session;

pub use error::{ModelError, Result};
pub use hlc::{Hlc, HlcClock};
pub use item::{CURRENT_SCHEMA, Item, Visibility};
pub use kinds::{
    Backspace, DEFAULT_TELNET_PORT, EnvVar, FlowControl, ForwardKind, Group, Host, HostProxy,
    Identity, ItemData, KNOWN_KINDS, KnownHost, Parity, PortForward, Protocol, ProxyKind, Serial,
    Snippet, SshKey, is_valid_env_name,
};
pub use meta::VaultMeta;
pub use record::{ConflictRecord, ItemRecord};
pub use sealed::{open_item, seal_item};
pub use serde_json::{Map, Value};
pub use session::VaultSession;
