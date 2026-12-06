//! Encrypted local store, as specified in `docs/crypto.md` ("Keys on a device").
//!
//! SQLite holds exactly what the server holds: envelopes, plus the sync cursor and the
//! `conflicts` table. No key and no plaintext is ever written to the database. Keys come
//! from the platform `SecretStore` at unlock, and decrypted items exist only in memory
//! until [`Store::lock`].
//!
//! A local-only user has an `account_id`, an `account_key` and a vault like anyone else.
//! Registration later wraps the same `account_key`, so nothing is re-encrypted.

mod error;
mod schema;
mod store;

pub use error::{Result, StoreError};
pub use store::{LocalAccount, SHARED_COPIES_FIELD, SharedHost, Store, VaultRow};
