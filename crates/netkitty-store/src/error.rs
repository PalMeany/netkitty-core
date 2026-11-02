use netkitty_crypto::CryptoError;
use netkitty_model::ModelError;
use thiserror::Error;

pub type Result<T> = core::result::Result<T, StoreError>;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("the store is locked")]
    Locked,
    #[error("the store has no account yet")]
    NotInitialized,
    #[error("the store already holds a vault")]
    AlreadyInitialized,
    #[error("this device has a local vault under another account")]
    LocalVaultExists,
    #[error("the account key does not open this vault")]
    WrongKey,
    #[error("no such vault")]
    UnknownVault,
    #[error("no such item")]
    UnknownItem,
    #[error("no such conflict")]
    UnknownConflict,
    #[error("the database was written by a newer version (schema {0})")]
    NewerSchema(i64),
    #[error("corrupt store: {0}")]
    Corrupt(&'static str),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Model(#[from] ModelError),
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("could not secure the database file: {0}")]
    Io(#[from] std::io::Error),
}
