use netkitty_crypto::CryptoError;
use thiserror::Error;

pub type Result<T> = core::result::Result<T, ModelError>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ModelError {
    /// serde_json messages can quote the offending value, so only the category is kept.
    #[error("malformed item JSON ({0})")]
    Malformed(&'static str),
    #[error("this item was written by a newer version and is read-only")]
    ReadOnly,
    #[error("an item cannot change kind")]
    WrongKind,
    #[error("no such item")]
    NotFound,
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

impl ModelError {
    /// A stable name for this error, for clients to act on.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::NotFound => "not_found",
            Self::Crypto(crypto) => crypto.code(),
            Self::Malformed(_) | Self::WrongKind => "invalid_input",
        }
    }
}

impl From<serde_json::Error> for ModelError {
    fn from(error: serde_json::Error) -> Self {
        use serde_json::error::Category;
        ModelError::Malformed(match error.classify() {
            Category::Io => "io",
            Category::Syntax => "syntax",
            Category::Data => "data",
            Category::Eof => "eof",
        })
    }
}
