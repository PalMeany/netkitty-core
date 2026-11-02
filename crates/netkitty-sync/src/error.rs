use netkitty_crypto::CryptoError;
use netkitty_model::ModelError;
use thiserror::Error;

use crate::TransportError;

pub type Result<T> = core::result::Result<T, SyncError>;

/// The stable `code` values of the error envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiCode {
    InvalidRequest,
    InvalidCredentials,
    Unauthorized,
    EmailNotVerified,
    Forbidden,
    RegistrationClosed,
    NotFound,
    Conflict,
    ResyncRequired,
    QuotaExceeded,
    RateLimited,
    Internal,
    /// A code this build does not know, kept verbatim.
    Other(String),
}

impl ApiCode {
    pub(crate) fn parse(code: &str) -> Self {
        match code {
            "invalid_request" => Self::InvalidRequest,
            "invalid_credentials" => Self::InvalidCredentials,
            "unauthorized" => Self::Unauthorized,
            "email_not_verified" => Self::EmailNotVerified,
            "forbidden" => Self::Forbidden,
            "registration_closed" => Self::RegistrationClosed,
            "not_found" => Self::NotFound,
            "conflict" => Self::Conflict,
            "resync_required" => Self::ResyncRequired,
            "quota_exceeded" => Self::QuotaExceeded,
            "rate_limited" => Self::RateLimited,
            "internal" => Self::Internal,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// A non-2xx response. `message` is for humans and never parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: u16,
    pub code: ApiCode,
    pub message: String,
    /// Seconds, from the `Retry-After` header on `429 rate_limited`.
    pub retry_after: Option<u64>,
}

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("server error {}: {:?}", .0.status, .0.code)]
    Api(ApiError),
    #[error("network error: {0}")]
    Transport(#[from] TransportError),
    /// The refresh token was rejected, so the user has to sign in again.
    #[error("the session has ended")]
    SessionExpired,
    #[error("not signed in")]
    NotSignedIn,
    /// Email verification is on: nothing works until the address is confirmed.
    #[error("registration is waiting for email verification")]
    VerificationPending,
    #[error("the server URL is not valid: {0}")]
    InvalidServerUrl(String),
    #[error("not a compatible NetKitty server: {0}")]
    NotNetKitty(String),
    /// The server's response breaks the protocol, which also covers a malicious server.
    #[error("the server broke the protocol: {0}")]
    Protocol(&'static str),
    /// The account key did not open: wrong password, or the secret key is missing.
    #[error("the password or secret key is wrong")]
    WrongCredentials,
    #[error("the recovery code is wrong")]
    WrongRecoveryCode,
    /// The server offered key derivation settings this device does not know for the
    /// account. A password change or recovery on another device does that, and so would a
    /// server after a weaker `auth_key`, so only the user can say which it was.
    #[error("the account's key derivation settings changed")]
    KdfChanged,
    /// A registration, password change or recovery was sent and no clear answer came back,
    /// so the new credentials may or may not be in force. Only the user holds them by now. With
    /// `may_retry`, committing the same prepared credentials again settles it. Without
    /// it, the way to find out is signing in with them.
    #[error("the server may or may not have applied the change")]
    CredentialChangeUnknown { may_retry: bool },
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Model(#[from] ModelError),
    #[error("local store error: {0}")]
    Store(String),
}

impl SyncError {
    pub(crate) fn is_code(&self, code: &ApiCode) -> bool {
        matches!(self, Self::Api(error) if error.code == *code)
    }
}
