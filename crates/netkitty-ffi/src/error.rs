use netkitty_crypto::CryptoError;
use netkitty_model::ModelError;
use netkitty_ssh::SshError;
use netkitty_store::StoreError;
use netkitty_sync::SyncError;

/// Everything that can fail across the boundary. Messages never contain secrets.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CoreError {
    #[error("the vault is locked")]
    Locked,
    #[error("there is no vault on this device yet")]
    NotInitialized,
    #[error("not signed in")]
    NotSignedIn,
    /// The refresh token was rejected, so the user has to sign in again.
    #[error("the session has ended")]
    SessionExpired,
    /// Ask the user for the secret key and sign in again.
    #[error("this account needs its secret key")]
    SecretKeyRequired,
    #[error("wrong email, password or secret key")]
    WrongCredentials,
    #[error("the recovery code is wrong")]
    WrongRecoveryCode,
    /// `complete_registration`, `complete_recovery` or `complete_password_change` sent the
    /// credentials and no clear answer came back, or the server took them and this device could not finish.
    /// This is not a plain failure, because they may be in force, so the user must keep
    /// what they saved. With `may_retry`, call the same function again with the same
    /// object, which resends exactly the same thing and settles it. Otherwise tell the user
    /// to sign in with the new credentials. If that is refused, nothing changed, and they
    /// can start over with the old ones.
    #[error("the server may or may not have applied the change")]
    CredentialChangeUnknown { may_retry: bool },
    #[error("the password is too weak: {reason}")]
    WeakPassword { reason: String },
    /// The server offered KDF parameters outside the accepted bounds. Show this error
    /// and stop: never fall back.
    #[error("the server offered unsafe key derivation settings: {reason}")]
    KdfRejected { reason: String },
    #[error("the server URL is not valid: {reason}")]
    InvalidServerUrl { reason: String },
    #[error("not a compatible NetKitty server: {reason}")]
    NotNetKitty { reason: String },
    #[error("network error: {reason}")]
    Network { reason: String },
    /// `code` is the stable code from the protocol; `message` is for humans.
    #[error("server error {code}")]
    Server {
        status: u16,
        code: String,
        message: String,
        retry_after_secs: Option<u64>,
    },
    #[error("the server broke the protocol: {reason}")]
    Protocol { reason: String },
    /// A newer version wrote this item, so this one may only read it.
    #[error("this item is read-only until the app is updated")]
    ReadOnly,
    #[error("no such item")]
    NotFound,
    #[error("invalid input: {reason}")]
    InvalidInput { reason: String },
    /// The server offered key derivation settings this device does not know for the account,
    /// and nothing was sent. A password change or recovery on another device causes this,
    /// and so could a server after something easier to guess. Ask whether the user did that.
    /// If they did, call [`crate::NetKittyCore::accept_kdf_change`] and try again.
    #[error("the account's key derivation settings changed")]
    KdfChanged,
    /// From signing in to another account, recovering another account, or registering on a
    /// device whose vault already belongs to an account. A vault that was never synced
    /// counts. Vaults do not merge: after the user agrees, call
    /// [`crate::NetKittyCore::remove_vault_from_device`] and try again.
    #[error("this device has a local vault under another account")]
    LocalVaultExists,
    /// The host key does not match a trusted one. There is no "connect anyway": show both
    /// fingerprints, and on the user's explicit choice call
    /// [`crate::NetKittyCore::replace_known_host`].
    #[error("the host key for {host} changed")]
    HostKeyChanged {
        host: String,
        port: u16,
        trusted_fingerprints: Vec<String>,
        presented: crate::PresentedHostKey,
    },
    #[error("the host key was not trusted")]
    HostKeyRejected,
    /// No method worked, so show what happened instead of a bare failure. `attempted` is
    /// in the order tried, and empty means the server offered nothing this identity
    /// could use. `offered` is what the server would take, out of the kinds known here.
    /// `key_unusable` means a saved key was skipped because it could not be read, such
    /// as a wrong or missing passphrase.
    #[error("authentication failed")]
    AuthFailed {
        attempted: Vec<crate::SshAuthKind>,
        offered: Vec<crate::SshAuthKind>,
        key_unusable: bool,
    },
    /// The user cancelled an [`crate::AuthPrompter`] prompt, so this is not a failure to
    /// report.
    #[error("sign-in was cancelled")]
    AuthCancelled,
    #[error("the private key is invalid or the passphrase is wrong")]
    InvalidKey,
    /// The text is not an OpenSSH certificate, is for another key, or is a host
    /// certificate.
    #[error("invalid certificate: {reason}")]
    InvalidCertificate { reason: String },
    /// A jump host failed: it could not be reached, refused the sign-in, or could not
    /// reach the next hop. `hop_index` counts from 0 for the one dialled first. A changed
    /// or declined host key and a cancelled prompt are not this, but their own errors,
    /// which name the host.
    #[error("jump host {} ({host}:{port}) failed: {reason}", .hop_index + 1)]
    JumpHostFailed {
        hop_index: u32,
        host: String,
        port: u16,
        reason: String,
    },
    /// The proxy could not be reached, refused the username or password, could not
    /// connect on, or is of a type this version does not know.
    #[error("proxy error: {reason}")]
    ProxyFailed { reason: String },
    /// The host's jump hosts cannot form a route: one is missing or has no identity, one
    /// appears twice so the route loops, or there are more than 8.
    #[error("the jump hosts cannot be used: {reason}")]
    JumpChainInvalid { reason: String },
    /// The host has no identity, so there is no username to sign in with.
    #[error("the host has no usable identity")]
    NoIdentity,
    /// A [`crate::CancelHandle`] fired. This is what the user asked for: do not show it as
    /// a failure, and do not retry.
    #[error("cancelled")]
    Cancelled,
    #[error("SSH error: {reason}")]
    Ssh { reason: String },
    /// A FIDO2 security key could not sign or make a key: none or more than one plugged
    /// in, a wrong PIN or a locked token, no touch in time, a token that does not hold the
    /// key, or no security key support in this build. `reason` says which, for the user.
    #[error("security key error: {reason}")]
    SecurityKeyFailed { reason: String },
    /// `mosh-server` is not installed on the host, failed, or did not say where to
    /// connect. `reason` has what it printed, never the session key.
    #[error("Mosh error: {reason}")]
    MoshFailed { reason: String },
    /// A serial port could not be listed or opened, its settings cannot work, or this
    /// build has no serial support.
    #[error("serial port error: {reason}")]
    SerialFailed { reason: String },
    #[error("secret store error: {reason}")]
    SecretStore { reason: String },
    #[error("internal error: {reason}")]
    Internal { reason: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for CoreError {
    fn from(error: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::SecretStore {
            reason: error.reason,
        }
    }
}

impl From<CryptoError> for CoreError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::SecretKeyRequired => Self::SecretKeyRequired,
            CryptoError::WeakPassword(reason) => Self::WeakPassword {
                reason: reason.to_owned(),
            },
            CryptoError::KdfOutOfBounds { .. } | CryptoError::UnsupportedKdf => Self::KdfRejected {
                reason: error.to_string(),
            },
            CryptoError::InvalidEncoding | CryptoError::InvalidLength => Self::InvalidInput {
                reason: "the key or code is not valid".to_owned(),
            },
            other => Self::Internal {
                reason: other.to_string(),
            },
        }
    }
}

impl From<ModelError> for CoreError {
    fn from(error: ModelError) -> Self {
        match error {
            ModelError::ReadOnly => Self::ReadOnly,
            ModelError::NotFound => Self::NotFound,
            ModelError::Crypto(crypto) => crypto.into(),
            other => Self::InvalidInput {
                reason: other.to_string(),
            },
        }
    }
}

impl From<StoreError> for CoreError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Locked => Self::Locked,
            StoreError::NotInitialized => Self::NotInitialized,
            StoreError::LocalVaultExists => Self::LocalVaultExists,
            StoreError::UnknownItem | StoreError::UnknownConflict | StoreError::UnknownVault => {
                Self::NotFound
            }
            StoreError::Model(model) => model.into(),
            StoreError::Crypto(crypto) => crypto.into(),
            other => Self::Internal {
                reason: other.to_string(),
            },
        }
    }
}

impl From<SyncError> for CoreError {
    fn from(error: SyncError) -> Self {
        match error {
            SyncError::Api(api) => {
                use netkitty_sync::ApiCode;
                if api.code == ApiCode::InvalidCredentials {
                    return Self::WrongCredentials;
                }
                Self::Server {
                    status: api.status,
                    code: api.code.as_str().to_owned(),
                    message: api.message,
                    retry_after_secs: api.retry_after,
                }
            }
            SyncError::Transport(transport) => Self::Network {
                reason: transport.to_string(),
            },
            SyncError::SessionExpired => Self::SessionExpired,
            SyncError::NotSignedIn => Self::NotSignedIn,
            SyncError::VerificationPending => Self::NotSignedIn,
            SyncError::InvalidServerUrl(reason) => Self::InvalidServerUrl { reason },
            SyncError::NotNetKitty(reason) => Self::NotNetKitty { reason },
            SyncError::Protocol(reason) => Self::Protocol {
                reason: reason.to_owned(),
            },
            SyncError::WrongCredentials => Self::WrongCredentials,
            SyncError::KdfChanged => Self::KdfChanged,
            SyncError::WrongRecoveryCode => Self::WrongRecoveryCode,
            SyncError::CredentialChangeUnknown { may_retry } => {
                Self::CredentialChangeUnknown { may_retry }
            }
            SyncError::Crypto(crypto) => crypto.into(),
            SyncError::Model(model) => model.into(),
            SyncError::Store(reason) => Self::Internal { reason },
        }
    }
}

impl From<SshError> for CoreError {
    fn from(error: SshError) -> Self {
        match error {
            SshError::HostKeyChanged(changed) => Self::HostKeyChanged {
                host: changed.host.clone(),
                port: changed.port,
                trusted_fingerprints: changed.trusted_fingerprints.clone(),
                presented: (&changed.presented).into(),
            },
            SshError::HostKeyRejected => Self::HostKeyRejected,
            SshError::AuthFailed {
                attempted,
                offered,
                key_unusable,
            } => Self::AuthFailed {
                attempted: attempted.into_iter().map(Into::into).collect(),
                offered: offered.into_iter().map(Into::into).collect(),
                key_unusable,
            },
            SshError::AuthCancelled => Self::AuthCancelled,
            SshError::InvalidKey => Self::InvalidKey,
            SshError::InvalidCertificate(reason) => Self::InvalidCertificate { reason },
            SshError::Cancelled => Self::Cancelled,
            SshError::JumpHost {
                index,
                host,
                port,
                error,
            } => Self::JumpHostFailed {
                hop_index: index,
                host,
                port,
                reason: error.to_string(),
            },
            SshError::JumpChain(reason) => Self::JumpChainInvalid { reason },
            SshError::Proxy(reason) => Self::ProxyFailed { reason },
            SshError::Serial(reason) => Self::SerialFailed { reason },
            SshError::Mosh(reason) => Self::MoshFailed { reason },
            SshError::SecurityKey(reason) => Self::SecurityKeyFailed { reason },
            other => Self::Ssh {
                reason: other.to_string(),
            },
        }
    }
}
