use std::sync::Arc;

use netkitty_sync::{LiveMode, SyncError, SyncListener, SyncReport, TokenSink, Tokens};

use crate::{
    AuthPromptRequest, AuthPromptResponse, CoreError, LiveState, PresentedHostKey,
    SecurityKeyRequest, SyncSummary,
};

pub(crate) const KEY_ACCOUNT: &str = "account_key";
pub(crate) const KEY_ACCESS_TOKEN: &str = "access_token";
pub(crate) const KEY_REFRESH_TOKEN: &str = "refresh_token";

pub(crate) fn secret_key_name(email: &str) -> String {
    format!("secret_key.{}", email.trim().to_lowercase())
}

/// The platform's secret storage: Keychain, Android Keystore, Credential Locker and so
/// on, gated by biometrics where available. `get` may block on a biometric prompt, and is
/// only called from async core functions, never on the caller's thread.
#[uniffi::export(with_foreign)]
pub trait SecretStore: Send + Sync {
    fn get(&self, key: String) -> Result<Option<Vec<u8>>, CoreError>;
    fn set(&self, key: String, value: Vec<u8>) -> Result<(), CoreError>;
    fn delete(&self, key: String) -> Result<(), CoreError>;
}

/// Asks the user about a host seen for the first time. It is never asked about a changed
/// key: those fail with [`CoreError::HostKeyChanged`].
#[uniffi::export(with_foreign)]
#[async_trait::async_trait]
pub trait HostKeyVerifier: Send + Sync {
    async fn confirm_new_host(&self, key: PresentedHostKey) -> bool;
}

/// Asks the user whatever signing in to a host needs: a password the identity has not
/// saved, or the server's keyboard-interactive questions, one call per round. Return one
/// answer per field in order, or [`AuthPromptResponse::Cancelled`], which closes the
/// connection and fails it with [`CoreError::AuthCancelled`]. Answers are secrets: do
/// not log or keep them. Never called for a saved password the server accepts.
#[uniffi::export(with_foreign)]
#[async_trait::async_trait]
pub trait AuthPrompter: Send + Sync {
    async fn prompt(&self, request: AuthPromptRequest) -> AuthPromptResponse;
}

/// Talks to the user about a FIDO2 security key. Calls arrive on a core thread.
#[uniffi::export(with_foreign)]
#[async_trait::async_trait]
pub trait SecurityKeyPrompter: Send + Sync {
    /// The key is waiting to be touched. Show that until `on_touch_finished`.
    fn on_touch_needed(&self, request: SecurityKeyRequest);
    fn on_touch_finished(&self);
    /// The key's PIN, or `None` to cancel, which fails the sign-in with
    /// [`CoreError::AuthCancelled`]. `retry` is true after a wrong PIN. The PIN is a
    /// secret: do not log or keep it.
    async fn request_pin(&self, request: SecurityKeyRequest, retry: bool) -> Option<String>;
}

/// Receives terminal output. Calls arrive in order, on a core thread.
#[uniffi::export(with_foreign)]
pub trait TerminalDelegate: Send + Sync {
    fn on_output(&self, bytes: Vec<u8>);
    /// The last call for this terminal.
    fn on_closed(&self, exit_status: Option<u32>);
}

/// Receives transfer progress, on a core thread.
#[uniffi::export(with_foreign)]
pub trait TransferDelegate: Send + Sync {
    fn on_progress(&self, done_bytes: u64, total_bytes: Option<u64>);
}

/// Receives what live sync does, on a core thread.
#[uniffi::export(with_foreign)]
pub trait SyncDelegate: Send + Sync {
    fn on_synced(&self, summary: SyncSummary);
    /// `code` is a stable name to act on, such as `session_expired` or `network`, or the
    /// server's own code. `message` is for people.
    fn on_sync_failed(&self, code: String, message: String);
    fn on_live_state(&self, state: LiveState);
}

pub(crate) struct DelegateListener(pub Arc<dyn SyncDelegate>);

impl SyncListener for DelegateListener {
    fn synced(&self, report: &SyncReport) {
        self.0.on_synced(report.into());
    }

    fn sync_failed(&self, error: &SyncError) {
        self.0
            .on_sync_failed(error.code().to_owned(), error.to_string());
    }

    fn mode_changed(&self, mode: LiveMode) {
        self.0.on_live_state(match mode {
            LiveMode::Connected => LiveState::Connected,
            LiveMode::Polling => LiveState::Polling,
        });
    }
}

/// Keeps the session in the `SecretStore`, so that a rotated refresh token survives a
/// restart. A failed write costs a sign-in at worst, so it is not fatal.
pub(crate) struct SecretTokenSink(pub Arc<dyn SecretStore>);

impl TokenSink for SecretTokenSink {
    fn tokens_changed(&self, tokens: Option<&Tokens>) {
        match tokens {
            Some(tokens) => {
                let _ = self.0.set(
                    KEY_ACCESS_TOKEN.to_owned(),
                    tokens.access_token().as_bytes().to_vec(),
                );
                let _ = self.0.set(
                    KEY_REFRESH_TOKEN.to_owned(),
                    tokens.refresh_token().as_bytes().to_vec(),
                );
            }
            None => {
                let _ = self.0.delete(KEY_ACCESS_TOKEN.to_owned());
                let _ = self.0.delete(KEY_REFRESH_TOKEN.to_owned());
            }
        }
    }
}
