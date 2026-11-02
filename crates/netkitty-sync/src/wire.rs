//! JSON shapes of `sync-protocol.md`. Unknown response fields are ignored, so a newer
//! server can add to them. Request types serialize values that are secret on the wire,
//! so they stay private to the crate and have no `Debug`.

use core::fmt;

use netkitty_crypto::{KdfParams, b64};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct InstanceLimits {
    pub max_item_bytes: u64,
    pub max_batch_items: u32,
    pub max_account_bytes: u64,
}

impl Default for InstanceLimits {
    /// The documented limits, used until `GET /v1/instance` has been read.
    fn default() -> Self {
        Self {
            max_item_bytes: 65536,
            max_batch_items: 200,
            max_account_bytes: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct InstanceInfo {
    pub service: String,
    pub api_version: u32,
    pub name: String,
    pub registration: String,
    pub email_verification: bool,
    pub limits: InstanceLimits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Macos,
    Windows,
    Linux,
    Ios,
    Android,
    Web,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub id: Uuid,
    pub name: String,
    pub platform: Platform,
}

/// Session tokens. Deserialize-only, wiped on drop, and without `Debug`.
#[derive(Deserialize)]
#[allow(missing_debug_implementations)]
pub struct Tokens {
    access_token: String,
    access_expires_in: u64,
    refresh_token: String,
}

impl Tokens {
    /// Rebuilds tokens read back from the `SecretStore`.
    pub fn new(access_token: String, access_expires_in: u64, refresh_token: String) -> Self {
        Self {
            access_token,
            access_expires_in,
            refresh_token,
        }
    }

    pub fn access_token(&self) -> &str {
        &self.access_token
    }

    pub fn access_expires_in(&self) -> u64 {
        self.access_expires_in
    }

    pub fn refresh_token(&self) -> &str {
        &self.refresh_token
    }

    pub(crate) fn duplicate(&self) -> Self {
        Self::new(
            self.access_token.clone(),
            self.access_expires_in,
            self.refresh_token.clone(),
        )
    }
}

impl Drop for Tokens {
    fn drop(&mut self) {
        self.access_token.zeroize();
        self.refresh_token.zeroize();
    }
}

#[derive(Serialize)]
pub(crate) struct PreloginRequest<'a> {
    pub email: &'a str,
}

#[derive(Deserialize)]
pub(crate) struct PreloginResponse {
    pub kdf: KdfParams,
}

#[derive(Serialize)]
pub(crate) struct RecoveryBlob {
    pub auth: Zeroizing<String>,
    #[serde(with = "b64::serde_bytes")]
    pub wrapped_account_key: Vec<u8>,
}

/// The body of `POST /v1/auth/register`. Public so that a client can inspect the shape,
/// but only [`crate::register`] builds one.
#[derive(Serialize)]
#[allow(missing_debug_implementations)]
pub struct Registration {
    pub(crate) account_id: Uuid,
    pub(crate) email: String,
    pub(crate) kdf: KdfParams,
    pub(crate) auth_key: Zeroizing<String>,
    #[serde(with = "b64::serde_bytes")]
    pub(crate) wrapped_account_key: Vec<u8>,
    #[serde(with = "b64::serde_bytes")]
    pub(crate) public_key: Vec<u8>,
    #[serde(with = "b64::serde_bytes")]
    pub(crate) wrapped_private_key: Vec<u8>,
    pub(crate) recovery: RecoveryBlob,
    pub(crate) device: DeviceInfo,
    pub(crate) invite_code: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct RegisterResponse {
    pub account_id: Uuid,
    pub tokens: Tokens,
}

#[derive(Serialize)]
pub(crate) struct VerifyEmailRequest<'a> {
    pub token: &'a str,
}

#[derive(Serialize)]
pub(crate) struct LoginRequest<'a> {
    pub email: &'a str,
    pub auth_key: Zeroizing<String>,
    pub device: &'a DeviceInfo,
}

#[derive(Deserialize)]
#[allow(missing_debug_implementations)]
pub struct LoginResponse {
    pub account_id: Uuid,
    pub tokens: Tokens,
    #[serde(with = "b64::serde_bytes")]
    pub wrapped_account_key: Vec<u8>,
    #[serde(with = "b64::serde_bytes")]
    pub public_key: Vec<u8>,
    #[serde(with = "b64::serde_bytes")]
    pub wrapped_private_key: Vec<u8>,
}

#[derive(Serialize)]
pub(crate) struct RefreshRequest<'a> {
    pub refresh_token: &'a str,
}

#[derive(Deserialize)]
pub(crate) struct TokensResponse {
    pub tokens: Tokens,
}

#[derive(Serialize)]
pub(crate) struct ChangePasswordRequest {
    pub current_auth_key: Zeroizing<String>,
    pub new_auth_key: Zeroizing<String>,
    pub kdf: KdfParams,
    #[serde(with = "b64::serde_bytes")]
    pub wrapped_account_key: Vec<u8>,
}

#[derive(Serialize)]
pub(crate) struct RecoverRequest<'a> {
    pub email: &'a str,
    pub recovery_auth: Zeroizing<String>,
}

#[derive(Deserialize)]
pub(crate) struct RecoverResponse {
    pub recovery_token: String,
    pub account_id: Uuid,
    #[serde(with = "b64::serde_bytes")]
    pub wrapped_account_key: Vec<u8>,
}

#[derive(Serialize)]
pub(crate) struct RecoverCompleteRequest<'a> {
    pub recovery_token: &'a str,
    pub new_auth_key: Zeroizing<String>,
    pub kdf: KdfParams,
    #[serde(with = "b64::serde_bytes")]
    pub wrapped_account_key: Vec<u8>,
    pub recovery: RecoveryBlob,
    pub device: &'a DeviceInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AccountInfo {
    pub id: Uuid,
    pub email: String,
    pub email_verified: bool,
    pub created_at: String,
    pub usage_bytes: u64,
}

#[derive(Serialize)]
pub(crate) struct DeleteAccountRequest {
    pub auth_key: Zeroizing<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiDevice {
    pub id: Uuid,
    pub name: String,
    pub platform: Platform,
    pub created_at: String,
    pub last_seen_at: Option<String>,
    pub current: bool,
}

/// `GET /v1/devices` is specified as a "list", so both a bare array and `{ "devices": [] }`
/// are accepted. See `sync-protocol.md`.
#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum DevicesResponse {
    Wrapped { devices: Vec<ApiDevice> },
    Bare(Vec<ApiDevice>),
}

impl DevicesResponse {
    pub fn into_devices(self) -> Vec<ApiDevice> {
        match self {
            Self::Wrapped { devices } | Self::Bare(devices) => devices,
        }
    }
}

#[derive(Clone, Deserialize)]
pub struct VaultSummary {
    pub id: Uuid,
    pub role: String,
    #[serde(with = "b64::serde_bytes")]
    pub wrapped_vault_key: Vec<u8>,
    #[serde(with = "b64::serde_bytes")]
    pub wrapped_meta: Vec<u8>,
    pub latest_seq: u64,
}

impl fmt::Debug for VaultSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSummary")
            .field("id", &self.id)
            .field("role", &self.role)
            .field("latest_seq", &self.latest_seq)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
pub(crate) struct VaultsResponse {
    pub vaults: Vec<VaultSummary>,
}

#[derive(Serialize)]
pub(crate) struct CreateVaultRequest<'a> {
    pub id: Uuid,
    #[serde(with = "b64::serde_bytes")]
    pub wrapped_vault_key: &'a [u8],
    #[serde(with = "b64::serde_bytes")]
    pub wrapped_meta: &'a [u8],
}

/// An item as the server returns it. Nothing here is trusted until it has been opened,
/// and `deleted` is never trusted at all.
#[derive(Clone, Deserialize)]
pub struct RemoteItem {
    pub id: Uuid,
    pub rev: u64,
    pub seq: u64,
    #[serde(default)]
    pub deleted: bool,
    /// Defaults to empty, so a missing payload is refused for that item alone.
    #[serde(default, with = "b64::serde_bytes")]
    pub payload: Vec<u8>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

impl fmt::Debug for RemoteItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteItem")
            .field("id", &self.id)
            .field("rev", &self.rev)
            .field("seq", &self.seq)
            .field("deleted", &self.deleted)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChangesResponse {
    pub items: Vec<RemoteItem>,
    pub next_since: u64,
    pub has_more: bool,
    pub latest_seq: u64,
}

#[derive(Clone, Serialize)]
pub struct BatchItem {
    pub id: Uuid,
    pub base_rev: u64,
    pub deleted: bool,
    #[serde(with = "b64::serde_bytes")]
    pub payload: Vec<u8>,
}

impl fmt::Debug for BatchItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchItem")
            .field("id", &self.id)
            .field("base_rev", &self.base_rev)
            .field("deleted", &self.deleted)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
pub(crate) struct BatchRequest<'a> {
    pub items: &'a [BatchItem],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BatchStatus {
    Ok,
    Conflict,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BatchResult {
    pub id: Uuid,
    pub status: BatchStatus,
    #[serde(default)]
    pub rev: Option<u64>,
    #[serde(default)]
    pub seq: Option<u64>,
    #[serde(default)]
    pub current: Option<RemoteItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BatchResponse {
    pub results: Vec<BatchResult>,
    pub latest_seq: u64,
}

/// Messages on `/v1/events`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerEvent {
    Ready,
    VaultChanged {
        vault_id: Uuid,
        latest_seq: u64,
    },
    /// A type this build does not know. Events are hints, so ignoring one is safe.
    #[serde(other)]
    Unknown,
}

#[derive(Serialize)]
pub(crate) struct EventAuth<'a> {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub access_token: &'a str,
}
