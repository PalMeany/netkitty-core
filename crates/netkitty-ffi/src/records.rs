//! Records crossing the boundary. Item records carry `extra_json`: treat it as opaque and
//! pass it back on save. A `read_only` item was written by a newer version, so show it
//! with a prompt to update, and do not offer to edit it.

use netkitty_model::{
    EnvVar, Group, Host, HostProxy, Identity, ItemData, KnownHost, Map, PortForward, Snippet,
    SshKey, Value, is_valid_env_name,
};
use netkitty_ssh::{EntryKind as SshEntryKind, KeyInfo, PresentedKey, SftpEntry};
use netkitty_sync::{AccountInfo, ApiDevice, InstanceInfo, Platform, SecurityMode, SyncReport};
use uuid::Uuid;

use crate::CoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ClientPlatform {
    Macos,
    Windows,
    Linux,
    Ios,
    Android,
    Web,
}

impl From<ClientPlatform> for Platform {
    fn from(platform: ClientPlatform) -> Self {
        match platform {
            ClientPlatform::Macos => Self::Macos,
            ClientPlatform::Windows => Self::Windows,
            ClientPlatform::Linux => Self::Linux,
            ClientPlatform::Ios => Self::Ios,
            ClientPlatform::Android => Self::Android,
            ClientPlatform::Web => Self::Web,
        }
    }
}

fn platform_name(platform: Platform) -> ClientPlatform {
    match platform {
        Platform::Macos => ClientPlatform::Macos,
        Platform::Windows => ClientPlatform::Windows,
        Platform::Linux => ClientPlatform::Linux,
        Platform::Ios => ClientPlatform::Ios,
        Platform::Android => ClientPlatform::Android,
        Platform::Web => ClientPlatform::Web,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AccountSecurity {
    Password,
    PasswordAndSecretKey,
}

impl From<AccountSecurity> for SecurityMode {
    fn from(mode: AccountSecurity) -> Self {
        match mode {
            AccountSecurity::Password => Self::Password,
            AccountSecurity::PasswordAndSecretKey => Self::PasswordAndSecretKey,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CoreStatus {
    pub has_vault: bool,
    pub unlocked: bool,
    pub signed_in: bool,
    pub account_id: Option<String>,
    pub email: Option<String>,
    pub server_url: String,
    pub device_id: String,
    /// The account's mode, as this device knows it: what its last sign-in or registration
    /// used. `None` before either, so ask the user rather than assume. Default change-password and recovery to this, because choosing `Password`
    /// for a secret key account takes the key off it.
    pub security: Option<AccountSecurity>,
    /// Local writes the server has not accepted yet.
    pub pending_items: u64,
    /// Items from a newer version, shown read-only or stored opaquely.
    pub items_needing_update: u64,
    pub conflicts: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ServerInfo {
    pub url: String,
    pub name: String,
    /// `open`, `invite` or `closed`.
    pub registration: String,
    pub email_verification: bool,
    pub max_item_bytes: u64,
    pub max_batch_items: u32,
    /// `0` means no limit.
    pub max_account_bytes: u64,
}

impl ServerInfo {
    pub(crate) fn new(url: &str, info: InstanceInfo) -> Self {
        Self {
            url: url.to_owned(),
            name: info.name,
            registration: info.registration,
            email_verification: info.email_verification,
            max_item_bytes: info.limits.max_item_bytes,
            max_batch_items: info.limits.max_batch_items,
            max_account_bytes: info.limits.max_account_bytes,
        }
    }
}

/// Shown before anything is sent to the server. The recovery code is never stored.
/// Without it, a forgotten password or a lost secret key means the vault is unrecoverable,
/// and the UI must say so plainly.
#[derive(uniffi::Record)]
pub struct IssuedCredentials {
    pub recovery_code: String,
    /// `NK1-…`, in secret key mode.
    pub secret_key: Option<String>,
}

/// How a `complete_*` call that succeeded went. Credentials are in force, whatever else
/// this says.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CredentialsCommitted {
    /// Email verification is on: confirm the address, then sign in.
    pub verification_pending: bool,
    /// Why the `SecretStore` did not take what it should now hold, such as a cancelled
    /// biometric prompt. It changes nothing on the server. Sign-in on this device will ask
    /// for the secret key the user saved, and storing it then fixes this.
    pub secret_store_failure: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AccountRecord {
    pub id: String,
    pub email: String,
    pub email_verified: bool,
    pub created_at: String,
    pub usage_bytes: u64,
}

impl From<AccountInfo> for AccountRecord {
    fn from(info: AccountInfo) -> Self {
        Self {
            id: info.id.to_string(),
            email: info.email,
            email_verified: info.email_verified,
            created_at: info.created_at,
            usage_bytes: info.usage_bytes,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceRecord {
    pub id: String,
    pub name: String,
    pub platform: ClientPlatform,
    pub created_at: String,
    pub last_seen_at: Option<String>,
    pub current: bool,
}

impl From<ApiDevice> for DeviceRecord {
    fn from(device: ApiDevice) -> Self {
        Self {
            id: device.id.to_string(),
            name: device.name,
            platform: platform_name(device.platform),
            created_at: device.created_at,
            last_seen_at: device.last_seen_at,
            current: device.current,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncSummary {
    pub pulled: u64,
    pub pushed: u64,
    pub conflicts_local_won: u64,
    pub conflicts_remote_won: u64,
    /// Older versions refused. A non-zero value means the server tried to roll items back.
    pub replays_refused: u64,
    /// Envelopes that did not open. Non-zero means tampering or corruption on the server.
    pub tampered_refused: u64,
    /// Items above the server's size limit, left pending.
    pub oversized: u64,
    /// Items the server refused, left pending. The rest of their batch went through.
    pub rejected: u64,
    /// The account is full. What fit went through, and the rest is pending.
    pub quota_exceeded: bool,
    pub resynced: bool,
    pub reuploaded: u64,
    /// This was a vault's periodic pull from the beginning.
    pub reconciled: bool,
    /// Rows too broken to tell which item they were for. Non-zero means the server misbehaved.
    pub unreadable_rows: u64,
    /// Vaults the server listed that could not be read. The others synced.
    pub vaults_refused: u64,
    /// The server asked this client to slow down. Not a failure: what finished is stored,
    /// and the rest goes with a later sync, no sooner than `retry_after_secs` if set.
    pub rate_limited: bool,
    pub retry_after_secs: Option<u64>,
}

impl From<&SyncReport> for SyncSummary {
    fn from(report: &SyncReport) -> Self {
        let count = |reason| {
            report
                .refused
                .iter()
                .filter(|refused| refused.reason == reason)
                .count() as u64
        };
        Self {
            pulled: report.pulled as u64,
            pushed: report.pushed as u64,
            conflicts_local_won: report.conflicts_local_won as u64,
            conflicts_remote_won: report.conflicts_remote_won as u64,
            replays_refused: count(netkitty_sync::RefusalReason::Replay),
            tampered_refused: count(netkitty_sync::RefusalReason::Tampered),
            oversized: report.oversized.len() as u64,
            rejected: report.rejected.len() as u64,
            quota_exceeded: report.quota_exceeded,
            resynced: report.resynced,
            reuploaded: report.reuploaded as u64,
            reconciled: report.reconciled,
            unreadable_rows: report.unreadable_rows as u64,
            vaults_refused: report.vaults_refused as u64,
            rate_limited: report.rate_limited,
            retry_after_secs: report.retry_after_secs,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LiveState {
    Connected,
    Polling,
}

/// Which version a conflict kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ConflictDirection {
    /// This device's write lost and the edit from elsewhere is current. The kept version is
    /// this device's write. Conflicts recorded before this field existed also say this.
    LocalLost,
    /// This device's write won, and the kept version is the edit from elsewhere.
    RemoteLost,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ConflictEntry {
    pub conflict_id: i64,
    pub item_id: String,
    pub kind: String,
    pub recorded_at_ms: u64,
    pub direction: ConflictDirection,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PresentedHostKey {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub public_key: String,
    pub fingerprint_sha256: String,
    /// `Some` when this key belongs to a jump host on the way, counting from 0 for the
    /// one dialled first, and `None` for the destination. Use it to say which hop asks.
    #[uniffi(default)]
    pub jump_index: Option<u32>,
}

impl From<&PresentedKey> for PresentedHostKey {
    fn from(key: &PresentedKey) -> Self {
        Self {
            host: key.host.clone(),
            port: key.port,
            algorithm: key.algorithm.clone(),
            public_key: key.public_key.clone(),
            fingerprint_sha256: key.fingerprint_sha256.clone(),
            jump_index: key.jump_index,
        }
    }
}

impl From<PresentedHostKey> for PresentedKey {
    fn from(key: PresentedHostKey) -> Self {
        Self {
            host: key.host,
            port: key.port,
            algorithm: key.algorithm,
            public_key: key.public_key,
            fingerprint_sha256: key.fingerprint_sha256,
            jump_index: key.jump_index,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SshKeyFacts {
    pub algorithm: String,
    pub public_openssh: String,
    pub fingerprint_sha256: String,
}

impl From<KeyInfo> for SshKeyFacts {
    fn from(info: KeyInfo) -> Self {
        Self {
            algorithm: info.algorithm,
            public_openssh: info.public_openssh,
            fingerprint_sha256: info.fingerprint_sha256,
        }
    }
}

/// The kinds of key `generate_ssh_key_of_type` makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SshKeyType {
    Ed25519,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
}

impl From<SshKeyType> for netkitty_ssh::KeyType {
    fn from(kind: SshKeyType) -> Self {
        match kind {
            SshKeyType::Ed25519 => Self::Ed25519,
            SshKeyType::Rsa2048 => Self::Rsa2048,
            SshKeyType::Rsa3072 => Self::Rsa3072,
            SshKeyType::Rsa4096 => Self::Rsa4096,
            SshKeyType::EcdsaP256 => Self::EcdsaP256,
            SshKeyType::EcdsaP384 => Self::EcdsaP384,
            SshKeyType::EcdsaP521 => Self::EcdsaP521,
        }
    }
}

/// What an OpenSSH certificate says, for showing before it is attached.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SshCertificateFacts {
    /// For example `ssh-ed25519-cert-v01@openssh.com`.
    pub algorithm: String,
    /// Only user certificates sign in.
    pub is_user_certificate: bool,
    pub key_id: String,
    pub serial: u64,
    /// Empty means any user name.
    pub principals: Vec<String>,
    /// Seconds since the epoch.
    pub valid_after_secs: u64,
    /// Seconds since the epoch. `u64::MAX` means it never expires.
    pub valid_before_secs: u64,
    pub key_fingerprint_sha256: String,
    pub ca_fingerprint_sha256: String,
}

impl From<netkitty_ssh::CertificateInfo> for SshCertificateFacts {
    fn from(info: netkitty_ssh::CertificateInfo) -> Self {
        Self {
            algorithm: info.algorithm,
            is_user_certificate: info.is_user,
            key_id: info.key_id,
            serial: info.serial,
            principals: info.principals,
            valid_after_secs: info.valid_after,
            valid_before_secs: info.valid_before,
            key_fingerprint_sha256: info.key_fingerprint_sha256,
            ca_fingerprint_sha256: info.ca_fingerprint_sha256,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RemoteEntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RemoteEntry {
    pub name: String,
    pub path: String,
    pub kind: RemoteEntryKind,
    pub size: Option<u64>,
    pub permissions: Option<u32>,
    pub modified_secs: Option<u32>,
    /// The server sent a name no file should have, with a path separator or a control
    /// character. Show that it is unsafe, escape it, and never
    /// build a local path from it. `path` is then empty, and `download` refuses that.
    pub unsafe_name: bool,
}

impl From<SftpEntry> for RemoteEntry {
    fn from(entry: SftpEntry) -> Self {
        Self {
            name: entry.name,
            path: entry.path,
            kind: match entry.kind {
                SshEntryKind::File => RemoteEntryKind::File,
                SshEntryKind::Directory => RemoteEntryKind::Directory,
                SshEntryKind::Symlink => RemoteEntryKind::Symlink,
                SshEntryKind::Other => RemoteEntryKind::Other,
            },
            size: entry.size,
            permissions: entry.permissions,
            modified_secs: entry.modified,
            unsafe_name: entry.unsafe_name,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ConnectionLogLevel {
    Info,
    /// Something the host asks for did not happen, and the connection went on without it.
    Warning,
}

/// One line of what happened on a connection. Never holds a secret.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ConnectionLogEntry {
    pub level: ConnectionLogLevel,
    pub message: String,
}

impl From<netkitty_ssh::LogEntry> for ConnectionLogEntry {
    fn from(entry: netkitty_ssh::LogEntry) -> Self {
        Self {
            level: match entry.level {
                netkitty_ssh::LogLevel::Info => ConnectionLogLevel::Info,
                netkitty_ssh::LogLevel::Warning => ConnectionLogLevel::Warning,
            },
            message: entry.message,
        }
    }
}

/// A way of signing in to an SSH server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SshAuthKind {
    PublicKey,
    Password,
    KeyboardInteractive,
}

impl From<netkitty_ssh::AuthKind> for SshAuthKind {
    fn from(kind: netkitty_ssh::AuthKind) -> Self {
        match kind {
            netkitty_ssh::AuthKind::PublicKey => Self::PublicKey,
            netkitty_ssh::AuthKind::Password => Self::Password,
            netkitty_ssh::AuthKind::KeyboardInteractive => Self::KeyboardInteractive,
        }
    }
}

/// What a prompt is for, so that the UI can word it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AuthPromptKind {
    /// The `password` method, for an identity with no saved password.
    Password,
    /// One round of `keyboard-interactive`.
    KeyboardInteractive,
}

/// One question.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AuthPromptField {
    pub text: String,
    /// When false, hide the answer as it is typed.
    pub echo: bool,
}

/// Questions for the user. `name`, `instructions` and the field text may come from the
/// server, so treat them as untrusted plain text, and any of them may be empty. Show
/// `instructions` even when `fields` is empty, and then answer with no values.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AuthPromptRequest {
    pub kind: AuthPromptKind,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub name: String,
    pub instructions: String,
    pub fields: Vec<AuthPromptField>,
    /// `Some` when signing in to a jump host, counting from 0 for the one dialled first,
    /// and `None` for the destination.
    #[uniffi(default)]
    pub jump_index: Option<u32>,
}

impl From<netkitty_ssh::PromptRequest> for AuthPromptRequest {
    fn from(request: netkitty_ssh::PromptRequest) -> Self {
        Self {
            kind: match request.kind {
                netkitty_ssh::PromptKind::Password => AuthPromptKind::Password,
                netkitty_ssh::PromptKind::KeyboardInteractive => {
                    AuthPromptKind::KeyboardInteractive
                }
            },
            host: request.host,
            port: request.port,
            username: request.username,
            name: request.name,
            instructions: request.instructions,
            fields: request
                .fields
                .into_iter()
                .map(|field| AuthPromptField {
                    text: field.text,
                    echo: field.echo,
                })
                .collect(),
            jump_index: request.jump_index,
        }
    }
}

/// The answers to an [`AuthPromptRequest`]. Holds secrets, so it has no `Debug`.
#[derive(uniffi::Enum)]
pub enum AuthPromptResponse {
    /// One value per field, in order.
    Answers {
        values: Vec<String>,
    },
    Cancelled,
}

/// How to reach a host when not going through a vault item. `password` and
/// `private_openssh` are both optional: what the server wants and these do not cover goes
/// to the [`crate::AuthPrompter`].
#[derive(uniffi::Record)]
pub struct DirectConnection {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub private_openssh: Option<String>,
    pub passphrase: Option<String>,
    pub keepalive_secs: Option<u32>,
    /// Saved hosts to go through first, as in [`HostRecord::jump_host_ids`].
    #[uniffi(default)]
    pub jump_host_ids: Vec<String>,
    /// As in [`HostRecord::agent_forwarding`].
    #[uniffi(default)]
    pub agent_forwarding: bool,
    /// As in [`HostRecord::proxy`].
    #[uniffi(default)]
    pub proxy: Option<HostProxyRecord>,
}

/// A Telnet server to reach when not going through a vault item.
#[derive(uniffi::Record)]
pub struct TelnetConnection {
    pub host: String,
    #[uniffi(default = 23)]
    pub port: u16,
    /// As in [`HostRecord::proxy`].
    #[uniffi(default)]
    pub proxy: Option<HostProxyRecord>,
}

fn parse_id(text: &str) -> Result<Uuid, CoreError> {
    text.parse().map_err(|_| CoreError::InvalidInput {
        reason: "not a valid item ID".to_owned(),
    })
}

fn parse_optional(text: &Option<String>) -> Result<Option<Uuid>, CoreError> {
    text.as_deref().map(parse_id).transpose()
}

pub(crate) fn parse_list(texts: &[String]) -> Result<Vec<Uuid>, CoreError> {
    texts.iter().map(|text| parse_id(text)).collect()
}

fn ids_to_strings(ids: &[Uuid]) -> Vec<String> {
    ids.iter().map(ToString::to_string).collect()
}

fn optional_string(id: &Option<Uuid>) -> Option<String> {
    id.as_ref().map(ToString::to_string)
}

fn extra_to_json(extra: &Map<String, Value>) -> String {
    if extra.is_empty() {
        String::new()
    } else {
        Value::Object(extra.clone()).to_string()
    }
}

fn json_to_extra(text: &str) -> Result<Map<String, Value>, CoreError> {
    if text.is_empty() {
        return Ok(Map::new());
    }
    match serde_json::from_str(text) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(CoreError::InvalidInput {
            reason: "extra_json is not a JSON object".to_owned(),
        }),
    }
}

/// A row of an item list: the item ID and whether it is read-only.
pub(crate) struct Meta {
    pub id: Uuid,
    pub read_only: bool,
}

#[derive(Clone, uniffi::Record)]
pub struct GroupRecord {
    /// `None` when creating.
    pub id: Option<String>,
    pub name: String,
    pub parent_id: Option<String>,
    pub default_identity_id: Option<String>,
    pub read_only: bool,
    pub extra_json: String,
}

impl GroupRecord {
    pub(crate) fn from_model(meta: Meta, value: &Group) -> Self {
        Self {
            id: Some(meta.id.to_string()),
            name: value.name.clone(),
            parent_id: optional_string(&value.parent_id),
            default_identity_id: optional_string(&value.default_identity_id),
            read_only: meta.read_only,
            extra_json: extra_to_json(&value.extra),
        }
    }

    pub(crate) fn to_model(&self) -> Result<ItemData, CoreError> {
        Ok(ItemData::Group(Group {
            name: self.name.clone(),
            parent_id: parse_optional(&self.parent_id)?,
            default_identity_id: parse_optional(&self.default_identity_id)?,
            extra: json_to_extra(&self.extra_json)?,
        }))
    }
}

#[derive(Clone, uniffi::Record)]
pub struct HostRecord {
    pub id: Option<String>,
    pub label: String,
    pub address: String,
    pub port: u16,
    pub group_id: Option<String>,
    pub identity_id: Option<String>,
    pub tags: Vec<String>,
    pub notes: Option<String>,
    pub keepalive_secs: Option<u32>,
    /// Host item IDs to go through first, in order: the first is dialled, and each next
    /// one is reached from the one before. A jump host's own `jump_host_ids` count only
    /// for the first one, as with OpenSSH's `ProxyJump`. Each hop signs in with its own
    /// identity and has its own host key check. At most 8 hops in all, and none twice.
    pub jump_host_ids: Vec<String>,
    /// Forwards the local agent (`SSH_AUTH_SOCK`) to this host, never to its jump hosts.
    /// Without an agent, or if the server refuses, the connection goes on without it and
    /// [`crate::SshConnection::connection_log`] says so.
    pub agent_forwarding: bool,
    /// M2. Preserved, not acted on.
    pub startup_snippet_id: Option<String>,
    /// Sent before the shell starts, in order. Saving refuses a name that is not
    /// `[A-Za-z_][A-Za-z0-9_]*`. A server may refuse any variable, which only shows in
    /// [`crate::SshConnection::connection_log`].
    #[uniffi(default)]
    pub env: Vec<HostEnvVar>,
    /// The terminal's character set, such as `UTF-8`, `ISO-8859-1`, `KOI8-R` or
    /// `Windows-1251`. The core only stores it: decode output and encode input with it.
    /// `None` means UTF-8.
    #[uniffi(default)]
    pub charset: Option<String>,
    /// What Backspace sends: `del` (0x7f, the default when `None`) or `ctrl_h` (0x08).
    /// Keep any other value as it is: a newer version wrote it.
    #[uniffi(default)]
    pub backspace: Option<String>,
    /// The proxy the connection goes through. With jump hosts it carries the connection
    /// to the first one; if this host has none, the first jump host's own proxy is used.
    #[uniffi(default)]
    pub proxy: Option<HostProxyRecord>,
    /// How the app reaches this host: `ssh` (the default when `None`), `telnet` or `mosh`.
    /// Keep any other value as it is: a newer version wrote it, and connecting should say
    /// that an update is needed. For `telnet`, call `open_telnet`; for `mosh`,
    /// `connect_host` and then `SshConnection.start_mosh`.
    #[uniffi(default)]
    pub protocol: Option<String>,
    /// The Telnet port. `None` means 23. `port` stays the SSH port.
    #[uniffi(default)]
    pub telnet_port: Option<u16>,
    /// The command that starts `mosh-server` on the host, for `mosh`. `None` runs
    /// `mosh-server` from the host's `PATH`.
    #[uniffi(default)]
    pub mosh_server: Option<String>,
    pub read_only: bool,
    pub extra_json: String,
}

/// A host's proxy. `password` is a secret, kept in the vault like an identity's password.
#[derive(Clone, uniffi::Record)]
pub struct HostProxyRecord {
    /// `socks5` (SOCKS5, with username and password auth when `username` is set) or
    /// `http` (HTTP `CONNECT`, with Basic auth when `username` is set). Keep any other
    /// value as it is: a newer version wrote it, and connecting fails until an update.
    pub kind: String,
    pub host: String,
    pub port: u16,
    #[uniffi(default)]
    pub username: Option<String>,
    #[uniffi(default)]
    pub password: Option<String>,
    #[uniffi(default)]
    pub extra_json: String,
}

impl HostProxyRecord {
    fn from_model(value: &HostProxy) -> Self {
        Self {
            kind: value.kind.clone(),
            host: value.host.clone(),
            port: value.port,
            username: value.username.clone(),
            password: value.password.clone(),
            extra_json: extra_to_json(&value.extra),
        }
    }

    pub(crate) fn to_model(&self) -> Result<HostProxy, CoreError> {
        Ok(HostProxy {
            kind: self.kind.clone(),
            host: self.host.clone(),
            port: self.port,
            username: self.username.clone(),
            password: self.password.clone(),
            extra: json_to_extra(&self.extra_json)?,
        })
    }
}

/// One environment variable of a host.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HostEnvVar {
    pub name: String,
    pub value: String,
    #[uniffi(default)]
    pub extra_json: String,
}

impl HostEnvVar {
    fn from_model(value: &EnvVar) -> Self {
        Self {
            name: value.name.clone(),
            value: value.value.clone(),
            extra_json: extra_to_json(&value.extra),
        }
    }

    fn to_model(&self) -> Result<EnvVar, CoreError> {
        if !is_valid_env_name(&self.name) {
            return Err(CoreError::InvalidInput {
                reason: format!(
                    "{:?} is not a valid environment variable name: use letters, digits and \
                     underscores, not starting with a digit",
                    self.name
                ),
            });
        }
        Ok(EnvVar {
            name: self.name.clone(),
            value: self.value.clone(),
            extra: json_to_extra(&self.extra_json)?,
        })
    }
}

impl HostRecord {
    pub(crate) fn from_model(meta: Meta, value: &Host) -> Self {
        Self {
            id: Some(meta.id.to_string()),
            label: value.label.clone(),
            address: value.address.clone(),
            port: value.port,
            group_id: optional_string(&value.group_id),
            identity_id: optional_string(&value.identity_id),
            tags: value.tags.clone(),
            notes: value.notes.clone(),
            keepalive_secs: value.keepalive_secs,
            jump_host_ids: ids_to_strings(&value.jump_host_ids),
            agent_forwarding: value.agent_forwarding,
            startup_snippet_id: optional_string(&value.startup_snippet_id),
            env: value.env.iter().map(HostEnvVar::from_model).collect(),
            charset: value.charset.clone(),
            backspace: value.backspace.clone(),
            proxy: value.proxy.as_deref().map(HostProxyRecord::from_model),
            protocol: value.protocol.clone(),
            telnet_port: value.telnet_port,
            mosh_server: value.mosh_server.clone(),
            read_only: meta.read_only,
            extra_json: extra_to_json(&value.extra),
        }
    }

    pub(crate) fn to_model(&self) -> Result<ItemData, CoreError> {
        Ok(ItemData::Host(Host {
            label: self.label.clone(),
            address: self.address.clone(),
            port: self.port,
            group_id: parse_optional(&self.group_id)?,
            identity_id: parse_optional(&self.identity_id)?,
            tags: self.tags.clone(),
            notes: self.notes.clone(),
            keepalive_secs: self.keepalive_secs,
            jump_host_ids: parse_list(&self.jump_host_ids)?,
            agent_forwarding: self.agent_forwarding,
            startup_snippet_id: parse_optional(&self.startup_snippet_id)?,
            env: self
                .env
                .iter()
                .map(HostEnvVar::to_model)
                .collect::<Result<_, _>>()?,
            charset: self.charset.clone(),
            backspace: self.backspace.clone(),
            proxy: self
                .proxy
                .as_ref()
                .map(|proxy| proxy.to_model().map(Box::new))
                .transpose()?,
            protocol: self.protocol.clone().filter(|text| !text.is_empty()),
            telnet_port: self.telnet_port,
            mosh_server: self
                .mosh_server
                .clone()
                .filter(|text| !text.trim().is_empty()),
            extra: json_to_extra(&self.extra_json)?,
        }))
    }
}

#[derive(Clone, uniffi::Record)]
pub struct IdentityRecord {
    pub id: Option<String>,
    pub label: String,
    pub username: String,
    pub password: Option<String>,
    pub ssh_key_id: Option<String>,
    pub read_only: bool,
    pub extra_json: String,
}

impl IdentityRecord {
    pub(crate) fn from_model(meta: Meta, value: &Identity) -> Self {
        Self {
            id: Some(meta.id.to_string()),
            label: value.label.clone(),
            username: value.username.clone(),
            password: value.password.clone(),
            ssh_key_id: optional_string(&value.ssh_key_id),
            read_only: meta.read_only,
            extra_json: extra_to_json(&value.extra),
        }
    }

    pub(crate) fn to_model(&self) -> Result<ItemData, CoreError> {
        Ok(ItemData::Identity(Identity {
            label: self.label.clone(),
            username: self.username.clone(),
            password: self.password.clone(),
            ssh_key_id: parse_optional(&self.ssh_key_id)?,
            extra: json_to_extra(&self.extra_json)?,
        }))
    }
}

#[derive(Clone, uniffi::Record)]
pub struct SshKeyRecord {
    pub id: Option<String>,
    pub label: String,
    pub algorithm: String,
    pub public_openssh: String,
    pub private_openssh: String,
    pub passphrase: Option<String>,
    pub fingerprint_sha256: String,
    /// An OpenSSH user certificate for this key (`*-cert.pub`), tried before the plain
    /// key when signing in. Set it with `set_ssh_certificate`, which checks it.
    #[uniffi(default)]
    pub certificate_openssh: Option<String>,
    pub read_only: bool,
    pub extra_json: String,
}

impl SshKeyRecord {
    pub(crate) fn from_model(meta: Meta, value: &SshKey) -> Self {
        Self {
            id: Some(meta.id.to_string()),
            label: value.label.clone(),
            algorithm: value.algorithm.clone(),
            public_openssh: value.public_openssh.clone(),
            private_openssh: value.private_openssh.clone(),
            passphrase: value.passphrase.clone(),
            fingerprint_sha256: value.fingerprint_sha256.clone(),
            certificate_openssh: value.certificate_openssh.clone(),
            read_only: meta.read_only,
            extra_json: extra_to_json(&value.extra),
        }
    }

    pub(crate) fn to_model(&self) -> Result<ItemData, CoreError> {
        Ok(ItemData::SshKey(SshKey {
            label: self.label.clone(),
            algorithm: self.algorithm.clone(),
            public_openssh: self.public_openssh.clone(),
            private_openssh: self.private_openssh.clone(),
            passphrase: self.passphrase.clone(),
            fingerprint_sha256: self.fingerprint_sha256.clone(),
            certificate_openssh: self.certificate_openssh.clone(),
            extra: json_to_extra(&self.extra_json)?,
        }))
    }
}

#[derive(Clone, uniffi::Record)]
pub struct KnownHostRecord {
    pub id: Option<String>,
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub public_key: String,
    pub fingerprint_sha256: String,
    pub first_seen_at: String,
    pub read_only: bool,
    pub extra_json: String,
}

impl KnownHostRecord {
    pub(crate) fn from_model(meta: Meta, value: &KnownHost) -> Self {
        Self {
            id: Some(meta.id.to_string()),
            host: value.host.clone(),
            port: value.port,
            algorithm: value.algorithm.clone(),
            public_key: value.public_key.clone(),
            fingerprint_sha256: value.fingerprint_sha256.clone(),
            first_seen_at: value.first_seen_at.clone(),
            read_only: meta.read_only,
            extra_json: extra_to_json(&value.extra),
        }
    }
}

#[derive(Clone, uniffi::Record)]
pub struct SnippetRecord {
    pub id: Option<String>,
    pub label: String,
    pub script: String,
    pub tags: Vec<String>,
    /// Host item IDs the snippet runs on, in order. References may dangle: skip those.
    #[uniffi(default)]
    pub target_host_ids: Vec<String>,
    pub read_only: bool,
    pub extra_json: String,
}

impl SnippetRecord {
    pub(crate) fn from_model(meta: Meta, value: &Snippet) -> Self {
        Self {
            id: Some(meta.id.to_string()),
            label: value.label.clone(),
            script: value.script.clone(),
            tags: value.tags.clone(),
            target_host_ids: ids_to_strings(&value.target_host_ids),
            read_only: meta.read_only,
            extra_json: extra_to_json(&value.extra),
        }
    }

    pub(crate) fn to_model(&self) -> Result<ItemData, CoreError> {
        Ok(ItemData::Snippet(Snippet {
            label: self.label.clone(),
            script: self.script.clone(),
            tags: self.tags.clone(),
            target_host_ids: parse_list(&self.target_host_ids)?,
            extra: json_to_extra(&self.extra_json)?,
        }))
    }
}

#[derive(Clone, uniffi::Record)]
pub struct PortForwardRecord {
    pub id: Option<String>,
    pub label: String,
    pub host_id: String,
    /// `local`, `remote` or `dynamic`.
    pub kind: String,
    pub bind_address: String,
    pub bind_port: u16,
    pub dest_address: Option<String>,
    pub dest_port: Option<u16>,
    pub read_only: bool,
    pub extra_json: String,
}

impl PortForwardRecord {
    pub(crate) fn from_model(meta: Meta, value: &PortForward) -> Self {
        Self {
            id: Some(meta.id.to_string()),
            label: value.label.clone(),
            host_id: value.host_id.to_string(),
            kind: value.kind.clone(),
            bind_address: value.bind_address.clone(),
            bind_port: value.bind_port,
            dest_address: value.dest_address.clone(),
            dest_port: value.dest_port,
            read_only: meta.read_only,
            extra_json: extra_to_json(&value.extra),
        }
    }

    pub(crate) fn to_model(&self) -> Result<ItemData, CoreError> {
        Ok(ItemData::PortForward(PortForward {
            label: self.label.clone(),
            host_id: parse_id(&self.host_id)?,
            kind: self.kind.clone(),
            bind_address: self.bind_address.clone(),
            bind_port: self.bind_port,
            dest_address: self.dest_address.clone(),
            dest_port: self.dest_port,
            extra: json_to_extra(&self.extra_json)?,
        }))
    }
}

pub(crate) fn parse_item_id(text: &str) -> Result<Uuid, CoreError> {
    parse_id(text)
}

/// A line of an imported file that was skipped, and why.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportSkip {
    /// 1-based.
    pub line: u32,
    pub reason: String,
}

fn line_number(line: usize) -> u32 {
    u32::try_from(line).unwrap_or(u32::MAX)
}

/// A name to try against the hashed names (`|1|…`) of a `known_hosts` file.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct KnownHostCandidate {
    pub host: String,
    pub port: u16,
}

/// A host key from a `known_hosts` file, ready for `import_known_hosts`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct KnownHostsFileEntry {
    pub line: u32,
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub public_key: String,
    pub fingerprint_sha256: String,
    /// The file hashed the name, and it was recognised among the candidates.
    pub hashed: bool,
}

impl From<netkitty_ssh::KnownHostsEntry> for KnownHostsFileEntry {
    fn from(entry: netkitty_ssh::KnownHostsEntry) -> Self {
        Self {
            line: line_number(entry.line),
            host: entry.host,
            port: entry.port,
            algorithm: entry.algorithm,
            public_key: entry.public_key,
            fingerprint_sha256: entry.fingerprint_sha256,
            hashed: entry.hashed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct KnownHostsParse {
    pub entries: Vec<KnownHostsFileEntry>,
    /// Markers (`@cert-authority`, `@revoked`), wildcards, negations, hashed names that
    /// matched no candidate, and lines that do not read.
    pub skipped: Vec<ImportSkip>,
}

impl From<netkitty_ssh::KnownHostsFile> for KnownHostsParse {
    fn from(file: netkitty_ssh::KnownHostsFile) -> Self {
        Self {
            entries: file.entries.into_iter().map(Into::into).collect(),
            skipped: file
                .skipped
                .into_iter()
                .map(|skip| ImportSkip {
                    line: line_number(skip.line),
                    reason: skip.reason,
                })
                .collect(),
        }
    }
}

/// A key from the file whose host already trusts another key of the same algorithm. It
/// was not imported: the vault's key stays.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct KnownHostConflict {
    pub line: u32,
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub trusted_fingerprint: String,
    pub file_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct KnownHostsImport {
    /// Saved as new `known_host` items.
    pub imported: Vec<KnownHostsFileEntry>,
    /// Already trusted with the same key, so nothing changed.
    pub already_trusted: u32,
    pub conflicts: Vec<KnownHostConflict>,
    /// Entries whose key does not read as their algorithm.
    pub invalid: Vec<ImportSkip>,
}

/// A jump host from `ProxyJump`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SshConfigJump {
    /// Set when it names another `Host` of the same file: import that one and use its ID.
    pub alias: Option<String>,
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
}

/// A forward from `LocalForward`, `RemoteForward` or `DynamicForward`, shaped like a
/// [`PortForwardRecord`] without its host.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SshConfigForward {
    /// `local`, `remote` or `dynamic`.
    pub kind: String,
    pub bind_address: String,
    pub bind_port: u16,
    pub dest_address: Option<String>,
    pub dest_port: Option<u16>,
}

/// A host to suggest from `~/.ssh/config`, with the settings OpenSSH would use for it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SshConfigHostSuggestion {
    /// The `Host` name, a good label.
    pub alias: String,
    pub line: u32,
    /// `HostName`, or the alias when there is none.
    pub address: String,
    pub port: u16,
    pub user: Option<String>,
    /// Paths as written, often starting with `~`. Read them and pass the contents to
    /// `import_ssh_key`; a `<path>-cert.pub` next to one goes to `set_ssh_certificate`.
    pub identity_files: Vec<String>,
    pub jump_hosts: Vec<SshConfigJump>,
    pub agent_forwarding: bool,
    pub forwards: Vec<SshConfigForward>,
    pub env: Vec<HostEnvVar>,
    /// Settings that were read and left out, for the user to see.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SshConfigParse {
    pub hosts: Vec<SshConfigHostSuggestion>,
    /// `Match` blocks, `Include` lines and `Host` lines with only patterns.
    pub skipped: Vec<ImportSkip>,
}

impl From<netkitty_ssh::SshConfig> for SshConfigParse {
    fn from(config: netkitty_ssh::SshConfig) -> Self {
        Self {
            hosts: config
                .hosts
                .into_iter()
                .map(|host| SshConfigHostSuggestion {
                    alias: host.alias,
                    line: line_number(host.line),
                    address: host.address,
                    port: host.port.unwrap_or(22),
                    user: host.user,
                    identity_files: host.identity_files,
                    jump_hosts: host
                        .jump_hosts
                        .into_iter()
                        .map(|jump| SshConfigJump {
                            alias: jump.alias,
                            host: jump.host,
                            port: jump.port.unwrap_or(22),
                            user: jump.user,
                        })
                        .collect(),
                    agent_forwarding: host.forward_agent.unwrap_or(false),
                    forwards: host
                        .forwards
                        .into_iter()
                        .map(|forward| SshConfigForward {
                            kind: forward.kind.as_str().to_owned(),
                            bind_address: match forward.bind_address.as_deref() {
                                None | Some("localhost") => "127.0.0.1".to_owned(),
                                Some("*") => "0.0.0.0".to_owned(),
                                Some(address) => address.to_owned(),
                            },
                            bind_port: forward.bind_port,
                            dest_address: forward.dest_address,
                            dest_port: forward.dest_port,
                        })
                        .collect(),
                    env: host
                        .env
                        .into_iter()
                        .map(|(name, value)| HostEnvVar {
                            name,
                            value,
                            extra_json: String::new(),
                        })
                        .collect(),
                    notes: host.notes,
                })
                .collect(),
            skipped: config
                .skipped
                .into_iter()
                .map(|skip| ImportSkip {
                    line: line_number(skip.line),
                    reason: skip.reason,
                })
                .collect(),
        }
    }
}

/// A saved serial connection (vault kind `serial`). Open it with `open_serial_host`.
#[derive(Clone, uniffi::Record)]
pub struct SerialHostRecord {
    pub id: Option<String>,
    pub label: String,
    /// The device, such as `/dev/cu.usbserial-1410`. Take it from `list_serial_ports`.
    pub path: String,
    #[uniffi(default = 9600)]
    pub baud_rate: u32,
    /// 5 to 8.
    #[uniffi(default = 8)]
    pub data_bits: u8,
    /// `none`, `odd` or `even`. Keep any other value as it is: a newer version wrote it.
    #[uniffi(default = "none")]
    pub parity: String,
    /// 1 or 2.
    #[uniffi(default = 1)]
    pub stop_bits: u8,
    /// `none`, `software` (XON/XOFF) or `hardware` (RTS/CTS). Keep any other value as it
    /// is.
    #[uniffi(default = "none")]
    pub flow_control: String,
    /// Shows typed bytes, for devices that do not echo.
    #[uniffi(default)]
    pub local_echo: bool,
    #[uniffi(default)]
    pub group_id: Option<String>,
    #[uniffi(default)]
    pub tags: Vec<String>,
    #[uniffi(default)]
    pub notes: Option<String>,
    /// As in [`HostRecord::charset`].
    #[uniffi(default)]
    pub charset: Option<String>,
    /// As in [`HostRecord::backspace`].
    #[uniffi(default)]
    pub backspace: Option<String>,
    #[uniffi(default)]
    pub read_only: bool,
    #[uniffi(default)]
    pub extra_json: String,
}

impl SerialHostRecord {
    pub(crate) fn from_model(meta: Meta, value: &netkitty_model::Serial) -> Self {
        Self {
            id: Some(meta.id.to_string()),
            label: value.label.clone(),
            path: value.path.clone(),
            baud_rate: value.baud_rate,
            data_bits: value.data_bits,
            parity: value.parity.clone(),
            stop_bits: value.stop_bits,
            flow_control: value.flow_control.clone(),
            local_echo: value.local_echo,
            group_id: optional_string(&value.group_id),
            tags: value.tags.clone(),
            notes: value.notes.clone(),
            charset: value.charset.clone(),
            backspace: value.backspace.clone(),
            read_only: meta.read_only,
            extra_json: extra_to_json(&value.extra),
        }
    }

    /// Refuses settings no port takes, and a parity or flow control this build does not
    /// know, since the user could not have picked it here.
    pub(crate) fn to_model(&self) -> Result<ItemData, CoreError> {
        let serial = netkitty_model::Serial {
            label: self.label.clone(),
            path: self.path.clone(),
            baud_rate: self.baud_rate,
            data_bits: self.data_bits,
            parity: self.parity.clone(),
            stop_bits: self.stop_bits,
            flow_control: self.flow_control.clone(),
            local_echo: self.local_echo,
            group_id: parse_optional(&self.group_id)?,
            tags: self.tags.clone(),
            notes: self.notes.clone(),
            charset: self.charset.clone(),
            backspace: self.backspace.clone(),
            extra: json_to_extra(&self.extra_json)?,
        };
        netkitty_ssh::SerialConfig::from_saved(&serial).map_err(|error| {
            CoreError::InvalidInput {
                reason: error.to_string(),
            }
        })?;
        Ok(ItemData::Serial(serial))
    }
}

/// Line settings for opening a port with no saved connection.
#[derive(Clone, uniffi::Record)]
pub struct SerialSettings {
    pub path: String,
    #[uniffi(default = 9600)]
    pub baud_rate: u32,
    #[uniffi(default = 8)]
    pub data_bits: u8,
    /// `none`, `odd` or `even`.
    #[uniffi(default = "none")]
    pub parity: String,
    #[uniffi(default = 1)]
    pub stop_bits: u8,
    /// `none`, `software` or `hardware`.
    #[uniffi(default = "none")]
    pub flow_control: String,
    #[uniffi(default)]
    pub local_echo: bool,
}

impl SerialSettings {
    pub(crate) fn to_config(&self) -> Result<netkitty_ssh::SerialConfig, CoreError> {
        let mut serial = netkitty_model::Serial::new("", self.path.clone());
        serial.baud_rate = self.baud_rate;
        serial.data_bits = self.data_bits;
        serial.parity = self.parity.clone();
        serial.stop_bits = self.stop_bits;
        serial.flow_control = self.flow_control.clone();
        serial.local_echo = self.local_echo;
        Ok(netkitty_ssh::SerialConfig::from_saved(&serial)?)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SerialPortKind {
    Usb,
    Pci,
    Bluetooth,
    Unknown,
}

/// A serial port on this machine. On macOS only the `/dev/cu.*` device of each pair is
/// listed, which is the one to dial out on.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SerialPortRecord {
    pub path: String,
    pub kind: SerialPortKind,
    pub vendor_id: Option<u16>,
    pub product_id: Option<u16>,
    pub serial_number: Option<String>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
}

impl From<netkitty_ssh::SerialPortInfo> for SerialPortRecord {
    fn from(info: netkitty_ssh::SerialPortInfo) -> Self {
        use netkitty_ssh::SerialPortKind as Kind;
        Self {
            path: info.path,
            kind: match info.kind {
                Kind::Usb => SerialPortKind::Usb,
                Kind::Pci => SerialPortKind::Pci,
                Kind::Bluetooth => SerialPortKind::Bluetooth,
                Kind::Unknown => SerialPortKind::Unknown,
            },
            vendor_id: info.vendor_id,
            product_id: info.product_id,
            serial_number: info.serial_number,
            manufacturer: info.manufacturer,
            product: info.product,
        }
    }
}

/// How to start `mosh-server`. Every field may be left out.
#[derive(Clone, Default, uniffi::Record)]
pub struct MoshStartOptions {
    /// Overrides the host's `mosh_server` for this start.
    #[uniffi(default)]
    pub server_command: Option<String>,
    /// The host's `LANG`, such as `en_US.UTF-8`, the default. It must be a UTF-8 locale
    /// the host has.
    #[uniffi(default)]
    pub lang: Option<String>,
    /// A UDP port or range for the server, such as `60001` or `60000:60010`. `None` lets
    /// it pick from 60000 to 61000.
    #[uniffi(default)]
    pub port_range: Option<String>,
}

/// Where a Mosh session waits. `key` is a secret: pass it to `mosh-client` only in the
/// `MOSH_KEY` environment variable, never on its command line, and do not log or keep it.
#[derive(Clone, uniffi::Record)]
pub struct MoshBootstrap {
    /// The host's IP address, as `mosh-client` needs it.
    pub ip: String,
    pub port: u16,
    pub key: String,
}

/// One environment variable for a process the app starts.
#[derive(Clone, uniffi::Record)]
pub struct ProcessEnvVar {
    pub name: String,
    pub value: String,
}

/// How to run `mosh-client` in the app's PTY: `program` with `arguments`, and
/// `environment` added to the process environment. `environment` holds the session key.
#[derive(Clone, uniffi::Record)]
pub struct MoshClientLaunch {
    pub program: String,
    pub arguments: Vec<String>,
    pub environment: Vec<ProcessEnvVar>,
}

/// Why a security key is being used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SecurityKeyPurpose {
    SignIn,
    Generate,
}

/// What a security key prompt is about, so that the app can word it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SecurityKeyRequest {
    pub purpose: SecurityKeyPurpose,
    /// For signing in: where, and as whom.
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    /// `Some` when signing in to a jump host, counting from 0.
    pub jump_index: Option<u32>,
    /// `SHA256:…` of the key, for signing in.
    pub key_fingerprint: Option<String>,
}

/// The kinds of key `generate_security_key` makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SecurityKeyType {
    /// `sk-ssh-ed25519@openssh.com`. Most tokens since 2020 make these.
    Ed25519,
    /// `sk-ecdsa-sha2-nistp256@openssh.com`. Every FIDO2 token makes these.
    EcdsaP256,
}
