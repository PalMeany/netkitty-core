use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use futures::channel::oneshot;
use netkitty_crypto::{AccountKey, RecoveryCode, SecretKey, check_password_strength};
use netkitty_model::{Item, ItemData, KnownHost, PortForward, Visibility};
use netkitty_ssh::{
    CancelToken, ConnectOptions, Credentials, KeyCredential, KnownHosts, PresentedKey, connect,
    generate_ed25519, inspect_private_key,
};
use netkitty_store::Store;
use netkitty_sync::native::{ReqwestTransport, TungsteniteTransport};
use netkitty_sync::{
    ApiClient, DEFAULT_SERVER_URL, DeviceInfo, HttpTransport, IssuedSecrets, LiveSync,
    LiveTransport, NewAccount, PasswordChange, Platform, RecoveryTicket, SecurityMode, ServerUrl,
    SyncEngine, Tokens, begin_recovery, change_password, complete_recovery, delete_account, login,
    register,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::foreign::{
    AuthPrompter, DelegateListener, HostKeyVerifier, KEY_ACCESS_TOKEN, KEY_ACCOUNT,
    KEY_REFRESH_TOKEN, SecretStore, SecretTokenSink, SyncDelegate, secret_key_name,
};
use crate::records::{Meta, parse_item_id};
use crate::runtime::{on_runtime, spawn};
use crate::ssh::{CancelHandle, SshConnection};
use crate::{
    AccountRecord, AccountSecurity, AuthPromptResponse, ClientPlatform, ConflictEntry, CoreError,
    CoreStatus, DeviceRecord, DirectConnection, GroupRecord, HostRecord, IdentityRecord,
    IssuedCredentials, KnownHostRecord, PortForwardRecord, PresentedHostKey, ServerInfo,
    SnippetRecord, SshKeyFacts, SshKeyRecord, SyncSummary,
};

/// The API client and engine for one server URL.
struct Remote {
    api: Arc<ApiClient>,
    engine: Arc<SyncEngine<Store>>,
}

struct Inner {
    store: Arc<Mutex<Store>>,
    secrets: Arc<dyn SecretStore>,
    device: DeviceInfo,
    http: Arc<dyn HttpTransport>,
    live: Arc<dyn LiveTransport>,
    remote: Mutex<Arc<Remote>>,
    live_stop: Mutex<Option<oneshot::Sender<()>>>,
}

/// The core of one app install: local vault, sync client and SSH.
#[derive(uniffi::Object)]
pub struct NetKittyCore {
    inner: Arc<Inner>,
}

/// A recovery that has passed its first step. Complete it with a new password, or drop it.
#[derive(uniffi::Object)]
pub struct PendingRecovery {
    email: String,
    ticket: Mutex<Option<RecoveryTicket>>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn utf8(bytes: Vec<u8>) -> Result<String, CoreError> {
    String::from_utf8(bytes).map_err(|_| CoreError::SecretStore {
        reason: "stored value is not text".to_owned(),
    })
}

fn rfc3339_now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

impl Inner {
    fn store(&self) -> MutexGuard<'_, Store> {
        locked(&self.store)
    }

    fn remote(&self) -> Arc<Remote> {
        locked(&self.remote).clone()
    }

    fn make_remote(
        store: &Arc<Mutex<Store>>,
        secrets: &Arc<dyn SecretStore>,
        http: &Arc<dyn HttpTransport>,
        server: ServerUrl,
    ) -> Arc<Remote> {
        let api = Arc::new(ApiClient::new(server, http.clone()));
        api.set_token_sink(Arc::new(SecretTokenSink(secrets.clone())));
        let engine = Arc::new(SyncEngine::new(api.clone(), store.clone()));
        Arc::new(Remote { api, engine })
    }

    fn vault(&self) -> Result<Uuid, CoreError> {
        Ok(self.store().primary_vault()?.id)
    }

    fn held_secret_key(&self, email: &str) -> Result<Option<SecretKey>, CoreError> {
        self.secrets
            .get(secret_key_name(email))?
            .map(|bytes| SecretKey::from_slice(&Zeroizing::new(bytes)).map_err(CoreError::from))
            .transpose()
    }

    fn store_secret_key(&self, email: &str, key: &SecretKey) -> Result<(), CoreError> {
        self.secrets
            .set(secret_key_name(email), key.expose_secret().to_vec())
    }

    fn account_email(&self) -> Result<String, CoreError> {
        self.store().email()?.ok_or(CoreError::NotSignedIn)
    }

    fn ensure_local_vault(&self) -> Result<(), CoreError> {
        let mut store = self.store();
        if store.account_id()?.is_some() {
            if !store.is_unlocked() {
                return Err(CoreError::Locked);
            }
            return Ok(());
        }
        let key = AccountKey::generate()?;
        self.secrets
            .set(KEY_ACCOUNT.to_owned(), key.expose_secret().to_vec())?;
        store.create_local(&key)?;
        Ok(())
    }

    fn restore_session(&self) -> Result<(), CoreError> {
        let access = self.secrets.get(KEY_ACCESS_TOKEN.to_owned())?;
        let refresh = self.secrets.get(KEY_REFRESH_TOKEN.to_owned())?;
        if let (Some(access), Some(refresh)) = (access, refresh) {
            self.remote()
                .api
                .set_tokens(Tokens::new(utf8(access)?, 0, utf8(refresh)?));
        }
        Ok(())
    }

    fn adopt(
        &self,
        email: &str,
        account_id: Uuid,
        account_key: &AccountKey,
    ) -> Result<(), CoreError> {
        let mut store = self.store();
        store.adopt_account(account_id, account_key)?;
        self.secrets
            .set(KEY_ACCOUNT.to_owned(), account_key.expose_secret().to_vec())?;
        store.mark_registered(self.remote().api.server().as_str(), email)?;
        Ok(())
    }

    fn deliver(
        &self,
        email: &str,
        issued: IssuedSecrets,
        pending: bool,
    ) -> Result<IssuedCredentials, CoreError> {
        if let Some(key) = &issued.secret_key {
            self.store_secret_key(email, key)?;
        }
        Ok(IssuedCredentials {
            recovery_code: issued.recovery_code.to_display_string().to_string(),
            secret_key: issued
                .secret_key
                .as_ref()
                .map(|key| key.to_display_string().to_string()),
            verification_pending: pending,
        })
    }

    fn stop_live(&self) {
        if let Some(stop) = locked(&self.live_stop).take() {
            let _ = stop.send(());
        }
    }

    fn items(&self) -> Result<Vec<(Uuid, bool, ItemData)>, CoreError> {
        let vault = self.vault()?;
        let store = self.store();
        let session = store.session(&vault)?;
        Ok(session
            .visible()
            .filter_map(|(id, item)| {
                let typed = item.typed().ok().flatten()?;
                Some((*id, item.is_read_only(), typed))
            })
            .collect())
    }

    fn save(&self, id: Option<&str>, data: &ItemData) -> Result<String, CoreError> {
        let vault = self.vault()?;
        let mut store = self.store();
        let id = match id {
            Some(id) => {
                let id = parse_item_id(id)?;
                store.update(&vault, &id, data)?;
                id
            }
            None => store.insert(&vault, data)?,
        };
        Ok(id.to_string())
    }

    fn typed_item(&self, id: Uuid) -> Option<ItemData> {
        let vault = self.vault().ok()?;
        let store = self.store();
        let session = store.session(&vault).ok()?;
        let item = session.get(&id)?;
        if item.visibility() == Visibility::Deleted {
            return None;
        }
        item.typed().ok().flatten()
    }

    /// The identity for a host: its own, or the nearest group default up the tree.
    /// References may dangle, and a dangling one counts as unset.
    fn identity_for(&self, host: &netkitty_model::Host) -> Option<netkitty_model::Identity> {
        let identity = |id: Option<Uuid>| match self.typed_item(id?) {
            Some(ItemData::Identity(identity)) => Some(identity),
            _ => None,
        };
        if let Some(found) = identity(host.identity_id) {
            return Some(found);
        }
        let mut group_id = host.group_id;
        let mut seen = Vec::new();
        while let Some(id) = group_id {
            if seen.contains(&id) {
                return None;
            }
            seen.push(id);
            let Some(ItemData::Group(group)) = self.typed_item(id) else {
                return None;
            };
            if let Some(found) = identity(group.default_identity_id) {
                return Some(found);
            }
            group_id = group.parent_id;
        }
        None
    }

    fn connect_options(&self, host_id: Uuid) -> Result<ConnectOptions, CoreError> {
        let Some(ItemData::Host(host)) = self.typed_item(host_id) else {
            return Err(CoreError::NotFound);
        };
        let identity = self.identity_for(&host).ok_or(CoreError::NoIdentity)?;
        let key = identity
            .ssh_key_id
            .and_then(|id| match self.typed_item(id) {
                Some(ItemData::SshKey(key)) => Some(key),
                _ => None,
            });
        let credentials = Credentials {
            key: key.map(|key| KeyCredential {
                private_openssh: Zeroizing::new(key.private_openssh.clone()),
                passphrase: key.passphrase.clone().map(Zeroizing::new),
            }),
            password: identity.password.clone().map(Zeroizing::new),
        };
        Ok(ConnectOptions {
            host: host.address.clone(),
            port: host.port,
            username: identity.username.clone(),
            credentials,
            keepalive_secs: host.keepalive_secs,
        })
    }

    async fn open_session(
        self: &Arc<Self>,
        options: ConnectOptions,
        verifier: Arc<dyn HostKeyVerifier>,
        prompter: Arc<dyn AuthPrompter>,
        cancel: &CancelToken,
    ) -> Result<netkitty_ssh::Session, CoreError> {
        Ok(connect(
            options,
            Arc::new(VaultKnownHosts(self.clone())),
            Arc::new(ForeignVerifier(verifier)),
            Arc::new(ForeignPrompter(prompter)),
            cancel,
        )
        .await?)
    }

    fn saved_forwards(&self, host_id: Uuid) -> Vec<(Uuid, PortForward)> {
        self.items()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(id, _, data)| match data {
                ItemData::PortForward(forward) if forward.host_id == host_id => Some((id, forward)),
                _ => None,
            })
            .collect()
    }
}

/// Known hosts live in the vault, so a key accepted here is trusted on every device.
struct VaultKnownHosts(Arc<Inner>);

#[async_trait]
impl KnownHosts for VaultKnownHosts {
    async fn lookup(&self, host: &str, port: u16) -> netkitty_ssh::Result<Vec<KnownHost>> {
        let items = self
            .0
            .items()
            .map_err(|error| netkitty_ssh::SshError::KnownHosts(error.to_string()))?;
        Ok(items
            .into_iter()
            .filter_map(|(_, _, data)| match data {
                ItemData::KnownHost(known) if known.host == host && known.port == port => {
                    Some(known)
                }
                _ => None,
            })
            .collect())
    }

    async fn remember(&self, key: &PresentedKey) -> netkitty_ssh::Result<()> {
        let data = ItemData::KnownHost(key.to_known_host(rfc3339_now()));
        self.0
            .save(None, &data)
            .map(|_| ())
            .map_err(|error| netkitty_ssh::SshError::KnownHosts(error.to_string()))
    }
}

struct ForeignPrompter(Arc<dyn AuthPrompter>);

#[async_trait]
impl netkitty_ssh::AuthPrompter for ForeignPrompter {
    async fn prompt(&self, request: netkitty_ssh::PromptRequest) -> Option<Vec<Zeroizing<String>>> {
        match self.0.prompt(request.into()).await {
            AuthPromptResponse::Answers { values } => {
                Some(values.into_iter().map(Zeroizing::new).collect())
            }
            AuthPromptResponse::Cancelled => None,
        }
    }
}

struct ForeignVerifier(Arc<dyn HostKeyVerifier>);

#[async_trait]
impl netkitty_ssh::HostKeyVerifier for ForeignVerifier {
    async fn confirm_new_host(&self, key: &PresentedKey) -> bool {
        self.0.confirm_new_host(key.into()).await
    }
}

/// The default value of the server URL field. It must stay editable in every client.
#[uniffi::export]
pub fn default_server_url() -> String {
    DEFAULT_SERVER_URL.to_owned()
}

/// Confirms that a URL is a compatible NetKitty server and reads its rules. Call this
/// whenever the user enters a server URL. `allow_insecure` permits plain http on hosts
/// other than loopback, for a self-hosted instance on a trusted network.
#[uniffi::export]
pub async fn validate_server(url: String, allow_insecure: bool) -> Result<ServerInfo, CoreError> {
    on_runtime(async move {
        let server = parse_server(&url, allow_insecure)?;
        let transport = ReqwestTransport::new().map_err(|error| CoreError::Network {
            reason: error.to_string(),
        })?;
        let api = ApiClient::new(server.clone(), Arc::new(transport));
        let info = api.instance().await?;
        Ok(ServerInfo::new(server.as_str(), info))
    })
    .await
}

fn parse_server(url: &str, allow_insecure: bool) -> Result<ServerUrl, CoreError> {
    let parsed = if allow_insecure {
        ServerUrl::parse_allow_insecure(url)
    } else {
        ServerUrl::parse(url)
    };
    Ok(parsed?)
}

/// The strength check for a new password in password mode.
#[uniffi::export]
pub fn check_new_password(password: String) -> Result<(), CoreError> {
    Ok(check_password_strength(&password)?)
}

/// Whether text parses as a secret key, for validating input as it is typed.
#[uniffi::export]
pub fn is_valid_secret_key(text: String) -> bool {
    SecretKey::parse(&text).is_ok()
}

/// Whether text parses as a recovery code.
#[uniffi::export]
pub fn is_valid_recovery_code(text: String) -> bool {
    RecoveryCode::parse(&text).is_ok()
}

/// Reads a private key, to fill in an `ssh_key` record on import.
#[uniffi::export]
pub fn inspect_ssh_key(
    private_openssh: String,
    passphrase: Option<String>,
) -> Result<SshKeyFacts, CoreError> {
    Ok(inspect_private_key(&private_openssh, passphrase.as_deref())?.into())
}

impl NetKittyCore {
    #[allow(clippy::too_many_arguments)]
    fn with_transports(
        db_path: &str,
        device_name: String,
        platform: Platform,
        secrets: Arc<dyn SecretStore>,
        http: Arc<dyn HttpTransport>,
        live: Arc<dyn LiveTransport>,
        server_url: Option<&str>,
        allow_insecure: bool,
    ) -> Result<Arc<Self>, CoreError> {
        let store = Store::open(db_path)?;
        let device = DeviceInfo {
            id: store.device_id(),
            name: device_name,
            platform,
        };
        let saved = store.server_url()?;
        let url = saved
            .as_deref()
            .or(server_url)
            .unwrap_or(DEFAULT_SERVER_URL);
        let server = parse_server(url, allow_insecure)?;
        let store = Arc::new(Mutex::new(store));
        let remote = Inner::make_remote(&store, &secrets, &http, server);
        Ok(Arc::new(Self {
            inner: Arc::new(Inner {
                store,
                secrets,
                device,
                http,
                live,
                remote: Mutex::new(remote),
                live_stop: Mutex::new(None),
            }),
        }))
    }

    /// Builds a core on injected transports, for tests.
    #[doc(hidden)]
    pub fn for_testing(
        db_path: &str,
        secrets: Arc<dyn SecretStore>,
        http: Arc<dyn HttpTransport>,
        live: Arc<dyn LiveTransport>,
        server_url: &str,
    ) -> Result<Arc<Self>, CoreError> {
        Self::with_transports(
            db_path,
            "test device".to_owned(),
            Platform::Macos,
            secrets,
            http,
            live,
            Some(server_url),
            false,
        )
    }
}

#[uniffi::export]
impl NetKittyCore {
    /// Opens the local vault database at `db_path`, creating it if needed. A server URL
    /// saved by an earlier sign-in wins over `server_url`, which itself defaults to
    /// [`default_server_url`].
    #[uniffi::constructor]
    pub fn new(
        db_path: String,
        device_name: String,
        platform: ClientPlatform,
        secret_store: Arc<dyn SecretStore>,
        server_url: Option<String>,
        allow_insecure: bool,
    ) -> Result<Arc<Self>, CoreError> {
        let http = ReqwestTransport::new().map_err(|error| CoreError::Network {
            reason: error.to_string(),
        })?;
        Self::with_transports(
            &db_path,
            device_name,
            platform.into(),
            secret_store,
            Arc::new(http),
            Arc::new(TungsteniteTransport),
            server_url.as_deref(),
            allow_insecure,
        )
    }

    pub fn status(&self) -> Result<CoreStatus, CoreError> {
        let inner = &self.inner;
        let remote = inner.remote();
        let store = inner.store();
        let vaults = store.vaults()?;
        let vault = vaults.first();
        let (mut pending, mut needing_update, mut conflicts) = (0, 0, 0);
        if let Some(vault) = vault {
            pending = store.pending(&vault.id)?.len() as u64;
            conflicts = store.conflicts(&vault.id)?.len() as u64;
            if let Ok(session) = store.session(&vault.id) {
                let read_only = session
                    .visible()
                    .filter(|(_, item)| item.is_read_only())
                    .count();
                needing_update = (read_only + session.unreadable().len()) as u64;
            }
        }
        Ok(CoreStatus {
            has_vault: !vaults.is_empty(),
            unlocked: store.is_unlocked(),
            signed_in: store.is_registered()?,
            account_id: store.account_id()?.map(|id| id.to_string()),
            email: store.email()?,
            server_url: remote.api.server().as_str().to_owned(),
            device_id: store.device_id().to_string(),
            pending_items: pending,
            items_needing_update: needing_update,
            conflicts,
        })
    }

    /// Validates a server URL through `GET /v1/instance`, then uses it from now on. A
    /// signed-in device must sign out first, since an account belongs to one server.
    pub async fn set_server_url(
        &self,
        url: String,
        allow_insecure: bool,
    ) -> Result<ServerInfo, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            if inner.store().is_registered()? {
                return Err(CoreError::InvalidInput {
                    reason: "sign out before changing the server".to_owned(),
                });
            }
            let server = parse_server(&url, allow_insecure)?;
            let remote = Inner::make_remote(&inner.store, &inner.secrets, &inner.http, server);
            let info = remote.api.instance().await?;
            let summary = ServerInfo::new(remote.api.server().as_str(), info);
            inner.store().set_server_url(&summary.url)?;
            *locked(&inner.remote) = remote;
            Ok(summary)
        })
        .await
    }

    /// First run with no account: creates the vault and keeps its key in the
    /// `SecretStore`. The app is fully usable from here, offline.
    pub async fn create_local_vault(&self) -> Result<(), CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.ensure_local_vault() }).await
    }

    /// Reads the account key from the `SecretStore` and decrypts the vault into memory.
    /// Follow with `sync_now`: clients always sync on unlock.
    pub async fn unlock(&self) -> Result<(), CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            let key = inner
                .secrets
                .get(KEY_ACCOUNT.to_owned())?
                .ok_or(CoreError::NotInitialized)?;
            let key = AccountKey::from_slice(&Zeroizing::new(key))?;
            inner.store().unlock(&key)?;
            inner.restore_session()
        })
        .await
    }

    /// Drops decrypted items and keys from memory, and stops live sync.
    pub fn lock(&self) {
        self.inner.stop_live();
        self.inner.remote().api.forget_tokens();
        self.inner.store().lock();
    }

    /// Creates an account. A device with a local vault keeps it: the same keys are
    /// wrapped for the server, nothing is re-encrypted, and `sync_now` uploads it.
    ///
    /// A vault that already belongs to an account fails with
    /// [`CoreError::LocalVaultExists`] before any network call, signed in or not. That is
    /// the same error as signing in to another account, with the same way out:
    /// [`Self::remove_vault_from_device`], and then this call again.
    pub async fn register(
        &self,
        email: String,
        password: String,
        security: AccountSecurity,
        invite_code: Option<String>,
    ) -> Result<IssuedCredentials, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            let password = Zeroizing::new(password);
            inner.store().check_can_register()?;
            inner.ensure_local_vault()?;
            let (account_id, account_key) = {
                let store = inner.store();
                let id = store.account_id()?.ok_or(CoreError::NotInitialized)?;
                (id, store.account_key()?)
            };
            let remote = inner.remote();
            let outcome = register(
                &remote.api,
                account_id,
                &account_key,
                NewAccount {
                    email: &email,
                    password: &password,
                    mode: SecurityMode::from(security),
                    invite_code: invite_code.as_deref(),
                    device: &inner.device,
                },
            )
            .await?;
            inner
                .store()
                .mark_registered(remote.api.server().as_str(), &email)?;
            inner.deliver(&email, outcome.secrets, outcome.verification_pending)
        })
        .await
    }

    /// `POST /v1/auth/verify-email`, with the token from the verification mail.
    pub async fn verify_email(&self, token: String) -> Result<(), CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move { Ok(inner.remote().api.verify_email(&token).await?) }).await
    }

    /// Signs in on this device. `secret_key` is what the user typed, if anything; a key
    /// this device already holds is used either way. Failing with
    /// [`CoreError::SecretKeyRequired`] means asking for it and calling this again.
    pub async fn login(
        &self,
        email: String,
        password: String,
        secret_key: Option<String>,
    ) -> Result<(), CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            let password = Zeroizing::new(password);
            let typed = secret_key
                .map(|text| SecretKey::parse(&Zeroizing::new(text)))
                .transpose()?;
            let held = match typed {
                Some(key) => Some(key),
                None => inner.held_secret_key(&email)?,
            };
            let remote = inner.remote();
            let outcome =
                login(&remote.api, &email, &password, held.as_ref(), &inner.device).await?;
            if let Err(error) = inner.adopt(&email, outcome.account_id, &outcome.account_key) {
                remote.api.clear_session();
                return Err(error);
            }
            if let Some(key) = &held {
                inner.store_secret_key(&email, key)?;
            }
            Ok(())
        })
        .await
    }

    /// Ends this device's session. The local vault stays usable offline.
    pub async fn logout(&self) -> Result<(), CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            inner.stop_live();
            let result = inner.remote().api.logout().await;
            inner.store().mark_signed_out()?;
            Ok(result?)
        })
        .await
    }

    /// Changes the password, and switches security mode when `security` differs. Returns
    /// a newly generated secret key to show once, if moving to secret key mode made one.
    pub async fn change_password(
        &self,
        current_password: String,
        new_password: String,
        security: AccountSecurity,
    ) -> Result<Option<String>, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            let current_password = Zeroizing::new(current_password);
            let new_password = Zeroizing::new(new_password);
            let email = inner.account_email()?;
            let held = inner.held_secret_key(&email)?;
            let (account_id, account_key) = {
                let store = inner.store();
                let id = store.account_id()?.ok_or(CoreError::NotInitialized)?;
                (id, store.account_key()?)
            };
            let generated = change_password(
                &inner.remote().api,
                PasswordChange {
                    email: &email,
                    current_password: &current_password,
                    held_secret_key: held.as_ref(),
                    account_id: &account_id,
                    account_key: &account_key,
                    new_password: &new_password,
                    new_mode: security.into(),
                },
            )
            .await?;
            if let Some(key) = &generated {
                inner.store_secret_key(&email, key)?;
            }
            Ok(generated.map(|key| key.to_display_string().to_string()))
        })
        .await
    }

    /// First recovery step: checks the code with the server. The account key opens here,
    /// so nothing is lost if the user stops at this point.
    pub async fn begin_recovery(
        &self,
        email: String,
        recovery_code: String,
    ) -> Result<Arc<PendingRecovery>, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            let code = RecoveryCode::parse(&Zeroizing::new(recovery_code))?;
            let ticket = begin_recovery(&inner.remote().api, &email, &code).await?;
            Ok(Arc::new(PendingRecovery {
                email,
                ticket: Mutex::new(Some(ticket)),
            }))
        })
        .await
    }

    /// Second recovery step: sets a new password and a new recovery code, and in secret
    /// key mode a new secret key. Signs this device in and ends every other session.
    pub async fn complete_recovery(
        &self,
        recovery: Arc<PendingRecovery>,
        new_password: String,
        security: AccountSecurity,
    ) -> Result<IssuedCredentials, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            let new_password = Zeroizing::new(new_password);
            let ticket = locked(&recovery.ticket)
                .take()
                .ok_or(CoreError::InvalidInput {
                    reason: "this recovery has already been used".to_owned(),
                })?;
            let remote = inner.remote();
            let (outcome, issued) = complete_recovery(
                &remote.api,
                ticket,
                &new_password,
                security.into(),
                &inner.device,
            )
            .await?;
            inner.adopt(&recovery.email, outcome.account_id, &outcome.account_key)?;
            inner.deliver(&recovery.email, issued, false)
        })
        .await
    }

    pub async fn account(&self) -> Result<AccountRecord, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move { Ok(inner.remote().api.account().await?.into()) }).await
    }

    pub async fn devices(&self) -> Result<Vec<DeviceRecord>, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            let devices = inner.remote().api.devices().await?;
            Ok(devices.into_iter().map(Into::into).collect())
        })
        .await
    }

    pub async fn revoke_device(&self, device_id: String) -> Result<(), CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            let id = parse_item_id(&device_id)?;
            Ok(inner.remote().api.revoke_device(&id).await?)
        })
        .await
    }

    /// Deletes the account and all its data on the server. The local vault stays.
    pub async fn delete_account(&self, password: String) -> Result<(), CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            let password = Zeroizing::new(password);
            let email = inner.account_email()?;
            let held = inner.held_secret_key(&email)?;
            inner.stop_live();
            delete_account(&inner.remote().api, &email, &password, held.as_ref()).await?;
            inner.store().detach_from_server()?;
            inner.secrets.delete(secret_key_name(&email))
        })
        .await
    }

    /// Erases this device's vault, keys and session. Items that were never synced are
    /// gone for good, so the UI must say so first.
    pub async fn remove_vault_from_device(&self) -> Result<(), CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            inner.stop_live();
            let email = inner.store().email()?;
            inner.remote().api.clear_session();
            inner.store().wipe()?;
            inner.secrets.delete(KEY_ACCOUNT.to_owned())?;
            if let Some(email) = email {
                inner.secrets.delete(secret_key_name(&email))?;
            }
            Ok(())
        })
        .await
    }

    /// Pulls and pushes now.
    pub async fn sync_now(&self) -> Result<SyncSummary, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            if !inner.store().is_unlocked() {
                return Err(CoreError::Locked);
            }
            let report = inner.remote().engine.sync_all().await?;
            Ok((&report).into())
        })
        .await
    }

    /// Keeps the vault current through `/v1/events`, falling back to polling at most once
    /// a minute. Runs until `stop_live`, lock, sign-out or the session ending.
    pub fn start_live(&self, delegate: Arc<dyn SyncDelegate>) {
        let inner = &self.inner;
        inner.stop_live();
        let (stop, stopped) = oneshot::channel();
        *locked(&inner.live_stop) = Some(stop);
        let live = LiveSync::new(
            inner.remote().engine.clone(),
            inner.live.clone(),
            Arc::new(DelegateListener(delegate)),
        );
        spawn(live.run(stopped));
    }

    pub fn stop_live(&self) {
        self.inner.stop_live();
    }

    pub fn list_conflicts(&self) -> Result<Vec<ConflictEntry>, CoreError> {
        let vault = self.inner.vault()?;
        let store = self.inner.store();
        let conflicts = store.conflicts(&vault)?;
        conflicts
            .iter()
            .map(|conflict| {
                let kept: Item = store.open_conflict(&vault, conflict)?;
                Ok(ConflictEntry {
                    conflict_id: conflict.conflict_id,
                    item_id: conflict.item_id.to_string(),
                    kind: kept.kind.clone(),
                    recorded_at_ms: conflict.recorded_at_ms,
                })
            })
            .collect()
    }

    /// Makes the kept version current again as a new write.
    pub fn restore_conflict(&self, conflict_id: i64) -> Result<(), CoreError> {
        let vault = self.inner.vault()?;
        Ok(self.inner.store().restore_conflict(&vault, conflict_id)?)
    }

    pub fn dismiss_conflict(&self, conflict_id: i64) -> Result<(), CoreError> {
        Ok(self.inner.store().dismiss_conflict(conflict_id)?)
    }

    /// Deletes any item, as an encrypted deletion that syncs.
    pub fn delete_item(&self, id: String) -> Result<(), CoreError> {
        let id = parse_item_id(&id)?;
        let vault = self.inner.vault()?;
        Ok(self.inner.store().delete(&vault, &id)?)
    }

    pub fn list_groups(&self) -> Result<Vec<GroupRecord>, CoreError> {
        Ok(self
            .inner
            .items()?
            .iter()
            .filter_map(|(id, read_only, data)| match data {
                ItemData::Group(value) => Some(GroupRecord::from_model(
                    Meta {
                        id: *id,
                        read_only: *read_only,
                    },
                    value,
                )),
                _ => None,
            })
            .collect())
    }

    pub fn save_group(&self, record: GroupRecord) -> Result<String, CoreError> {
        self.inner.save(record.id.as_deref(), &record.to_model()?)
    }

    pub fn list_hosts(&self) -> Result<Vec<HostRecord>, CoreError> {
        Ok(self
            .inner
            .items()?
            .iter()
            .filter_map(|(id, read_only, data)| match data {
                ItemData::Host(value) => Some(HostRecord::from_model(
                    Meta {
                        id: *id,
                        read_only: *read_only,
                    },
                    value,
                )),
                _ => None,
            })
            .collect())
    }

    pub fn save_host(&self, record: HostRecord) -> Result<String, CoreError> {
        self.inner.save(record.id.as_deref(), &record.to_model()?)
    }

    pub fn list_identities(&self) -> Result<Vec<IdentityRecord>, CoreError> {
        Ok(self
            .inner
            .items()?
            .iter()
            .filter_map(|(id, read_only, data)| match data {
                ItemData::Identity(value) => Some(IdentityRecord::from_model(
                    Meta {
                        id: *id,
                        read_only: *read_only,
                    },
                    value,
                )),
                _ => None,
            })
            .collect())
    }

    pub fn save_identity(&self, record: IdentityRecord) -> Result<String, CoreError> {
        self.inner.save(record.id.as_deref(), &record.to_model()?)
    }

    pub fn list_ssh_keys(&self) -> Result<Vec<SshKeyRecord>, CoreError> {
        Ok(self
            .inner
            .items()?
            .iter()
            .filter_map(|(id, read_only, data)| match data {
                ItemData::SshKey(value) => Some(SshKeyRecord::from_model(
                    Meta {
                        id: *id,
                        read_only: *read_only,
                    },
                    value,
                )),
                _ => None,
            })
            .collect())
    }

    pub fn save_ssh_key(&self, record: SshKeyRecord) -> Result<String, CoreError> {
        self.inner.save(record.id.as_deref(), &record.to_model()?)
    }

    /// Generates an ed25519 key and stores it as an `ssh_key` item.
    pub fn generate_ssh_key(&self, label: String) -> Result<String, CoreError> {
        let generated = generate_ed25519(&label)?;
        let data = ItemData::SshKey(netkitty_model::SshKey {
            label,
            algorithm: generated.info.algorithm.clone(),
            public_openssh: generated.info.public_openssh.clone(),
            private_openssh: generated.private_openssh.to_string(),
            passphrase: None,
            fingerprint_sha256: generated.info.fingerprint_sha256.clone(),
            extra: Default::default(),
        });
        self.inner.save(None, &data)
    }

    /// Validates a private key and stores it as an `ssh_key` item.
    pub fn import_ssh_key(
        &self,
        label: String,
        private_openssh: String,
        passphrase: Option<String>,
    ) -> Result<String, CoreError> {
        let info = inspect_private_key(&private_openssh, passphrase.as_deref())?;
        let data = ItemData::SshKey(netkitty_model::SshKey {
            label,
            algorithm: info.algorithm,
            public_openssh: info.public_openssh,
            private_openssh,
            passphrase,
            fingerprint_sha256: info.fingerprint_sha256,
            extra: Default::default(),
        });
        self.inner.save(None, &data)
    }

    pub fn list_known_hosts(&self) -> Result<Vec<KnownHostRecord>, CoreError> {
        Ok(self
            .inner
            .items()?
            .iter()
            .filter_map(|(id, read_only, data)| match data {
                ItemData::KnownHost(value) => Some(KnownHostRecord::from_model(
                    Meta {
                        id: *id,
                        read_only: *read_only,
                    },
                    value,
                )),
                _ => None,
            })
            .collect())
    }

    /// The explicit step after the user reviews a changed key: every entry for this host
    /// and port is deleted, and the presented key becomes the trusted one.
    pub fn replace_known_host(&self, presented: PresentedHostKey) -> Result<(), CoreError> {
        let presented = PresentedKey::from(presented);
        let vault = self.inner.vault()?;
        let stale: Vec<Uuid> = self
            .inner
            .items()?
            .into_iter()
            .filter_map(|(id, _, data)| match data {
                ItemData::KnownHost(known)
                    if known.host == presented.host && known.port == presented.port =>
                {
                    Some(id)
                }
                _ => None,
            })
            .collect();
        {
            let mut store = self.inner.store();
            for id in stale {
                store.delete(&vault, &id)?;
            }
        }
        let data = ItemData::KnownHost(presented.to_known_host(rfc3339_now()));
        self.inner.save(None, &data).map(|_| ())
    }

    pub fn list_snippets(&self) -> Result<Vec<SnippetRecord>, CoreError> {
        Ok(self
            .inner
            .items()?
            .iter()
            .filter_map(|(id, read_only, data)| match data {
                ItemData::Snippet(value) => Some(SnippetRecord::from_model(
                    Meta {
                        id: *id,
                        read_only: *read_only,
                    },
                    value,
                )),
                _ => None,
            })
            .collect())
    }

    pub fn save_snippet(&self, record: SnippetRecord) -> Result<String, CoreError> {
        self.inner.save(record.id.as_deref(), &record.to_model()?)
    }

    pub fn list_port_forwards(&self) -> Result<Vec<PortForwardRecord>, CoreError> {
        Ok(self
            .inner
            .items()?
            .iter()
            .filter_map(|(id, read_only, data)| match data {
                ItemData::PortForward(value) => Some(PortForwardRecord::from_model(
                    Meta {
                        id: *id,
                        read_only: *read_only,
                    },
                    value,
                )),
                _ => None,
            })
            .collect())
    }

    pub fn save_port_forward(&self, record: PortForwardRecord) -> Result<String, CoreError> {
        self.inner.save(record.id.as_deref(), &record.to_model()?)
    }

    /// Connects to a saved host, resolving its identity and key from the vault. A new
    /// host key goes to `verifier`, and a changed one fails with
    /// [`CoreError::HostKeyChanged`] without asking it.
    ///
    /// Signing in tries publickey, then password, then keyboard-interactive, as far as
    /// the server offers them and continuing through partial success. `prompter` gets
    /// whatever the identity has not saved. A saved password goes out once at most: to
    /// the `password` method, or to a first keyboard-interactive round that is exactly
    /// one hidden prompt. See [`CoreError::AuthFailed`] and [`CoreError::AuthCancelled`].
    ///
    /// Signing in has no time limit, because a 2FA push can take minutes, and cancelling
    /// the host language's task does not reach this call. `cancel` is how to stop it: it
    /// works at any stage, even while `verifier` or `prompter` is waiting for the user,
    /// and fails with [`CoreError::Cancelled`]. The call abandons a foreign method still
    /// running, which in Swift cancels the `Task` running it. A handle that is already
    /// cancelled opens no socket, and one cancelled after this returns does nothing.
    pub async fn connect_host(
        &self,
        host_id: String,
        verifier: Arc<dyn HostKeyVerifier>,
        prompter: Arc<dyn AuthPrompter>,
        cancel: Arc<CancelHandle>,
    ) -> Result<Arc<SshConnection>, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            if cancel.token().is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            let host_id = parse_item_id(&host_id)?;
            let options = inner.connect_options(host_id)?;
            let saved = inner.saved_forwards(host_id);
            let session = inner
                .open_session(options, verifier, prompter, cancel.token())
                .await?;
            Ok(Arc::new(SshConnection::new(session, saved)))
        })
        .await
    }

    /// Connects with explicit details, for "quick connect". Host keys still use the
    /// vault's `known_host` items, so the vault must be unlocked. Signing in works as in
    /// [`Self::connect_host`], so `details` can leave out every secret, and so does
    /// `cancel`.
    pub async fn connect_direct(
        &self,
        details: DirectConnection,
        verifier: Arc<dyn HostKeyVerifier>,
        prompter: Arc<dyn AuthPrompter>,
        cancel: Arc<CancelHandle>,
    ) -> Result<Arc<SshConnection>, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            if cancel.token().is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            let options = ConnectOptions {
                host: details.host,
                port: details.port,
                username: details.username,
                credentials: Credentials {
                    key: details
                        .private_openssh
                        .map(|private_openssh| KeyCredential {
                            private_openssh: Zeroizing::new(private_openssh),
                            passphrase: details.passphrase.map(Zeroizing::new),
                        }),
                    password: details.password.map(Zeroizing::new),
                },
                keepalive_secs: details.keepalive_secs,
            };
            let session = inner
                .open_session(options, verifier, prompter, cancel.token())
                .await?;
            Ok(Arc::new(SshConnection::new(session, Vec::new())))
        })
        .await
    }
}
