use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use async_trait::async_trait;
use futures::channel::oneshot;
use netkitty_crypto::{
    AccountKey, KdfParams, KdfPin, RecoveryCode, SecretKey, check_password_strength, random_uuid,
};
use netkitty_model::{HostProxy, Item, ItemData, KnownHost, PortForward, ProxyKind, Visibility};
use netkitty_ssh::{
    CancelToken, ConnectOptions, Credentials, JumpHost, KeyCredential, KnownHosts, MAX_JUMP_HOSTS,
    PresentedKey, ProxyOptions, TelnetOptions, check_certificate_for_key, connect,
    generate_ed25519, generate_key, import_private_key, inspect_certificate, inspect_private_key,
    same_host,
};
use netkitty_store::Store;
use netkitty_sync::native::{ReqwestTransport, TungsteniteTransport};
use netkitty_sync::{
    ApiClient, DEFAULT_SERVER_URL, DeviceInfo, HttpTransport, IssuedSecrets, LiveSync,
    LiveTransport, LocalWrites, LoginOutcome, NewAccount, PasswordChange, Platform,
    PreparedPasswordChange, PreparedRecovery, PreparedRegistration, RecoveryTicket, SecurityMode,
    ServerUrl, SyncEngine, Tokens, begin_recovery, commit_password_change, commit_recovery,
    commit_registration, delete_account, login, prepare_password_change, prepare_recovery,
    prepare_registration,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::foreign::{
    AuthPrompter, DelegateListener, HostKeyVerifier, KEY_ACCESS_TOKEN, KEY_ACCOUNT,
    KEY_REFRESH_TOKEN, SecretStore, SecretTokenSink, SecurityKeyPrompter, SyncDelegate,
    secret_key_name,
};
use crate::records::{Meta, parse_item_id, parse_list};
use crate::runtime::{on_runtime, spawn};
use crate::ssh::{CancelHandle, SavedForwards, SshConnection, TerminalSession, start_terminal};
use crate::{
    AccountRecord, AccountSecurity, AuthPromptResponse, ClientPlatform, ConflictDirection,
    ConflictEntry, CoreError, CoreStatus, CredentialsCommitted, DeviceRecord, DirectConnection,
    GroupRecord, HostRecord, IdentityRecord, IssuedCredentials, KnownHostCandidate,
    KnownHostConflict, KnownHostRecord, KnownHostsFileEntry, KnownHostsImport, KnownHostsParse,
    PortForwardRecord, PresentedHostKey, SerialHostRecord, SerialPortRecord, SerialSettings,
    ServerInfo, SnippetRecord, SshCertificateFacts, SshConfigParse, SshKeyFacts, SshKeyRecord,
    SshKeyType, SyncSummary, TelnetConnection, TerminalDelegate,
};
use crate::{
    MoshBootstrap, MoshClientLaunch, ProcessEnvVar, SecurityKeyPurpose, SecurityKeyRequest,
    SecurityKeyType,
};
use netkitty_ssh::SecurityKeys;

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
    /// Set while live sync runs, so that local writes go up on their own.
    live_writes: Mutex<Option<LocalWrites>>,
    /// Flows in progress, which hold credentials and are emptied on lock.
    pending: Mutex<Vec<Weak<dyn Wipe>>>,
    /// Moves on every lock, before anything is wiped. A flow is out of its slot while it
    /// waits for the server, so this is how it finds out that it has to end there.
    lock_generation: AtomicU64,
    /// Where agent forwarding finds the local agent.
    agent: Mutex<AgentSource>,
    /// The FIDO2 token for `*_sk` keys: USB HID when built with `fido2`.
    security_device: Mutex<Option<Arc<dyn netkitty_ssh::SecurityKey>>>,
    security_prompter: Mutex<Option<Arc<dyn SecurityKeyPrompter>>>,
    /// Where new items go when the user picked a vault, such as a team's.
    default_vault: Mutex<Option<Uuid>>,
}

/// The local SSH agent for agent forwarding.
enum AgentSource {
    /// `SSH_AUTH_SOCK`, read at each connect.
    Environment,
    /// Set by a test, so that no test reaches the agent of whoever runs it.
    Fixed(Option<std::path::PathBuf>),
}

/// The kinds of flow that can leave credentials undecided.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flow {
    Registration,
    Recovery,
    PasswordChange,
}

/// Something that holds credentials for a while, and drops them on lock.
trait Wipe: Send + Sync {
    fn wipe(&self);
    /// This flow's kind, if a commit may have reached the server and nothing settled it.
    fn undecided(&self) -> Option<Flow>;
}

/// The core of one app install: local vault, sync client and SSH.
#[derive(uniffi::Object)]
pub struct NetKittyCore {
    inner: Arc<Inner>,
}

/// A registration that exists only on this device. Show [`Self::credentials`], and then
/// pass it to `complete_registration`, or drop it to abandon it. After an unknown outcome,
/// keep it: the same object is how to retry.
#[derive(uniffi::Object)]
pub struct PendingRegistration {
    email: String,
    /// Set when this device has no vault yet. It gets one under this key when the
    /// registration goes through, so walking away leaves nothing behind.
    new_account_key: Mutex<Option<AccountKey>>,
    prepared: Mutex<Option<PreparedRegistration>>,
}

#[uniffi::export]
impl PendingRegistration {
    /// What the user must save before `complete_registration`. `None` once it is finished.
    pub fn credentials(&self) -> Option<IssuedCredentials> {
        locked(&self.prepared)
            .as_ref()
            .map(|prepared| shown_credentials(prepared.issued()))
    }
}

impl Wipe for PendingRegistration {
    fn wipe(&self) {
        *locked(&self.new_account_key) = None;
        *locked(&self.prepared) = None;
    }

    fn undecided(&self) -> Option<Flow> {
        locked(&self.prepared)
            .as_ref()
            .is_some_and(PreparedRegistration::outcome_unknown)
            .then_some(Flow::Registration)
    }
}

struct RecoveryState {
    ticket: RecoveryTicket,
    prepared: Option<PreparedRecovery>,
}

/// A recovery that has passed its first step. Prepare it, complete it, or drop it to
/// abandon it. After an unknown outcome, keep it: the same object is how to retry.
#[derive(uniffi::Object)]
pub struct PendingRecovery {
    email: String,
    state: Mutex<Option<RecoveryState>>,
}

impl Wipe for PendingRecovery {
    fn wipe(&self) {
        *locked(&self.state) = None;
    }

    fn undecided(&self) -> Option<Flow> {
        locked(&self.state)
            .as_ref()
            .and_then(|state| state.prepared.as_ref())
            .is_some_and(PreparedRecovery::outcome_unknown)
            .then_some(Flow::Recovery)
    }
}

/// A password change that exists only on this device. Show [`Self::new_secret_key`], and
/// then pass it to `complete_password_change`, or drop it to abandon it. After an unknown
/// outcome, keep it: the same object is how to retry.
#[derive(uniffi::Object)]
pub struct PendingPasswordChange {
    email: String,
    prepared: Mutex<Option<PreparedPasswordChange>>,
}

#[uniffi::export]
impl PendingPasswordChange {
    /// A key made for this change, which only the user can keep. They must save it before
    /// `complete_password_change`. `None` means the change makes no new key.
    pub fn new_secret_key(&self) -> Option<String> {
        locked(&self.prepared)
            .as_ref()?
            .generated_secret_key()
            .map(|key| key.to_display_string().to_string())
    }
}

impl Wipe for PendingPasswordChange {
    fn wipe(&self) {
        *locked(&self.prepared) = None;
    }

    fn undecided(&self) -> Option<Flow> {
        locked(&self.prepared)
            .as_ref()
            .is_some_and(PreparedPasswordChange::outcome_unknown)
            .then_some(Flow::PasswordChange)
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn used_already() -> CoreError {
    CoreError::InvalidInput {
        reason: "this has already been used".to_owned(),
    }
}

fn shown_credentials(issued: &IssuedSecrets) -> IssuedCredentials {
    IssuedCredentials {
        recovery_code: issued.recovery_code.to_display_string().to_string(),
        secret_key: issued
            .secret_key
            .as_ref()
            .map(|key| key.to_display_string().to_string()),
    }
}

/// A `SecretStore` write after a commit. The credentials are in force and the user has
/// them, so a refused write is something to report, not a failure.
fn soft(result: Result<(), CoreError>) -> Option<String> {
    result.err().map(|error| error.to_string())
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

    /// Makes this device hold what the account uses now. A key left over from secret key
    /// mode has to go, because sign-in always mixes in a held key.
    fn keep_secret_key(&self, email: &str, key: Option<&SecretKey>) -> Result<(), CoreError> {
        match key {
            Some(key) => self.store_secret_key(email, key),
            None => self.secrets.delete(secret_key_name(email)),
        }
    }

    /// Adds parameters this device is about to put in force, before they are sent. If the
    /// answer gets lost and they turn out to be live, this device must not refuse them.
    fn expect_kdf(&self, kdf: &KdfParams) -> Result<(), CoreError> {
        let mut store = self.store();
        if let Some(mut pin) = store.kdf_pin()? {
            pin.expect(kdf.clone());
            store.set_kdf_pin(&pin)?;
        }
        Ok(())
    }

    fn account_email(&self) -> Result<String, CoreError> {
        self.store().email()?.ok_or(CoreError::NotSignedIn)
    }

    fn ensure_local_vault(&self) -> Result<(), CoreError> {
        let mut store = self.store();
        if store.account_id()?.is_some() && !store.account_is_unused()? {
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

    /// Like [`Self::adopt`] after the server has committed: only the local store can fail
    /// this, and a refused `SecretStore` write comes back as the result.
    fn adopt_committed(
        &self,
        email: &str,
        outcome: &LoginOutcome,
        generation: u64,
    ) -> Result<Option<String>, CoreError> {
        let LoginOutcome {
            account_id,
            account_key,
            kdf,
            ..
        } = outcome;
        let mut store = self.store();
        if self.locked_since(generation) {
            return Err(CoreError::Locked);
        }
        store.adopt_account(*account_id, account_key)?;
        store.mark_registered(self.remote().api.server().as_str(), email)?;
        store.set_kdf_pin(&KdfPin::new(email, kdf.clone()))?;
        Ok(soft(self.secrets.set(
            KEY_ACCOUNT.to_owned(),
            account_key.expose_secret().to_vec(),
        )))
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

    /// Unlocks, so it refuses once a lock has come through. The check is under the store's
    /// mutex, so a lock either comes first or finds the store unlocked and locks it.
    fn adopt(&self, email: &str, outcome: &LoginOutcome, generation: u64) -> Result<(), CoreError> {
        let mut store = self.store();
        if self.locked_since(generation) {
            return Err(CoreError::Locked);
        }
        // The key is kept before the account reaches the disk, so a refused write leaves
        // the device as it was, and not holding an account it cannot unlock.
        store.check_can_adopt(outcome.account_id)?;
        self.secrets.set(
            KEY_ACCOUNT.to_owned(),
            outcome.account_key.expose_secret().to_vec(),
        )?;
        store.adopt_account(outcome.account_id, &outcome.account_key)?;
        store.mark_registered(self.remote().api.server().as_str(), email)?;
        store.set_kdf_pin(&KdfPin::new(email, outcome.kdf.clone()))?;
        Ok(())
    }

    fn stop_live(&self) {
        *locked(&self.live_writes) = None;
        if let Some(stop) = locked(&self.live_stop).take() {
            let _ = stop.send(());
        }
    }

    fn lock_generation(&self) -> u64 {
        self.lock_generation.load(Ordering::SeqCst)
    }

    fn locked_since(&self, generation: u64) -> bool {
        self.lock_generation() != generation
    }

    /// Registers a flow in progress, so that locking empties it. One that a lock overtook
    /// never gets registered. The check is under the same mutex as the lock's sweep, so one
    /// or the other always catches it.
    fn track<T: Wipe + 'static>(&self, flow: Arc<T>, generation: u64) -> Result<Arc<T>, CoreError> {
        let mut pending = locked(&self.pending);
        if self.locked_since(generation) {
            flow.wipe();
            return Err(CoreError::Locked);
        }
        pending.retain(|flow| flow.strong_count() > 0);
        let weak = Arc::downgrade(&flow);
        pending.push(weak);
        Ok(flow)
    }

    /// A new flow would make new secrets, while what the user saved for the last one may be
    /// in force. Retrying that one, or a lock, is the way on.
    fn refuse_if_undecided(&self, flow: Flow) -> Result<(), CoreError> {
        let undecided = locked(&self.pending)
            .iter()
            .filter_map(Weak::upgrade)
            .any(|pending| pending.undecided() == Some(flow));
        if undecided {
            return Err(CoreError::CredentialChangeUnknown { may_retry: true });
        }
        Ok(())
    }

    fn note_write(&self) {
        if let Some(writes) = &*locked(&self.live_writes) {
            writes.noted();
        }
    }

    /// The vault an existing item is in. Anything else goes to the primary vault, which
    /// then answers for an ID it does not know.
    fn vault_for(&self, id: &Uuid) -> Result<Uuid, CoreError> {
        let holding = self.store().vault_holding(id)?;
        match holding {
            Some(vault) => Ok(vault),
            None => self.vault(),
        }
    }

    /// Every vault, since an account can hold more than one and they do not merge.
    fn vault_ids(&self) -> Result<Vec<Uuid>, CoreError> {
        self.vault()?;
        Ok(self.store().vaults()?.iter().map(|row| row.id).collect())
    }

    fn items(&self) -> Result<Vec<(Uuid, bool, ItemData)>, CoreError> {
        let vaults = self.vault_ids()?;
        let store = self.store();
        let mut items = Vec::new();
        for vault in vaults {
            let session = store.session(&vault)?;
            items.extend(session.visible().filter_map(|(id, item)| {
                let typed = item.typed().ok().flatten()?;
                Some((*id, item.is_read_only(), typed))
            }));
        }
        Ok(items)
    }

    fn save(&self, id: Option<&str>, data: &ItemData) -> Result<String, CoreError> {
        let id = match id {
            Some(id) => {
                let id = parse_item_id(id)?;
                let vault = self.vault_for(&id)?;
                self.check_writable(&vault)?;
                self.store().update(&vault, &id, data)?;
                id
            }
            None => {
                let vault = self.target_vault()?;
                self.store().insert(&vault, data)?
            }
        };
        self.note_write();
        Ok(id.to_string())
    }

    fn typed_item(&self, id: Uuid) -> Option<ItemData> {
        let vault = self.vault_for(&id).ok()?;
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

    /// The local agent's socket, if there is one.
    fn agent_socket(&self) -> Option<std::path::PathBuf> {
        match &*locked(&self.agent) {
            AgentSource::Environment => std::env::var_os("SSH_AUTH_SOCK")
                .filter(|value| !value.is_empty())
                .map(Into::into),
            AgentSource::Fixed(socket) => socket.clone(),
        }
    }

    /// The token and prompter for `*_sk` keys, if this build can use a token.
    fn security_keys(&self) -> Option<SecurityKeys> {
        let device = locked(&self.security_device).clone()?;
        let prompter = locked(&self.security_prompter)
            .clone()
            .map(|prompter| Arc::new(ForeignSecurityPrompter(prompter)) as _);
        Some(SecurityKeys { device, prompter })
    }

    /// The username and saved secrets for signing in to `host`.
    fn sign_in_for(&self, host: &netkitty_model::Host) -> Option<(String, Credentials)> {
        let identity = self.identity_for(host)?;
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
                certificate: key.certificate_openssh.clone(),
            }),
            password: identity.password.clone().map(Zeroizing::new),
        };
        Some((identity.username.clone(), credentials))
    }

    /// The jump hosts in front of a destination, in dialling order. The first jump host's
    /// own jump hosts go in front of it, and so on, as OpenSSH does with `ProxyJump`: the
    /// later ones are reached from the one before, so theirs would not apply. `seen` holds
    /// the destination, if it is saved, so a route back to it counts as a loop.
    fn jump_route(
        &self,
        ids: &[Uuid],
        seen: &mut Vec<Uuid>,
    ) -> Result<Vec<(Uuid, netkitty_model::Host)>, CoreError> {
        let invalid = |reason: String| CoreError::JumpChainInvalid { reason };
        let mut route = Vec::new();
        for (position, id) in ids.iter().enumerate() {
            let Some(ItemData::Host(host)) = self.typed_item(*id) else {
                return Err(invalid(format!(
                    "jump host {} no longer exists",
                    position + 1
                )));
            };
            if seen.contains(id) {
                return Err(invalid(format!(
                    "the route goes through \"{}\" twice, so it loops",
                    host.label
                )));
            }
            seen.push(*id);
            if position == 0 && !host.jump_host_ids.is_empty() {
                route.extend(self.jump_route(&host.jump_host_ids, seen)?);
            }
            route.push((*id, host));
            if route.len() > MAX_JUMP_HOSTS {
                return Err(invalid(format!(
                    "the route has more than {MAX_JUMP_HOSTS} jump hosts"
                )));
            }
        }
        Ok(route)
    }

    /// The jump hosts of a route, and the first one's own proxy, which is the one to use
    /// when the destination has none.
    fn jump_hosts(
        &self,
        ids: &[Uuid],
        seen: &mut Vec<Uuid>,
    ) -> Result<(Vec<JumpHost>, Option<HostProxy>), CoreError> {
        let route = self.jump_route(ids, seen)?;
        let first_proxy = route
            .first()
            .and_then(|(_, host)| host.proxy.as_deref().cloned());
        let jumps = route
            .into_iter()
            .map(|(_, host)| {
                let (username, credentials) =
                    self.sign_in_for(&host)
                        .ok_or_else(|| CoreError::JumpChainInvalid {
                            reason: format!("jump host \"{}\" has no identity", host.label),
                        })?;
                let mut jump =
                    JumpHost::new(host.address.clone(), host.port, username, credentials);
                jump.keepalive_secs = host.keepalive_secs;
                Ok(jump)
            })
            .collect::<Result<_, CoreError>>()?;
        Ok((jumps, first_proxy))
    }

    fn connect_options(&self, host_id: Uuid) -> Result<ConnectOptions, CoreError> {
        let Some(ItemData::Host(host)) = self.typed_item(host_id) else {
            return Err(CoreError::NotFound);
        };
        let (username, credentials) = self.sign_in_for(&host).ok_or(CoreError::NoIdentity)?;
        let mut options =
            ConnectOptions::new(host.address.clone(), host.port, username, credentials);
        options.keepalive_secs = host.keepalive_secs;
        options.env = host
            .env
            .iter()
            .map(|var| (var.name.clone(), var.value.clone()))
            .collect();
        let (jumps, first_proxy) = self.jump_hosts(&host.jump_host_ids, &mut vec![host_id])?;
        options.jump_hosts = jumps;
        options.proxy = host
            .proxy
            .as_deref()
            .or(first_proxy.as_ref())
            .map(proxy_options)
            .transpose()?;
        if host.agent_forwarding {
            options.agent_forwarding = true;
            options.agent_socket = self.agent_socket();
        }
        options.security_keys = self.security_keys();
        Ok(options)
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

    /// A `port_forward` item of `host_id`, read now rather than at connect time, so that
    /// one saved or edited since then counts.
    fn saved_forward(&self, host_id: Uuid, id: Uuid) -> Result<PortForward, CoreError> {
        self.items()?
            .into_iter()
            .find_map(|(found, _, data)| match data {
                ItemData::PortForward(forward) if found == id && forward.host_id == host_id => {
                    Some(forward)
                }
                _ => None,
            })
            .ok_or(CoreError::NotFound)
    }
}

/// The local `mosh-client`, if one is installed: in `PATH`, or where Homebrew, MacPorts
/// or Nix put it, since an app started from the Finder has a short `PATH`.
#[uniffi::export]
pub fn find_mosh_client() -> Option<String> {
    let path = std::env::var("PATH").ok();
    netkitty_ssh::find_mosh_client(path.as_deref())
        .map(|found| found.to_string_lossy().into_owned())
}

/// How to run `mosh-client` for `bootstrap`: `client_path`, or the one
/// [`find_mosh_client`] finds, with the host's address and port as arguments, and
/// `MOSH_KEY` and a UTF-8 `LANG` (`lang`, or `en_US.UTF-8`) in the environment, which
/// `mosh-client` needs. Start it in a PTY with `TERM` set as for any terminal, within a
/// minute of `start_mosh`. Fails with [`CoreError::NotFound`] when there is no client.
#[uniffi::export]
pub fn mosh_client_launch(
    bootstrap: MoshBootstrap,
    client_path: Option<String>,
    lang: Option<String>,
) -> Result<MoshClientLaunch, CoreError> {
    let program = client_path
        .filter(|path| !path.is_empty())
        .or_else(find_mosh_client)
        .ok_or(CoreError::NotFound)?;
    Ok(MoshClientLaunch {
        program,
        arguments: vec![bootstrap.ip, bootstrap.port.to_string()],
        environment: vec![
            ProcessEnvVar {
                name: "MOSH_KEY".to_owned(),
                value: bootstrap.key,
            },
            ProcessEnvVar {
                name: "LANG".to_owned(),
                value: lang.unwrap_or_else(|| netkitty_ssh::DEFAULT_MOSH_LANG.to_owned()),
            },
        ],
    })
}

/// The serial ports on this machine, for picking a device. It only lists them: nothing is
/// opened.
#[uniffi::export]
pub fn list_serial_ports() -> Result<Vec<SerialPortRecord>, CoreError> {
    #[cfg(feature = "serial")]
    {
        Ok(netkitty_ssh::list_serial_ports()?
            .into_iter()
            .map(Into::into)
            .collect())
    }
    #[cfg(not(feature = "serial"))]
    {
        Err(no_serial())
    }
}

/// The baud rates to offer in a picker. Any other positive rate works too.
#[uniffi::export]
pub fn common_baud_rates() -> Vec<u32> {
    netkitty_ssh::COMMON_BAUD_RATES.to_vec()
}

/// Opens a serial port with explicit settings, as a terminal. See
/// [`NetKittyCore::open_serial_host`].
#[uniffi::export]
pub async fn open_serial_port(
    settings: SerialSettings,
    delegate: Arc<dyn TerminalDelegate>,
) -> Result<Arc<TerminalSession>, CoreError> {
    let config = settings.to_config()?;
    open_serial_session(config, delegate).await
}

#[cfg(not(feature = "serial"))]
fn no_serial() -> CoreError {
    CoreError::SerialFailed {
        reason: "this build has no serial port support".to_owned(),
    }
}

async fn open_serial_session(
    config: netkitty_ssh::SerialConfig,
    delegate: Arc<dyn TerminalDelegate>,
) -> Result<Arc<TerminalSession>, CoreError> {
    #[cfg(feature = "serial")]
    {
        on_runtime(async move {
            let session = netkitty_ssh::open_serial(config).await?;
            let (handle, events) = session.into_parts();
            Ok(start_terminal(Arc::new(handle), events, delegate, None))
        })
        .await
    }
    #[cfg(not(feature = "serial"))]
    {
        let _ = (config, delegate);
        Err(no_serial())
    }
}

/// Connects and hands the session to `delegate`.
async fn open_telnet_session(
    mut options: TelnetOptions,
    term: Option<String>,
    delegate: Arc<dyn TerminalDelegate>,
    cancel: Arc<CancelHandle>,
) -> Result<Arc<TerminalSession>, CoreError> {
    if let Some(term) = term.filter(|term| !term.is_empty()) {
        options.term = term;
    }
    on_runtime(async move {
        let session = netkitty_ssh::open_telnet(options, cancel.token()).await?;
        let (handle, events) = session.into_parts();
        Ok(start_terminal(Arc::new(handle), events, delegate, None))
    })
    .await
}

/// The proxy to dial through, from a host's settings.
fn proxy_options(proxy: &HostProxy) -> Result<ProxyOptions, CoreError> {
    let kind = match proxy.proxy_kind() {
        Some(ProxyKind::Socks5) => netkitty_ssh::ProxyKind::Socks5,
        Some(ProxyKind::Http) => netkitty_ssh::ProxyKind::HttpConnect,
        None => {
            return Err(CoreError::ProxyFailed {
                reason: format!(
                    "the proxy type {:?} needs a newer version of the app",
                    proxy.kind
                ),
            });
        }
    };
    Ok(ProxyOptions {
        kind,
        host: proxy.host.clone(),
        port: proxy.port,
        username: proxy.username.clone().filter(|name| !name.is_empty()),
        password: proxy.password.clone().map(Zeroizing::new),
    })
}

/// Known hosts live in the vault, so a key accepted here is trusted on every device.
struct VaultKnownHosts(Arc<Inner>);

#[async_trait]
impl KnownHosts for VaultKnownHosts {
    async fn lookup(&self, host: &str, port: u16) -> netkitty_ssh::Result<Vec<KnownHost>> {
        let failed = |error: String| netkitty_ssh::SshError::KnownHosts(error);
        let vaults = self
            .0
            .vault_ids()
            .map_err(|error| failed(error.to_string()))?;
        let store = self.0.store();
        let mut sessions = Vec::with_capacity(vaults.len());
        for vault in &vaults {
            sessions.push(
                store
                    .session(vault)
                    .map_err(|error| failed(error.to_string()))?,
            );
        }
        let items = sessions
            .iter()
            .flat_map(|session| session.visible().map(|(_, item)| item));
        pinned_keys(items, host, port)
    }

    async fn remember(&self, key: &PresentedKey) -> netkitty_ssh::Result<()> {
        let data = ItemData::KnownHost(key.to_known_host(rfc3339_now()));
        self.0
            .save(None, &data)
            .map(|_| ())
            .map_err(|error| netkitty_ssh::SshError::KnownHosts(error.to_string()))
    }
}

/// The keys pinned for a host. An entry that names this host but cannot be read blocks the
/// connection: it may be the pin, and treating the host as new would hand it to whoever
/// answers.
fn pinned_keys<'a>(
    items: impl Iterator<Item = &'a Item>,
    host: &str,
    port: u16,
) -> netkitty_ssh::Result<Vec<KnownHost>> {
    let mut keys = Vec::new();
    for item in items {
        match item.typed() {
            Ok(Some(ItemData::KnownHost(known))) => {
                if same_host(&known.host, host) && known.port == port {
                    keys.push(known);
                }
            }
            Err(_) if item.kind == "known_host" => {
                let named = item.data["host"]
                    .as_str()
                    .is_some_and(|name| same_host(name, host));
                let other_port = item.data["port"]
                    .as_u64()
                    .is_some_and(|value| value != u64::from(port));
                if named && !other_port {
                    return Err(netkitty_ssh::SshError::KnownHosts(
                        "an entry for this host cannot be read".to_owned(),
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(keys)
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

struct ForeignSecurityPrompter(Arc<dyn SecurityKeyPrompter>);

fn security_request(notice: &netkitty_ssh::SkNotice) -> SecurityKeyRequest {
    SecurityKeyRequest {
        purpose: match notice.purpose {
            netkitty_ssh::SkPurpose::SignIn => SecurityKeyPurpose::SignIn,
            netkitty_ssh::SkPurpose::Generate => SecurityKeyPurpose::Generate,
        },
        host: notice.host.clone(),
        port: notice.port,
        username: notice.username.clone(),
        jump_index: notice.jump_index,
        key_fingerprint: notice.key_fingerprint.clone(),
    }
}

#[async_trait]
impl netkitty_ssh::SecurityKeyPrompter for ForeignSecurityPrompter {
    fn touch_needed(&self, notice: &netkitty_ssh::SkNotice) {
        self.0.on_touch_needed(security_request(notice));
    }

    fn touch_finished(&self) {
        self.0.on_touch_finished();
    }

    async fn pin(&self, notice: &netkitty_ssh::SkNotice, retry: bool) -> Option<Zeroizing<String>> {
        self.0
            .request_pin(security_request(notice), retry)
            .await
            .map(Zeroizing::new)
    }
}

/// The USB token, when this build has one.
fn hardware_security_key() -> Option<Arc<dyn netkitty_ssh::SecurityKey>> {
    #[cfg(all(feature = "fido2", any(target_os = "macos", target_os = "linux")))]
    {
        Some(Arc::new(netkitty_ssh::HidSecurityKey))
    }
    #[cfg(not(all(feature = "fido2", any(target_os = "macos", target_os = "linux"))))]
    {
        None
    }
}

/// Whether this build can sign with FIDO2 security keys and make new ones (USB, on macOS
/// and Linux). Without it, `*_sk` keys still import and are skipped at sign-in with a
/// reason.
#[uniffi::export]
pub fn security_keys_supported() -> bool {
    hardware_security_key().is_some()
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

/// Reads the contents of `~/.ssh/config` into host suggestions. The client reads the
/// file (and any `Include`d one, separately); nothing here touches the disk.
#[uniffi::export]
pub fn parse_ssh_config(contents: String) -> SshConfigParse {
    netkitty_ssh::parse_ssh_config(&contents).into()
}

/// Reads the contents of a `known_hosts` file. Hashed names (`|1|…`) can only be read by
/// trying names, so each candidate is tried against them. See also
/// [`NetKittyCore::parse_known_hosts_for_vault`], which tries the saved hosts.
#[uniffi::export]
pub fn parse_known_hosts(contents: String, candidates: Vec<KnownHostCandidate>) -> KnownHostsParse {
    let candidates: Vec<(String, u16)> = candidates
        .into_iter()
        .map(|candidate| (candidate.host, candidate.port))
        .collect();
    netkitty_ssh::parse_known_hosts(&contents, &candidates).into()
}

/// Reads an OpenSSH certificate (`*-cert.pub` contents), to show it before attaching.
#[uniffi::export]
pub fn inspect_ssh_certificate(
    certificate_openssh: String,
) -> Result<SshCertificateFacts, CoreError> {
    Ok(inspect_certificate(&certificate_openssh)?.into())
}

fn generated_item(label: String, generated: &netkitty_ssh::GeneratedKey) -> ItemData {
    ItemData::SshKey(netkitty_model::SshKey {
        label,
        algorithm: generated.info.algorithm.clone(),
        public_openssh: generated.info.public_openssh.clone(),
        private_openssh: generated.private_openssh.to_string(),
        passphrase: None,
        fingerprint_sha256: generated.info.fingerprint_sha256.clone(),
        certificate_openssh: None,
        extra: Default::default(),
    })
}

/// Reads a private key in any supported format, to fill in an `ssh_key` record on import.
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
                live_writes: Mutex::new(None),
                pending: Mutex::new(Vec::new()),
                lock_generation: AtomicU64::new(0),
                agent: Mutex::new(AgentSource::Environment),
                security_device: Mutex::new(hardware_security_key()),
                security_prompter: Mutex::new(None),
                default_vault: Mutex::new(None),
            }),
        }))
    }

    /// Uses this socket as the local agent instead of `SSH_AUTH_SOCK`. `None` acts as if
    /// no agent were running. For tests.
    #[doc(hidden)]
    pub fn set_agent_socket_for_testing(&self, socket: Option<String>) {
        *locked(&self.inner.agent) = AgentSource::Fixed(socket.map(Into::into));
    }

    /// Uses this token instead of USB, or none. For tests, which never touch a real key.
    #[doc(hidden)]
    pub fn set_security_key_for_testing(&self, device: Option<Arc<dyn netkitty_ssh::SecurityKey>>) {
        *locked(&self.inner.security_device) = device;
    }

    /// Builds a core on injected transports, for tests. It sees no local agent until
    /// [`Self::set_agent_socket_for_testing`] gives it one.
    #[doc(hidden)]
    pub fn for_testing(
        db_path: &str,
        secrets: Arc<dyn SecretStore>,
        http: Arc<dyn HttpTransport>,
        live: Arc<dyn LiveTransport>,
        server_url: &str,
    ) -> Result<Arc<Self>, CoreError> {
        let core = Self::with_transports(
            db_path,
            "test device".to_owned(),
            Platform::Macos,
            secrets,
            http,
            live,
            Some(server_url),
            false,
        )?;
        core.set_agent_socket_for_testing(None);
        Ok(core)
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
        let pin = store.kdf_pin()?;
        let (mut pending, mut needing_update, mut conflicts) = (0, 0, 0);
        for vault in &vaults {
            pending += store.pending(&vault.id)?.len() as u64;
            conflicts += store.conflicts(&vault.id)?.len() as u64;
            if let Ok(session) = store.session(&vault.id) {
                let read_only = session
                    .visible()
                    .filter(|(_, item)| item.is_read_only())
                    .count();
                needing_update += (read_only + session.unreadable().len()) as u64;
            }
        }
        // From the pin alone: this runs on the caller's thread, where a `SecretStore` read
        // could block on a biometric prompt.
        let security = pin.map(|pin| match pin.uses_secret_key() {
            true => AccountSecurity::PasswordAndSecretKey,
            false => AccountSecurity::Password,
        });
        Ok(CoreStatus {
            has_vault: !vaults.is_empty(),
            unlocked: store.is_unlocked(),
            signed_in: store.is_registered()?,
            account_id: store.account_id()?.map(|id| id.to_string()),
            email: store.email()?,
            server_url: remote.api.server().as_str().to_owned(),
            device_id: store.device_id().to_string(),
            security,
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

    /// Drops decrypted items and keys from memory, and stops live sync. Any registration,
    /// recovery or password change in progress is emptied too, and using it afterwards
    /// fails: after an unknown outcome, signing in with what the user saved settles it.
    ///
    /// That includes a flow waiting for the server right now. A sign-in or recovery that
    /// the server accepted during the lock does not unlock anything: sign-in fails with
    /// [`CoreError::Locked`], and recovery with `CredentialChangeUnknown` without `may_retry`.
    ///
    /// Open SSH sessions and forwards stay up, because an idle lock must not kill running
    /// jobs. Hide them in the UI until unlocked.
    pub fn lock(&self) {
        self.inner.lock_generation.fetch_add(1, Ordering::SeqCst);
        for flow in locked(&self.inner.pending).drain(..) {
            if let Some(flow) = flow.upgrade() {
                flow.wipe();
            }
        }
        self.inner.stop_live();
        self.inner.remote().api.forget_tokens();
        self.inner.store().lock();
    }

    /// First step of creating an account. It makes the credentials and sends nothing. Show
    /// [`PendingRegistration::credentials`], have the user confirm that they are saved, and
    /// only then call `complete_registration`.
    ///
    /// A device with a local vault keeps it: the same keys are wrapped for the server,
    /// nothing is re-encrypted, and `sync_now` uploads it. A device with none gets one when
    /// `complete_registration` goes through, so dropping the object undoes everything.
    ///
    /// While a commit of a registration may have reached the server and its object is still
    /// here, this fails with [`CoreError::CredentialChangeUnknown`], because what the user
    /// saved may be in force. `prepare_password_change` and `begin_recovery` do the same for
    /// their own kind. Retry that object, drop it, or `lock`.
    ///
    /// A vault that already belongs to an account fails with
    /// [`CoreError::LocalVaultExists`], signed in or not. That is the same error as signing
    /// in to another account, with the same way out:
    /// [`Self::remove_vault_from_device`], and then this call again.
    pub async fn prepare_registration(
        &self,
        email: String,
        password: String,
        security: AccountSecurity,
        invite_code: Option<String>,
    ) -> Result<Arc<PendingRegistration>, CoreError> {
        let inner = self.inner.clone();
        let generation = inner.lock_generation();
        on_runtime(async move {
            inner.refuse_if_undecided(Flow::Registration)?;
            let password = Zeroizing::new(password);
            let (account_id, account_key, new_account) = {
                let store = inner.store();
                store.check_can_register()?;
                match store.account_id()? {
                    Some(id) => (id, store.account_key()?, false),
                    None => (random_uuid()?, AccountKey::generate()?, true),
                }
            };
            let prepared = prepare_registration(
                account_id,
                &account_key,
                NewAccount {
                    email: &email,
                    password: &password,
                    mode: SecurityMode::from(security),
                    invite_code: invite_code.as_deref(),
                    device: &inner.device,
                },
            )?;
            inner.track(
                Arc::new(PendingRegistration {
                    email,
                    new_account_key: Mutex::new(new_account.then_some(account_key)),
                    prepared: Mutex::new(Some(prepared)),
                }),
                generation,
            )
        })
        .await
    }

    /// Sends a prepared registration. Any failure but
    /// [`CoreError::CredentialChangeUnknown`] means nothing changed. After a `may_retry`
    /// failure or a rate limit, call this again with the same object: it resends exactly
    /// the same thing, and never makes new secrets.
    ///
    /// With `verification_pending`, the answer is the same for an address someone else
    /// already holds. So nothing is stored: no vault on a fresh device, no key derivation
    /// settings and no secret key. Signing in after verifying does that, and in secret key
    /// mode the user types the key then, from what they saved.
    pub async fn complete_registration(
        &self,
        pending: Arc<PendingRegistration>,
    ) -> Result<CredentialsCommitted, CoreError> {
        let inner = self.inner.clone();
        let generation = inner.lock_generation();
        on_runtime(async move {
            let new_account = locked(&pending.new_account_key).is_some();
            let mut prepared = {
                let mut slot = locked(&pending.prepared);
                let current = slot.as_ref().ok_or_else(used_already)?;
                {
                    let store = inner.store();
                    store.check_can_register()?;
                    let expected = (!new_account).then(|| current.account_id());
                    if store.account_id()? != expected {
                        return Err(CoreError::InvalidInput {
                            reason: "the vault on this device changed, so prepare again".to_owned(),
                        });
                    }
                }
                slot.take().ok_or_else(used_already)?
            };
            let remote = inner.remote();
            let verification_pending = match commit_registration(&remote.api, &mut prepared).await {
                Ok(verification_pending) => verification_pending,
                Err(error) => {
                    let mut slot = locked(&pending.prepared);
                    if inner.locked_since(generation) {
                        return Err(error.without_retry().into());
                    }
                    if prepared.retryable() {
                        *slot = Some(prepared);
                    }
                    return Err(error.into());
                }
            };
            // The server has it now and the user holds the credentials, so whatever fails
            // from here on is fixed by signing in.
            let marked = {
                let mut store = inner.store();
                let new_account_key = locked(&pending.new_account_key).take();
                if inner.locked_since(generation) {
                    // Making a vault here would unlock one, and its key went with the lock.
                    if new_account && !verification_pending {
                        drop(store);
                        remote.api.clear_session();
                        return Err(CoreError::CredentialChangeUnknown { may_retry: false });
                    }
                    remote.api.forget_tokens();
                }
                // With verification on, the server answers the same for an address someone
                // else holds, so nothing about this account is known to be true yet. A fresh
                // device stays fresh, and only the login after verifying stores anything.
                let new_account_key = new_account_key.filter(|_| !verification_pending);
                let created = match &new_account_key {
                    Some(key) => store
                        .create_local_as(prepared.account_id(), key)
                        .map(|_| ()),
                    None => Ok(()),
                };
                created
                    .and_then(|()| match new_account && verification_pending {
                        true => Ok(()),
                        false => {
                            store.mark_registered(remote.api.server().as_str(), &pending.email)
                        }
                    })
                    .and_then(|()| match verification_pending {
                        true => Ok(()),
                        false => {
                            store.set_kdf_pin(&KdfPin::new(&pending.email, prepared.kdf().clone()))
                        }
                    })
                    .map(|()| new_account_key)
            };
            let Ok(new_account_key) = marked else {
                remote.api.clear_session();
                return Err(CoreError::CredentialChangeUnknown { may_retry: false });
            };
            let account_key_failure = new_account_key.and_then(|key| {
                soft(
                    inner
                        .secrets
                        .set(KEY_ACCOUNT.to_owned(), key.expose_secret().to_vec()),
                )
            });
            let key = prepared.issued().secret_key.as_ref();
            let secret_key_failure = match verification_pending {
                true => None,
                false => soft(inner.keep_secret_key(&pending.email, key)),
            };
            Ok(CredentialsCommitted {
                verification_pending,
                secret_store_failure: account_key_failure.or(secret_key_failure),
            })
        })
        .await
    }

    /// Asks for the verification mail again. This succeeds for any well-formed address, so
    /// it does not say whether a mail went out. Limits are the server's: see `sync-protocol.md`.
    pub async fn resend_verification(&self, email: String) -> Result<(), CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move { Ok(inner.remote().api.resend_verification(&email).await?) }).await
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
        let generation = inner.lock_generation();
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
            let pin = inner.store().kdf_pin()?;
            let outcome = login(
                &remote.api,
                &email,
                &password,
                held.as_ref(),
                pin.as_ref(),
                &inner.device,
            )
            .await?;
            if let Err(error) = inner.adopt(&email, &outcome, generation) {
                remote.api.clear_session();
                return Err(error);
            }
            match &held {
                Some(key) if outcome.used_secret_key => inner.store_secret_key(&email, key)?,
                Some(_) => inner.secrets.delete(secret_key_name(&email))?,
                None => {}
            }
            Ok(())
        })
        .await
    }

    /// Forgets what this device knows about the account's key derivation settings, so that
    /// the next sign-in takes what the server offers. Only for the user's explicit answer to
    /// [`CoreError::KdfChanged`], saying that they changed their password or recovered the
    /// account on another device. Bounds are still checked.
    pub fn accept_kdf_change(&self) -> Result<(), CoreError> {
        Ok(self.inner.store().clear_kdf_pin()?)
    }

    /// Forgets a secret key held for this account, for a device still holding one after the
    /// account left secret key mode elsewhere. A held key is otherwise always used, so that
    /// a server cannot talk a device out of it, which means this has to stay the user's
    /// explicit choice and must never follow from anything a server said.
    pub fn clear_secret_key(&self) -> Result<(), CoreError> {
        let email = self.inner.account_email()?;
        self.inner.secrets.delete(secret_key_name(&email))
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

    /// First step of changing the password, and the security mode when `security`
    /// differs. Nothing changes on the server until `complete_password_change`, so the
    /// user can save any new secret key first, whatever then happens to the connection.
    pub async fn prepare_password_change(
        &self,
        current_password: String,
        new_password: String,
        security: AccountSecurity,
    ) -> Result<Arc<PendingPasswordChange>, CoreError> {
        let inner = self.inner.clone();
        let generation = inner.lock_generation();
        on_runtime(async move {
            inner.refuse_if_undecided(Flow::PasswordChange)?;
            let current_password = Zeroizing::new(current_password);
            let new_password = Zeroizing::new(new_password);
            let email = inner.account_email()?;
            let held = inner.held_secret_key(&email)?;
            let (account_id, account_key, pin) = {
                let store = inner.store();
                let id = store.account_id()?.ok_or(CoreError::NotInitialized)?;
                (id, store.account_key()?, store.kdf_pin()?)
            };
            let prepared = prepare_password_change(
                &inner.remote().api,
                PasswordChange {
                    email: &email,
                    current_password: &current_password,
                    held_secret_key: held.as_ref(),
                    kdf_pin: pin.as_ref(),
                    account_id: &account_id,
                    account_key: &account_key,
                    new_password: &new_password,
                    new_mode: security.into(),
                },
            )
            .await?;
            inner.track(
                Arc::new(PendingPasswordChange {
                    email,
                    prepared: Mutex::new(Some(prepared)),
                }),
                generation,
            )
        })
        .await
    }

    /// Sends a prepared password change. Any failure but
    /// [`CoreError::CredentialChangeUnknown`] means nothing changed, and the user can start
    /// over with the old password. After a `may_retry` failure or a rate limit, call this
    /// again with the same object: it resends exactly the same thing.
    pub async fn complete_password_change(
        &self,
        pending: Arc<PendingPasswordChange>,
    ) -> Result<CredentialsCommitted, CoreError> {
        let inner = self.inner.clone();
        let generation = inner.lock_generation();
        on_runtime(async move {
            let mut prepared = locked(&pending.prepared).take().ok_or_else(used_already)?;
            if let Err(error) = inner.expect_kdf(prepared.kdf()) {
                let mut slot = locked(&pending.prepared);
                if !inner.locked_since(generation) {
                    *slot = Some(prepared);
                }
                return Err(error);
            }
            let api = inner.remote().api.clone();
            if let Err(error) = commit_password_change(&api, &mut prepared).await {
                let mut slot = locked(&pending.prepared);
                if inner.locked_since(generation) {
                    return Err(error.without_retry().into());
                }
                if prepared.retryable() {
                    *slot = Some(prepared);
                }
                return Err(error.into());
            }
            // This unlocks nothing, so it finishes even after a lock, as long as the tokens
            // the commit brought back do not stay in memory.
            if inner.locked_since(generation) {
                api.forget_tokens();
            }
            // The new parameters are allowed already, so failing here only leaves the old
            // ones allowed as well.
            let pin = KdfPin::new(&pending.email, prepared.kdf().clone());
            let _ = inner.store().set_kdf_pin(&pin);
            Ok(CredentialsCommitted {
                verification_pending: false,
                secret_store_failure: soft(
                    inner.keep_secret_key(&pending.email, prepared.secret_key()),
                ),
            })
        })
        .await
    }

    /// First recovery step: checks the code with the server. The account key opens here,
    /// so nothing is lost if the user stops at this point.
    ///
    /// A device whose vault belongs to another account fails with
    /// [`CoreError::LocalVaultExists`], which includes a vault that was never synced. The
    /// user decides what to do about it here, before they choose a new password.
    pub async fn begin_recovery(
        &self,
        email: String,
        recovery_code: String,
    ) -> Result<Arc<PendingRecovery>, CoreError> {
        let inner = self.inner.clone();
        let generation = inner.lock_generation();
        on_runtime(async move {
            inner.refuse_if_undecided(Flow::Recovery)?;
            let code = RecoveryCode::parse(&Zeroizing::new(recovery_code))?;
            let ticket = begin_recovery(&inner.remote().api, &email, &code).await?;
            inner.store().check_can_adopt(ticket.account_id)?;
            inner.track(
                Arc::new(PendingRecovery {
                    email,
                    state: Mutex::new(Some(RecoveryState {
                        ticket,
                        prepared: None,
                    })),
                }),
                generation,
            )
        })
        .await
    }

    /// Second recovery step: makes a new recovery code, and in secret key mode a new secret
    /// key, for a new password. It sends nothing. Show them, have the user confirm that
    /// they are saved, and only then call `complete_recovery`. Calling this again replaces
    /// them, so only the latest result counts, until a commit may have reached the server:
    /// from then on this fails with [`CoreError::CredentialChangeUnknown`], because what
    /// the user saved may be in force.
    pub async fn prepare_recovery(
        &self,
        recovery: Arc<PendingRecovery>,
        new_password: String,
        security: AccountSecurity,
    ) -> Result<IssuedCredentials, CoreError> {
        on_runtime(async move {
            let new_password = Zeroizing::new(new_password);
            let mut guard = locked(&recovery.state);
            let state = guard.as_mut().ok_or_else(used_already)?;
            if state
                .prepared
                .as_ref()
                .is_some_and(PreparedRecovery::outcome_unknown)
            {
                return Err(CoreError::CredentialChangeUnknown { may_retry: true });
            }
            let prepared = prepare_recovery(&state.ticket, &new_password, security.into())?;
            let shown = shown_credentials(prepared.issued());
            state.prepared = Some(prepared);
            Ok(shown)
        })
        .await
    }

    /// Last recovery step: puts the prepared credentials in force, signs this device in and
    /// ends every other session. Any failure but [`CoreError::CredentialChangeUnknown`]
    /// means nothing changed, and the user can start over with `begin_recovery` and the old
    /// recovery code. After a `may_retry` failure or a rate limit, call this again with the
    /// same object: it resends exactly the same thing, and never makes new secrets.
    pub async fn complete_recovery(
        &self,
        recovery: Arc<PendingRecovery>,
    ) -> Result<CredentialsCommitted, CoreError> {
        let inner = self.inner.clone();
        let generation = inner.lock_generation();
        on_runtime(async move {
            let RecoveryState { ticket, prepared } = {
                let mut state = locked(&recovery.state);
                let current = state.as_ref().ok_or_else(used_already)?;
                if current.prepared.is_none() {
                    return Err(CoreError::InvalidInput {
                        reason: "prepare this recovery first".to_owned(),
                    });
                }
                // Things may have changed since `begin_recovery`, such as a local vault
                // created in the meantime.
                inner.store().check_can_adopt(current.ticket.account_id)?;
                state.take().ok_or_else(used_already)?
            };
            let mut prepared = prepared.ok_or_else(used_already)?;
            if let Err(error) = inner.expect_kdf(prepared.kdf()) {
                let mut slot = locked(&recovery.state);
                if !inner.locked_since(generation) {
                    *slot = Some(RecoveryState {
                        ticket,
                        prepared: Some(prepared),
                    });
                }
                return Err(error);
            }
            let remote = inner.remote();
            let committed =
                commit_recovery(&remote.api, &ticket, &mut prepared, &inner.device).await;
            let outcome = match committed {
                Ok(outcome) => outcome,
                Err(error) => {
                    let mut slot = locked(&recovery.state);
                    if inner.locked_since(generation) {
                        return Err(error.without_retry().into());
                    }
                    if prepared.retryable() {
                        *slot = Some(RecoveryState {
                            ticket,
                            prepared: Some(prepared),
                        });
                    }
                    return Err(error.into());
                }
            };
            // The server has it now and the user holds the credentials, so whatever fails
            // from here on is fixed by signing in.
            let adopted = inner.adopt_committed(&recovery.email, &outcome, generation);
            let account_key_failure = adopted.map_err(|_| {
                remote.api.clear_session();
                CoreError::CredentialChangeUnknown { may_retry: false }
            })?;
            let key = prepared.issued().secret_key.as_ref();
            let secret_key_failure = soft(inner.keep_secret_key(&recovery.email, key));
            Ok(CredentialsCommitted {
                verification_pending: false,
                secret_store_failure: account_key_failure.or(secret_key_failure),
            })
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
            let pin = inner.store().kdf_pin()?;
            inner.stop_live();
            delete_account(
                &inner.remote().api,
                &email,
                &password,
                held.as_ref(),
                pin.as_ref(),
            )
            .await?;
            inner.store().detach_from_server()?;
            inner.secrets.delete(secret_key_name(&email))
        })
        .await
    }

    /// Leaves the account behind and keeps every item, for a vault that is stranded: the
    /// address was mistyped, verification lapsed, or the account was deleted elsewhere. The
    /// device then has a local vault under a new account ID, and `prepare_registration` works
    /// with any address. Signing in to an account is still [`CoreError::LocalVaultExists`],
    /// because vaults do not merge. The unlocked vault is needed, and the secret key held
    /// for the old account goes.
    pub async fn detach_from_server(&self) -> Result<(), CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            if !inner.store().is_unlocked() {
                return Err(CoreError::Locked);
            }
            inner.stop_live();
            // Best effort, as the server may well be why the vault is stranded. The session
            // would otherwise stay up on the server until it expires.
            let _ = inner.remote().api.logout().await;
            let email = inner.store().email()?;
            inner.store().detach_keeping_vault()?;
            inner.remote().api.clear_session();
            if let Some(email) = email {
                inner.secrets.delete(secret_key_name(&email))?;
            }
            Ok(())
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
            // Then team keys. If that took a key, re-sealed a vault after a rotation or forgot
            // one, the items go round once more under the new state. A failure here is not
            // the item sync's: `sync_teams` reports it.
            if !report.rate_limited
                && inner.remote().api.has_session()
                && let Ok(teams) = inner.sync_teams().await
                && (teams.keys_taken + teams.rekeyed + teams.rotated + teams.removed_vaults) > 0
            {
                let again = inner.remote().engine.sync_all().await?;
                return Ok((&again).into());
            }
            Ok((&report).into())
        })
        .await
    }

    /// Keeps the vault current through `/v1/events`, falling back to polling at most once
    /// a minute, and pushes local writes shortly after they stop. Runs until `stop_live`,
    /// lock, sign-out or the session ending.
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
        *locked(&inner.live_writes) = Some(live.local_writes());
        spawn(live.run(stopped));
    }

    pub fn stop_live(&self) {
        self.inner.stop_live();
    }

    pub fn list_conflicts(&self) -> Result<Vec<ConflictEntry>, CoreError> {
        let vaults = self.inner.vault_ids()?;
        let store = self.inner.store();
        let mut entries = Vec::new();
        for vault in vaults {
            for conflict in &store.conflicts(&vault)? {
                let kept: Item = store.open_conflict(&vault, conflict)?;
                entries.push(ConflictEntry {
                    conflict_id: conflict.conflict_id,
                    item_id: conflict.item_id.to_string(),
                    kind: kept.kind.clone(),
                    recorded_at_ms: conflict.recorded_at_ms,
                    direction: if conflict.local_lost {
                        ConflictDirection::LocalLost
                    } else {
                        ConflictDirection::RemoteLost
                    },
                });
            }
        }
        Ok(entries)
    }

    /// Makes the kept version current again as a new write.
    pub fn restore_conflict(&self, conflict_id: i64) -> Result<(), CoreError> {
        let mut store = self.inner.store();
        let vault = store
            .vault_of_conflict(conflict_id)?
            .ok_or(netkitty_store::StoreError::UnknownConflict)?;
        store.restore_conflict(&vault, conflict_id)?;
        drop(store);
        self.inner.note_write();
        Ok(())
    }

    pub fn dismiss_conflict(&self, conflict_id: i64) -> Result<(), CoreError> {
        Ok(self.inner.store().dismiss_conflict(conflict_id)?)
    }

    /// Deletes any item, as an encrypted deletion that syncs.
    pub fn delete_item(&self, id: String) -> Result<(), CoreError> {
        let id = parse_item_id(&id)?;
        let vault = self.inner.vault_for(&id)?;
        self.inner.check_writable(&vault)?;
        self.inner.store().delete(&vault, &id)?;
        self.inner.note_write();
        Ok(())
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

    pub fn list_serial_hosts(&self) -> Result<Vec<SerialHostRecord>, CoreError> {
        Ok(self
            .inner
            .items()?
            .iter()
            .filter_map(|(id, read_only, data)| match data {
                ItemData::Serial(value) => Some(SerialHostRecord::from_model(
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

    /// Saves a serial connection. Settings no port takes fail with
    /// [`CoreError::InvalidInput`].
    pub fn save_serial_host(&self, record: SerialHostRecord) -> Result<String, CoreError> {
        self.inner.save(record.id.as_deref(), &record.to_model()?)
    }

    /// Opens a saved serial connection as a terminal. The port is opened exclusively, so
    /// another program holding it fails this with [`CoreError::SerialFailed`], as does a
    /// device that is not there. Pulling the device out ends the session with
    /// `on_closed(nil)`. `resize` does nothing on a serial session.
    pub async fn open_serial_host(
        &self,
        serial_id: String,
        delegate: Arc<dyn TerminalDelegate>,
    ) -> Result<Arc<TerminalSession>, CoreError> {
        let id = parse_item_id(&serial_id)?;
        let Some(ItemData::Serial(saved)) = self.inner.typed_item(id) else {
            return Err(CoreError::NotFound);
        };
        let config = netkitty_ssh::SerialConfig::from_saved(&saved)?;
        open_serial_session(config, delegate).await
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
        self.inner.save(None, &generated_item(label, &generated))
    }

    /// Generates a key of any supported type and stores it as an `ssh_key` item,
    /// unencrypted since the vault encrypts it. RSA 4096 can take seconds, which run on a
    /// core thread.
    pub async fn generate_ssh_key_of_type(
        &self,
        label: String,
        key_type: SshKeyType,
    ) -> Result<String, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            let comment = label.clone();
            let generated =
                tokio::task::spawn_blocking(move || generate_key(key_type.into(), &comment))
                    .await
                    .map_err(|_| CoreError::Internal {
                        reason: "key generation stopped".to_owned(),
                    })??;
            inner.save(None, &generated_item(label, &generated))
        })
        .await
    }

    /// Sets who tells the user to touch their security key and asks for its PIN, for
    /// every later connect and `generate_security_key`. `None` removes it, after which a
    /// key that needs a PIN cannot be used.
    pub fn set_security_key_prompter(&self, prompter: Option<Arc<dyn SecurityKeyPrompter>>) {
        *locked(&self.inner.security_prompter) = prompter;
    }

    /// Makes a new key on the plugged-in FIDO2 token, as `ssh-keygen -t ed25519-sk` or
    /// `ecdsa-sk` would, and stores it as an `ssh_key` item whose file holds the key handle
    /// (the private key stays on the token). The prompter set with
    /// [`Self::set_security_key_prompter`] is told to ask for a touch, and for the PIN if
    /// the token has one. With `require_pin`, the key needs the PIN on every use
    /// (`verify-required`). Fails with [`CoreError::SecurityKeyFailed`] when there is no
    /// token, more than one, or this build has no security key support, and with
    /// [`CoreError::AuthCancelled`] when the PIN prompt is cancelled.
    pub async fn generate_security_key(
        &self,
        label: String,
        key_type: SecurityKeyType,
        require_pin: bool,
    ) -> Result<String, CoreError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            let keys = inner
                .security_keys()
                .ok_or_else(|| CoreError::SecurityKeyFailed {
                    reason: "this build cannot use security keys".to_owned(),
                })?;
            let algorithm = match key_type {
                SecurityKeyType::Ed25519 => netkitty_ssh::SkAlgorithm::Ed25519,
                SecurityKeyType::EcdsaP256 => netkitty_ssh::SkAlgorithm::EcdsaP256,
            };
            let generated = keys.generate(algorithm, require_pin, &label).await?;
            inner.save(None, &generated_item(label, &generated))
        })
        .await
    }

    /// Validates a private key and stores it as an `ssh_key` item. OpenSSH format is kept
    /// as it is, with `passphrase` if the key is encrypted. PEM PKCS#1, PKCS#8 (also
    /// encrypted), SEC1 and PuTTY keys are converted to unencrypted OpenSSH format, and
    /// the passphrase is then not kept. `certificate_openssh`, if given, must be a user
    /// certificate for this key.
    pub fn import_ssh_key(
        &self,
        label: String,
        private_openssh: String,
        passphrase: Option<String>,
    ) -> Result<String, CoreError> {
        let imported = import_private_key(&private_openssh, passphrase.as_deref())?;
        let data = ItemData::SshKey(netkitty_model::SshKey {
            label,
            algorithm: imported.info.algorithm.clone(),
            public_openssh: imported.info.public_openssh.clone(),
            private_openssh: imported.private_openssh.to_string(),
            passphrase: imported.passphrase.as_ref().map(|text| text.to_string()),
            fingerprint_sha256: imported.info.fingerprint_sha256.clone(),
            certificate_openssh: None,
            extra: Default::default(),
        });
        self.inner.save(None, &data)
    }

    /// [`parse_known_hosts`] with every saved host's address and port as the candidates
    /// for hashed names.
    pub fn parse_known_hosts_for_vault(
        &self,
        contents: String,
    ) -> Result<KnownHostsParse, CoreError> {
        let candidates: Vec<KnownHostCandidate> = self
            .inner
            .items()?
            .into_iter()
            .filter_map(|(_, _, data)| match data {
                ItemData::Host(host) => Some(KnownHostCandidate {
                    host: host.address.clone(),
                    port: host.port,
                }),
                _ => None,
            })
            .collect();
        Ok(parse_known_hosts(contents, candidates))
    }

    /// Adds `known_hosts` entries to the vault's trusted keys, without replacing any. An
    /// entry whose host already trusts the same key changes nothing. One whose host trusts
    /// another key of the same algorithm is a conflict, and is left out: the vault's key
    /// stays, and replacing it is `replace_known_host` after the user has compared both.
    /// A key of another algorithm is added next to the existing ones.
    pub fn import_known_hosts(
        &self,
        entries: Vec<KnownHostsFileEntry>,
    ) -> Result<KnownHostsImport, CoreError> {
        let mut trusted: Vec<KnownHost> = self
            .inner
            .items()?
            .into_iter()
            .filter_map(|(_, _, data)| match data {
                ItemData::KnownHost(known) => Some(known),
                _ => None,
            })
            .collect();
        let mut report = KnownHostsImport {
            imported: Vec::new(),
            already_trusted: 0,
            conflicts: Vec::new(),
            invalid: Vec::new(),
        };
        for mut entry in entries {
            let Some(fingerprint) =
                netkitty_ssh::host_key_fingerprint(&entry.algorithm, &entry.public_key)
            else {
                report.invalid.push(crate::ImportSkip {
                    line: entry.line,
                    reason: format!("the {} key cannot be read", entry.algorithm),
                });
                continue;
            };
            entry.fingerprint_sha256 = fingerprint;
            entry.host = entry.host.to_lowercase();
            let same_place: Vec<&KnownHost> = trusted
                .iter()
                .filter(|known| same_host(&known.host, &entry.host) && known.port == entry.port)
                .collect();
            if same_place.iter().any(|known| {
                known.algorithm == entry.algorithm && known.public_key == entry.public_key
            }) {
                report.already_trusted += 1;
                continue;
            }
            if let Some(other) = same_place
                .iter()
                .find(|known| known.algorithm == entry.algorithm)
            {
                report.conflicts.push(KnownHostConflict {
                    line: entry.line,
                    host: entry.host.clone(),
                    port: entry.port,
                    algorithm: entry.algorithm.clone(),
                    trusted_fingerprint: other.fingerprint_sha256.clone(),
                    file_fingerprint: entry.fingerprint_sha256.clone(),
                });
                continue;
            }
            let known = KnownHost {
                host: entry.host.clone(),
                port: entry.port,
                algorithm: entry.algorithm.clone(),
                public_key: entry.public_key.clone(),
                fingerprint_sha256: entry.fingerprint_sha256.clone(),
                first_seen_at: rfc3339_now(),
                extra: Default::default(),
            };
            self.inner.save(None, &ItemData::KnownHost(known.clone()))?;
            trusted.push(known);
            report.imported.push(entry);
        }
        Ok(report)
    }

    /// Attaches an OpenSSH user certificate (the contents of a `*-cert.pub` file) to a
    /// saved key, after checking that it is for that key, or removes it with `None`.
    /// Signing in then tries the certificate first.
    pub fn set_ssh_certificate(
        &self,
        key_id: String,
        certificate_openssh: Option<String>,
    ) -> Result<SshCertificateFacts, CoreError> {
        let id = parse_item_id(&key_id)?;
        let Some(ItemData::SshKey(mut key)) = self.inner.typed_item(id) else {
            return Err(CoreError::NotFound);
        };
        let facts = match &certificate_openssh {
            Some(text) => Some(check_certificate_for_key(
                text,
                &key.private_openssh,
                key.passphrase.as_deref(),
            )?),
            None => None,
        };
        key.certificate_openssh = certificate_openssh.map(|text| text.trim().to_owned());
        self.inner
            .save(Some(&key_id), &ItemData::SshKey(key.clone()))?;
        Ok(match facts {
            Some(facts) => facts.into(),
            None => SshCertificateFacts {
                algorithm: String::new(),
                is_user_certificate: false,
                key_id: String::new(),
                serial: 0,
                principals: Vec::new(),
                valid_after_secs: 0,
                valid_before_secs: 0,
                key_fingerprint_sha256: key.fingerprint_sha256.clone(),
                ca_fingerprint_sha256: String::new(),
            },
        })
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
        let stale: Vec<Uuid> = self
            .inner
            .items()?
            .into_iter()
            .filter_map(|(id, _, data)| match data {
                ItemData::KnownHost(known)
                    if same_host(&known.host, &presented.host) && known.port == presented.port =>
                {
                    Some(id)
                }
                _ => None,
            })
            .collect();
        for id in stale {
            let vault = self.inner.vault_for(&id)?;
            self.inner.store().delete(&vault, &id)?;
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
    /// and fails with [`CoreError::Cancelled`]. The connect timeout only runs while waiting
    /// for the network, never for `verifier` or `prompter`. The call abandons a foreign method still
    /// running, which in Swift cancels the `Task` running it. A handle that is already
    /// cancelled opens no socket, and one cancelled after this returns does nothing.
    ///
    /// A host with `jump_host_ids` is reached through them, each signing in with its own
    /// identity. `verifier` and `prompter` are asked for each hop, and
    /// [`PresentedHostKey::jump_index`] and [`crate::AuthPromptRequest::jump_index`] say
    /// which. A route that cannot work fails with [`CoreError::JumpChainInvalid`] before
    /// anything is dialled, and a jump host that fails on the way with
    /// [`CoreError::JumpHostFailed`].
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
            let mosh_server = match inner.typed_item(host_id) {
                Some(ItemData::Host(host)) => host.mosh_server.clone(),
                _ => None,
            };
            let saved: SavedForwards = {
                let inner = inner.clone();
                Box::new(move |id| inner.saved_forward(host_id, id))
            };
            let session = inner
                .open_session(options, verifier, prompter, cancel.token())
                .await?;
            Ok(Arc::new(SshConnection::new(session, saved, mosh_server)))
        })
        .await
    }

    /// Connects with explicit details, for "quick connect". Host keys still use the
    /// vault's `known_host` items, so the vault must be unlocked. Signing in works as in
    /// [`Self::connect_host`], so `details` can leave out every secret, and so does
    /// `cancel`. `details.jump_host_ids` names saved hosts to go through first.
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
            let credentials = Credentials {
                key: details
                    .private_openssh
                    .map(|private_openssh| KeyCredential {
                        private_openssh: Zeroizing::new(private_openssh),
                        passphrase: details.passphrase.map(Zeroizing::new),
                        certificate: None,
                    }),
                password: details.password.map(Zeroizing::new),
            };
            let jump_ids = parse_list(&details.jump_host_ids)?;
            let mut options =
                ConnectOptions::new(details.host, details.port, details.username, credentials);
            options.keepalive_secs = details.keepalive_secs;
            let (jumps, first_proxy) = inner.jump_hosts(&jump_ids, &mut Vec::new())?;
            options.jump_hosts = jumps;
            let proxy = details
                .proxy
                .as_ref()
                .map(crate::HostProxyRecord::to_model)
                .transpose()?;
            options.proxy = proxy
                .as_ref()
                .or(first_proxy.as_ref())
                .map(proxy_options)
                .transpose()?;
            if details.agent_forwarding {
                options.agent_forwarding = true;
                options.agent_socket = inner.agent_socket();
            }
            options.security_keys = inner.security_keys();
            let session = inner
                .open_session(options, verifier, prompter, cancel.token())
                .await?;
            let no_saved_host: SavedForwards = Box::new(|_| Err(CoreError::NotFound));
            Ok(Arc::new(SshConnection::new(session, no_saved_host, None)))
        })
        .await
    }

    /// Opens a Telnet session to a saved host, at its `telnet_port` (23 when unset) and
    /// through its `proxy` if it has one, whatever its `protocol` says. Output goes to
    /// `delegate`, and the session takes input like an SSH terminal. `term` is the terminal
    /// type sent to the server, `xterm-256color` when `None`.
    ///
    /// Telnet sends everything in the clear, passwords included. A host with jump hosts
    /// fails with [`CoreError::JumpChainInvalid`]: Telnet does not go through them, and
    /// connecting directly would not be the route the user set up. `cancel` works as in
    /// [`Self::connect_host`].
    pub async fn open_telnet(
        &self,
        host_id: String,
        cols: u32,
        rows: u32,
        term: Option<String>,
        delegate: Arc<dyn TerminalDelegate>,
        cancel: Arc<CancelHandle>,
    ) -> Result<Arc<TerminalSession>, CoreError> {
        let host_id = parse_item_id(&host_id)?;
        let Some(ItemData::Host(host)) = self.inner.typed_item(host_id) else {
            return Err(CoreError::NotFound);
        };
        if !host.jump_host_ids.is_empty() {
            return Err(CoreError::JumpChainInvalid {
                reason: "Telnet cannot go through jump hosts".to_owned(),
            });
        }
        let mut options = TelnetOptions::new(host.address.clone(), host.telnet_port(), cols, rows);
        options.proxy = host.proxy.as_deref().map(proxy_options).transpose()?;
        open_telnet_session(options, term, delegate, cancel).await
    }

    /// Opens a Telnet session with explicit details, for "quick connect". See
    /// [`Self::open_telnet`].
    pub async fn open_telnet_direct(
        &self,
        details: TelnetConnection,
        cols: u32,
        rows: u32,
        term: Option<String>,
        delegate: Arc<dyn TerminalDelegate>,
        cancel: Arc<CancelHandle>,
    ) -> Result<Arc<TerminalSession>, CoreError> {
        let mut options = TelnetOptions::new(details.host, details.port, cols, rows);
        let proxy = details
            .proxy
            .as_ref()
            .map(crate::HostProxyRecord::to_model)
            .transpose()?;
        options.proxy = proxy.as_ref().map(proxy_options).transpose()?;
        open_telnet_session(options, term, delegate, cancel).await
    }
}

#[cfg(test)]
mod tests {
    use netkitty_model::Hlc;
    use serde_json::{Map, Value, json};

    use super::*;

    fn known_host(data: Value) -> Item {
        Item {
            schema: 1,
            kind: "known_host".to_owned(),
            hlc: Hlc::new(1, 0, "device"),
            deleted: false,
            data,
            extra: Map::new(),
        }
    }

    #[test]
    fn an_unreadable_entry_for_the_host_blocks_it() {
        let items = [known_host(json!({ "host": "Example.com", "port": 22 }))];
        let error = pinned_keys(items.iter(), "example.com", 22).unwrap_err();
        assert!(matches!(error, netkitty_ssh::SshError::KnownHosts(_)));
    }

    #[test]
    fn an_unreadable_entry_with_no_readable_port_also_blocks_it() {
        let items = [known_host(json!({ "host": "example.com" }))];
        assert!(pinned_keys(items.iter(), "example.com", 22).is_err());
    }

    #[test]
    fn an_unreadable_entry_for_another_host_or_port_does_not() {
        let items = [
            known_host(json!({ "host": "other.example", "port": 22 })),
            known_host(json!({ "host": "example.com", "port": 2222 })),
        ];
        assert!(
            pinned_keys(items.iter(), "example.com", 22)
                .unwrap()
                .is_empty()
        );
    }
}

#[path = "teams.rs"]
mod teams;
pub use teams::{
    MultiplayerDelegate, MultiplayerSession, OfferedTerminalShare, ParticipantRecord,
    SharedHostRecord, TeamInviteRecord, TeamMemberRecord, TeamRecord, TeamRoleKind,
    TeamSyncSummary, TerminalShareGrant, TerminalShareOptions, VaultRecord,
};
