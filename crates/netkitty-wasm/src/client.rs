use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::{Arc, Mutex, MutexGuard};

use futures::channel::oneshot;
use js_sys::{Array, Function, JSON, Object, Reflect};
use netkitty_crypto::{AccountKey, KdfPin, RecoveryCode, SecretKey, random_uuid};
use netkitty_model::{Item, ItemData, Visibility};
use netkitty_sync::{
    ApiClient, DeviceInfo, HttpTransport, IssuedSecrets, LiveMode, LiveSync, LiveTransport,
    LocalWrites, LoginOutcome, MemoryStore, MemoryStoreState, NewAccount, PasswordChange, Platform,
    PreparedPasswordChange, PreparedRecovery, PreparedRegistration, RecoveryTicket, SecurityMode,
    ServerUrl, SyncEngine, SyncError, SyncListener, SyncReport, SyncStore, begin_recovery,
    commit_password_change, commit_recovery, commit_registration, delete_account, login,
    prepare_password_change, prepare_recovery, prepare_registration,
};
use uuid::Uuid;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::spawn_local;
use zeroize::Zeroizing;

use crate::error::{change_unknown, coded, from_crypto, from_model, from_sync, invalid};
use crate::primitives::{from_js, parse_uuid, to_js};
use crate::transport::{BrowserLive, FetchTransport};

fn now_ms() -> u64 {
    js_sys::Date::now() as u64
}

fn parse_secret_key(text: Option<String>) -> Result<Option<SecretKey>, JsValue> {
    text.map(|text| SecretKey::parse(&Zeroizing::new(text)))
        .transpose()
        .map_err(from_crypto)
}

fn parse_mode(text: &str) -> Result<SecurityMode, JsValue> {
    match text {
        "password" => Ok(SecurityMode::Password),
        "password_and_secret_key" => Ok(SecurityMode::PasswordAndSecretKey),
        _ => Err(invalid("mode must be password or password_and_secret_key")),
    }
}

/// What exists between sign-in and lock.
struct Session {
    email: String,
    account_id: Uuid,
    device: DeviceInfo,
    store: Arc<Mutex<MemoryStore>>,
    engine: Arc<SyncEngine<MemoryStore>>,
    /// Local writes so far.
    writes: Cell<u64>,
    /// How many of them the last `exportState` holds.
    exported_writes: Cell<u64>,
    /// How many of them are in a snapshot the client confirmed it stored.
    saved_writes: Cell<u64>,
}

impl Session {
    fn store(&self) -> MutexGuard<'_, MemoryStore> {
        self.store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Where new items go.
    fn vault(&self) -> Result<Uuid, JsValue> {
        self.store()
            .primary_vault_id()
            .ok_or_else(|| coded("no_vault", "sync first, so that the vault exists"))
    }

    /// Every vault, since an account can hold more than one and they do not merge.
    fn vaults(&self) -> Result<Vec<Uuid>, JsValue> {
        self.vault()?;
        Ok(self.store().sorted_vault_ids())
    }

    /// The vault an existing item is in. Anything else goes to the primary vault, which
    /// then answers for an ID it does not know.
    fn vault_for(&self, item: &Uuid) -> Result<Uuid, JsValue> {
        let holding = self.store().vault_holding(item);
        match holding {
            Some(vault) => Ok(vault),
            None => self.vault(),
        }
    }

    fn vault_of_conflict(&self, conflict_id: i64) -> Result<Uuid, JsValue> {
        self.store()
            .vault_of_conflict(conflict_id)
            .ok_or_else(|| coded("store", "no such conflict"))
    }
}

struct RegistrationInProgress {
    email: String,
    account_key: AccountKey,
    device: DeviceInfo,
    prepared: PreparedRegistration,
}

struct RecoveryInProgress {
    email: String,
    ticket: RecoveryTicket,
    /// Part of what a commit sends, so it has to stay the same across retries.
    device: DeviceInfo,
    prepared: Option<PreparedRecovery>,
}

struct Shared {
    api: Arc<ApiClient>,
    live: Arc<dyn LiveTransport>,
    device_name: String,
    session: RefCell<Option<Rc<Session>>>,
    registration: RefCell<Option<RegistrationInProgress>>,
    recovery: RefCell<Option<RecoveryInProgress>>,
    password_change: RefCell<Option<PreparedPasswordChange>>,
    live_stop: RefCell<Option<oneshot::Sender<()>>>,
    /// Set while live sync runs, so that local writes go up on their own.
    live_writes: RefCell<Option<LocalWrites>>,
    /// Moves every time the session is discarded. A flow is out of its slot while it waits
    /// for the server, so this is how it finds out that it has to end there.
    generation: Cell<u64>,
}

/// One signed-in web session. See the crate documentation.
#[wasm_bindgen]
pub struct NetKittyClient {
    shared: Rc<Shared>,
}

struct JsListener(Function);

impl JsListener {
    fn emit(&self, kind: &str, key: &str, value: &JsValue) {
        let event = Object::new();
        let _ = Reflect::set(&event, &"type".into(), &kind.into());
        let _ = Reflect::set(&event, &key.into(), value);
        let _ = self.0.call1(&JsValue::NULL, &event);
    }
}

impl SyncListener for JsListener {
    fn synced(&self, report: &SyncReport) {
        self.emit("synced", "report", &report_to_js(report));
    }

    fn sync_failed(&self, error: &SyncError) {
        let event = Object::new();
        let _ = Reflect::set(&event, &"type".into(), &"failed".into());
        let _ = Reflect::set(&event, &"code".into(), &error.code().into());
        let _ = Reflect::set(&event, &"message".into(), &error.to_string().into());
        let _ = self.0.call1(&JsValue::NULL, &event);
    }

    fn mode_changed(&self, mode: LiveMode) {
        let mode = match mode {
            LiveMode::Connected => "connected",
            LiveMode::Polling => "polling",
        };
        self.emit("mode", "mode", &mode.into());
    }
}

fn report_to_js(report: &SyncReport) -> JsValue {
    let count = |reason| {
        report
            .refused
            .iter()
            .filter(|refused| refused.reason == reason)
            .count()
    };
    let refused: Vec<serde_json::Value> = report
        .refused
        .iter()
        .map(|refused| {
            serde_json::json!({
                "itemId": refused.item_id.to_string(),
                "reason": match refused.reason {
                    netkitty_sync::RefusalReason::Replay => "replay",
                    netkitty_sync::RefusalReason::Tampered => "tampered",
                },
            })
        })
        .collect();
    let value = serde_json::json!({
        "pulled": report.pulled,
        "pushed": report.pushed,
        "conflictsLocalWon": report.conflicts_local_won,
        "conflictsRemoteWon": report.conflicts_remote_won,
        "replaysRefused": count(netkitty_sync::RefusalReason::Replay),
        "tamperedRefused": count(netkitty_sync::RefusalReason::Tampered),
        "refused": refused,
        "oversized": report.oversized.len(),
        "rejected": report.rejected.len(),
        "quotaExceeded": report.quota_exceeded,
        "resynced": report.resynced,
        "reuploaded": report.reuploaded,
        "reconciled": report.reconciled,
        "unreadableRows": report.unreadable_rows,
        "vaultsRefused": report.vaults_refused,
        "rateLimited": report.rate_limited,
        "retryAfter": report.retry_after_secs,
    });
    to_js(&value).unwrap_or(JsValue::NULL)
}

fn credentials(issued: &IssuedSecrets) -> JsValue {
    let value = serde_json::json!({
        "recoveryCode": issued.recovery_code.to_display_string().as_str(),
        "secretKey": issued.secret_key.as_ref().map(|key| key.to_display_string().to_string()),
    });
    to_js(&value).unwrap_or(JsValue::NULL)
}

/// A `data` field that holds a secret: the name `secrets` lists it under, and where it is.
struct SecretField {
    name: &'static str,
    path: &'static [&'static str],
}

/// `data` fields that hold secrets, for each kind that has them.
fn secret_fields(kind: &str) -> &'static [SecretField] {
    const SSH_KEY: &[SecretField] = &[
        SecretField {
            name: "private_openssh",
            path: &["private_openssh"],
        },
        SecretField {
            name: "passphrase",
            path: &["passphrase"],
        },
    ];
    const IDENTITY: &[SecretField] = &[SecretField {
        name: "password",
        path: &["password"],
    }];
    const HOST: &[SecretField] = &[SecretField {
        name: "proxy.password",
        path: &["proxy", "password"],
    }];
    match kind {
        "ssh_key" => SSH_KEY,
        "identity" => IDENTITY,
        "host" => HOST,
        _ => &[],
    }
}

fn value_at<'a>(data: &'a serde_json::Value, path: &[&str]) -> Option<&'a serde_json::Value> {
    path.iter()
        .try_fold(data, |value, key| value.get(*key))
        .filter(|value| !value.is_null())
}

/// The object holding the last key of `path`, if every object on the way is there.
fn parent_at<'a>(
    data: &'a mut serde_json::Value,
    path: &[&str],
) -> Option<&'a mut serde_json::Map<String, serde_json::Value>> {
    let (_, parents) = path.split_last()?;
    parents
        .iter()
        .try_fold(data, |value, key| value.get_mut(*key))?
        .as_object_mut()
}

/// `data` as it may reach JS, and the names of the secret fields the item holds. The names
/// say that a value is there, and nothing about it.
fn visible_data(item: &Item, include_secrets: bool) -> (serde_json::Value, Vec<&'static str>) {
    let fields = secret_fields(&item.kind);
    let held = fields
        .iter()
        .filter(|field| value_at(&item.data, field.path).is_some())
        .map(|field| field.name)
        .collect();
    let mut data = item.data.clone();
    if !include_secrets {
        for field in fields {
            if let (Some(parent), Some(last)) =
                (parent_at(&mut data, field.path), field.path.last())
            {
                parent.remove(*last);
            }
        }
    }
    (data, held)
}

fn pointer(path: &[&str]) -> String {
    path.iter().map(|key| format!("/{key}")).collect()
}

fn item_to_js(id: &Uuid, item: &Item, include_secrets: bool) -> Result<JsValue, JsValue> {
    let (data, secrets) = visible_data(item, include_secrets);
    let value = serde_json::json!({
        "id": id.to_string(),
        "kind": item.kind,
        "readOnly": item.is_read_only(),
        "hlc": item.hlc,
        "secrets": secrets,
        "data": data,
    });
    to_js(&value)
}

impl NetKittyClient {
    /// Builds a client on injected transports, for tests.
    #[doc(hidden)]
    pub fn with_transports(
        server: ServerUrl,
        http: Arc<dyn HttpTransport>,
        live: Arc<dyn LiveTransport>,
        device_name: String,
    ) -> Self {
        Self {
            shared: Rc::new(Shared {
                api: Arc::new(ApiClient::new(server, http)),
                live,
                device_name,
                session: RefCell::new(None),
                registration: RefCell::new(None),
                recovery: RefCell::new(None),
                password_change: RefCell::new(None),
                live_stop: RefCell::new(None),
                live_writes: RefCell::new(None),
                generation: Cell::new(0),
            }),
        }
    }

    /// Builds a client on the real `fetch`, with a short request timeout, for tests.
    #[doc(hidden)]
    pub fn with_request_timeout(server: ServerUrl, timeout_ms: i32) -> Self {
        Self::with_transports(
            server,
            Arc::new(FetchTransport::with_timeout(timeout_ms)),
            Arc::new(BrowserLive),
            "test".to_owned(),
        )
    }

    /// The vault ID, for tests that act as the server.
    #[doc(hidden)]
    pub fn vault_id_for_tests(&self) -> Result<Uuid, JsValue> {
        self.session()?.vault()
    }

    fn session(&self) -> Result<Rc<Session>, JsValue> {
        self.shared
            .session
            .borrow()
            .clone()
            .ok_or_else(|| coded("locked", "sign in first"))
    }

    fn start_session(
        &self,
        email: &str,
        device: DeviceInfo,
        outcome: LoginOutcome,
        saved_state: Option<MemoryStoreState>,
    ) -> Result<(), JsValue> {
        let mut store = match saved_state {
            Some(state) => MemoryStore::restore(state, outcome.account_key.duplicate(), now_ms)
                .map_err(|reason| coded("store", &reason))?,
            None => MemoryStore::new(outcome.account_id, device.id, outcome.account_key, now_ms),
        };
        store.set_kdf_pin(KdfPin::new(email, outcome.kdf));
        let store = Arc::new(Mutex::new(store));
        let engine = Arc::new(SyncEngine::new(self.shared.api.clone(), store.clone()));
        *self.shared.session.borrow_mut() = Some(Rc::new(Session {
            email: email.trim().to_owned(),
            account_id: outcome.account_id,
            device,
            store,
            engine,
            writes: Cell::new(0),
            exported_writes: Cell::new(0),
            saved_writes: Cell::new(0),
        }));
        Ok(())
    }

    /// An open session holds decrypted items and unsynced edits, so recovering another
    /// account must not replace it unnoticed.
    fn check_session_allows(&self, account_id: Uuid) -> Result<(), JsValue> {
        match self.shared.session.borrow().as_ref() {
            Some(session) if session.account_id != account_id => Err(coded(
                "local_vault_exists",
                "this client is signed in to another account",
            )),
            _ => Ok(()),
        }
    }

    fn note_write(&self) {
        if let Some(session) = &*self.shared.session.borrow() {
            session.writes.set(session.writes.get() + 1);
        }
        if let Some(writes) = &*self.shared.live_writes.borrow() {
            writes.noted();
        }
    }

    /// Local writes live in this session until they are pushed or a snapshot of them is
    /// stored, so nothing that ends a session may lose them without saying so.
    fn check_writes_are_safe(&self) -> Result<(), JsValue> {
        let Ok(session) = self.session() else {
            return Ok(());
        };
        if session.saved_writes.get() == session.writes.get() {
            return Ok(());
        }
        let pending = self.pending_count()?;
        if pending == 0 {
            return Ok(());
        }
        let error = coded("unsynced_writes", "local writes would be lost");
        Reflect::set(&error, &"pendingCount".into(), &(pending as f64).into())?;
        Err(error)
    }

    fn locked_since(&self, generation: u64) -> bool {
        self.shared.generation.get() != generation
    }

    fn discard_session(&self) {
        self.shared.generation.set(self.shared.generation.get() + 1);
        self.stop_live();
        self.shared.api.forget_tokens();
        *self.shared.session.borrow_mut() = None;
        *self.shared.registration.borrow_mut() = None;
        *self.shared.recovery.borrow_mut() = None;
        *self.shared.password_change.borrow_mut() = None;
    }

    fn device(&self, device_id: Option<String>) -> Result<DeviceInfo, JsValue> {
        let id = match device_id {
            Some(text) => parse_uuid(&text)?,
            None => random_uuid().map_err(from_crypto)?,
        };
        Ok(DeviceInfo {
            id,
            name: self.shared.device_name.clone(),
            platform: Platform::Web,
        })
    }

    fn saved_state(state: Option<String>) -> Result<Option<MemoryStoreState>, JsValue> {
        state
            .map(|text| serde_json::from_str(&text).map_err(|_| invalid("not a saved state")))
            .transpose()
    }
}

#[wasm_bindgen]
impl NetKittyClient {
    /// `server_url` defaults to the public instance, and must stay editable in the UI.
    /// Throws for an invalid URL. Call `instance` to confirm that it is a NetKitty server.
    #[wasm_bindgen(constructor)]
    pub fn new(server_url: Option<String>, device_name: String) -> Result<NetKittyClient, JsValue> {
        let server = match server_url {
            Some(url) => ServerUrl::parse(&url).map_err(from_sync)?,
            None => ServerUrl::default(),
        };
        Ok(Self::with_transports(
            server,
            Arc::new(FetchTransport::default()),
            Arc::new(BrowserLive),
            device_name,
        ))
    }

    /// `GET /v1/instance`, which also adopts the server's limits. Call this whenever the
    /// user enters a server URL.
    pub async fn instance(&self) -> Result<JsValue, JsValue> {
        let info = self.shared.api.instance().await.map_err(from_sync)?;
        let value = serde_json::json!({
            "service": info.service,
            "apiVersion": info.api_version,
            "name": info.name,
            "registration": info.registration,
            "emailVerification": info.email_verification,
            "limits": {
                "maxItemBytes": info.limits.max_item_bytes,
                "maxBatchItems": info.limits.max_batch_items,
                "maxAccountBytes": info.limits.max_account_bytes,
            },
        });
        to_js(&value)
    }

    /// First step of creating an account: makes the credentials and sends nothing. Returns
    /// `{ accountId, recoveryCode, secretKey }`. Show them, have the user confirm that they
    /// are saved, and only then call `completeRegistration`. Nothing here stores them.
    /// Calling this again replaces them, so only the latest result counts, until a commit
    /// may have reached the server: from then on this throws `credential_change_unknown`,
    /// because what the user saved may be in force. `lock` clears that.
    #[wasm_bindgen(js_name = prepareRegistration)]
    pub fn prepare_registration(
        &self,
        email: String,
        password: String,
        mode: String,
        invite_code: Option<String>,
    ) -> Result<JsValue, JsValue> {
        let password = Zeroizing::new(password);
        let mode = parse_mode(&mode)?;
        let undecided = self.shared.registration.borrow();
        if undecided
            .as_ref()
            .is_some_and(|in_progress| in_progress.prepared.outcome_unknown())
        {
            return Err(change_unknown(true));
        }
        drop(undecided);
        let device = self.device(None)?;
        let account_id = random_uuid().map_err(from_crypto)?;
        let account_key = AccountKey::generate().map_err(from_crypto)?;
        let prepared = prepare_registration(
            account_id,
            &account_key,
            NewAccount {
                email: &email,
                password: &password,
                mode,
                invite_code: invite_code.as_deref(),
                device: &device,
            },
        )
        .map_err(from_sync)?;
        let result = credentials(prepared.issued());
        Reflect::set(&result, &"accountId".into(), &account_id.to_string().into())?;
        *self.shared.registration.borrow_mut() = Some(RegistrationInProgress {
            email,
            account_key,
            device,
            prepared,
        });
        Ok(result)
    }

    /// Sends the prepared registration, and signs in unless email verification is on.
    /// Returns `{ verificationPending }`. Any failure but one with code
    /// `credential_change_unknown` means nothing changed. When that error has `mayRetry`,
    /// or after a rate limit, call this again: it resends exactly the same thing, and
    /// never makes new secrets.
    #[wasm_bindgen(js_name = completeRegistration)]
    pub async fn complete_registration(&self) -> Result<JsValue, JsValue> {
        self.check_writes_are_safe()?;
        let generation = self.shared.generation.get();
        let mut in_progress = self
            .shared
            .registration
            .borrow_mut()
            .take()
            .ok_or_else(|| invalid("call prepareRegistration first"))?;
        let committed = commit_registration(&self.shared.api, &mut in_progress.prepared).await;
        let verification_pending = match committed {
            Ok(verification_pending) => verification_pending,
            Err(error) if self.locked_since(generation) => {
                return Err(from_sync(error.without_retry()));
            }
            Err(error) => {
                if in_progress.prepared.retryable() {
                    *self.shared.registration.borrow_mut() = Some(in_progress);
                }
                return Err(from_sync(error));
            }
        };
        if self.locked_since(generation) {
            self.shared.api.clear_session();
            if !verification_pending {
                return Err(change_unknown(false));
            }
        } else if !verification_pending {
            let RegistrationInProgress {
                email,
                account_key,
                device,
                prepared,
            } = in_progress;
            let outcome = LoginOutcome {
                account_id: prepared.account_id(),
                account_key,
                kdf: prepared.kdf().clone(),
                used_secret_key: prepared.issued().secret_key.is_some(),
            };
            self.start_session(&email, device, outcome, None)
                .map_err(|_| change_unknown(false))?;
        }
        to_js(&serde_json::json!({ "verificationPending": verification_pending }))
    }

    /// `POST /v1/auth/resend-verification`. This succeeds for any well-formed address, so it
    /// does not say whether a mail went out.
    #[wasm_bindgen(js_name = resendVerification)]
    pub async fn resend_verification(&self, email: String) -> Result<(), JsValue> {
        self.shared
            .api
            .resend_verification(&email)
            .await
            .map_err(from_sync)
    }

    /// `POST /v1/auth/verify-email`.
    #[wasm_bindgen(js_name = verifyEmail)]
    pub async fn verify_email(&self, token: String) -> Result<(), JsValue> {
        self.shared
            .api
            .verify_email(&token)
            .await
            .map_err(from_sync)
    }

    /// Signs in. Over an open session with writes that would be lost, this throws
    /// `unsynced_writes` like `lock`, and sends nothing. In secret key mode the web client asks
    /// for the key at every sign-in, so a missing one throws with code `secret_key_required`. `saved_state` is a string
    /// from `exportState`; passing it keeps the cursor and replay protection across
    /// sessions, and supplies the device ID. It also holds the account's KDF settings as
    /// this device last saw them: different ones throw with code `kdf_changed` and nothing
    /// is sent. Ask the user whether they changed their password or recovered the account
    /// elsewhere. If they did, call this again with `accept_kdf_change` set.
    pub async fn login(
        &self,
        email: String,
        password: String,
        secret_key: Option<String>,
        saved_state: Option<String>,
        accept_kdf_change: Option<bool>,
    ) -> Result<(), JsValue> {
        self.check_writes_are_safe()?;
        let generation = self.shared.generation.get();
        let password = Zeroizing::new(password);
        let held = parse_secret_key(secret_key)?;
        let state = Self::saved_state(saved_state)?;
        let device_id = match &state {
            Some(state) => Some(state.device_id().to_string()),
            None => None,
        };
        let device = self.device(device_id)?;
        let pin = state
            .as_ref()
            .and_then(MemoryStoreState::kdf_pin)
            .filter(|_| !accept_kdf_change.unwrap_or(false));
        let outcome = login(
            &self.shared.api,
            &email,
            &password,
            held.as_ref(),
            pin,
            &device,
        )
        .await
        .map_err(from_sync)?;
        if self.locked_since(generation) {
            self.shared.api.clear_session();
            return Err(coded("locked", "locked during sign-in"));
        }
        self.start_session(&email, device, outcome, state)
    }

    /// Ends the session on the server and locks. With writes that would be lost this throws
    /// `unsynced_writes` like `lock`, and nothing happens. To sign out without them, after
    /// the user chose that, `lock(true)` drops them and leaves the session to expire.
    pub async fn logout(&self) -> Result<(), JsValue> {
        self.check_writes_are_safe()?;
        let result = self.shared.api.logout().await;
        self.discard_session();
        result.map_err(from_sync)
    }

    /// Discards keys, tokens and decrypted items. Call it on idle and on tab close.
    ///
    /// Local writes live in this session until they are pushed or stored, so this refuses to
    /// lose them: with writes pending and no stored snapshot of them, it throws with code
    /// `unsynced_writes` and `pendingCount`, and nothing is locked. Sync, or save the result
    /// of `exportState` and call `confirmStateSaved`, and call this again. Passing `true`
    /// for `discard_unsynced` locks anyway, for when the user chose that.
    pub fn lock(&self, discard_unsynced: Option<bool>) -> Result<(), JsValue> {
        if !discard_unsynced.unwrap_or(false) {
            self.check_writes_are_safe()?;
        }
        self.discard_session();
        Ok(())
    }

    /// `password` or `password_and_secret_key`, from what this session signed in with, or
    /// `null` when locked. Default change-password and recovery to this, because choosing
    /// `password` for a secret key account takes the key off it.
    #[wasm_bindgen(js_name = accountSecurity)]
    pub fn account_security(&self) -> Option<String> {
        let session = self.shared.session.borrow().clone()?;
        let store = session.store();
        let pin = store.kdf_pin()?;
        let mode = if pin.uses_secret_key() {
            "password_and_secret_key"
        } else {
            "password"
        };
        Some(mode.to_owned())
    }

    #[wasm_bindgen(js_name = isUnlocked)]
    pub fn is_unlocked(&self) -> bool {
        self.shared.session.borrow().is_some()
    }

    /// Envelopes and cursors as a string, safe for IndexedDB: no keys, no plaintext. This
    /// says nothing about whether it got stored, so call `confirmStateSaved` once it has.
    #[wasm_bindgen(js_name = exportState)]
    pub fn export_state(&self) -> Result<String, JsValue> {
        let session = self.session()?;
        let state = session.store().export();
        let text =
            serde_json::to_string(&state).map_err(|_| invalid("could not encode the state"))?;
        session.exported_writes.set(session.writes.get());
        Ok(text)
    }

    /// Says that the result of the latest `exportState` is stored, so the writes it holds
    /// count as saved. Writes made since that call do not, and a failed save simply leaves
    /// this uncalled, so `lock` keeps protecting them.
    #[wasm_bindgen(js_name = confirmStateSaved)]
    pub fn confirm_state_saved(&self) -> Result<(), JsValue> {
        let session = self.session()?;
        session.saved_writes.set(session.exported_writes.get());
        Ok(())
    }

    /// First step of changing the password, and the security mode when `mode` differs.
    /// Nothing changes on the server until `completePasswordChange`. Returns a newly
    /// generated `NK1-…` key when moving to secret key mode made one, otherwise `null`.
    /// The user must save it before completing. Calling this again replaces the last one,
    /// until a commit may have reached the server: from then on this throws
    /// `credential_change_unknown`, because what the user saved may be in force.
    #[wasm_bindgen(js_name = preparePasswordChange)]
    pub async fn prepare_password_change(
        &self,
        current_password: String,
        secret_key: Option<String>,
        new_password: String,
        mode: String,
    ) -> Result<Option<String>, JsValue> {
        let generation = self.shared.generation.get();
        let current_password = Zeroizing::new(current_password);
        let new_password = Zeroizing::new(new_password);
        let session = self.session()?;
        let mode = parse_mode(&mode)?;
        if self
            .shared
            .password_change
            .borrow()
            .as_ref()
            .is_some_and(PreparedPasswordChange::outcome_unknown)
        {
            return Err(change_unknown(true));
        }
        let held = parse_secret_key(secret_key)?;
        let (account_key, pin) = {
            let store = session.store();
            (store.account_key_copy(), store.kdf_pin().cloned())
        };
        let prepared = prepare_password_change(
            &self.shared.api,
            PasswordChange {
                email: &session.email,
                current_password: &current_password,
                held_secret_key: held.as_ref(),
                kdf_pin: pin.as_ref(),
                account_id: &session.account_id,
                account_key: &account_key,
                new_password: &new_password,
                new_mode: mode,
            },
        )
        .await
        .map_err(from_sync)?;
        if self.locked_since(generation) {
            return Err(coded("locked", "locked while preparing the change"));
        }
        let shown = prepared
            .generated_secret_key()
            .map(|key| key.to_display_string().to_string());
        *self.shared.password_change.borrow_mut() = Some(prepared);
        Ok(shown)
    }

    /// Sends the prepared password change. Any failure but one with code
    /// `credential_change_unknown` means nothing changed. When that error has `mayRetry`,
    /// or after a rate limit, call this again: it resends exactly the same thing.
    #[wasm_bindgen(js_name = completePasswordChange)]
    pub async fn complete_password_change(&self) -> Result<(), JsValue> {
        let generation = self.shared.generation.get();
        let session = self.session()?;
        let mut prepared = self
            .shared
            .password_change
            .borrow_mut()
            .take()
            .ok_or_else(|| invalid("call preparePasswordChange first"))?;
        // Allowed before it is sent: if the answer gets lost and this turns out to be live,
        // a state exported from here must not refuse it.
        session.store().expect_kdf(prepared.kdf().clone());
        let committed = commit_password_change(&self.shared.api, &mut prepared).await;
        match committed {
            Ok(()) => {
                if self.locked_since(generation) {
                    self.shared.api.forget_tokens();
                }
                let pin = KdfPin::new(&session.email, prepared.kdf().clone());
                session.store().set_kdf_pin(pin);
                Ok(())
            }
            Err(error) if self.locked_since(generation) => Err(from_sync(error.without_retry())),
            Err(error) => {
                if prepared.retryable() {
                    *self.shared.password_change.borrow_mut() = Some(prepared);
                }
                Err(from_sync(error))
            }
        }
    }

    /// First recovery step: checks the code with the server. Throws with code
    /// `local_vault_exists` while signed in to another account, so that the user can
    /// `lock` first, before they choose a new password.
    #[wasm_bindgen(js_name = beginRecovery)]
    pub async fn begin_recovery(
        &self,
        email: String,
        recovery_code: String,
    ) -> Result<(), JsValue> {
        // A new recovery would make new secrets, and what the user saved may be in force.
        if self
            .shared
            .recovery
            .borrow()
            .as_ref()
            .and_then(|recovery| recovery.prepared.as_ref())
            .is_some_and(PreparedRecovery::outcome_unknown)
        {
            return Err(change_unknown(true));
        }
        let generation = self.shared.generation.get();
        let recovery_code = Zeroizing::new(recovery_code);
        let code = RecoveryCode::parse(&recovery_code).map_err(from_crypto)?;
        let ticket = begin_recovery(&self.shared.api, &email, &code)
            .await
            .map_err(from_sync)?;
        if self.locked_since(generation) {
            return Err(coded("locked", "locked during recovery"));
        }
        self.check_session_allows(ticket.account_id)?;
        let device = self.device(None)?;
        *self.shared.recovery.borrow_mut() = Some(RecoveryInProgress {
            email,
            ticket,
            device,
            prepared: None,
        });
        Ok(())
    }

    /// Second recovery step: makes the new credentials and returns
    /// `{ recoveryCode, secretKey }`. It sends nothing. Show them, have the user confirm
    /// that they are saved, and only then call `completeRecovery`. Calling this again
    /// replaces them, so only the latest result counts, until a commit may have reached
    /// the server: from then on this throws `credential_change_unknown`, because what the
    /// user saved may be in force.
    #[wasm_bindgen(js_name = prepareRecovery)]
    pub fn prepare_recovery(&self, new_password: String, mode: String) -> Result<JsValue, JsValue> {
        let new_password = Zeroizing::new(new_password);
        let mode = parse_mode(&mode)?;
        let mut recovery = self.shared.recovery.borrow_mut();
        let in_progress = recovery
            .as_mut()
            .ok_or_else(|| invalid("call beginRecovery first"))?;
        if in_progress
            .prepared
            .as_ref()
            .is_some_and(PreparedRecovery::outcome_unknown)
        {
            return Err(change_unknown(true));
        }
        let prepared =
            prepare_recovery(&in_progress.ticket, &new_password, mode).map_err(from_sync)?;
        let shown = credentials(prepared.issued());
        in_progress.prepared = Some(prepared);
        Ok(shown)
    }

    /// Last recovery step: puts the prepared credentials in force and signs in. Any failure
    /// but one with code `credential_change_unknown` means nothing changed, and the user
    /// can start over with the old recovery code. When that error has `mayRetry`, or after
    /// a rate limit, call this again: it resends exactly the same thing, and never makes
    /// new secrets.
    #[wasm_bindgen(js_name = completeRecovery)]
    pub async fn complete_recovery(&self) -> Result<(), JsValue> {
        self.check_writes_are_safe()?;
        let generation = self.shared.generation.get();
        let (email, ticket, device, mut prepared) = {
            let mut recovery = self.shared.recovery.borrow_mut();
            let in_progress = recovery
                .as_ref()
                .ok_or_else(|| invalid("call beginRecovery first"))?;
            if in_progress.prepared.is_none() {
                return Err(invalid("call prepareRecovery first"));
            }
            self.check_session_allows(in_progress.ticket.account_id)?;
            match recovery.take() {
                Some(RecoveryInProgress {
                    email,
                    ticket,
                    device,
                    prepared: Some(prepared),
                }) => (email, ticket, device, prepared),
                _ => return Err(invalid("call beginRecovery first")),
            }
        };
        let committed = commit_recovery(&self.shared.api, &ticket, &mut prepared, &device).await;
        let outcome = match committed {
            Ok(outcome) => outcome,
            Err(error) if self.locked_since(generation) => {
                return Err(from_sync(error.without_retry()));
            }
            Err(error) => {
                if prepared.retryable() {
                    *self.shared.recovery.borrow_mut() = Some(RecoveryInProgress {
                        email,
                        ticket,
                        device,
                        prepared: Some(prepared),
                    });
                }
                return Err(from_sync(error));
            }
        };
        if self.locked_since(generation) {
            self.shared.api.clear_session();
            return Err(change_unknown(false));
        }
        self.start_session(&email, device, outcome, None)
            .map_err(|_| change_unknown(false))
    }

    /// `GET /v1/account`.
    pub async fn account(&self) -> Result<JsValue, JsValue> {
        let info = self.shared.api.account().await.map_err(from_sync)?;
        to_js(&serde_json::json!({
            "id": info.id.to_string(),
            "email": info.email,
            "emailVerified": info.email_verified,
            "createdAt": info.created_at,
            "usageBytes": info.usage_bytes,
        }))
    }

    /// `GET /v1/devices`.
    pub async fn devices(&self) -> Result<JsValue, JsValue> {
        let devices = self.shared.api.devices().await.map_err(from_sync)?;
        let rows: Vec<serde_json::Value> = devices
            .iter()
            .map(|device| {
                serde_json::json!({
                    "id": device.id.to_string(),
                    "name": device.name,
                    "platform": device.platform,
                    "createdAt": device.created_at,
                    "lastSeenAt": device.last_seen_at,
                    "current": device.current,
                })
            })
            .collect();
        to_js(&rows)
    }

    /// `DELETE /v1/devices/{id}`.
    #[wasm_bindgen(js_name = revokeDevice)]
    pub async fn revoke_device(&self, device_id: String) -> Result<(), JsValue> {
        let id = parse_uuid(&device_id)?;
        self.shared.api.revoke_device(&id).await.map_err(from_sync)
    }

    /// Deletes the account and all its data, then locks.
    #[wasm_bindgen(js_name = deleteAccount)]
    pub async fn delete_account(
        &self,
        password: String,
        secret_key: Option<String>,
    ) -> Result<(), JsValue> {
        let password = Zeroizing::new(password);
        let session = self.session()?;
        let held = parse_secret_key(secret_key)?;
        let pin = session.store().kdf_pin().cloned();
        delete_account(
            &self.shared.api,
            &session.email,
            &password,
            held.as_ref(),
            pin.as_ref(),
        )
        .await
        .map_err(from_sync)?;
        self.discard_session();
        Ok(())
    }

    /// Pulls and pushes. Returns the report. A non-zero `replaysRefused` or
    /// `tamperedRefused` means the server misbehaved, and the UI should say so.
    pub async fn sync(&self) -> Result<JsValue, JsValue> {
        let session = self.session()?;
        let report = session.engine.sync_all().await.map_err(from_sync)?;
        Ok(report_to_js(&report))
    }

    /// Keeps the vault current, and pushes local writes shortly after they stop, so nothing
    /// else has to call `sync`. `listener` receives `{ type: "synced", report }`,
    /// `{ type: "failed", code, message }` and `{ type: "mode", mode }`, where `mode` is
    /// `connected` or `polling`. `code` is the same one a failed call throws with.
    #[wasm_bindgen(js_name = startLive)]
    pub fn start_live(&self, listener: Function) -> Result<(), JsValue> {
        let session = self.session()?;
        self.stop_live();
        let (stop, stopped) = oneshot::channel();
        *self.shared.live_stop.borrow_mut() = Some(stop);
        let live = LiveSync::new(
            session.engine.clone(),
            self.shared.live.clone(),
            Arc::new(JsListener(listener)),
        );
        *self.shared.live_writes.borrow_mut() = Some(live.local_writes());
        spawn_local(live.run(stopped));
        Ok(())
    }

    #[wasm_bindgen(js_name = stopLive)]
    pub fn stop_live(&self) {
        *self.shared.live_writes.borrow_mut() = None;
        if let Some(stop) = self.shared.live_stop.borrow_mut().take() {
            let _ = stop.send(());
        }
    }

    /// Visible items as `{ id, kind, readOnly, hlc, secrets, data }`, optionally of one kind.
    /// `readOnly` items came from a newer version, so show them with a prompt to update.
    /// Unknown kinds and deletions never appear.
    ///
    /// `data` leaves out private keys, their passphrases, identity passwords and host proxy
    /// passwords unless `include_secrets` is set, so that listing a vault does not put them
    /// in JS. `secrets` names those of them that are saved, as in `["password"]` or
    /// `["proxy.password"]`, either way. It says nothing
    /// about a value, not even its length.
    pub fn items(
        &self,
        kind: Option<String>,
        include_secrets: Option<bool>,
    ) -> Result<Array, JsValue> {
        let session = self.session()?;
        let vaults = session.vaults()?;
        let store = session.store();
        let result = Array::new();
        for vault in vaults {
            let vault_session = store
                .session(&vault)
                .map_err(|reason| coded("store", &reason))?;
            for (id, item) in vault_session.visible() {
                if kind.as_deref().is_none_or(|wanted| wanted == item.kind) {
                    result.push(&item_to_js(id, item, include_secrets.unwrap_or(false))?);
                }
            }
        }
        Ok(result)
    }

    /// One visible item, or `null`. Secrets are left out as in `items`, and this is the
    /// call for asking for them, one item at a time.
    #[wasm_bindgen(js_name = getItem)]
    pub fn get_item(&self, id: String, include_secrets: Option<bool>) -> Result<JsValue, JsValue> {
        let id = parse_uuid(&id)?;
        let session = self.session()?;
        let vault = session.vault_for(&id)?;
        let store = session.store();
        let vault_session = store
            .session(&vault)
            .map_err(|reason| coded("store", &reason))?;
        match vault_session.get(&id) {
            Some(item)
                if matches!(
                    item.visibility(),
                    Visibility::Visible | Visibility::ReadOnly
                ) =>
            {
                item_to_js(&id, item, include_secrets.unwrap_or(false))
            }
            _ => Ok(JsValue::NULL),
        }
    }

    /// Creates an item of a known kind, returning its ID. Push it with `sync`.
    #[wasm_bindgen(js_name = createItem)]
    pub fn create_item(&self, kind: String, data: JsValue) -> Result<String, JsValue> {
        let value = from_js(&data)?;
        let typed = ItemData::from_parts(&kind, &value).map_err(from_model)?;
        let session = self.session()?;
        let vault = session.vault()?;
        let id = session
            .store()
            .insert(&vault, &typed)
            .map_err(|reason| coded("store", &reason))?;
        self.note_write();
        Ok(id.to_string())
    }

    /// Replaces an item's `data`. Fields this build does not know are kept as long as
    /// the object came from `items` or `getItem`. So are secrets `items` left out: a secret
    /// field that is absent keeps its value, and `null` clears it.
    #[wasm_bindgen(js_name = updateItem)]
    pub fn update_item(&self, id: String, data: JsValue) -> Result<(), JsValue> {
        let id = parse_uuid(&id)?;
        let mut value: serde_json::Value = from_js(&data)?;
        let session = self.session()?;
        let vault = session.vault_for(&id)?;
        let mut store = session.store();
        let current = store
            .session(&vault)
            .map_err(|reason| coded("store", &reason))?
            .get(&id)
            .ok_or_else(|| coded("not_found", "no such item"))?;
        let kind = current.kind.clone();
        for field in secret_fields(&kind) {
            let (Some(last), Some(kept)) = (
                field.path.last(),
                current.data.pointer(&pointer(field.path)),
            ) else {
                continue;
            };
            // Only where the object that held it is still there: a removed proxy takes its
            // password with it.
            if let Some(parent) = parent_at(&mut value, field.path)
                && !parent.contains_key(*last)
            {
                parent.insert((*last).to_owned(), kept.clone());
            }
        }
        let typed = ItemData::from_parts(&kind, &value).map_err(from_model)?;
        store
            .update(&vault, &id, &typed)
            .map_err(|reason| coded("store", &reason))?;
        drop(store);
        self.note_write();
        Ok(())
    }

    /// Replaces an item with an encrypted deletion, which syncs like any other write.
    #[wasm_bindgen(js_name = deleteItem)]
    pub fn delete_item(&self, id: String) -> Result<(), JsValue> {
        let id = parse_uuid(&id)?;
        let session = self.session()?;
        let vault = session.vault_for(&id)?;
        session
            .store()
            .delete(&vault, &id)
            .map_err(|reason| coded("store", &reason))?;
        self.note_write();
        Ok(())
    }

    /// Local writes the server has not accepted yet.
    #[wasm_bindgen(js_name = pendingCount)]
    pub fn pending_count(&self) -> Result<usize, JsValue> {
        let session = self.session()?;
        let vaults = session.vaults()?;
        let store = session.store();
        let mut count = 0;
        for vault in vaults {
            count += store
                .pending(&vault)
                .map_err(|reason| coded("store", &reason))?
                .len();
        }
        Ok(count)
    }

    /// Kept versions that lost a conflict, as
    /// `{ conflictId, itemId, recordedAtMs, kind, direction, secrets, data }`. `direction` is
    /// `local_lost` when this device's write lost, and `remote_lost` when it won and the kept
    /// version is the edit from elsewhere.
    ///
    /// Secrets stay out of `data` as in `items`, unless `include_secrets` is set, and
    /// `secrets` names the ones the kept version holds.
    pub fn conflicts(&self, include_secrets: Option<bool>) -> Result<Array, JsValue> {
        let session = self.session()?;
        let vaults = session.vaults()?;
        let store = session.store();
        let result = Array::new();
        for vault in vaults {
            let conflicts = store
                .conflicts(&vault)
                .map_err(|reason| coded("store", &reason))?;
            for conflict in conflicts {
                let kept = store
                    .open_conflict(&vault, conflict)
                    .map_err(|reason| coded("store", &reason))?;
                let (data, secrets) = visible_data(&kept, include_secrets.unwrap_or(false));
                let value = serde_json::json!({
                    "conflictId": conflict.conflict_id,
                    "itemId": conflict.item_id.to_string(),
                    "recordedAtMs": conflict.recorded_at_ms,
                    "kind": kept.kind,
                    "direction": if conflict.local_lost { "local_lost" } else { "remote_lost" },
                    "secrets": secrets,
                    "data": data,
                });
                result.push(&JSON::parse(&value.to_string())?);
            }
        }
        Ok(result)
    }

    /// Makes a kept version current again as a new write.
    #[wasm_bindgen(js_name = restoreConflict)]
    pub fn restore_conflict(&self, conflict_id: f64) -> Result<(), JsValue> {
        let session = self.session()?;
        let vault = session.vault_of_conflict(conflict_id as i64)?;
        session
            .store()
            .restore_conflict(&vault, conflict_id as i64)
            .map_err(|reason| coded("store", &reason))?;
        self.note_write();
        Ok(())
    }

    /// Discards a kept version.
    #[wasm_bindgen(js_name = dismissConflict)]
    pub fn dismiss_conflict(&self, conflict_id: f64) -> Result<(), JsValue> {
        let session = self.session()?;
        let vault = session.vault_of_conflict(conflict_id as i64)?;
        session
            .store()
            .dismiss_conflict(&vault, conflict_id as i64)
            .map_err(|reason| coded("store", &reason))
    }

    #[wasm_bindgen(js_name = deviceId)]
    pub fn device_id(&self) -> Result<String, JsValue> {
        Ok(self.session()?.device.id.to_string())
    }
}
