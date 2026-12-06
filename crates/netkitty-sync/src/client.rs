use core::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use futures::lock::Mutex as AsyncMutex;
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{ApiCode, ApiError};
use crate::transport::{HttpRequest, HttpResponse, HttpTransport, MaybeSendSync, Method};
use crate::wire::{
    AccountInfo, ApiDevice, BatchItem, BatchRequest, BatchResponse, ChangePasswordRequest,
    ChangesResponse, CreateVaultRequest, DeleteAccountRequest, DeviceInfo, InstanceInfo,
    InstanceLimits, LoginRequest, LoginResponse, PreloginRequest, PreloginResponse,
    RecoverCompleteRequest, RecoverRequest, RecoverResponse, RefreshRequest, RegisterResponse,
    Registration, ResendVerificationRequest, Tokens, TokensResponse, VaultList, VerifyEmailRequest,
};
use crate::{Result, ServerUrl, SyncError};

/// Called whenever the session changes, so that the rotated refresh token reaches the
/// `SecretStore` before it could be lost. `None` means the session has ended.
pub trait TokenSink: MaybeSendSync {
    fn tokens_changed(&self, tokens: Option<&Tokens>);
}

/// Every endpoint of `sync-protocol.md`, with token handling.
pub struct ApiClient {
    server: ServerUrl,
    transport: Arc<dyn HttpTransport>,
    tokens: Mutex<Option<Tokens>>,
    /// The server refused the refresh token, which is why `tokens` is empty.
    session_expired: AtomicBool,
    /// Refresh tokens rotate and reuse revokes the session, so only one refresh may run.
    refresh_gate: AsyncMutex<()>,
    token_sink: Mutex<Option<Arc<dyn TokenSink>>>,
    /// `None` until `GET /v1/instance` has been read.
    limits: Mutex<Option<InstanceLimits>>,
}

impl fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiClient")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn to_body<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>> {
    serde_json::to_vec(value)
        .map(Zeroizing::new)
        .map_err(|_| SyncError::Protocol("could not encode the request"))
}

fn parse_json<T: DeserializeOwned>(response: &HttpResponse) -> Result<T> {
    serde_json::from_slice(&response.body)
        .map_err(|_| SyncError::Protocol("unexpected response body"))
}

fn api_error(response: &HttpResponse) -> SyncError {
    #[derive(serde::Deserialize)]
    struct Envelope {
        error: Body,
    }
    #[derive(serde::Deserialize)]
    struct Body {
        code: String,
        #[serde(default)]
        message: String,
    }
    let (code, message) = match serde_json::from_slice::<Envelope>(&response.body) {
        Ok(envelope) => (ApiCode::parse(&envelope.error.code), envelope.error.message),
        Err(_) => (ApiCode::Unparsable, String::new()),
    };
    SyncError::Api(ApiError {
        status: response.status,
        code,
        message,
        retry_after: response.retry_after,
    })
}

fn expect_success(response: HttpResponse) -> Result<HttpResponse> {
    if (200..300).contains(&response.status) {
        Ok(response)
    } else {
        Err(api_error(&response))
    }
}

impl ApiClient {
    pub fn new(server: ServerUrl, transport: Arc<dyn HttpTransport>) -> Self {
        Self {
            server,
            transport,
            tokens: Mutex::new(None),
            session_expired: AtomicBool::new(false),
            refresh_gate: AsyncMutex::new(()),
            token_sink: Mutex::new(None),
            limits: Mutex::new(None),
        }
    }

    pub fn server(&self) -> &ServerUrl {
        &self.server
    }

    pub fn set_token_sink(&self, sink: Arc<dyn TokenSink>) {
        *locked(&self.token_sink) = Some(sink);
    }

    /// Restores a session read back from the `SecretStore`.
    pub fn set_tokens(&self, tokens: Tokens) {
        self.session_expired.store(false, Ordering::SeqCst);
        *locked(&self.tokens) = Some(tokens);
    }

    /// Why there are no tokens. A session the server ended stays that until the next one
    /// starts, so that the calls after the first failure say the same thing.
    fn no_session(&self) -> SyncError {
        if self.session_expired.load(Ordering::SeqCst) {
            SyncError::SessionExpired
        } else {
            SyncError::NotSignedIn
        }
    }

    pub fn has_session(&self) -> bool {
        locked(&self.tokens).is_some()
    }

    /// The access token, for the `/v1/events` auth message.
    pub(crate) fn access_token(&self) -> Option<Zeroizing<String>> {
        locked(&self.tokens)
            .as_ref()
            .map(|tokens| Zeroizing::new(tokens.access_token().to_owned()))
    }

    /// Forgets the session on this device without calling the server.
    pub fn clear_session(&self) {
        self.store_tokens(None);
    }

    /// Drops tokens from memory on lock. The session lives on in the `SecretStore`, so
    /// the [`TokenSink`] is not told.
    pub fn forget_tokens(&self) {
        *locked(&self.tokens) = None;
    }

    fn store_tokens(&self, tokens: Option<Tokens>) {
        self.session_expired.store(false, Ordering::SeqCst);
        let sink = locked(&self.token_sink).clone();
        if let Some(sink) = sink {
            sink.tokens_changed(tokens.as_ref());
        }
        *locked(&self.tokens) = tokens;
    }

    /// The server's limits, or the documented defaults until they have been read.
    pub fn limits(&self) -> InstanceLimits {
        locked(&self.limits).clone().unwrap_or_default()
    }

    pub(crate) fn limits_known(&self) -> bool {
        locked(&self.limits).is_some()
    }

    fn request(&self, method: Method, path: &str) -> HttpRequest {
        HttpRequest {
            method,
            url: self.server.endpoint(path),
            bearer: None,
            body: None,
        }
    }

    async fn anonymous<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: &B,
    ) -> Result<HttpResponse> {
        let mut request = self.request(method, path);
        request.body = Some(to_body(body)?);
        expect_success(self.transport.send(request).await?)
    }

    /// Sends with the access token. On `401 unauthorized` it refreshes once and retries.
    async fn authed(
        &self,
        method: Method,
        path: &str,
        body: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<HttpResponse> {
        let bearer = self.access_token().ok_or_else(|| self.no_session())?;
        let first = self
            .send_authed(method, path, body.clone(), bearer.clone())
            .await?;
        if first.status != 401 {
            return expect_success(first);
        }
        let error = api_error(&first);
        if !error.is_code(&ApiCode::Unauthorized) {
            return Err(error);
        }
        self.refresh_after(&bearer).await?;
        let bearer = self.access_token().ok_or_else(|| self.no_session())?;
        expect_success(self.send_authed(method, path, body, bearer).await?)
    }

    async fn send_authed(
        &self,
        method: Method,
        path: &str,
        body: Option<Zeroizing<Vec<u8>>>,
        bearer: Zeroizing<String>,
    ) -> Result<HttpResponse> {
        let mut request = self.request(method, path);
        request.bearer = Some(bearer);
        request.body = body;
        Ok(self.transport.send(request).await?)
    }

    /// Refreshes unless another task already did since `stale` was rejected.
    pub(crate) async fn refresh_after(&self, stale: &str) -> Result<()> {
        let _gate = self.refresh_gate.lock().await;
        let current = self.access_token().ok_or(SyncError::SessionExpired)?;
        if current.as_str() != stale {
            return Ok(());
        }
        self.refresh_locked().await
    }

    /// `POST /v1/auth/refresh`.
    pub async fn refresh(&self) -> Result<()> {
        let _gate = self.refresh_gate.lock().await;
        self.refresh_locked().await
    }

    async fn refresh_locked(&self) -> Result<()> {
        let refresh_token = locked(&self.tokens)
            .as_ref()
            .map(|tokens| Zeroizing::new(tokens.refresh_token().to_owned()))
            .ok_or_else(|| self.no_session())?;
        let body = RefreshRequest {
            refresh_token: &refresh_token,
        };
        match self
            .anonymous(Method::Post, "/v1/auth/refresh", &body)
            .await
        {
            Ok(response) => {
                let parsed: TokensResponse = parse_json(&response)?;
                self.store_tokens(Some(parsed.tokens));
                Ok(())
            }
            Err(error) if error.is_code(&ApiCode::Unauthorized) => {
                self.store_tokens(None);
                self.session_expired.store(true, Ordering::SeqCst);
                Err(SyncError::SessionExpired)
            }
            Err(error) => Err(error),
        }
    }

    /// An authenticated call that answers with JSON, for the team and terminal share
    /// endpoints. `body` is serialized as JSON.
    pub(crate) async fn call_json<T: DeserializeOwned, B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<T> {
        let body = body.map(to_body).transpose()?;
        parse_json(&self.authed(method, path, body).await?)
    }

    /// [`Self::call_json`] for an answer with nothing in it.
    pub(crate) async fn call_empty<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<()> {
        let body = body.map(to_body).transpose()?;
        self.authed(method, path, body).await.map(|_| ())
    }

    /// A current access token for a WebSocket that authenticates in its first message,
    /// refreshed first if the server no longer takes the one held.
    pub(crate) async fn fresh_access_token(&self) -> Result<Zeroizing<String>> {
        self.authed(Method::Get, "/v1/account", None).await?;
        self.access_token().ok_or_else(|| self.no_session())
    }

    /// `GET /healthz`.
    pub async fn healthz(&self) -> Result<()> {
        let request = self.request(Method::Get, "/healthz");
        expect_success(self.transport.send(request).await?).map(|_| ())
    }

    /// `GET /v1/instance`: confirms that this URL is a compatible NetKitty server, and
    /// adopts its limits. Clients call this whenever the user enters a server URL.
    pub async fn instance(&self) -> Result<InstanceInfo> {
        let request = self.request(Method::Get, "/v1/instance");
        let response = self.transport.send(request).await?;
        if !(200..300).contains(&response.status) {
            return Err(SyncError::NotNetKitty(format!("HTTP {}", response.status)));
        }
        let info: InstanceInfo = serde_json::from_slice(&response.body)
            .map_err(|_| SyncError::NotNetKitty("not an instance document".to_owned()))?;
        if info.service != "netkitty" {
            return Err(SyncError::NotNetKitty("wrong service".to_owned()));
        }
        if info.api_version != 1 {
            return Err(SyncError::NotNetKitty(format!(
                "unsupported API version {}",
                info.api_version
            )));
        }
        *locked(&self.limits) = Some(info.limits.clone());
        Ok(info)
    }

    /// `POST /v1/auth/prelogin`. The returned parameters are untrusted: the derivation
    /// functions in `netkitty_crypto` reject any that are out of bounds.
    pub async fn prelogin(&self, email: &str) -> Result<netkitty_crypto::KdfParams> {
        let response = self
            .anonymous(
                Method::Post,
                "/v1/auth/prelogin",
                &PreloginRequest { email },
            )
            .await?;
        Ok(parse_json::<PreloginResponse>(&response)?.kdf)
    }

    /// `POST /v1/auth/register`. `Ok(None)` is the `202` of an instance with email
    /// verification on, which by design says nothing about whether the address is new.
    pub(crate) async fn register(&self, registration: &Registration) -> Result<Option<Uuid>> {
        let response = self
            .anonymous(Method::Post, "/v1/auth/register", registration)
            .await?;
        if response.status == 202 {
            return Ok(None);
        }
        let parsed: RegisterResponse = parse_json(&response)?;
        self.store_tokens(Some(parsed.tokens));
        Ok(Some(parsed.account_id))
    }

    /// `POST /v1/auth/verify-email`.
    /// `POST /v1/auth/resend-verification`. It succeeds for any well-formed address, so it
    /// says nothing about whether a mail went out.
    pub async fn resend_verification(&self, email: &str) -> Result<()> {
        self.anonymous(
            Method::Post,
            "/v1/auth/resend-verification",
            &ResendVerificationRequest {
                email: email.trim(),
            },
        )
        .await
        .map(|_| ())
    }

    pub async fn verify_email(&self, token: &str) -> Result<()> {
        self.anonymous(
            Method::Post,
            "/v1/auth/verify-email",
            &VerifyEmailRequest { token },
        )
        .await
        .map(|_| ())
    }

    /// `POST /v1/auth/login`.
    pub async fn login(
        &self,
        email: &str,
        auth_key: Zeroizing<String>,
        device: &DeviceInfo,
    ) -> Result<LoginResponse> {
        let body = LoginRequest {
            email,
            auth_key,
            device,
        };
        let response = self
            .anonymous(Method::Post, "/v1/auth/login", &body)
            .await?;
        let parsed: LoginResponse = parse_json(&response)?;
        self.store_tokens(Some(parsed.tokens.duplicate()));
        Ok(parsed)
    }

    /// `POST /v1/auth/logout`. The local session is dropped even if the call fails.
    pub async fn logout(&self) -> Result<()> {
        let result = self.authed(Method::Post, "/v1/auth/logout", None).await;
        self.store_tokens(None);
        result.map(|_| ())
    }

    /// `POST /v1/auth/change-password`.
    pub(crate) async fn change_password(&self, body: &ChangePasswordRequest) -> Result<()> {
        self.authed(
            Method::Post,
            "/v1/auth/change-password",
            Some(to_body(body)?),
        )
        .await
        .map(|_| ())
    }

    /// `POST /v1/auth/recover`.
    pub(crate) async fn recover(&self, body: &RecoverRequest<'_>) -> Result<RecoverResponse> {
        let response = self
            .anonymous(Method::Post, "/v1/auth/recover", body)
            .await?;
        parse_json(&response)
    }

    /// `POST /v1/auth/recover/complete`.
    pub(crate) async fn recover_complete(&self, body: &RecoverCompleteRequest<'_>) -> Result<()> {
        let response = self
            .anonymous(Method::Post, "/v1/auth/recover/complete", body)
            .await?;
        let parsed: TokensResponse = parse_json(&response)?;
        self.store_tokens(Some(parsed.tokens));
        Ok(())
    }

    /// `GET /v1/account`.
    pub async fn account(&self) -> Result<AccountInfo> {
        parse_json(&self.authed(Method::Get, "/v1/account", None).await?)
    }

    /// `DELETE /v1/account`.
    pub(crate) async fn delete_account(&self, auth_key: Zeroizing<String>) -> Result<()> {
        let body = to_body(&DeleteAccountRequest { auth_key })?;
        self.authed(Method::Delete, "/v1/account", Some(body))
            .await?;
        self.store_tokens(None);
        Ok(())
    }

    /// `GET /v1/devices`.
    pub async fn devices(&self) -> Result<Vec<ApiDevice>> {
        parse_json(&self.authed(Method::Get, "/v1/devices", None).await?)
    }

    /// `DELETE /v1/devices/{id}`.
    pub async fn revoke_device(&self, device_id: &Uuid) -> Result<()> {
        self.authed(Method::Delete, &format!("/v1/devices/{device_id}"), None)
            .await
            .map(|_| ())
    }

    /// `GET /v1/vaults`.
    pub async fn vaults(&self) -> Result<VaultList> {
        parse_json(&self.authed(Method::Get, "/v1/vaults", None).await?)
    }

    /// `POST /v1/vaults`.
    pub async fn create_vault(
        &self,
        id: Uuid,
        wrapped_vault_key: &[u8],
        wrapped_meta: &[u8],
    ) -> Result<()> {
        let body = to_body(&CreateVaultRequest {
            id,
            wrapped_vault_key,
            wrapped_meta,
        })?;
        self.authed(Method::Post, "/v1/vaults", Some(body))
            .await
            .map(|_| ())
    }

    /// `GET /v1/vaults/{id}/changes`.
    pub async fn changes(
        &self,
        vault_id: &Uuid,
        since: u64,
        limit: Option<u32>,
    ) -> Result<ChangesResponse> {
        let mut path = format!("/v1/vaults/{vault_id}/changes?since={since}");
        if let Some(limit) = limit {
            path.push_str(&format!("&limit={limit}"));
        }
        parse_json(&self.authed(Method::Get, &path, None).await?)
    }

    /// `POST /v1/vaults/{id}/items/batch`.
    pub async fn push_batch(&self, vault_id: &Uuid, items: &[BatchItem]) -> Result<BatchResponse> {
        let body = to_body(&BatchRequest { items })?;
        let path = format!("/v1/vaults/{vault_id}/items/batch");
        parse_json(&self.authed(Method::Post, &path, Some(body)).await?)
    }
}
