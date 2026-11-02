//! An in-process implementation of `sync-protocol.md`, used by tests here and in the
//! crates above. It follows the spec strictly and adds hooks that make it behave like a
//! malicious server: replaying old ciphertext, forging deletions, swapping payloads,
//! offering weak KDF parameters, or forcing a resync.
//!
//! It is not a server. It keeps everything in memory and verifies credentials by plain
//! comparison, which is only acceptable because it never leaves a test.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use futures::StreamExt;
use futures::channel::mpsc;
use netkitty_crypto::b64;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::transport::{
    EventConnection, EventFrame, HttpRequest, HttpResponse, HttpTransport, LiveTransport, Method,
    TransportError,
};

const SERVER_SECRET: &[u8] = b"fake-server-secret";

/// A row of the fake `items` table.
#[derive(Debug, Clone)]
pub struct FakeItem {
    pub rev: u64,
    pub seq: u64,
    pub deleted: bool,
    pub payload: String,
    pub updated_at: String,
}

impl FakeItem {
    fn to_json(&self, id: &str) -> Value {
        json!({
            "id": id, "rev": self.rev, "seq": self.seq, "deleted": self.deleted,
            "payload": self.payload, "updated_at": self.updated_at,
        })
    }
}

#[derive(Default, Clone)]
struct FakeVault {
    account_id: String,
    wrapped_vault_key: String,
    wrapped_meta: String,
    seq: u64,
    items: BTreeMap<String, FakeItem>,
    /// `since` below this returns `410 resync_required`.
    horizon: u64,
    /// Sent with every `changes` page, as a broken server would.
    raw_rows: Vec<Value>,
}

struct FakeAccount {
    id: String,
    email: String,
    verified: bool,
    kdf: Value,
    auth_key: String,
    wrapped_account_key: String,
    public_key: String,
    wrapped_private_key: String,
    recovery_auth_sha256: String,
    recovery_wrapped_account_key: String,
}

struct FakeSession {
    account_id: String,
    device_id: String,
    device: Value,
    access: String,
    refresh: String,
    /// Refresh tokens this session already used. Reuse revokes the session.
    retired_refresh: Vec<String>,
}

struct RecoveryRequest {
    account_id: String,
    token: String,
}

struct Subscriber {
    account_id: String,
    sender: mpsc::UnboundedSender<String>,
}

/// One logged request, for tests that inspect what left the device.
#[derive(Debug, Clone)]
pub struct LoggedRequest {
    pub method: &'static str,
    pub path: String,
    pub body: String,
}

struct State {
    instance: Value,
    registration_invite: Option<String>,
    accounts: HashMap<String, FakeAccount>,
    sessions: Vec<FakeSession>,
    vaults: HashMap<String, FakeVault>,
    recoveries: Vec<RecoveryRequest>,
    subscribers: Vec<Subscriber>,
    prelogin_override: Option<Value>,
    page_size: usize,
    fail_next: Vec<(u16, Value, Option<u64>)>,
    /// Like `fail_next`, for the next request whose path ends this way.
    fail_at: Option<(String, Reply)>,
    /// Extra rows for `GET /v1/vaults`, as a broken server would send them.
    raw_vault_rows: Vec<Value>,
    /// Applied to the next batch response.
    mangle_batch: Option<fn(&mut Value)>,
    log: Vec<LoggedRequest>,
    socket_refused: bool,
    socket_close_code: Option<u16>,
    poisoned: Vec<String>,
    lose_next_response: bool,
    lose_response_to: Option<String>,
    lose_request_to: Option<String>,
}

/// A vault captured by [`FakeServer::backup_vault`].
pub struct FakeVaultBackup(FakeVault);

impl core::fmt::Debug for FakeVaultBackup {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FakeVaultBackup").finish_non_exhaustive()
    }
}

/// See the module documentation. Clones share one server.
#[derive(Clone)]
pub struct FakeServer {
    state: Arc<Mutex<State>>,
}

impl core::fmt::Debug for FakeServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FakeServer").finish_non_exhaustive()
    }
}

static TOKEN_COUNTER: AtomicU64 = AtomicU64::new(1);

fn fresh_token(prefix: &str) -> String {
    format!("{prefix}-{}", TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed))
}

fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

type Reply = (u16, Value, Option<u64>);

fn ok(status: u16, body: Value) -> Reply {
    (status, body, None)
}

fn fail(status: u16, code: &str) -> Reply {
    (
        status,
        json!({ "error": { "code": code, "message": code } }),
        None,
    )
}

fn field<'a>(body: &'a Value, name: &str) -> Result<&'a str, Reply> {
    body[name]
        .as_str()
        .ok_or_else(|| fail(400, "invalid_request"))
}

fn is_lower_uuid(text: &str) -> bool {
    text.parse::<Uuid>().is_ok() && text == text.to_lowercase()
}

impl State {
    fn account_by_email(&self, email: &str) -> Option<&FakeAccount> {
        let email = normalize_email(email);
        self.accounts
            .values()
            .find(|account| account.email == email)
    }

    fn session_for(&self, bearer: Option<&str>) -> Result<usize, Reply> {
        let bearer = bearer.ok_or_else(|| fail(401, "unauthorized"))?;
        self.sessions
            .iter()
            .position(|session| session.access == bearer)
            .ok_or_else(|| fail(401, "unauthorized"))
    }

    fn new_session(&mut self, account_id: &str, device: &Value) -> Result<Value, Reply> {
        let device_id = field(device, "id")?.to_owned();
        if !is_lower_uuid(&device_id) || field(device, "name").is_err() {
            return Err(fail(400, "invalid_request"));
        }
        let platform = field(device, "platform")?;
        if !["macos", "windows", "linux", "ios", "android", "web"].contains(&platform) {
            return Err(fail(400, "invalid_request"));
        }
        // One session per device: signing in again replaces it.
        self.sessions
            .retain(|session| session.device_id != device_id);
        let access = fresh_token("access");
        let refresh = fresh_token("refresh");
        self.sessions.push(FakeSession {
            account_id: account_id.to_owned(),
            device_id,
            device: device.clone(),
            access: access.clone(),
            refresh: refresh.clone(),
            retired_refresh: Vec::new(),
        });
        Ok(json!({
            "access_token": access, "access_expires_in": 900, "refresh_token": refresh,
        }))
    }

    fn notify(&mut self, account_id: &str, vault_id: &str, latest_seq: u64) {
        let message = json!({
            "type": "vault_changed", "vault_id": vault_id, "latest_seq": latest_seq,
        })
        .to_string();
        self.subscribers.retain(|subscriber| {
            subscriber.account_id != account_id
                || subscriber.sender.unbounded_send(message.clone()).is_ok()
        });
    }

    fn vault_of<'a>(
        &'a mut self,
        account_id: &str,
        vault_id: &str,
    ) -> Result<&'a mut FakeVault, Reply> {
        match self.vaults.get_mut(vault_id) {
            Some(vault) if vault.account_id == account_id => Ok(vault),
            _ => Err(fail(404, "not_found")),
        }
    }

    fn route(
        &mut self,
        method: Method,
        url: &url::Url,
        bearer: Option<&str>,
        body: &Value,
    ) -> Reply {
        match self.route_inner(method, url, bearer, body) {
            Ok(reply) | Err(reply) => reply,
        }
    }

    fn route_inner(
        &mut self,
        method: Method,
        url: &url::Url,
        bearer: Option<&str>,
        body: &Value,
    ) -> Result<Reply, Reply> {
        let segments: Vec<&str> = url.path().trim_matches('/').split('/').collect();
        let query = |name: &str| -> Option<String> {
            url.query_pairs()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
        };
        match (method, segments.as_slice()) {
            (Method::Get, ["healthz"]) => Ok(ok(200, json!({}))),
            (Method::Get, ["v1", "instance"]) => Ok(ok(200, self.instance.clone())),
            (Method::Post, ["v1", "auth", "prelogin"]) => self.prelogin(body),
            (Method::Post, ["v1", "auth", "register"]) => self.register(body),
            (Method::Post, ["v1", "auth", "verify-email"]) => self.verify_email(body),
            (Method::Post, ["v1", "auth", "resend-verification"]) => {
                if field(body, "email")?.contains('@') {
                    Ok(ok(204, Value::Null))
                } else {
                    Err(fail(400, "invalid_request"))
                }
            }
            (Method::Post, ["v1", "auth", "login"]) => self.login(body),
            (Method::Post, ["v1", "auth", "refresh"]) => self.refresh(body),
            (Method::Post, ["v1", "auth", "logout"]) => {
                let index = self.session_for(bearer)?;
                self.sessions.remove(index);
                Ok(ok(204, Value::Null))
            }
            (Method::Post, ["v1", "auth", "change-password"]) => {
                let index = self.session_for(bearer)?;
                self.change_password(index, body)
            }
            (Method::Post, ["v1", "auth", "recover"]) => self.recover(body),
            (Method::Post, ["v1", "auth", "recover", "complete"]) => self.recover_complete(body),
            (Method::Get, ["v1", "account"]) => {
                let index = self.session_for(bearer)?;
                let account = &self.accounts[&self.sessions[index].account_id];
                Ok(ok(
                    200,
                    json!({
                        "id": account.id, "email": account.email,
                        "email_verified": account.verified,
                        "created_at": "2026-11-02T12:00:00Z", "usage_bytes": 0,
                    }),
                ))
            }
            (Method::Delete, ["v1", "account"]) => {
                let index = self.session_for(bearer)?;
                let account_id = self.sessions[index].account_id.clone();
                if self.accounts[&account_id].auth_key != field(body, "auth_key")? {
                    return Err(fail(401, "invalid_credentials"));
                }
                self.accounts.remove(&account_id);
                self.sessions
                    .retain(|session| session.account_id != account_id);
                self.vaults
                    .retain(|_, vault| vault.account_id != account_id);
                Ok(ok(204, Value::Null))
            }
            (Method::Get, ["v1", "devices"]) => {
                let index = self.session_for(bearer)?;
                let account_id = self.sessions[index].account_id.clone();
                let current = self.sessions[index].device_id.clone();
                let devices: Vec<Value> = self
                    .sessions
                    .iter()
                    .filter(|session| session.account_id == account_id)
                    .map(|session| {
                        json!({
                            "id": session.device_id, "name": session.device["name"],
                            "platform": session.device["platform"],
                            "created_at": "2026-11-02T12:00:00Z",
                            "last_seen_at": "2026-11-02T12:00:00Z",
                            "current": session.device_id == current,
                        })
                    })
                    .collect();
                Ok(ok(200, Value::Array(devices)))
            }
            (Method::Delete, ["v1", "devices", device_id]) => {
                let index = self.session_for(bearer)?;
                let account_id = self.sessions[index].account_id.clone();
                let before = self.sessions.len();
                self.sessions.retain(|session| {
                    session.account_id != account_id || session.device_id != *device_id
                });
                if self.sessions.len() == before {
                    return Err(fail(404, "not_found"));
                }
                Ok(ok(204, Value::Null))
            }
            (Method::Get, ["v1", "vaults"]) => {
                let index = self.session_for(bearer)?;
                let account_id = self.sessions[index].account_id.clone();
                let mut vaults: Vec<Value> = self
                    .vaults
                    .iter()
                    .filter(|(_, vault)| vault.account_id == account_id)
                    .map(|(id, vault)| {
                        json!({
                            "id": id, "role": "owner",
                            "wrapped_vault_key": vault.wrapped_vault_key,
                            "wrapped_meta": vault.wrapped_meta, "latest_seq": vault.seq,
                        })
                    })
                    .collect();
                vaults.extend(self.raw_vault_rows.iter().cloned());
                Ok(ok(200, json!({ "vaults": vaults })))
            }
            (Method::Post, ["v1", "vaults"]) => {
                let index = self.session_for(bearer)?;
                let account_id = self.sessions[index].account_id.clone();
                let id = field(body, "id")?.to_owned();
                if !is_lower_uuid(&id) {
                    return Err(fail(400, "invalid_request"));
                }
                if self.vaults.contains_key(&id) {
                    return Err(fail(409, "conflict"));
                }
                self.vaults.insert(
                    id,
                    FakeVault {
                        account_id,
                        wrapped_vault_key: field(body, "wrapped_vault_key")?.to_owned(),
                        wrapped_meta: field(body, "wrapped_meta")?.to_owned(),
                        ..FakeVault::default()
                    },
                );
                Ok(ok(201, Value::Null))
            }
            (Method::Get, ["v1", "vaults", vault_id, "changes"]) => {
                let index = self.session_for(bearer)?;
                let account_id = self.sessions[index].account_id.clone();
                let since: u64 = query("since")
                    .and_then(|value| value.parse().ok())
                    .ok_or_else(|| fail(400, "invalid_request"))?;
                let page_size = self.page_size;
                let limit: usize = query("limit")
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(500)
                    .min(1000)
                    .min(page_size);
                let vault = self.vault_of(&account_id, vault_id)?;
                Ok(changes(vault, since, limit))
            }
            (Method::Post, ["v1", "vaults", vault_id, "items", "batch"]) => {
                let index = self.session_for(bearer)?;
                let account_id = self.sessions[index].account_id.clone();
                let vault_id = vault_id.to_string();
                let limits = self.instance["limits"].clone();
                let poisoned = self.poisoned.clone();
                let vault = self.vault_of(&account_id, &vault_id)?;
                let mut reply = batch(vault, body, &limits, &poisoned)?;
                let latest = vault.seq;
                if let Some(change) = self.mangle_batch.take() {
                    change(&mut reply.1);
                }
                if reply.1["results"]
                    .as_array()
                    .is_some_and(|results| results.iter().any(|r| r["status"] == "ok"))
                {
                    self.notify(&account_id, &vault_id, latest);
                }
                Ok(reply)
            }
            _ => Err(fail(404, "not_found")),
        }
    }

    fn prelogin(&mut self, body: &Value) -> Result<Reply, Reply> {
        let email = normalize_email(field(body, "email")?);
        if let Some(kdf) = &self.prelogin_override {
            return Ok(ok(200, json!({ "kdf": kdf })));
        }
        if let Some(account) = self.account_by_email(&email) {
            return Ok(ok(200, json!({ "kdf": account.kdf })));
        }
        let hash: [u8; 32] = Sha256::new()
            .chain_update(SERVER_SECRET)
            .chain_update(email.as_bytes())
            .finalize()
            .into();
        Ok(ok(
            200,
            json!({ "kdf": {
                "alg": "argon2id", "m_kib": 65536, "t": 3, "p": 1,
                "salt": b64::encode(&hash[..16]), "secret_key": hash[16] < 64,
            }}),
        ))
    }

    fn register(&mut self, body: &Value) -> Result<Reply, Reply> {
        let open = self.instance["registration"] == "open";
        let invited = self.registration_invite.is_some()
            && body["invite_code"].as_str() == self.registration_invite.as_deref();
        if !open && !invited {
            return Err(fail(403, "registration_closed"));
        }
        let account_id = field(body, "account_id")?.to_owned();
        if !is_lower_uuid(&account_id) {
            return Err(fail(400, "invalid_request"));
        }
        let email = normalize_email(field(body, "email")?);
        let verification = self.instance["email_verification"] == true;
        if self.account_by_email(&email).is_some() {
            return if verification {
                Ok(ok(202, Value::Null))
            } else {
                Err(fail(409, "conflict"))
            };
        }
        if self.accounts.contains_key(&account_id) {
            return Err(fail(409, "conflict"));
        }
        let recovery = &body["recovery"];
        let recovery_auth =
            b64::decode(field(recovery, "auth")?).map_err(|_| fail(400, "invalid_request"))?;
        let account = FakeAccount {
            id: account_id.clone(),
            email,
            verified: !verification,
            kdf: body["kdf"].clone(),
            auth_key: field(body, "auth_key")?.to_owned(),
            wrapped_account_key: field(body, "wrapped_account_key")?.to_owned(),
            public_key: field(body, "public_key")?.to_owned(),
            wrapped_private_key: field(body, "wrapped_private_key")?.to_owned(),
            recovery_auth_sha256: hex::encode(Sha256::digest(&recovery_auth)),
            recovery_wrapped_account_key: field(recovery, "wrapped_account_key")?.to_owned(),
        };
        self.accounts.insert(account_id.clone(), account);
        if verification {
            return Ok(ok(202, Value::Null));
        }
        let tokens = self.new_session(&account_id, &body["device"])?;
        Ok(ok(
            201,
            json!({ "account_id": account_id, "tokens": tokens }),
        ))
    }

    fn verify_email(&mut self, body: &Value) -> Result<Reply, Reply> {
        let token = field(body, "token")?;
        let Some(account) = self.accounts.get_mut(token) else {
            return Err(fail(400, "invalid_request"));
        };
        account.verified = true;
        Ok(ok(204, Value::Null))
    }

    fn login(&mut self, body: &Value) -> Result<Reply, Reply> {
        let email = field(body, "email")?;
        let auth_key = field(body, "auth_key")?;
        let Some(account) = self.account_by_email(email) else {
            return Err(fail(401, "invalid_credentials"));
        };
        if account.auth_key != auth_key {
            return Err(fail(401, "invalid_credentials"));
        }
        if !account.verified {
            return Err(fail(403, "email_not_verified"));
        }
        let response = json!({
            "account_id": account.id,
            "wrapped_account_key": account.wrapped_account_key,
            "public_key": account.public_key,
            "wrapped_private_key": account.wrapped_private_key,
        });
        let account_id = account.id.clone();
        let tokens = self.new_session(&account_id, &body["device"])?;
        let mut response = response;
        response["tokens"] = tokens;
        Ok(ok(200, response))
    }

    fn refresh(&mut self, body: &Value) -> Result<Reply, Reply> {
        let token = field(body, "refresh_token")?;
        if let Some(index) = self
            .sessions
            .iter()
            .position(|session| session.retired_refresh.iter().any(|old| old == token))
        {
            self.sessions.remove(index);
            return Err(fail(401, "unauthorized"));
        }
        let Some(session) = self.sessions.iter_mut().find(|s| s.refresh == token) else {
            return Err(fail(401, "unauthorized"));
        };
        session.retired_refresh.push(session.refresh.clone());
        session.access = fresh_token("access");
        session.refresh = fresh_token("refresh");
        Ok(ok(
            200,
            json!({ "tokens": {
                "access_token": session.access, "access_expires_in": 900,
                "refresh_token": session.refresh,
            }}),
        ))
    }

    fn change_password(&mut self, index: usize, body: &Value) -> Result<Reply, Reply> {
        let account_id = self.sessions[index].account_id.clone();
        let device_id = self.sessions[index].device_id.clone();
        let account = self
            .accounts
            .get_mut(&account_id)
            .ok_or_else(|| fail(401, "unauthorized"))?;
        if account.auth_key != field(body, "current_auth_key")? {
            return Err(fail(401, "invalid_credentials"));
        }
        account.auth_key = field(body, "new_auth_key")?.to_owned();
        account.kdf = body["kdf"].clone();
        account.wrapped_account_key = field(body, "wrapped_account_key")?.to_owned();
        self.sessions
            .retain(|session| session.account_id != account_id || session.device_id == device_id);
        Ok(ok(204, Value::Null))
    }

    fn recover(&mut self, body: &Value) -> Result<Reply, Reply> {
        let recovery_auth =
            b64::decode(field(body, "recovery_auth")?).map_err(|_| fail(400, "invalid_request"))?;
        let Some(account) = self.account_by_email(field(body, "email")?) else {
            return Err(fail(401, "invalid_credentials"));
        };
        if account.recovery_auth_sha256 != hex::encode(Sha256::digest(&recovery_auth)) {
            return Err(fail(401, "invalid_credentials"));
        }
        let token = fresh_token("recovery");
        let response = json!({
            "recovery_token": token, "account_id": account.id,
            "wrapped_account_key": account.recovery_wrapped_account_key,
        });
        let account_id = account.id.clone();
        // At most one recovery is in progress per account.
        self.recoveries.retain(|r| r.account_id != account_id);
        self.recoveries.push(RecoveryRequest { account_id, token });
        Ok(ok(200, response))
    }

    fn recover_complete(&mut self, body: &Value) -> Result<Reply, Reply> {
        let token = field(body, "recovery_token")?;
        let Some(index) = self.recoveries.iter().position(|r| r.token == token) else {
            return Err(fail(401, "invalid_credentials"));
        };
        let account_id = self.recoveries.remove(index).account_id;
        let recovery = &body["recovery"];
        let recovery_auth =
            b64::decode(field(recovery, "auth")?).map_err(|_| fail(400, "invalid_request"))?;
        let account = self
            .accounts
            .get_mut(&account_id)
            .ok_or_else(|| fail(401, "invalid_credentials"))?;
        account.auth_key = field(body, "new_auth_key")?.to_owned();
        account.kdf = body["kdf"].clone();
        account.wrapped_account_key = field(body, "wrapped_account_key")?.to_owned();
        account.recovery_auth_sha256 = hex::encode(Sha256::digest(&recovery_auth));
        account.recovery_wrapped_account_key = field(recovery, "wrapped_account_key")?.to_owned();
        self.sessions
            .retain(|session| session.account_id != account_id);
        let tokens = self.new_session(&account_id, &body["device"])?;
        Ok(ok(200, json!({ "tokens": tokens })))
    }
}

fn changes(vault: &FakeVault, since: u64, limit: usize) -> Reply {
    // `since=0` is the refetch and always works. `u64::MAX` is a server stuck in a loop.
    if since < vault.horizon && (since != 0 || vault.horizon == u64::MAX) {
        return fail(410, "resync_required");
    }
    let mut newer: Vec<(&String, &FakeItem)> = vault
        .items
        .iter()
        .filter(|(_, item)| item.seq > since)
        .collect();
    newer.sort_by_key(|(_, item)| item.seq);
    let has_more = newer.len() > limit;
    newer.truncate(limit);
    let next_since = newer.last().map_or(since, |(_, item)| item.seq);
    let mut items: Vec<Value> = newer.iter().map(|(id, item)| item.to_json(id)).collect();
    items.extend(vault.raw_rows.iter().cloned());
    ok(
        200,
        json!({
            "items": items, "next_since": next_since, "has_more": has_more,
            "latest_seq": vault.seq,
        }),
    )
}

fn decoded_len(payload: &str) -> Result<u64, Reply> {
    b64::decode(payload)
        .map(|bytes| bytes.len() as u64)
        .map_err(|_| fail(400, "invalid_request"))
}

fn batch(
    vault: &mut FakeVault,
    body: &Value,
    limits: &Value,
    poisoned: &[String],
) -> Result<Reply, Reply> {
    let items = body["items"]
        .as_array()
        .ok_or_else(|| fail(400, "invalid_request"))?;
    if items.len() as u64 > limits["max_batch_items"].as_u64().unwrap_or(200) {
        return Err(fail(400, "invalid_request"));
    }
    // Validation covers the whole batch before anything is written.
    let mut incoming = 0;
    for entry in items {
        let id = field(entry, "id")?;
        if !is_lower_uuid(id) || poisoned.iter().any(|bad| bad == id) {
            return Err(fail(400, "invalid_request"));
        }
        let size = decoded_len(field(entry, "payload")?)?;
        if size > limits["max_item_bytes"].as_u64().unwrap_or(65536) {
            return Err(fail(413, "quota_exceeded"));
        }
        incoming += size;
    }
    let quota = limits["max_account_bytes"].as_u64().unwrap_or(0);
    let stored = vault
        .items
        .values()
        .map(|item| decoded_len(&item.payload).unwrap_or(0))
        .sum::<u64>();
    if quota > 0 && stored + incoming > quota {
        return Err(fail(413, "quota_exceeded"));
    }
    let mut results = Vec::with_capacity(items.len());
    for entry in items {
        let id = field(entry, "id")?.to_owned();
        let payload = field(entry, "payload")?;
        let base_rev = entry["base_rev"]
            .as_u64()
            .ok_or_else(|| fail(400, "invalid_request"))?;
        let stored_rev = vault.items.get(&id).map_or(0, |item| item.rev);
        if stored_rev == base_rev {
            vault.seq += 1;
            let item = FakeItem {
                rev: base_rev + 1,
                seq: vault.seq,
                deleted: entry["deleted"].as_bool().unwrap_or(false),
                payload: payload.to_owned(),
                updated_at: "2026-11-02T12:00:00Z".to_owned(),
            };
            results.push(json!({
                "id": id, "status": "ok", "rev": item.rev, "seq": item.seq,
            }));
            vault.items.insert(id, item);
        } else {
            let current = vault.items.get(&id).map(|item| item.to_json(&id));
            results.push(json!({ "id": id, "status": "conflict", "current": current }));
        }
    }
    Ok(ok(
        200,
        json!({ "results": results, "latest_seq": vault.seq }),
    ))
}

impl Default for FakeServer {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeServer {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                instance: json!({
                    "service": "netkitty", "api_version": 1, "name": "Fake",
                    "registration": "open", "email_verification": false,
                    "limits": {
                        "max_item_bytes": 65536, "max_batch_items": 200,
                        "max_account_bytes": 52428800,
                    },
                }),
                registration_invite: None,
                accounts: HashMap::new(),
                sessions: Vec::new(),
                vaults: HashMap::new(),
                recoveries: Vec::new(),
                subscribers: Vec::new(),
                prelogin_override: None,
                page_size: 500,
                fail_next: Vec::new(),
                fail_at: None,
                raw_vault_rows: Vec::new(),
                mangle_batch: None,
                log: Vec::new(),
                socket_refused: false,
                socket_close_code: None,
                poisoned: Vec::new(),
                lose_next_response: false,
                lose_response_to: None,
                lose_request_to: None,
            })),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Handles one request, for transports other than [`HttpTransport`].
    pub fn handle(
        &self,
        method: Method,
        url: &str,
        bearer: Option<&str>,
        body: &[u8],
    ) -> (u16, Vec<u8>, Option<u64>) {
        let mut state = self.state();
        let parsed = url::Url::parse(url).expect("a full URL");
        let mut path = parsed.path().to_owned();
        if let Some(query) = parsed.query() {
            path.push('?');
            path.push_str(query);
        }
        state.log.push(LoggedRequest {
            method: method.as_str(),
            path,
            body: String::from_utf8_lossy(body).into_owned(),
        });
        let matches_fail_at = state
            .fail_at
            .as_ref()
            .is_some_and(|(suffix, _)| parsed.path().ends_with(suffix.as_str()));
        let reply = if matches_fail_at {
            let (_, reply) = state.fail_at.take().expect("just checked");
            reply
        } else if state.fail_next.is_empty() {
            let json = serde_json::from_slice(body).unwrap_or(Value::Null);
            state.route(method, &parsed, bearer, &json)
        } else {
            state.fail_next.remove(0)
        };
        let (status, value, retry_after) = reply;
        let bytes = if value.is_null() {
            Vec::new()
        } else {
            value.to_string().into_bytes()
        };
        (status, bytes, retry_after)
    }

    /// Replaces `GET /v1/instance` fields, for example `{"email_verification": true}`.
    pub fn configure(&self, change: impl FnOnce(&mut Value)) {
        change(&mut self.state().instance);
    }

    pub fn set_invite_code(&self, code: &str) {
        self.state().registration_invite = Some(code.to_owned());
    }

    pub fn set_page_size(&self, size: usize) {
        self.state().page_size = size;
    }

    pub fn override_prelogin(&self, kdf: Option<Value>) {
        self.state().prelogin_override = kdf;
    }

    /// Answers the next request with this error instead of routing it.
    pub fn fail_next(&self, status: u16, code: &str, retry_after: Option<u64>) {
        let (status, body, _) = fail(status, code);
        self.state().fail_next.push((status, body, retry_after));
    }

    /// Fails the next request whose path ends with `suffix`, whatever comes before it.
    pub fn fail_next_at(&self, suffix: &str, status: u16, code: &str, retry_after: Option<u64>) {
        let (status, body, _) = fail(status, code);
        self.state().fail_at = Some((suffix.to_owned(), (status, body, retry_after)));
    }

    /// The ID of the one vault this server holds.
    pub fn only_vault(&self) -> Uuid {
        let state = self.state();
        let mut ids = state.vaults.keys();
        let id = ids.next().expect("a vault");
        assert!(ids.next().is_none(), "more than one vault");
        id.parse().expect("a vault ID")
    }

    /// The vault that holds an item, whichever account's.
    pub fn vault_holding(&self, item: &str) -> Option<String> {
        let state = self.state();
        state
            .vaults
            .iter()
            .find(|(_, vault)| vault.items.contains_key(item))
            .map(|(id, _)| id.clone())
    }

    /// Adds a row to every `changes` page of a vault, whatever it holds.
    pub fn add_raw_row(&self, vault: &Uuid, row: Value) {
        let mut state = self.state();
        state
            .vaults
            .get_mut(&vault.to_string())
            .expect("vault")
            .raw_rows
            .push(row);
    }

    /// Adds a row to `GET /v1/vaults`, whatever it holds.
    pub fn add_raw_vault_row(&self, row: Value) {
        self.state().raw_vault_rows.push(row);
    }

    /// Lets a test change the next batch response before it is sent.
    pub fn mangle_next_batch(&self, change: fn(&mut Value)) {
        self.state().mangle_batch = Some(change);
    }

    pub fn expire_access_tokens(&self) {
        for session in &mut self.state().sessions {
            session.access = fresh_token("access-expired");
        }
    }

    pub fn revoke_all_sessions(&self) {
        self.state().sessions.clear();
    }

    pub fn session_count(&self) -> usize {
        self.state().sessions.len()
    }

    pub fn requests(&self) -> Vec<LoggedRequest> {
        self.state().log.clone()
    }

    pub fn clear_requests(&self) {
        self.state().log.clear();
    }

    /// The account's email-verification token, which here is simply its ID.
    pub fn verification_token(&self, email: &str) -> Option<String> {
        self.state().account_by_email(email).map(|a| a.id.clone())
    }

    pub fn item(&self, vault: &Uuid, item: &Uuid) -> Option<FakeItem> {
        self.state()
            .vaults
            .get(&vault.to_string())?
            .items
            .get(&item.to_string())
            .cloned()
    }

    pub fn item_count(&self, vault: &Uuid) -> usize {
        self.state()
            .vaults
            .get(&vault.to_string())
            .map_or(0, |vault| vault.items.len())
    }

    /// Replaces the stored item with anything at all, under a new `rev` and `seq`, as a
    /// compromised server would.
    pub fn tamper_item(&self, vault: &Uuid, item: &Uuid, deleted: bool, payload: &str) {
        let mut state = self.state();
        let vault = state.vaults.get_mut(&vault.to_string()).expect("vault");
        vault.seq += 1;
        let seq = vault.seq;
        let stored = vault.items.get_mut(&item.to_string()).expect("item");
        stored.rev += 1;
        stored.seq = seq;
        stored.deleted = deleted;
        stored.payload = payload.to_owned();
    }

    /// Drops an item row, like tombstone garbage collection or a server omitting it.
    pub fn remove_item(&self, vault: &Uuid, item: &Uuid) {
        let mut state = self.state();
        let vault = state.vaults.get_mut(&vault.to_string()).expect("vault");
        vault.items.remove(&item.to_string());
    }

    /// Moves the tombstone horizon, so that older cursors get `410 resync_required`.
    pub fn set_horizon(&self, vault: &Uuid, horizon: u64) {
        let mut state = self.state();
        state
            .vaults
            .get_mut(&vault.to_string())
            .expect("vault")
            .horizon = horizon;
    }

    /// Makes new events sockets close with this code once they authenticate, like `4401`
    /// or the `1013` of an account over its socket limit.
    pub fn close_new_sockets_with(&self, code: Option<u16>) {
        self.state().socket_close_code = code;
    }

    /// Makes the server reject any batch containing this item, as for a malformed item.
    pub fn poison_item(&self, item: &Uuid, poisoned: bool) {
        let id = item.to_string();
        let mut state = self.state();
        state.poisoned.retain(|bad| *bad != id);
        if poisoned {
            state.poisoned.push(id);
        }
    }

    /// Processes the next request, then fails it at the transport, as if the response
    /// was lost on the way back.
    pub fn lose_next_response(&self) {
        self.state().lose_next_response = true;
    }

    /// Like [`Self::lose_next_response`], for the next request whose URL ends in `path`.
    pub fn lose_response_to(&self, path: &str) {
        self.state().lose_response_to = Some(path.to_owned());
    }

    /// Fails the next request whose URL ends in `path` at the transport, before the server
    /// sees it. To the client this looks the same as [`Self::lose_response_to`].
    pub fn lose_request_to(&self, path: &str) {
        self.state().lose_request_to = Some(path.to_owned());
    }

    /// Captures a vault as a database backup would.
    pub fn backup_vault(&self, vault: &Uuid) -> FakeVaultBackup {
        let state = self.state();
        FakeVaultBackup(state.vaults.get(&vault.to_string()).expect("vault").clone())
    }

    /// Puts a vault back as a database restore would: history after the backup is gone.
    pub fn restore_vault(&self, vault: &Uuid, backup: &FakeVaultBackup) {
        let mut state = self.state();
        state.vaults.insert(vault.to_string(), backup.0.clone());
    }

    pub fn refuse_sockets(&self, refused: bool) {
        self.state().socket_refused = refused;
    }

    /// Drops every open events socket.
    pub fn drop_sockets(&self) {
        self.state().subscribers.clear();
    }

    pub fn subscriber_count(&self) -> usize {
        self.state().subscribers.len()
    }

    /// Authenticates an events socket, returning the stream of messages after `ready`.
    pub fn subscribe(&self, access_token: &str) -> Option<mpsc::UnboundedReceiver<String>> {
        let mut state = self.state();
        let index = state.session_for(Some(access_token)).ok()?;
        let account_id = state.sessions[index].account_id.clone();
        let (sender, receiver) = mpsc::unbounded();
        state.subscribers.push(Subscriber { account_id, sender });
        Some(receiver)
    }

    /// A [`LiveTransport`] attached to this server.
    pub fn live(&self) -> FakeLive {
        let (release, released) = mpsc::unbounded();
        let (idle_release, idle_released) = mpsc::unbounded();
        FakeLive {
            server: self.clone(),
            sleeps: Arc::new(Mutex::new(Vec::new())),
            release,
            released: Arc::new(futures::lock::Mutex::new(released)),
            idle_sleeps: Arc::new(Mutex::new(Vec::new())),
            idle_release,
            idle_released: Arc::new(futures::lock::Mutex::new(idle_released)),
            waiting: Arc::new(AtomicUsize::new(0)),
        }
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl HttpTransport for FakeServer {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let never_arrived = {
            let mut state = self.state();
            let matched = state
                .lose_request_to
                .as_deref()
                .is_some_and(|path| request.url.ends_with(path));
            if matched {
                state.lose_request_to = None;
            }
            matched
        };
        if never_arrived {
            return Err(TransportError("connection lost".to_owned()));
        }
        let body = request.body.as_deref().map_or(&[][..], Vec::as_slice);
        let bearer = request.bearer.as_ref().map(|token| token.as_str());
        let (status, bytes, retry_after) = self.handle(request.method, &request.url, bearer, body);
        let lose = {
            let mut state = self.state();
            let by_path = match &state.lose_response_to {
                Some(path) => request.url.ends_with(path.as_str()),
                None => false,
            };
            if by_path {
                state.lose_response_to = None;
            }
            core::mem::take(&mut state.lose_next_response) || by_path
        };
        if lose {
            return Err(TransportError("connection lost".to_owned()));
        }
        Ok(HttpResponse {
            status,
            retry_after,
            body: Zeroizing::new(bytes),
        })
    }
}

/// The events socket of a [`FakeServer`]. Sleeps wait for [`FakeLive::release_sleep`], so
/// tests control the polling interval without waiting a minute.
#[derive(Clone)]
pub struct FakeLive {
    server: FakeServer,
    sleeps: Arc<Mutex<Vec<u64>>>,
    release: mpsc::UnboundedSender<()>,
    released: Arc<futures::lock::Mutex<mpsc::UnboundedReceiver<()>>>,
    idle_sleeps: Arc<Mutex<Vec<u64>>>,
    idle_release: mpsc::UnboundedSender<()>,
    idle_released: Arc<futures::lock::Mutex<mpsc::UnboundedReceiver<()>>>,
    waiting: Arc<AtomicUsize>,
}

/// Counts a wait for as long as it exists, which is what a real timer would stay scheduled for.
struct Waiting(Arc<AtomicUsize>);

impl Waiting {
    fn start(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(count.clone())
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl core::fmt::Debug for FakeLive {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FakeLive").finish_non_exhaustive()
    }
}

impl FakeLive {
    /// The durations of all sleeps started so far.
    pub fn sleeps(&self) -> Vec<u64> {
        self.sleeps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// How many waits exist right now, of either kind.
    pub fn waiting(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }

    /// Lets one sleep finish.
    pub fn release_sleep(&self) {
        let _ = self.release.unbounded_send(());
    }

    /// The durations of all idle timers started so far, with the socket up.
    pub fn idle_sleeps(&self) -> Vec<u64> {
        self.idle_sleeps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Lets the current idle timer fire.
    pub fn release_idle(&self) {
        let _ = self.idle_release.unbounded_send(());
    }
}

enum Socket {
    AwaitingAuth,
    Ready(mpsc::UnboundedReceiver<String>),
    Closed(Option<u16>),
}

struct FakeConnection {
    server: FakeServer,
    socket: Socket,
    queued: Vec<String>,
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl LiveTransport for FakeLive {
    async fn connect(&self, _url: &str) -> Result<Box<dyn EventConnection>, TransportError> {
        if self.server.state().socket_refused {
            return Err(TransportError("connection refused".to_owned()));
        }
        Ok(Box::new(FakeConnection {
            server: self.server.clone(),
            socket: Socket::AwaitingAuth,
            queued: Vec::new(),
        }))
    }

    async fn sleep_ms(&self, milliseconds: u64) {
        let _waiting = Waiting::start(&self.waiting);
        self.sleeps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(milliseconds);
        self.released.lock().await.next().await;
    }

    async fn sleep_idle_ms(&self, milliseconds: u64) {
        let _waiting = Waiting::start(&self.waiting);
        self.idle_sleeps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(milliseconds);
        self.idle_released.lock().await.next().await;
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl EventConnection for FakeConnection {
    async fn send_text(&mut self, text: Zeroizing<String>) -> Result<(), TransportError> {
        let message: Value =
            serde_json::from_str(&text).map_err(|_| TransportError("not json".to_owned()))?;
        let token = message["access_token"].as_str().unwrap_or_default();
        let close_code = self.server.state().socket_close_code;
        if let Some(code) = close_code {
            self.socket = Socket::Closed(Some(code));
            return Ok(());
        }
        self.socket = match (message["type"].as_str(), self.server.subscribe(token)) {
            (Some("auth"), Some(receiver)) => {
                self.queued.push(json!({ "type": "ready" }).to_string());
                Socket::Ready(receiver)
            }
            _ => Socket::Closed(Some(4401)),
        };
        Ok(())
    }

    async fn next_frame(&mut self) -> EventFrame {
        if !self.queued.is_empty() {
            return EventFrame::Text(self.queued.remove(0));
        }
        match &mut self.socket {
            Socket::AwaitingAuth => futures::future::pending().await,
            Socket::Closed(code) => EventFrame::Closed(*code),
            Socket::Ready(receiver) => match receiver.next().await {
                Some(text) => EventFrame::Text(text),
                None => {
                    self.socket = Socket::Closed(None);
                    EventFrame::Closed(None)
                }
            },
        }
    }
}
