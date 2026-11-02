//! Account flows, tying `netkitty_crypto` to the API. Each one derives everything locally
//! and sends only what `crypto.md` allows to leave the device.

use netkitty_crypto::{
    AccountKey, CryptoError, KdfParams, KdfPin, RecoveryCode, SecretKey, X25519Keypair,
    check_password_strength, derive_login_keys, derive_master_key, stretch_password,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::wire::{
    ChangePasswordRequest, RecoverCompleteRequest, RecoverRequest, RecoveryBlob, Registration,
};
use crate::{ApiClient, ApiCode, DeviceInfo, Result, SyncError};

/// The security modes of `crypto.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityMode {
    Password,
    PasswordAndSecretKey,
}

/// What a registration asks for.
#[allow(missing_debug_implementations)]
pub struct NewAccount<'a> {
    pub email: &'a str,
    pub password: &'a str,
    pub mode: SecurityMode,
    pub invite_code: Option<&'a str>,
    pub device: &'a DeviceInfo,
}

/// Secrets created for the user. Shown once: the recovery code is never stored, and the
/// secret key goes to the `SecretStore` on this device only.
#[allow(missing_debug_implementations)]
pub struct IssuedSecrets {
    pub recovery_code: RecoveryCode,
    pub secret_key: Option<SecretKey>,
}

#[allow(missing_debug_implementations)]
pub struct LoginOutcome {
    pub account_id: Uuid,
    pub account_key: AccountKey,
    /// The parameters that opened the account, for the device to pin.
    pub kdf: KdfParams,
    /// Whether a secret key went into this. Without one, a key the device holds is left over
    /// from secret key mode and has to go.
    pub used_secret_key: bool,
}

/// Kept between the two recovery steps. Dropping it abandons the recovery.
#[allow(missing_debug_implementations)]
pub struct RecoveryTicket {
    pub account_id: Uuid,
    pub account_key: AccountKey,
    email: String,
    recovery_token: Zeroizing<String>,
}

fn check_strength(password: &str, mode: SecurityMode) -> Result<()> {
    // Secret key mode closes offline guessing, so the full check applies to password mode.
    match mode {
        SecurityMode::Password => check_password_strength(password)?,
        SecurityMode::PasswordAndSecretKey if password.is_empty() => {
            return Err(netkitty_crypto::CryptoError::WeakPassword("empty").into());
        }
        SecurityMode::PasswordAndSecretKey => {}
    }
    Ok(())
}

/// A registration that only exists on this device so far. Keep it until the commit has
/// succeeded or it stops being [`retryable`](Self::retryable).
#[allow(missing_debug_implementations)]
pub struct PreparedRegistration {
    request: Registration,
    issued: IssuedSecrets,
    commit: CommitState,
}

impl PreparedRegistration {
    /// What to show the user, who must have saved it before the commit.
    pub fn issued(&self) -> &IssuedSecrets {
        &self.issued
    }

    pub fn account_id(&self) -> Uuid {
        self.request.account_id
    }

    /// The parameters the account will have.
    pub fn kdf(&self) -> &KdfParams {
        &self.request.kdf
    }

    /// After a failed commit, whether committing again makes sense.
    pub fn retryable(&self) -> bool {
        self.commit.retryable
    }

    /// Whether a commit may have reached the server. From then on these credentials may
    /// be the live ones, so nothing may replace them.
    pub fn outcome_unknown(&self) -> bool {
        self.commit.outcome_unknown
    }
}

/// First registration step: makes the credentials, and sends nothing. The account key is
/// `account_key`, which for a local-only user is the key that already protects the vault,
/// so nothing is re-encrypted. See [`prepare_recovery`] for why this is two steps.
pub fn prepare_registration(
    account_id: Uuid,
    account_key: &AccountKey,
    account: NewAccount<'_>,
) -> Result<PreparedRegistration> {
    check_strength(account.password, account.mode)?;
    let secret_key = match account.mode {
        SecurityMode::Password => None,
        SecurityMode::PasswordAndSecretKey => Some(SecretKey::generate()?),
    };
    let kdf = KdfParams::generate(secret_key.is_some())?;
    let stretched = stretch_password(account.password, account.email, &kdf)?;
    let master = derive_master_key(&stretched, secret_key.as_ref())?;
    let keypair = X25519Keypair::generate()?;
    let recovery_code = RecoveryCode::generate()?;

    let request = Registration {
        account_id,
        email: account.email.trim().to_owned(),
        kdf,
        auth_key: master.auth_key()?.to_b64(),
        wrapped_account_key: master
            .wrap_key()?
            .wrap_account_key(&account_id, account_key)?,
        public_key: keypair.public_bytes().to_vec(),
        wrapped_private_key: account_key.wrap_x25519(&account_id, &keypair)?,
        recovery: recovery_blob(&recovery_code, &account_id, account_key)?,
        device: account.device.clone(),
        invite_code: account.invite_code.map(str::to_owned),
    };
    Ok(PreparedRegistration {
        request,
        issued: IssuedSecrets {
            recovery_code,
            secret_key,
        },
        commit: CommitState::default(),
    })
}

/// Second registration step: sends exactly what was prepared, however often it is repeated.
/// Upload the vault with a sync afterwards. Returns true when email verification is on: no
/// session exists until the address is confirmed and the user signs in.
///
/// Fails with [`SyncError::CredentialChangeUnknown`] if the server may have applied it. The
/// repeat of an applied registration is refused as a conflict, or takes the same `202` as
/// any other when verification is on, and the saved credentials are in force either way.
pub async fn commit_registration(
    api: &ApiClient,
    prepared: &mut PreparedRegistration,
) -> Result<bool> {
    let account_id = prepared.request.account_id;
    let registered = match api.register(&prepared.request).await {
        Ok(registered) => registered,
        Err(error) => return Err(prepared.commit.failed(error)),
    };
    if registered.is_some_and(|returned| returned != account_id) {
        api.clear_session();
        let error = SyncError::Protocol("register changed the account ID");
        return Err(prepared.commit.failed(error));
    }
    Ok(registered.is_none())
}

fn recovery_blob(
    code: &RecoveryCode,
    account_id: &Uuid,
    account_key: &AccountKey,
) -> Result<RecoveryBlob> {
    Ok(RecoveryBlob {
        auth: code.recovery_auth()?.to_b64(),
        wrapped_account_key: code
            .recovery_key()?
            .wrap_account_key(account_id, account_key)?,
    })
}

/// The account's KDF parameters, unless they differ from what this device has pinned. This
/// runs before anything is derived: `auth_key` is what a server would be changing them for.
async fn pinned_kdf(api: &ApiClient, email: &str, pin: Option<&KdfPin>) -> Result<KdfParams> {
    let kdf = api.prelogin(email).await?;
    match pin {
        Some(pin) if !pin.allows(email, &kdf) => Err(SyncError::KdfChanged),
        _ => Ok(kdf),
    }
}

/// The key to mix in. A held key is always used, whatever the server's flag says, unless
/// the pin shows that this device itself left secret key mode with these very parameters.
fn key_to_use<'a>(
    email: &str,
    kdf: &KdfParams,
    held: Option<&'a SecretKey>,
    pin: Option<&KdfPin>,
) -> Option<&'a SecretKey> {
    held.filter(|_| !pin.is_some_and(|pin| pin.is_own_keyless(email, kdf)))
}

/// Signs in and unwraps the account key.
///
/// `held_secret_key` is the key this device holds for the account, if any, and it is used
/// whatever the server's flag says. With no key held and the flag set, this returns
/// [`CryptoError::SecretKeyRequired`] so that the UI can ask for it. KDF parameters are
/// bounds-checked before anything is derived.
///
/// `pin` is what this device remembers of the account's KDF. Parameters it does not allow
/// fail with [`SyncError::KdfChanged`], and nothing is sent. The way past that is the user
/// saying they changed their password elsewhere, and calling this without the pin.
pub async fn login(
    api: &ApiClient,
    email: &str,
    password: &str,
    held_secret_key: Option<&SecretKey>,
    pin: Option<&KdfPin>,
    device: &DeviceInfo,
) -> Result<LoginOutcome> {
    let email = email.trim();
    let kdf = pinned_kdf(api, email, pin).await?;
    let key = key_to_use(email, &kdf, held_secret_key, pin);
    let master = derive_login_keys(password, email, &kdf, key)?;
    let response = api
        .login(email, master.auth_key()?.to_b64(), device)
        .await?;
    let unwrapped = master
        .wrap_key()?
        .unwrap_account_key(&response.account_id, &response.wrapped_account_key);
    match unwrapped {
        Ok(account_key) => Ok(LoginOutcome {
            account_id: response.account_id,
            account_key,
            kdf,
            used_secret_key: key.is_some(),
        }),
        Err(_) => {
            // Without the account key this session is useless, so do not keep it.
            api.clear_session();
            Err(SyncError::WrongCredentials)
        }
    }
}

/// How the commit of prepared credentials stands, for every flow that issues them. A commit that may have reached the
/// server can only be repeated, never prepared again: if it was applied, the credentials
/// the user saved are the live ones.
#[derive(Default)]
struct CommitState {
    outcome_unknown: bool,
    retryable: bool,
}

impl CommitState {
    /// Sorts a failed commit. Only an answer from the application proves anything, which
    /// means a parsed error below `500`: a lost response, a gateway's 5xx, a proxy's page for
    /// a `408` or a body that makes no sense all come from a request the server may have
    /// finished. Once that has happened, a refusal proves nothing either, because a repeat
    /// of an applied commit is refused too.
    fn failed(&mut self, error: SyncError) -> SyncError {
        let rate_limited = error.is_code(&ApiCode::RateLimited);
        let answered = matches!(
            &error,
            SyncError::Api(api) if api.status < 500 && api.code != ApiCode::Unparsable
        ) || matches!(error, SyncError::NotSignedIn | SyncError::SessionExpired);
        self.retryable = rate_limited || !answered;
        self.outcome_unknown |= !answered;
        if rate_limited || !self.outcome_unknown {
            return error;
        }
        SyncError::CredentialChangeUnknown {
            may_retry: self.retryable,
        }
    }
}

/// What a password change needs.
#[allow(missing_debug_implementations)]
pub struct PasswordChange<'a> {
    pub email: &'a str,
    pub current_password: &'a str,
    /// The key this device holds, if the account is in secret key mode.
    pub held_secret_key: Option<&'a SecretKey>,
    /// What this device remembers of the account's KDF, as for [`login`].
    pub kdf_pin: Option<&'a KdfPin>,
    pub account_id: &'a Uuid,
    pub account_key: &'a AccountKey,
    pub new_password: &'a str,
    /// May differ from the current mode, which is how a user switches mode.
    pub new_mode: SecurityMode,
}

/// A password change that only exists on this device so far. Keep it until the commit has
/// succeeded or it stops being [`retryable`](Self::retryable).
#[allow(missing_debug_implementations)]
pub struct PreparedPasswordChange {
    request: ChangePasswordRequest,
    secret_key: Option<SecretKey>,
    generated: bool,
    commit: CommitState,
}

impl PreparedPasswordChange {
    /// The parameters the account will have.
    pub fn kdf(&self) -> &KdfParams {
        &self.request.kdf
    }

    /// A key made for this change. The user must have it before the commit.
    pub fn generated_secret_key(&self) -> Option<&SecretKey> {
        self.secret_key.as_ref().filter(|_| self.generated)
    }

    /// The secret key the account uses once this is in force.
    pub fn secret_key(&self) -> Option<&SecretKey> {
        self.secret_key.as_ref()
    }

    /// After a failed commit, whether committing again makes sense.
    pub fn retryable(&self) -> bool {
        self.commit.retryable
    }

    /// Whether a commit may have reached the server. From then on these credentials may
    /// be the live ones, so nothing may replace them.
    pub fn outcome_unknown(&self) -> bool {
        self.commit.outcome_unknown
    }
}

/// First step of a password change, which changes nothing on the server.
///
/// Moving to secret key mode reuses `held_secret_key` when there is one, and otherwise
/// generates a key for the user to save. See [`prepare_recovery`] for why this is two
/// steps. No item changes, because this only re-wraps `account_key`.
pub async fn prepare_password_change(
    api: &ApiClient,
    change: PasswordChange<'_>,
) -> Result<PreparedPasswordChange> {
    let PasswordChange {
        email,
        current_password,
        held_secret_key,
        kdf_pin,
        account_id,
        account_key,
        new_password,
        new_mode,
    } = change;
    check_strength(new_password, new_mode)?;
    let email = email.trim();
    let current_kdf = pinned_kdf(api, email, kdf_pin).await?;
    let key = key_to_use(email, &current_kdf, held_secret_key, kdf_pin);
    let current = derive_login_keys(current_password, email, &current_kdf, key)?;

    let (secret_key, generated) = match (new_mode, held_secret_key) {
        (SecurityMode::Password, _) => (None, false),
        (SecurityMode::PasswordAndSecretKey, Some(held)) => (Some(held.duplicate()), false),
        (SecurityMode::PasswordAndSecretKey, None) => (Some(SecretKey::generate()?), true),
    };
    let kdf = KdfParams::generate(secret_key.is_some())?;
    let stretched = stretch_password(new_password, email, &kdf)?;
    let master = derive_master_key(&stretched, secret_key.as_ref())?;
    Ok(PreparedPasswordChange {
        request: ChangePasswordRequest {
            current_auth_key: current.auth_key()?.to_b64(),
            new_auth_key: master.auth_key()?.to_b64(),
            kdf,
            wrapped_account_key: master
                .wrap_key()?
                .wrap_account_key(account_id, account_key)?,
        },
        secret_key,
        generated,
        commit: CommitState::default(),
    })
}

/// Second step: sends the change exactly as prepared, however often it is repeated.
///
/// Fails with [`SyncError::CredentialChangeUnknown`] if the server may have applied it.
pub async fn commit_password_change(
    api: &ApiClient,
    prepared: &mut PreparedPasswordChange,
) -> Result<()> {
    api.change_password(&prepared.request)
        .await
        .map_err(|error| prepared.commit.failed(error))
}

/// Deletes the account and all its data on the server.
pub async fn delete_account(
    api: &ApiClient,
    email: &str,
    password: &str,
    held_secret_key: Option<&SecretKey>,
    kdf_pin: Option<&KdfPin>,
) -> Result<()> {
    let email = email.trim();
    let kdf = pinned_kdf(api, email, kdf_pin).await?;
    let key = key_to_use(email, &kdf, held_secret_key, kdf_pin);
    let master = derive_login_keys(password, email, &kdf, key)?;
    api.delete_account(master.auth_key()?.to_b64()).await
}

/// First recovery step: proves the code to the server, then checks that the returned
/// wrapped key really opens before anything else happens.
pub async fn begin_recovery(
    api: &ApiClient,
    email: &str,
    code: &RecoveryCode,
) -> Result<RecoveryTicket> {
    let email = email.trim();
    let response = api
        .recover(&RecoverRequest {
            email,
            recovery_auth: code.recovery_auth()?.to_b64(),
        })
        .await?;
    let account_key = code
        .recovery_key()?
        .unwrap_account_key(&response.account_id, &response.wrapped_account_key)
        .map_err(|error| match error {
            CryptoError::Decrypt => SyncError::WrongRecoveryCode,
            other => other.into(),
        })?;
    Ok(RecoveryTicket {
        account_id: response.account_id,
        account_key,
        email: email.to_owned(),
        recovery_token: Zeroizing::new(response.recovery_token),
    })
}

/// New credentials for a recovery, which only exist on this device so far. Keep them until
/// the commit has succeeded or they stop being [`retryable`](Self::retryable).
#[allow(missing_debug_implementations)]
pub struct PreparedRecovery {
    new_auth_key: Zeroizing<String>,
    kdf: KdfParams,
    wrapped_account_key: Vec<u8>,
    recovery: RecoveryBlob,
    issued: IssuedSecrets,
    commit: CommitState,
}

impl PreparedRecovery {
    /// The parameters the account will have.
    pub fn kdf(&self) -> &KdfParams {
        &self.kdf
    }

    /// What to show the user, who must have saved it before the commit.
    pub fn issued(&self) -> &IssuedSecrets {
        &self.issued
    }

    /// After a failed commit, whether committing again makes sense.
    pub fn retryable(&self) -> bool {
        self.commit.retryable
    }

    /// Whether a commit may have reached the server. From then on these credentials may
    /// be the live ones, so nothing may replace them.
    pub fn outcome_unknown(&self) -> bool {
        self.commit.outcome_unknown
    }
}

/// Second recovery step: makes the new credentials, and sends nothing.
///
/// This is separate from [`commit_recovery`] because the server's answer can be lost. If
/// the new recovery code and secret key were only handed over after that answer, a lost
/// one would leave an account that nobody holds the credentials for. So the user gets
/// them first, and the commit can only fail in a way they can act on.
pub fn prepare_recovery(
    ticket: &RecoveryTicket,
    new_password: &str,
    new_mode: SecurityMode,
) -> Result<PreparedRecovery> {
    check_strength(new_password, new_mode)?;
    let secret_key = match new_mode {
        SecurityMode::Password => None,
        SecurityMode::PasswordAndSecretKey => Some(SecretKey::generate()?),
    };
    let recovery_code = RecoveryCode::generate()?;
    let kdf = KdfParams::generate(secret_key.is_some())?;
    let stretched = stretch_password(new_password, &ticket.email, &kdf)?;
    let master = derive_master_key(&stretched, secret_key.as_ref())?;
    Ok(PreparedRecovery {
        new_auth_key: master.auth_key()?.to_b64(),
        kdf,
        wrapped_account_key: master
            .wrap_key()?
            .wrap_account_key(&ticket.account_id, &ticket.account_key)?,
        recovery: recovery_blob(&recovery_code, &ticket.account_id, &ticket.account_key)?,
        issued: IssuedSecrets {
            recovery_code,
            secret_key,
        },
        commit: CommitState::default(),
    })
}

/// Last recovery step: sets the new password, recovery code and secret key, which ends all
/// other sessions. The account key stays the same, so no item changes.
///
/// This sends exactly what was prepared, however often it is repeated, which is what makes
/// repeating safe with a single use token. If the server applied an earlier attempt, it
/// refuses this one and the saved credentials are in force. If it never saw one, the token
/// is still good and this one goes through.
///
/// Fails with [`SyncError::CredentialChangeUnknown`] if the server may have applied it.
pub async fn commit_recovery(
    api: &ApiClient,
    ticket: &RecoveryTicket,
    prepared: &mut PreparedRecovery,
    device: &DeviceInfo,
) -> Result<LoginOutcome> {
    let request = RecoverCompleteRequest {
        recovery_token: &ticket.recovery_token,
        new_auth_key: prepared.new_auth_key.clone(),
        kdf: prepared.kdf.clone(),
        wrapped_account_key: prepared.wrapped_account_key.clone(),
        recovery: prepared.recovery.clone(),
        device,
    };
    api.recover_complete(&request)
        .await
        .map_err(|error| prepared.commit.failed(error))?;
    Ok(LoginOutcome {
        account_id: ticket.account_id,
        account_key: ticket.account_key.duplicate(),
        kdf: prepared.kdf.clone(),
        used_secret_key: prepared.issued.secret_key.is_some(),
    })
}
