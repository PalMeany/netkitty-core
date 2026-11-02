//! Account flows, tying `netkitty_crypto` to the API. Each one derives everything locally
//! and sends only what `crypto.md` allows to leave the device.

use netkitty_crypto::{
    AccountKey, CryptoError, KdfParams, RecoveryCode, SecretKey, X25519Keypair,
    check_password_strength, derive_login_keys, derive_master_key, stretch_password,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::wire::{
    ChangePasswordRequest, RecoverCompleteRequest, RecoverRequest, RecoveryBlob, Registration,
};
use crate::{ApiClient, DeviceInfo, Result, SyncError};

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
pub struct RegisterOutcome {
    pub account_id: Uuid,
    pub secrets: IssuedSecrets,
    /// True when email verification is on. No session exists until the address is
    /// confirmed and the user signs in.
    pub verification_pending: bool,
}

#[allow(missing_debug_implementations)]
pub struct LoginOutcome {
    pub account_id: Uuid,
    pub account_key: AccountKey,
}

/// Kept between the two recovery steps. Dropping it abandons the recovery.
#[allow(missing_debug_implementations)]
pub struct RecoveryTicket {
    pub account_id: Uuid,
    pub account_key: AccountKey,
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

/// Registers `account_key`, which for a local-only user is the key that already protects
/// the vault, so nothing is re-encrypted. Upload the vault with a sync afterwards.
pub async fn register(
    api: &ApiClient,
    account_id: Uuid,
    account_key: &AccountKey,
    account: NewAccount<'_>,
) -> Result<RegisterOutcome> {
    check_strength(account.password, account.mode)?;
    let secret_key = match account.mode {
        SecurityMode::Password => None,
        SecurityMode::PasswordAndSecretKey => Some(SecretKey::generate()?),
    };
    let kdf = KdfParams::generate(secret_key.is_some())?;
    let stretched = stretch_password(account.password, &kdf)?;
    let master = derive_master_key(&stretched, secret_key.as_ref())?;
    let keypair = X25519Keypair::generate()?;
    let recovery_code = RecoveryCode::generate()?;

    let registration = Registration {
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
    let registered = api.register(&registration).await?;
    let verification_pending = registered.is_none();
    if registered.is_some_and(|returned| returned != account_id) {
        api.clear_session();
        return Err(SyncError::Protocol("register changed the account ID"));
    }
    Ok(RegisterOutcome {
        account_id,
        secrets: IssuedSecrets {
            recovery_code,
            secret_key,
        },
        verification_pending,
    })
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

/// Signs in and unwraps the account key.
///
/// `held_secret_key` is the key this device holds for the account, if any, and it is used
/// whatever the server's flag says. With no key held and the flag set, this returns
/// [`CryptoError::SecretKeyRequired`] so that the UI can ask for it. KDF parameters are
/// bounds-checked before anything is derived.
pub async fn login(
    api: &ApiClient,
    email: &str,
    password: &str,
    held_secret_key: Option<&SecretKey>,
    device: &DeviceInfo,
) -> Result<LoginOutcome> {
    let email = email.trim();
    let kdf = api.prelogin(email).await?;
    let master = derive_login_keys(password, &kdf, held_secret_key)?;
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
        }),
        Err(_) => {
            // Without the account key this session is useless, so do not keep it.
            api.clear_session();
            Err(SyncError::WrongCredentials)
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
    pub account_id: &'a Uuid,
    pub account_key: &'a AccountKey,
    pub new_password: &'a str,
    /// May differ from the current mode, which is how a user switches mode.
    pub new_mode: SecurityMode,
}

/// Re-wraps `account_key` under a new password. No item changes.
///
/// Moving to secret key mode reuses `held_secret_key` when there is one, and otherwise
/// generates a key that is returned for the user to save.
pub async fn change_password(
    api: &ApiClient,
    change: PasswordChange<'_>,
) -> Result<Option<SecretKey>> {
    let PasswordChange {
        email,
        current_password,
        held_secret_key,
        account_id,
        account_key,
        new_password,
        new_mode,
    } = change;
    check_strength(new_password, new_mode)?;
    let current_kdf = api.prelogin(email.trim()).await?;
    let current = derive_login_keys(current_password, &current_kdf, held_secret_key)?;

    let (new_secret, generated) = match (new_mode, held_secret_key) {
        (SecurityMode::Password, _) => (None, None),
        (SecurityMode::PasswordAndSecretKey, Some(held)) => (Some(held.duplicate()), None),
        (SecurityMode::PasswordAndSecretKey, None) => {
            let fresh = SecretKey::generate()?;
            (Some(fresh.duplicate()), Some(fresh))
        }
    };
    let kdf = KdfParams::generate(new_secret.is_some())?;
    let stretched = stretch_password(new_password, &kdf)?;
    let master = derive_master_key(&stretched, new_secret.as_ref())?;
    api.change_password(&ChangePasswordRequest {
        current_auth_key: current.auth_key()?.to_b64(),
        new_auth_key: master.auth_key()?.to_b64(),
        kdf,
        wrapped_account_key: master
            .wrap_key()?
            .wrap_account_key(account_id, account_key)?,
    })
    .await?;
    Ok(generated)
}

/// Deletes the account and all its data on the server.
pub async fn delete_account(
    api: &ApiClient,
    email: &str,
    password: &str,
    held_secret_key: Option<&SecretKey>,
) -> Result<()> {
    let kdf = api.prelogin(email.trim()).await?;
    let master = derive_login_keys(password, &kdf, held_secret_key)?;
    api.delete_account(master.auth_key()?.to_b64()).await
}

/// First recovery step: proves the code to the server, then checks that the returned
/// wrapped key really opens before anything else happens.
pub async fn begin_recovery(
    api: &ApiClient,
    email: &str,
    code: &RecoveryCode,
) -> Result<RecoveryTicket> {
    let response = api
        .recover(&RecoverRequest {
            email: email.trim(),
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
        recovery_token: Zeroizing::new(response.recovery_token),
    })
}

/// Second recovery step: sets a new password and a new recovery code, and in secret key
/// mode a new secret key. All other sessions end. The account key stays the same, so no
/// item changes.
pub async fn complete_recovery(
    api: &ApiClient,
    ticket: RecoveryTicket,
    new_password: &str,
    new_mode: SecurityMode,
    device: &DeviceInfo,
) -> Result<(LoginOutcome, IssuedSecrets)> {
    check_strength(new_password, new_mode)?;
    let secret_key = match new_mode {
        SecurityMode::Password => None,
        SecurityMode::PasswordAndSecretKey => Some(SecretKey::generate()?),
    };
    let recovery_code = RecoveryCode::generate()?;
    let kdf = KdfParams::generate(secret_key.is_some())?;
    let stretched = stretch_password(new_password, &kdf)?;
    let master = derive_master_key(&stretched, secret_key.as_ref())?;
    api.recover_complete(&RecoverCompleteRequest {
        recovery_token: &ticket.recovery_token,
        new_auth_key: master.auth_key()?.to_b64(),
        kdf,
        wrapped_account_key: master
            .wrap_key()?
            .wrap_account_key(&ticket.account_id, &ticket.account_key)?,
        recovery: recovery_blob(&recovery_code, &ticket.account_id, &ticket.account_key)?,
        device,
    })
    .await?;
    Ok((
        LoginOutcome {
            account_id: ticket.account_id,
            account_key: ticket.account_key.duplicate(),
        },
        IssuedSecrets {
            recovery_code,
            secret_key,
        },
    ))
}
