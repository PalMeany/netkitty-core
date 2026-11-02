use js_sys::{Error, Reflect};
use netkitty_crypto::CryptoError;
use netkitty_model::ModelError;
use netkitty_sync::{ApiCode, SyncError};
use wasm_bindgen::{JsError, JsValue};

/// Builds a JS `Error` with `code`, plus `status` and `retryAfter` for server errors.
pub(crate) fn coded(code: &str, message: &str) -> JsValue {
    let error = Error::new(message);
    let value = JsValue::from(error);
    let _ = Reflect::set(&value, &"code".into(), &code.into());
    value
}

/// The server may have taken new credentials. With `mayRetry`, repeat the same call. Either
/// way the user keeps what they saved, and signing in with it settles the question.
pub(crate) fn change_unknown(may_retry: bool) -> JsValue {
    let error = coded(
        "credential_change_unknown",
        "the server may or may not have applied the change",
    );
    let _ = Reflect::set(&error, &"mayRetry".into(), &may_retry.into());
    error
}

fn crypto_code(error: &CryptoError) -> &'static str {
    match error {
        CryptoError::SecretKeyRequired => "secret_key_required",
        CryptoError::KdfOutOfBounds { .. } | CryptoError::UnsupportedKdf => "kdf_rejected",
        CryptoError::WeakPassword(_) => "weak_password",
        CryptoError::Decrypt => "decrypt_failed",
        CryptoError::BadPadding => "bad_padding",
        CryptoError::InvalidEncoding | CryptoError::InvalidLength => "invalid_input",
        CryptoError::UnknownEnvelopeVersion(_) | CryptoError::TruncatedEnvelope => {
            "invalid_envelope"
        }
        _ => "internal",
    }
}

pub(crate) fn from_crypto(error: CryptoError) -> JsValue {
    coded(crypto_code(&error), &error.to_string())
}

pub(crate) fn from_model(error: ModelError) -> JsValue {
    match error {
        ModelError::ReadOnly => coded("read_only", &error.to_string()),
        ModelError::NotFound => coded("not_found", &error.to_string()),
        ModelError::Crypto(crypto) => from_crypto(crypto),
        other => coded("invalid_input", &other.to_string()),
    }
}

pub(crate) fn from_sync(error: SyncError) -> JsValue {
    match error {
        SyncError::Api(api) => {
            let code = match &api.code {
                ApiCode::InvalidRequest => "invalid_request",
                ApiCode::InvalidCredentials => "invalid_credentials",
                ApiCode::Unauthorized => "unauthorized",
                ApiCode::EmailNotVerified => "email_not_verified",
                ApiCode::Forbidden => "forbidden",
                ApiCode::RegistrationClosed => "registration_closed",
                ApiCode::NotFound => "not_found",
                ApiCode::Conflict => "conflict",
                ApiCode::ResyncRequired => "resync_required",
                ApiCode::QuotaExceeded => "quota_exceeded",
                ApiCode::RateLimited => "rate_limited",
                ApiCode::Internal => "internal",
                ApiCode::Other(other) => other.as_str(),
            };
            let value = coded(code, &api.message);
            let _ = Reflect::set(&value, &"status".into(), &api.status.into());
            if let Some(seconds) = api.retry_after {
                let _ = Reflect::set(&value, &"retryAfter".into(), &(seconds as f64).into());
            }
            value
        }
        SyncError::Transport(transport) => coded("network", &transport.to_string()),
        SyncError::SessionExpired => coded("session_expired", "the session has ended"),
        SyncError::NotSignedIn => coded("not_signed_in", "not signed in"),
        SyncError::VerificationPending => {
            coded("verification_pending", "waiting for email verification")
        }
        SyncError::InvalidServerUrl(reason) => coded("invalid_server_url", &reason),
        SyncError::NotNetKitty(reason) => coded("not_netkitty", &reason),
        SyncError::Protocol(reason) => coded("protocol", reason),
        SyncError::WrongCredentials => {
            coded("wrong_credentials", "the password or secret key is wrong")
        }
        SyncError::WrongRecoveryCode => coded("wrong_recovery_code", "the recovery code is wrong"),
        SyncError::KdfChanged => coded(
            "kdf_changed",
            "the account's key derivation settings changed",
        ),
        SyncError::CredentialChangeUnknown { may_retry } => change_unknown(may_retry),
        SyncError::Crypto(crypto) => from_crypto(crypto),
        SyncError::Model(model) => from_model(model),
        SyncError::Store(reason) => coded("store", &reason),
    }
}

pub(crate) fn invalid(reason: &str) -> JsValue {
    coded("invalid_input", reason)
}

pub(crate) fn from_json(error: serde_json::Error) -> JsValue {
    from_model(ModelError::from(error))
}

#[allow(dead_code)]
pub(crate) fn plain(message: &str) -> JsValue {
    JsError::new(message).into()
}
