use js_sys::{Error, Reflect};
use netkitty_crypto::CryptoError;
use netkitty_model::ModelError;
use netkitty_sync::SyncError;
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

pub(crate) fn from_crypto(error: CryptoError) -> JsValue {
    coded(error.code(), &error.to_string())
}

pub(crate) fn from_model(error: ModelError) -> JsValue {
    coded(error.code(), &error.to_string())
}

pub(crate) fn from_sync(error: SyncError) -> JsValue {
    match error {
        SyncError::Api(api) => {
            let value = coded(api.code.as_str(), &api.message);
            let _ = Reflect::set(&value, &"status".into(), &api.status.into());
            if let Some(seconds) = api.retry_after {
                let _ = Reflect::set(&value, &"retryAfter".into(), &(seconds as f64).into());
            }
            value
        }
        SyncError::CredentialChangeUnknown { may_retry } => change_unknown(may_retry),
        other => coded(other.code(), &other.to_string()),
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
