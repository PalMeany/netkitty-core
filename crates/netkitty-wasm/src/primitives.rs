//! Stateless functions over crypto and model. Binary values are `Uint8Array`, and JSON
//! values are JS objects.

use js_sys::{JSON, Uint8Array};
use netkitty_crypto::{
    KdfParams, MasterKey, RecoveryCode, SecretKey, derive_login_keys, open, pad, seal, unpad,
};
use netkitty_model::{Hlc, HlcClock, Item, ItemData, Visibility, open_item, seal_item};
use netkitty_sync::{DEFAULT_SERVER_URL, ServerUrl};
use uuid::Uuid;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::error::{from_crypto, from_json, from_model, from_sync, invalid};

pub(crate) fn to_js(value: &impl serde::Serialize) -> Result<JsValue, JsValue> {
    let text = serde_json::to_string(value).map_err(from_json)?;
    JSON::parse(&text)
}

pub(crate) fn from_js<T: serde::de::DeserializeOwned>(value: &JsValue) -> Result<T, JsValue> {
    let text: String = JSON::stringify(value)?.into();
    serde_json::from_str(&text).map_err(from_json)
}

pub(crate) fn parse_uuid(text: &str) -> Result<Uuid, JsValue> {
    text.parse().map_err(|_| invalid("not a valid UUID"))
}

fn key_array(bytes: &[u8]) -> Result<[u8; 32], JsValue> {
    bytes.try_into().map_err(|_| invalid("keys are 32 bytes"))
}

/// The default value of the server URL field. It must stay editable.
#[wasm_bindgen(js_name = defaultServerUrl)]
pub fn default_server_url() -> String {
    DEFAULT_SERVER_URL.to_owned()
}

/// Validates and normalizes a server URL. Throws for plain http off loopback.
#[wasm_bindgen(js_name = normalizeServerUrl)]
pub fn normalize_server_url(url: &str) -> Result<String, JsValue> {
    let server = ServerUrl::parse(url).map_err(from_sync)?;
    Ok(server.as_str().to_owned())
}

/// Default KDF parameters with a fresh salt, as the account's `kdf` object.
#[wasm_bindgen(js_name = defaultKdf)]
pub fn default_kdf(secret_key: bool) -> Result<JsValue, JsValue> {
    to_js(&KdfParams::generate(secret_key).map_err(from_crypto)?)
}

/// The downgrade check: throws with code `kdf_rejected` for out-of-bounds parameters.
#[wasm_bindgen(js_name = validateKdf)]
pub fn validate_kdf(kdf: JsValue) -> Result<(), JsValue> {
    let kdf: KdfParams = from_js(&kdf)?;
    kdf.validate().map_err(from_crypto)
}

/// The strength check required at registration in password mode.
#[wasm_bindgen(js_name = checkPasswordStrength)]
pub fn check_password_strength(password: String) -> Result<(), JsValue> {
    netkitty_crypto::check_password_strength(&Zeroizing::new(password)).map_err(from_crypto)
}

#[wasm_bindgen(js_name = isValidSecretKey)]
pub fn is_valid_secret_key(text: &str) -> bool {
    SecretKey::parse(text).is_ok()
}

#[wasm_bindgen(js_name = isValidRecoveryCode)]
pub fn is_valid_recovery_code(text: &str) -> bool {
    RecoveryCode::parse(text).is_ok()
}

/// A new `NK1-…` secret key.
#[wasm_bindgen(js_name = generateSecretKey)]
pub fn generate_secret_key() -> Result<String, JsValue> {
    let key = SecretKey::generate().map_err(from_crypto)?;
    Ok(key.to_display_string().to_string())
}

/// A new recovery code.
#[wasm_bindgen(js_name = generateRecoveryCode)]
pub fn generate_recovery_code() -> Result<String, JsValue> {
    let code = RecoveryCode::generate().map_err(from_crypto)?;
    Ok(code.to_display_string().to_string())
}

/// Derives the login credentials. `secret_key` is the held key, which is used whatever
/// `kdf.secret_key` says. Parameters are bounds-checked first.
#[wasm_bindgen(js_name = deriveAuthKey)]
pub fn derive_auth_key(
    password: String,
    email: &str,
    kdf: JsValue,
    secret_key: Option<String>,
) -> Result<String, JsValue> {
    let password = Zeroizing::new(password);
    let kdf: KdfParams = from_js(&kdf)?;
    let held = secret_key
        .map(|text| SecretKey::parse(&Zeroizing::new(text)))
        .transpose()
        .map_err(from_crypto)?;
    let master = derive_login_keys(&password, email, &kdf, held.as_ref()).map_err(from_crypto)?;
    let auth = master.auth_key().map_err(from_crypto)?;
    Ok(auth.to_b64().to_string())
}

/// `auth_key` for a raw master key, for reproducing the published vectors.
#[wasm_bindgen(js_name = authKeyFromMaster)]
pub fn auth_key_from_master(master_key: &[u8]) -> Result<String, JsValue> {
    let master = MasterKey::from_slice(master_key).map_err(from_crypto)?;
    let auth = master.auth_key().map_err(from_crypto)?;
    Ok(auth.to_b64().to_string())
}

/// The recovery proof for a code, as sent to the server.
#[wasm_bindgen(js_name = recoveryAuth)]
pub fn recovery_auth(code: &str) -> Result<String, JsValue> {
    let code = RecoveryCode::parse(code).map_err(from_crypto)?;
    let auth = code.recovery_auth().map_err(from_crypto)?;
    Ok(auth.to_b64().to_string())
}

/// Encrypts with a fresh random nonce into the envelope format.
#[wasm_bindgen(js_name = sealEnvelope)]
pub fn seal_envelope(key: &[u8], aad: &str, plaintext: &[u8]) -> Result<Uint8Array, JsValue> {
    let sealed = seal(&key_array(key)?, aad, plaintext).map_err(from_crypto)?;
    Ok(Uint8Array::from(sealed.as_slice()))
}

/// Decrypts an envelope.
#[wasm_bindgen(js_name = openEnvelope)]
pub fn open_envelope(key: &[u8], aad: &str, envelope: &[u8]) -> Result<Uint8Array, JsValue> {
    let opened = open(&key_array(key)?, aad, envelope).map_err(from_crypto)?;
    Ok(Uint8Array::from(opened.as_slice()))
}

/// Adds item padding.
#[wasm_bindgen(js_name = padPlaintext)]
pub fn pad_plaintext(plaintext: &[u8]) -> Uint8Array {
    Uint8Array::from(pad(plaintext).as_slice())
}

/// Removes item padding, rejecting anything malformed.
#[wasm_bindgen(js_name = unpadPlaintext)]
pub fn unpad_plaintext(padded: &[u8]) -> Result<Uint8Array, JsValue> {
    let plaintext = unpad(padded).map_err(from_crypto)?;
    Ok(Uint8Array::from(plaintext))
}

/// Compares two HLC objects, returning -1, 0 or 1.
#[wasm_bindgen(js_name = compareHlc)]
pub fn compare_hlc(a: JsValue, b: JsValue) -> Result<i32, JsValue> {
    let a: Hlc = from_js(&a)?;
    let b: Hlc = from_js(&b)?;
    Ok(a.cmp(&b) as i32)
}

/// The next HLC for a local write, from the highest one seen.
#[wasm_bindgen(js_name = nextHlc)]
pub fn next_hlc(device: &str, last: JsValue, now_ms: f64) -> Result<JsValue, JsValue> {
    let mut clock = HlcClock::new(device);
    if !last.is_null() && !last.is_undefined() {
        clock.observe(&from_js::<Hlc>(&last)?);
    }
    to_js(&clock.tick(now_ms as u64))
}

/// Parses plaintext item JSON and writes it back. Unknown fields, unknown kinds and
/// higher schemas all survive, which is the point.
#[wasm_bindgen(js_name = roundTripItem)]
pub fn round_trip_item(item: JsValue) -> Result<JsValue, JsValue> {
    let item: Item = from_js(&item)?;
    to_js(&item)
}

/// How a client treats an item: `visible`, `read_only`, `deleted` or `hidden`.
#[wasm_bindgen(js_name = itemVisibility)]
pub fn item_visibility(item: JsValue) -> Result<String, JsValue> {
    let item: Item = from_js(&item)?;
    Ok(match item.visibility() {
        Visibility::Visible => "visible",
        Visibility::ReadOnly => "read_only",
        Visibility::Deleted => "deleted",
        Visibility::Hidden => "hidden",
    }
    .to_owned())
}

/// Checks `data` against a known kind, returning it with defaults filled in.
#[wasm_bindgen(js_name = validateItemData)]
pub fn validate_item_data(kind: &str, data: JsValue) -> Result<JsValue, JsValue> {
    let value = from_js(&data)?;
    let typed = ItemData::from_parts(kind, &value).map_err(from_model)?;
    to_js(&typed.to_value().map_err(from_model)?)
}

/// Serializes, pads and encrypts an item with a raw vault key.
#[wasm_bindgen(js_name = sealItem)]
pub fn seal_item_js(
    vault_key: &[u8],
    vault_id: &str,
    item_id: &str,
    item: JsValue,
) -> Result<Uint8Array, JsValue> {
    let key = netkitty_crypto::VaultKey::from_slice(vault_key).map_err(from_crypto)?;
    let item: Item = from_js(&item)?;
    let sealed = seal_item(&key, &parse_uuid(vault_id)?, &parse_uuid(item_id)?, &item)
        .map_err(from_model)?;
    Ok(Uint8Array::from(sealed.as_slice()))
}

/// Decrypts an item with a raw vault key.
#[wasm_bindgen(js_name = openItem)]
pub fn open_item_js(
    vault_key: &[u8],
    vault_id: &str,
    item_id: &str,
    envelope: &[u8],
) -> Result<JsValue, JsValue> {
    let key = netkitty_crypto::VaultKey::from_slice(vault_key).map_err(from_crypto)?;
    let item = open_item(
        &key,
        &parse_uuid(vault_id)?,
        &parse_uuid(item_id)?,
        envelope,
    )
    .map_err(from_model)?;
    to_js(&item)
}
