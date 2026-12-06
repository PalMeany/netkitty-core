//! FIDO2 security keys: `sk-ssh-ed25519@openssh.com` and
//! `sk-ecdsa-sha2-nistp256@openssh.com`.
//!
//! The private half lives on the token. An OpenSSH `*_sk` key file holds only the public
//! key, the application (usually `ssh:`), flags and a key handle that the token turns
//! back into its key, so the file is stored like any other `ssh_key` item. Signing asks
//! the token for a CTAP2 assertion over the data, with the user's touch and, if the token
//! needs it, PIN.
//!
//! [`SecurityKey`] is the token. The `fido2` feature provides one over USB HID on macOS
//! and Linux; tests use a software one. [`SecurityKeyPrompter`] tells the user to touch the
//! key and asks for the PIN.

use core::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use russh::keys::PrivateKey;
use russh::keys::ssh_encoding::Encode;
use russh::keys::ssh_key::private::{self, KeypairData};
use russh::keys::ssh_key::public::{self, EcdsaPublicKey, Ed25519PublicKey};
use russh::keys::ssh_key::{LineEnding, Mpint};
use zeroize::Zeroizing;

use crate::{GeneratedKey, Result, SshError};

/// The application OpenSSH uses for keys it makes.
pub const SK_APPLICATION: &str = "ssh:";
/// Key flag: each signature needs a touch. OpenSSH sets it unless made with
/// `no-touch-required`.
pub const SK_USER_PRESENCE_REQUIRED: u8 = 0x01;
/// Key flag: each signature needs the PIN (`verify-required`).
pub const SK_USER_VERIFICATION_REQUIRED: u8 = 0x04;
/// Key flag: the key is stored on the token (`resident`).
pub const SK_RESIDENT: u8 = 0x20;
/// Tries at a PIN within one signature, before giving up.
const PIN_TRIES: usize = 3;

/// The kinds of security key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkAlgorithm {
    /// `sk-ssh-ed25519@openssh.com`
    Ed25519,
    /// `sk-ecdsa-sha2-nistp256@openssh.com`
    EcdsaP256,
}

/// What the token is asked to sign. The client data hash is SHA-256 of `message`, as
/// OpenSSH computes it.
pub struct AssertionRequest {
    pub algorithm: SkAlgorithm,
    pub application: String,
    pub key_handle: Vec<u8>,
    pub message: Vec<u8>,
    /// Whether the token must see a touch.
    pub user_presence: bool,
    pub pin: Option<Zeroizing<String>>,
}

/// What the token returned. `signature` is as tokens give it: 64 bytes for Ed25519, and
/// an ASN.1 DER `Ecdsa-Sig-Value` for P-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    pub flags: u8,
    pub counter: u32,
    pub signature: Vec<u8>,
}

/// A new credential to make on the token.
pub struct CredentialRequest {
    pub algorithm: SkAlgorithm,
    pub application: String,
    /// Random bytes. The attestation over it is not kept.
    pub challenge: Vec<u8>,
    pub pin: Option<Zeroizing<String>>,
    /// Asks the token to check the PIN when making the key.
    pub user_verification: bool,
}

/// A credential the token made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCredential {
    pub key_handle: Vec<u8>,
    /// 32 bytes for Ed25519, or an uncompressed SEC1 point (65 bytes) for P-256.
    pub public_key: Vec<u8>,
}

impl fmt::Debug for AssertionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssertionRequest")
            .field("algorithm", &self.algorithm)
            .field("application", &self.application)
            .field("user_presence", &self.user_presence)
            .field("pin", &self.pin.is_some())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for CredentialRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialRequest")
            .field("algorithm", &self.algorithm)
            .field("application", &self.application)
            .field("pin", &self.pin.is_some())
            .field("user_verification", &self.user_verification)
            .finish_non_exhaustive()
    }
}

/// Why the token said no.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkError {
    /// No security key is plugged in.
    NoDevice,
    /// More than one is plugged in, and this client does not choose between them.
    MultipleDevices,
    /// The token wants its PIN.
    PinRequired,
    /// The PIN was wrong.
    PinInvalid,
    /// Too many wrong PINs: the token needs a reset, or to be plugged in again.
    PinBlocked,
    /// The key is to check the PIN, but the token has none set.
    PinNotSet,
    /// This token does not hold the key: it was made on another one.
    WrongDevice,
    /// Nobody touched it in time.
    Timeout,
    /// The user declined on the token, or it refused.
    Denied,
    /// The token cannot make this kind of key.
    Unsupported(String),
    /// Anything else, as the token or driver said it.
    Device(String),
}

impl fmt::Display for SkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoDevice => f.write_str("no security key is plugged in"),
            Self::MultipleDevices => {
                f.write_str("more than one security key is plugged in: leave only one")
            }
            Self::PinRequired => f.write_str("the security key needs its PIN"),
            Self::PinInvalid => f.write_str("the security key PIN is wrong"),
            Self::PinBlocked => f.write_str(
                "the security key is locked after too many wrong PINs: unplug it and try \
                 again, or reset it",
            ),
            Self::PinNotSet => f.write_str("the security key has no PIN set"),
            Self::WrongDevice => f.write_str("this security key does not hold the key"),
            Self::Timeout => f.write_str("the security key was not touched in time"),
            Self::Denied => f.write_str("the security key refused"),
            Self::Unsupported(what) => write!(f, "the security key cannot do this: {what}"),
            Self::Device(what) => write!(f, "security key error: {what}"),
        }
    }
}

/// A FIDO2 token. Calls block until the token answers, which includes waiting for a
/// touch, so the core makes them on a blocking thread.
pub trait SecurityKey: Send + Sync {
    fn get_assertion(&self, request: &AssertionRequest)
    -> core::result::Result<Assertion, SkError>;
    fn make_credential(
        &self,
        request: &CredentialRequest,
    ) -> core::result::Result<NewCredential, SkError>;
}

/// Why a token is being used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkPurpose {
    SignIn,
    Generate,
}

/// What a prompt is about, so that a client can word it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkNotice {
    pub purpose: SkPurpose,
    /// For signing in.
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    /// `Some` when signing in to a jump host, counting from 0.
    pub jump_index: Option<u32>,
    /// `SHA256:…` of the key, for signing in.
    pub key_fingerprint: Option<String>,
}

/// The user's side of a token.
#[async_trait]
pub trait SecurityKeyPrompter: Send + Sync {
    /// The token is waiting for a touch. Show it until [`Self::touch_finished`].
    fn touch_needed(&self, notice: &SkNotice);
    fn touch_finished(&self);
    /// The token's PIN, or `None` to cancel. `retry` is true after a wrong one.
    async fn pin(&self, notice: &SkNotice, retry: bool) -> Option<Zeroizing<String>>;
}

/// A token and the way to talk to the user about it. Without a prompter, a token that
/// needs a PIN cannot be used.
#[derive(Clone)]
pub struct SecurityKeys {
    pub device: Arc<dyn SecurityKey>,
    pub prompter: Option<Arc<dyn SecurityKeyPrompter>>,
}

impl fmt::Debug for SecurityKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityKeys")
            .field("prompter", &self.prompter.is_some())
            .finish_non_exhaustive()
    }
}

/// Whether a key's private half is on a token.
pub fn is_security_key(key: &PrivateKey) -> bool {
    matches!(
        key.key_data(),
        KeypairData::SkEd25519(_) | KeypairData::SkEcdsaSha2NistP256(_)
    )
}

/// The parts of a `*_sk` key that signing needs.
struct SkParts {
    algorithm: SkAlgorithm,
    application: String,
    flags: u8,
    key_handle: Vec<u8>,
}

fn sk_parts(key: &PrivateKey) -> Option<SkParts> {
    match key.key_data() {
        KeypairData::SkEd25519(sk) => Some(SkParts {
            algorithm: SkAlgorithm::Ed25519,
            application: sk.public().application().to_owned(),
            flags: sk.flags(),
            key_handle: sk.key_handle().to_vec(),
        }),
        KeypairData::SkEcdsaSha2NistP256(sk) => Some(SkParts {
            algorithm: SkAlgorithm::EcdsaP256,
            application: sk.public().application().to_owned(),
            flags: sk.flags(),
            key_handle: sk.key_handle().to_vec(),
        }),
        _ => None,
    }
}

fn device_error(error: SkError) -> SshError {
    SshError::SecurityKey(error.to_string())
}

/// Reads one DER length.
fn der_length(input: &mut &[u8]) -> Option<usize> {
    let (&first, rest) = input.split_first()?;
    *input = rest;
    match first {
        0..=0x7f => Some(usize::from(first)),
        0x81 => {
            let (&length, rest) = input.split_first()?;
            *input = rest;
            Some(usize::from(length))
        }
        _ => None,
    }
}

fn der_integer<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (&tag, rest) = input.split_first()?;
    if tag != 0x02 {
        return None;
    }
    *input = rest;
    let length = der_length(input)?;
    if length == 0 || length > input.len() {
        return None;
    }
    let (value, rest) = input.split_at(length);
    *input = rest;
    Some(value)
}

/// `r` and `s` of an ASN.1 DER `Ecdsa-Sig-Value`, each at most 32 bytes once leading zeros
/// are dropped.
fn ecdsa_der_to_parts(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut input = der;
    let (&tag, rest) = input.split_first()?;
    if tag != 0x30 {
        return None;
    }
    input = rest;
    let length = der_length(&mut input)?;
    if length != input.len() {
        return None;
    }
    let r = der_integer(&mut input)?;
    let s = der_integer(&mut input)?;
    if !input.is_empty() {
        return None;
    }
    let trim = |value: &[u8]| {
        let start = value
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(value.len());
        let trimmed = value[start..].to_vec();
        (trimmed.len() <= 32 && !trimmed.is_empty()).then_some(trimmed)
    };
    Some((trim(r)?, trim(s)?))
}

/// The SSH signature blob for a token's assertion: the algorithm name, the signature,
/// then the flags and counter the token signed over.
pub fn sk_signature_blob(algorithm: SkAlgorithm, assertion: &Assertion) -> Result<Vec<u8>> {
    let invalid = |what: &str| SshError::SecurityKey(format!("the token returned {what}"));
    let encoding = |_| SshError::SecurityKey("could not encode the signature".to_owned());
    let mut blob = Vec::new();
    match algorithm {
        SkAlgorithm::Ed25519 => {
            if assertion.signature.len() != 64 {
                return Err(invalid("an Ed25519 signature of the wrong length"));
            }
            "sk-ssh-ed25519@openssh.com"
                .encode(&mut blob)
                .map_err(encoding)?;
            assertion.signature.encode(&mut blob).map_err(encoding)?;
        }
        SkAlgorithm::EcdsaP256 => {
            let (r, s) = ecdsa_der_to_parts(&assertion.signature)
                .ok_or_else(|| invalid("an ECDSA signature that does not parse"))?;
            let mut inner = Vec::new();
            Mpint::from_positive_bytes(&r)
                .encode(&mut inner)
                .map_err(encoding)?;
            Mpint::from_positive_bytes(&s)
                .encode(&mut inner)
                .map_err(encoding)?;
            "sk-ecdsa-sha2-nistp256@openssh.com"
                .encode(&mut blob)
                .map_err(encoding)?;
            inner.encode(&mut blob).map_err(encoding)?;
        }
    }
    blob.push(assertion.flags);
    blob.extend_from_slice(&assertion.counter.to_be_bytes());
    Ok(blob)
}

/// Runs one token call on a blocking thread.
async fn on_token<T: Send + 'static>(
    work: impl FnOnce() -> core::result::Result<T, SkError> + Send + 'static,
) -> core::result::Result<T, SkError> {
    tokio::task::spawn_blocking(move || {
        // A driver that panics, such as on a USB stack it cannot open, is one more error.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
            .unwrap_or_else(|_| Err(SkError::Device("the USB driver failed".to_owned())))
    })
    .await
    .unwrap_or_else(|_| Err(SkError::Device("the token call stopped".to_owned())))
}

impl SecurityKeys {
    async fn ask_pin(&self, notice: &SkNotice, retry: bool) -> Result<Zeroizing<String>> {
        let Some(prompter) = &self.prompter else {
            return Err(SshError::SecurityKey(
                "the security key needs its PIN, and this app has no way to ask for it".to_owned(),
            ));
        };
        prompter
            .pin(notice, retry)
            .await
            .ok_or(SshError::AuthCancelled)
    }

    /// Calls the token, asking for a touch, and for the PIN when the token wants it or
    /// `pin_first` says it will. A cancelled PIN prompt is [`SshError::AuthCancelled`].
    async fn with_pin<T, F>(&self, notice: &SkNotice, pin_first: bool, call: F) -> Result<T>
    where
        T: Send + 'static,
        F: Fn(Option<Zeroizing<String>>) -> core::result::Result<T, SkError>
            + Send
            + Sync
            + 'static,
    {
        let call = Arc::new(call);
        let mut pin = if pin_first {
            Some(self.ask_pin(notice, false).await?)
        } else {
            None
        };
        let mut tries = 0;
        loop {
            if let Some(prompter) = &self.prompter {
                prompter.touch_needed(notice);
            }
            let attempt = {
                let call = call.clone();
                let pin = pin.clone();
                on_token(move || call(pin)).await
            };
            if let Some(prompter) = &self.prompter {
                prompter.touch_finished();
            }
            match attempt {
                Ok(value) => return Ok(value),
                Err(SkError::PinRequired) if pin.is_none() => {
                    pin = Some(self.ask_pin(notice, false).await?);
                }
                Err(SkError::PinInvalid) if tries + 1 < PIN_TRIES => {
                    tries += 1;
                    pin = Some(self.ask_pin(notice, true).await?);
                }
                Err(error) => return Err(device_error(error)),
            }
        }
    }

    /// Signs `message` with a `*_sk` key, returning the SSH signature blob.
    pub(crate) async fn sign(
        &self,
        key: &PrivateKey,
        message: Vec<u8>,
        notice: &SkNotice,
    ) -> Result<Vec<u8>> {
        let parts = sk_parts(key).ok_or(SshError::InvalidKey)?;
        let device = self.device.clone();
        let algorithm = parts.algorithm;
        let pin_first = parts.flags & SK_USER_VERIFICATION_REQUIRED != 0;
        let user_presence = parts.flags & SK_USER_PRESENCE_REQUIRED != 0;
        let assertion = self
            .with_pin(notice, pin_first, move |pin| {
                device.get_assertion(&AssertionRequest {
                    algorithm,
                    application: parts.application.clone(),
                    key_handle: parts.key_handle.clone(),
                    message: message.clone(),
                    user_presence,
                    pin,
                })
            })
            .await?;
        if user_presence && assertion.flags & SK_USER_PRESENCE_REQUIRED == 0 {
            return Err(SshError::SecurityKey(
                "the security key signed without a touch".to_owned(),
            ));
        }
        sk_signature_blob(algorithm, &assertion)
    }

    /// Makes a new key on the token and returns it as an OpenSSH `*_sk` key file. With
    /// `require_pin`, the token checks the PIN when making it and on every use.
    pub async fn generate(
        &self,
        algorithm: SkAlgorithm,
        require_pin: bool,
        comment: &str,
    ) -> Result<GeneratedKey> {
        let mut challenge = vec![0u8; 32];
        getrandom::fill(&mut challenge)
            .map_err(|_| SshError::SecurityKey("no randomness for the challenge".to_owned()))?;
        let notice = SkNotice {
            purpose: SkPurpose::Generate,
            host: None,
            port: None,
            username: None,
            jump_index: None,
            key_fingerprint: None,
        };
        let device = self.device.clone();
        let credential = self
            .with_pin(&notice, require_pin, move |pin| {
                device.make_credential(&CredentialRequest {
                    algorithm,
                    application: SK_APPLICATION.to_owned(),
                    challenge: challenge.clone(),
                    pin,
                    user_verification: require_pin,
                })
            })
            .await?;
        let mut flags = SK_USER_PRESENCE_REQUIRED;
        if require_pin {
            flags |= SK_USER_VERIFICATION_REQUIRED;
        }
        sk_key_file(
            algorithm,
            &credential.public_key,
            SK_APPLICATION,
            flags,
            &credential.key_handle,
            comment,
        )
    }
}

/// An OpenSSH `*_sk` private key file for a credential on a token. The file holds no
/// secret of its own: the token does.
pub fn sk_key_file(
    algorithm: SkAlgorithm,
    public_key: &[u8],
    application: &str,
    flags: u8,
    key_handle: &[u8],
    comment: &str,
) -> Result<GeneratedKey> {
    let invalid = |what: &str| SshError::SecurityKey(format!("the token returned {what}"));
    let keypair = match algorithm {
        SkAlgorithm::Ed25519 => {
            let bytes: [u8; 32] = public_key
                .try_into()
                .map_err(|_| invalid("an Ed25519 key of the wrong length"))?;
            let public = public::SkEd25519::new(Ed25519PublicKey(bytes), application);
            KeypairData::SkEd25519(
                private::SkEd25519::new(public, flags, key_handle.to_vec())
                    .map_err(|_| invalid("a key handle longer than 255 bytes"))?,
            )
        }
        SkAlgorithm::EcdsaP256 => {
            let EcdsaPublicKey::NistP256(point) = EcdsaPublicKey::from_sec1_bytes(public_key)
                .map_err(|_| invalid("a P-256 key that does not parse"))?
            else {
                return Err(invalid("a key on another curve"));
            };
            let public = public::SkEcdsaSha2NistP256::new(point, application);
            KeypairData::SkEcdsaSha2NistP256(
                private::SkEcdsaSha2NistP256::new(public, flags, key_handle.to_vec())
                    .map_err(|_| invalid("a key handle longer than 255 bytes"))?,
            )
        }
    };
    let key = PrivateKey::new(keypair, comment).map_err(|_| SshError::InvalidKey)?;
    let private_openssh = key
        .to_openssh(LineEnding::LF)
        .map_err(|_| SshError::InvalidKey)?;
    Ok(GeneratedKey {
        info: crate::keys::key_info(&key)?,
        private_openssh: Zeroizing::new(private_openssh.to_string()),
    })
}

/// Signs sign-in requests with a token, for russh.
pub(crate) struct SkSigner<'a> {
    pub keys: &'a SecurityKeys,
    pub key: &'a PrivateKey,
    pub notice: SkNotice,
}

/// Why a token signature failed, for russh.
#[derive(Debug)]
pub(crate) enum SkSignError {
    Send,
    Sign(SshError),
}

impl From<russh::SendError> for SkSignError {
    fn from(_: russh::SendError) -> Self {
        Self::Send
    }
}

impl russh::Signer for SkSigner<'_> {
    type Error = SkSignError;

    #[allow(clippy::manual_async_fn)]
    fn auth_sign(
        &mut self,
        _key: &russh::keys::agent::AgentIdentity,
        _hash_alg: Option<russh::keys::HashAlg>,
        mut to_sign: Vec<u8>,
    ) -> impl Future<Output = core::result::Result<Vec<u8>, Self::Error>> + Send {
        async move {
            let blob = self
                .keys
                .sign(self.key, to_sign.clone(), &self.notice)
                .await
                .map_err(SkSignError::Sign)?;
            blob.encode(&mut to_sign)
                .map_err(|_| SkSignError::Sign(SshError::InvalidKey))?;
            Ok(to_sign)
        }
    }
}

/// A token over USB HID, through the `ctap-hid-fido2` crate. The only token plugged in
/// is used.
#[cfg(all(feature = "fido2", any(target_os = "macos", target_os = "linux")))]
pub use hid::HidSecurityKey;

#[cfg(all(feature = "fido2", any(target_os = "macos", target_os = "linux")))]
mod hid {
    use ctap_hid_fido2::fidokey::{
        CredentialSupportedKeyType, GetAssertionArgsBuilder, MakeCredentialArgsBuilder,
    };
    use ctap_hid_fido2::{FidoKeyHid, FidoKeyHidFactory, LibCfg};

    use super::{
        Assertion, AssertionRequest, CredentialRequest, NewCredential, SecurityKey, SkAlgorithm,
        SkError,
    };

    /// A FIDO2 token on USB.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct HidSecurityKey;

    fn config() -> LibCfg {
        let mut config = LibCfg::init();
        // Nothing goes to stdout from a library.
        config.enable_log = false;
        config.enable_keep_alive_msg = false;
        config.keep_alive_msg = String::new();
        config
    }

    fn open() -> Result<FidoKeyHid, SkError> {
        match ctap_hid_fido2::get_fidokey_devices().len() {
            0 => return Err(SkError::NoDevice),
            1 => {}
            _ => return Err(SkError::MultipleDevices),
        }
        FidoKeyHidFactory::create(&config()).map_err(|error| classify(&error.to_string()))
    }

    /// The crate reports CTAP status codes as text that starts with the code.
    fn classify(message: &str) -> SkError {
        let has = |code: &str| message.contains(code);
        if has("CTAP2_ERR_PIN_REQUIRED") || has("CTAP2_ERR_PUAT_REQUIRED") {
            SkError::PinRequired
        } else if has("CTAP2_ERR_PIN_INVALID") {
            SkError::PinInvalid
        } else if has("CTAP2_ERR_PIN_BLOCKED") || has("CTAP2_ERR_PIN_AUTH_BLOCKED") {
            SkError::PinBlocked
        } else if has("CTAP2_ERR_PIN_NOT_SET") {
            SkError::PinNotSet
        } else if has("CTAP2_ERR_NO_CREDENTIALS") {
            SkError::WrongDevice
        } else if has("CTAP2_ERR_USER_ACTION_TIMEOUT") || has("CTAP2_ERR_ACTION_TIMEOUT") {
            SkError::Timeout
        } else if has("CTAP2_ERR_OPERATION_DENIED") || has("CTAP2_ERR_NOT_ALLOWED") {
            SkError::Denied
        } else if has("CTAP2_ERR_UNSUPPORTED_ALGORITHM") {
            SkError::Unsupported("this key type".to_owned())
        } else if has("not found") {
            SkError::NoDevice
        } else {
            SkError::Device(message.chars().take(200).collect())
        }
    }

    impl SecurityKey for HidSecurityKey {
        fn get_assertion(&self, request: &AssertionRequest) -> Result<Assertion, SkError> {
            let device = open()?;
            let builder = GetAssertionArgsBuilder::new(&request.application, &request.message)
                .credential_id(&request.key_handle);
            let builder = match &request.pin {
                Some(pin) => builder.pin(pin),
                None => builder.without_pin_and_uv(),
            };
            let builder = if request.user_presence {
                builder
            } else {
                builder.without_up()
            };
            let assertions = device
                .get_assertion_with_args(&builder.build())
                .map_err(|error| classify(&error.to_string()))?;
            let assertion = assertions
                .into_iter()
                .next()
                .ok_or_else(|| SkError::Device("no assertion".to_owned()))?;
            let auth_data = &assertion.auth_data;
            if auth_data.len() < 37 {
                return Err(SkError::Device("short authenticator data".to_owned()));
            }
            Ok(Assertion {
                flags: auth_data[32],
                counter: u32::from_be_bytes([
                    auth_data[33],
                    auth_data[34],
                    auth_data[35],
                    auth_data[36],
                ]),
                signature: assertion.signature,
            })
        }

        fn make_credential(&self, request: &CredentialRequest) -> Result<NewCredential, SkError> {
            let device = open()?;
            let key_type = match request.algorithm {
                SkAlgorithm::Ed25519 => CredentialSupportedKeyType::Ed25519,
                SkAlgorithm::EcdsaP256 => CredentialSupportedKeyType::Ecdsa256,
            };
            let builder = MakeCredentialArgsBuilder::new(&request.application, &request.challenge)
                .key_type(key_type);
            let builder = match &request.pin {
                Some(pin) => builder.pin(pin),
                None => builder.without_pin_and_uv(),
            };
            let attestation = device
                .make_credential_with_args(&builder.build())
                .map_err(|error| classify(&error.to_string()))?;
            Ok(NewCredential {
                key_handle: attestation.credential_descriptor.id,
                public_key: attestation.credential_publickey.der,
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn ctap_status_text_maps_to_errors() {
            assert_eq!(
                classify("0x36 CTAP2_ERR_PIN_REQUIRED  PIN is required"),
                SkError::PinRequired
            );
            assert_eq!(classify("0x31 CTAP2_ERR_PIN_INVALID"), SkError::PinInvalid);
            assert_eq!(
                classify("0x2E CTAP2_ERR_NO_CREDENTIALS"),
                SkError::WrongDevice
            );
            assert_eq!(classify("FIDO device not found."), SkError::NoDevice);
            assert!(matches!(classify("weird"), SkError::Device(_)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_der_becomes_two_trimmed_integers() {
        let mut r = vec![0x00, 0x80];
        r.extend([1u8; 31]);
        let s = vec![0x00, 0x00, 0x05];
        let mut der = vec![0x30, 0];
        der.extend([0x02, r.len() as u8]);
        der.extend(&r);
        der.extend([0x02, s.len() as u8]);
        der.extend(&s);
        der[1] = (der.len() - 2) as u8;
        let (got_r, got_s) = ecdsa_der_to_parts(&der).unwrap();
        assert_eq!(got_r, r[1..]);
        assert_eq!(got_s, [5]);
        for broken in [
            &der[..der.len() - 1],
            &[0x31, 0x00][..],
            &[0x30, 0x02, 0x02, 0x00][..],
        ] {
            assert!(ecdsa_der_to_parts(broken).is_none());
        }
        let mut long = der.clone();
        long.push(0);
        assert!(ecdsa_der_to_parts(&long).is_none(), "trailing bytes");
    }

    #[test]
    fn the_blob_carries_flags_and_counter() {
        let assertion = Assertion {
            flags: 0x05,
            counter: 0x0102_0304,
            signature: vec![7; 64],
        };
        let blob = sk_signature_blob(SkAlgorithm::Ed25519, &assertion).unwrap();
        assert!(blob.ends_with(&[0x05, 1, 2, 3, 4]));
        assert_eq!(&blob[4..30], b"sk-ssh-ed25519@openssh.com");
        let short = Assertion {
            signature: vec![7; 63],
            ..assertion
        };
        assert!(sk_signature_blob(SkAlgorithm::Ed25519, &short).is_err());
    }

    #[test]
    fn key_files_round_trip_and_name_their_kind() {
        let ed = sk_key_file(
            SkAlgorithm::Ed25519,
            &[9; 32],
            "ssh:",
            0x01,
            &[1, 2, 3],
            "c",
        )
        .unwrap();
        assert_eq!(ed.info.algorithm, "sk-ed25519");
        assert!(
            ed.info
                .public_openssh
                .starts_with("sk-ssh-ed25519@openssh.com ")
        );
        let parsed = PrivateKey::from_openssh(ed.private_openssh.as_str()).unwrap();
        assert!(is_security_key(&parsed));
        let parts = sk_parts(&parsed).unwrap();
        assert_eq!(
            (parts.flags, parts.key_handle, parts.application.as_str()),
            (0x01, vec![1, 2, 3], "ssh:")
        );
        assert!(sk_key_file(SkAlgorithm::Ed25519, &[9; 31], "ssh:", 1, &[1], "c").is_err());
        assert!(sk_key_file(SkAlgorithm::EcdsaP256, &[4; 64], "ssh:", 1, &[1], "c").is_err());
    }
}
