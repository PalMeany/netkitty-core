//! Signing in: publickey, then password, then keyboard-interactive, as far as the server
//! offers them.
//!
//! A saved secret is sent at most once, and an answer the server rejected is never sent
//! again. Answers exist only in [`Zeroizing`] buffers up to the point they go to russh.

use core::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse, Prompt};
use russh::{Disconnect, MethodKind, MethodSet};
use zeroize::Zeroizing;

use crate::handler::ClientHandler;
use crate::sk::{self, SecurityKeys};
use crate::{Result, SshError, keys};

/// Rounds in one keyboard-interactive exchange, so a server cannot keep the client busy
/// with rounds that need no answer.
const MAX_ROUNDS: usize = 32;
/// Keyboard-interactive exchanges in one sign-in. More than one needs a partial success
/// or a rejected saved password, and a user behind every answer.
const MAX_EXCHANGES: usize = 4;

/// A way of signing in that this client can use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthKind {
    PublicKey,
    Password,
    KeyboardInteractive,
}

impl AuthKind {
    fn from_method(method: MethodKind) -> Option<Self> {
        match method {
            MethodKind::PublicKey => Some(Self::PublicKey),
            MethodKind::Password => Some(Self::Password),
            MethodKind::KeyboardInteractive => Some(Self::KeyboardInteractive),
            _ => None,
        }
    }
}

impl fmt::Display for AuthKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PublicKey => "publickey",
            Self::Password => "password",
            Self::KeyboardInteractive => "keyboard-interactive",
        })
    }
}

/// A private key in OpenSSH format, and its passphrase. Wiped on drop.
pub struct KeyCredential {
    pub private_openssh: Zeroizing<String>,
    pub passphrase: Option<Zeroizing<String>>,
    /// An OpenSSH user certificate for this key (`*-cert.pub`), tried before the plain
    /// key. One that does not parse or is for another key is ignored.
    pub certificate: Option<String>,
}

/// What an identity has saved. Either may be missing, since [`AuthPrompter`] can ask for
/// what a server wants. Wiped on drop.
#[derive(Default)]
pub struct Credentials {
    pub key: Option<KeyCredential>,
    pub password: Option<Zeroizing<String>>,
}

impl fmt::Debug for KeyCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyCredential")
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("key", &self.key.is_some())
            .field("password", &self.password.is_some())
            .finish()
    }
}

/// What a prompt is for, so that a client can word it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptKind {
    /// The `password` method, for an identity with no saved password.
    Password,
    /// One round of `keyboard-interactive`.
    KeyboardInteractive,
}

/// One question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptField {
    pub text: String,
    /// When false, the answer is a secret and must not show as it is typed.
    pub echo: bool,
}

/// Questions for the user, which take one answer each. For keyboard-interactive, `name`,
/// `instructions` and the field text come from the server: they are untrusted, and may
/// be empty. `fields` is empty when a round only has something to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptRequest {
    pub kind: PromptKind,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub name: String,
    pub instructions: String,
    pub fields: Vec<PromptField>,
    /// `Some` when signing in to a jump host, counting from 0 for the one dialled first,
    /// and `None` for the destination.
    pub jump_index: Option<u32>,
}

/// Asks the user whatever authentication needs.
#[async_trait]
pub trait AuthPrompter: Send + Sync {
    /// Returns one answer per field, in order. `None` cancels, which closes the
    /// connection and fails with [`SshError::AuthCancelled`].
    async fn prompt(&self, request: PromptRequest) -> Option<Vec<Zeroizing<String>>>;
}

/// Where the sign-in is going, for prompts.
pub(crate) struct Target {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub jump_index: Option<u32>,
}

/// Runs the whole sign-in. Every error leaves the connection unusable, and the caller
/// drops it.
pub(crate) async fn authenticate(
    handle: &mut client::Handle<ClientHandler>,
    target: Target,
    credentials: Credentials,
    prompter: &dyn AuthPrompter,
    security_keys: Option<&SecurityKeys>,
) -> Result<()> {
    let mut walk = Walk {
        handle,
        target,
        prompter,
        security_keys,
        attempted: Vec::new(),
        offered: Vec::new(),
        key_error: None,
    };
    match walk.run(credentials).await {
        Err(SshError::AuthCancelled) => {
            // The connection is abandoned either way, so a failed goodbye changes nothing.
            let _ = walk
                .handle
                .disconnect(Disconnect::AuthCancelledByUser, "", "en")
                .await;
            Err(SshError::AuthCancelled)
        }
        // Servers hang up after too many failures, which is one more failure.
        Err(SshError::SessionClosed) if !walk.attempted.is_empty() => Err(walk.exhausted()),
        other => other,
    }
}

struct Walk<'a> {
    handle: &'a mut client::Handle<ClientHandler>,
    target: Target,
    prompter: &'a dyn AuthPrompter,
    security_keys: Option<&'a SecurityKeys>,
    attempted: Vec<AuthKind>,
    offered: Vec<AuthKind>,
    /// Why a saved key could not be used, which matters only if nothing else works.
    key_error: Option<SshError>,
}

/// How keyboard-interactive stands in a sign-in.
struct Interactive {
    exchanges: usize,
    open: bool,
    /// Whether the saved password may fill in the next first round.
    may_fill: bool,
}

fn offers(methods: &MethodSet, method: MethodKind) -> bool {
    methods.contains(&method)
}

/// RFC 4256 lets a client answer a round with no prompts and nothing to show unprompted.
fn nothing_to_show(name: &str, instructions: &str, prompts: &[Prompt]) -> bool {
    prompts.is_empty() && name.is_empty() && instructions.is_empty()
}

fn connection_lost(error: russh::Error) -> SshError {
    match error {
        russh::Error::RecvError => SshError::SessionClosed,
        other => other.into(),
    }
}

impl Walk<'_> {
    async fn run(&mut self, credentials: Credentials) -> Result<()> {
        // A saved password goes out once, whichever method carries it. Taken here, it
        // cannot reach a server a second time: a later prompt goes to the user.
        let Credentials {
            mut key,
            mut password,
        } = credentials;
        // `none` is how a client learns the methods, and sshd does not count it as a
        // failed attempt.
        let username = self.target.username.as_str();
        let mut methods = match self.handle.authenticate_none(username).await? {
            AuthResult::Success => return Ok(()),
            AuthResult::Failure {
                remaining_methods, ..
            } => remaining_methods,
        };
        self.note_offered(&methods);

        let mut password_tried = false;
        let mut interactive = Interactive {
            exchanges: 0,
            open: true,
            may_fill: password.is_some(),
        };
        loop {
            let result = if offers(&methods, MethodKind::PublicKey)
                && let Some(credential) = key.take()
            {
                match self.try_key(credential).await? {
                    Some(result) => result,
                    None => continue,
                }
            } else if offers(&methods, MethodKind::Password) && !password_tried {
                password_tried = true;
                // Rejected, it is no good here either. Accepted with more to do, what
                // comes next is a second factor rather than the same password.
                interactive.may_fill = false;
                let saved = password.take();
                self.try_password(saved.as_ref()).await?
            } else if offers(&methods, MethodKind::KeyboardInteractive) && interactive.open {
                let saved = password.as_ref().filter(|_| interactive.may_fill);
                let (result, sent_saved) = self.keyboard_interactive(saved).await?;
                if sent_saved {
                    password = None;
                }
                let accepted = matches!(
                    result,
                    AuthResult::Failure {
                        partial_success: true,
                        ..
                    }
                );
                interactive.exchanges += 1;
                interactive.may_fill = false;
                // A rejected user answer ends here. A rejected saved password earns the
                // user one turn, since that prompt may have been for a one-time code.
                interactive.open =
                    (accepted || sent_saved) && interactive.exchanges < MAX_EXCHANGES;
                result
            } else {
                return Err(self.exhausted());
            };
            match result {
                AuthResult::Success => return Ok(()),
                AuthResult::Failure {
                    remaining_methods, ..
                } => {
                    self.note_offered(&remaining_methods);
                    methods = remaining_methods;
                }
            }
        }
    }

    fn note_offered(&mut self, methods: &MethodSet) {
        for kind in methods.iter().copied().filter_map(AuthKind::from_method) {
            if !self.offered.contains(&kind) {
                self.offered.push(kind);
            }
        }
    }

    fn note_attempt(&mut self, kind: AuthKind) {
        if !self.attempted.contains(&kind) {
            self.attempted.push(kind);
        }
    }

    /// The error for running out of methods. A key that could not be read is the whole
    /// story when nothing else was tried.
    fn exhausted(&mut self) -> SshError {
        let key_error = self.key_error.take();
        match key_error {
            Some(error) if self.attempted.is_empty() => error,
            // Says what to do about the token, which a bare failure would not.
            Some(error @ SshError::SecurityKey(_)) => error,
            other => SshError::AuthFailed {
                attempted: core::mem::take(&mut self.attempted),
                offered: core::mem::take(&mut self.offered),
                key_unusable: other.is_some(),
            },
        }
    }

    /// `None` when the key cannot be read, which leaves the other methods to try. A key
    /// with a certificate signs in with the certificate first, and with the plain key if
    /// the server turns the certificate down, as OpenSSH does.
    async fn try_key(&mut self, credential: KeyCredential) -> Result<Option<AuthResult>> {
        let passphrase = credential.passphrase.as_ref().map(|text| text.as_str());
        let key = match keys::parse_key(&credential.private_openssh, passphrase) {
            Ok(key) => Arc::new(key),
            Err(error) => {
                self.key_error = Some(error);
                return Ok(None);
            }
        };
        if sk::is_security_key(&key) {
            return self
                .try_security_key(&key, credential.certificate.as_deref())
                .await;
        }
        self.note_attempt(AuthKind::PublicKey);
        let rsa_hash = if key.algorithm().is_rsa() {
            self.handle.best_supported_rsa_hash().await?
        } else {
            None
        };
        let username = self.target.username.clone();
        let certificate = credential
            .certificate
            .as_deref()
            .and_then(|text| keys::parse_certificate(text).ok())
            .filter(|certificate| certificate.public_key() == key.public_key().key_data());
        if let Some(certificate) = certificate {
            let mut signer = keys::LocalSigner(key.clone());
            let result = self
                .handle
                .authenticate_certificate_with(
                    username.as_str(),
                    certificate,
                    rsa_hash.flatten(),
                    &mut signer,
                )
                .await;
            match result {
                Ok(AuthResult::Success) => return Ok(Some(AuthResult::Success)),
                Ok(
                    failure @ AuthResult::Failure {
                        partial_success: true,
                        ..
                    },
                ) => return Ok(Some(failure)),
                Ok(failure @ AuthResult::Failure { .. }) => {
                    let AuthResult::Failure {
                        remaining_methods, ..
                    } = &failure
                    else {
                        unreachable!("matched above");
                    };
                    if !offers(remaining_methods, MethodKind::PublicKey) {
                        return Ok(Some(failure));
                    }
                }
                Err(russh::AgentAuthError::Send(_)) => return Err(SshError::SessionClosed),
                // Signing failed here, so the plain key is all there is.
                Err(russh::AgentAuthError::Key(_)) => {}
            }
        }
        let signed = keys::with_hash(key, rsa_hash);
        Ok(Some(
            self.handle
                .authenticate_publickey(username.as_str(), signed)
                .await?,
        ))
    }

    /// Signs in with a key whose private half is on a FIDO2 token: the certificate first,
    /// if there is one for it, then the key. `None` when the token cannot be used, which
    /// leaves the other methods to try and keeps the reason.
    async fn try_security_key(
        &mut self,
        key: &russh::keys::PrivateKey,
        certificate: Option<&str>,
    ) -> Result<Option<AuthResult>> {
        let Some(keys) = self.security_keys else {
            self.key_error = Some(SshError::SecurityKey(
                "this key is on a FIDO2 security key, which this build cannot use".to_owned(),
            ));
            return Ok(None);
        };
        self.note_attempt(AuthKind::PublicKey);
        let username = self.target.username.clone();
        let mut signer = sk::SkSigner {
            keys,
            key,
            notice: sk::SkNotice {
                purpose: sk::SkPurpose::SignIn,
                host: Some(self.target.host.clone()),
                port: Some(self.target.port),
                username: Some(username.clone()),
                jump_index: self.target.jump_index,
                key_fingerprint: Some(
                    key.public_key()
                        .fingerprint(russh::keys::HashAlg::Sha256)
                        .to_string(),
                ),
            },
        };
        let certificate = certificate
            .and_then(|text| keys::parse_certificate(text).ok())
            .filter(|certificate| certificate.public_key() == key.public_key().key_data());
        let result = match certificate {
            Some(certificate) => {
                let first = self
                    .handle
                    .authenticate_certificate_with(
                        username.as_str(),
                        certificate,
                        None,
                        &mut signer,
                    )
                    .await;
                match first {
                    Ok(AuthResult::Failure {
                        ref remaining_methods,
                        partial_success: false,
                    }) if offers(remaining_methods, MethodKind::PublicKey) => {
                        self.handle
                            .authenticate_publickey_with(
                                username.as_str(),
                                key.public_key().clone(),
                                None,
                                &mut signer,
                            )
                            .await
                    }
                    other => other,
                }
            }
            None => {
                self.handle
                    .authenticate_publickey_with(
                        username.as_str(),
                        key.public_key().clone(),
                        None,
                        &mut signer,
                    )
                    .await
            }
        };
        match result {
            Ok(result) => Ok(Some(result)),
            Err(sk::SkSignError::Send) => Err(SshError::SessionClosed),
            Err(sk::SkSignError::Sign(SshError::AuthCancelled)) => Err(SshError::AuthCancelled),
            Err(sk::SkSignError::Sign(error)) => {
                self.key_error = Some(error);
                Ok(None)
            }
        }
    }

    async fn try_password(&mut self, saved: Option<&Zeroizing<String>>) -> Result<AuthResult> {
        let typed;
        let password = match saved {
            Some(password) => password,
            None => {
                let field = PromptField {
                    text: "Password:".to_owned(),
                    echo: false,
                };
                let (name, instructions) = (String::new(), String::new());
                let mut answers = self
                    .ask(PromptKind::Password, name, instructions, vec![field])
                    .await?;
                typed = answers.remove(0);
                &typed
            }
        };
        self.note_attempt(AuthKind::Password);
        let username = self.target.username.as_str();
        Ok(self
            .handle
            .authenticate_password(username, password.as_str())
            .await?)
    }

    /// One exchange, returning how it ended and whether the saved password went out in
    /// it. `saved` answers the first round when that is exactly one hidden prompt, and
    /// nothing else: anything echoed is not asking for a password.
    async fn keyboard_interactive(
        &mut self,
        saved: Option<&Zeroizing<String>>,
    ) -> Result<(AuthResult, bool)> {
        self.note_attempt(AuthKind::KeyboardInteractive);
        let username = self.target.username.as_str();
        let mut reply = self
            .handle
            .authenticate_keyboard_interactive_start(username, None::<String>)
            .await
            .map_err(connection_lost)?;
        let mut sent_saved = false;
        for round in 0..MAX_ROUNDS {
            let (name, instructions, prompts) = match reply {
                KeyboardInteractiveAuthResponse::Success => {
                    return Ok((AuthResult::Success, sent_saved));
                }
                KeyboardInteractiveAuthResponse::Failure {
                    remaining_methods,
                    partial_success,
                } => {
                    let result = AuthResult::Failure {
                        remaining_methods,
                        partial_success,
                    };
                    return Ok((result, sent_saved));
                }
                KeyboardInteractiveAuthResponse::InfoRequest {
                    name,
                    instructions,
                    prompts,
                } => (name, instructions, prompts),
            };
            let hidden_question = matches!(prompts.as_slice(), [only] if !only.echo);
            let responses = match saved {
                Some(password) if round == 0 && hidden_question => {
                    sent_saved = true;
                    vec![password.as_str().to_owned()]
                }
                _ if nothing_to_show(&name, &instructions, &prompts) => Vec::new(),
                _ => {
                    let fields = prompts
                        .into_iter()
                        .map(|prompt| PromptField {
                            text: prompt.prompt,
                            echo: prompt.echo,
                        })
                        .collect();
                    self.ask(PromptKind::KeyboardInteractive, name, instructions, fields)
                        .await?
                        .iter_mut()
                        .map(|answer| core::mem::take(&mut **answer))
                        .collect()
                }
            };
            reply = self
                .handle
                .authenticate_keyboard_interactive_respond(responses)
                .await
                .map_err(connection_lost)?;
        }
        Err(SshError::Protocol(
            "too many keyboard-interactive rounds".to_owned(),
        ))
    }

    async fn ask(
        &self,
        kind: PromptKind,
        name: String,
        instructions: String,
        fields: Vec<PromptField>,
    ) -> Result<Vec<Zeroizing<String>>> {
        let expected = fields.len();
        let request = PromptRequest {
            kind,
            host: self.target.host.clone(),
            port: self.target.port,
            username: self.target.username.clone(),
            name,
            instructions,
            fields,
            jump_index: self.target.jump_index,
        };
        let answers = self
            .prompter
            .prompt(request)
            .await
            .ok_or(SshError::AuthCancelled)?;
        if answers.len() != expected {
            return Err(SshError::PromptMismatch {
                expected,
                got: answers.len(),
            });
        }
        Ok(answers)
    }
}
