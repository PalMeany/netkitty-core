use thiserror::Error;

use crate::auth::AuthKind;
use crate::known_hosts::HostKeyChanged;

pub type Result<T> = core::result::Result<T, SshError>;

fn names(kinds: &[AuthKind]) -> String {
    if kinds.is_empty() {
        return "nothing".to_owned();
    }
    let names: Vec<String> = kinds.iter().map(AuthKind::to_string).collect();
    names.join(", ")
}

/// Errors never carry passwords, prompt answers or key material.
#[derive(Debug, Error)]
pub enum SshError {
    #[error("could not connect: {0}")]
    Connect(String),
    #[error("timed out connecting")]
    ConnectTimeout,
    /// The server did not answer a channel request in time. The connection may still be
    /// up, so this does not end it.
    #[error("the server did not answer in time")]
    ChannelTimeout,
    /// The server's key differs from the trusted one. There is no way to continue: the
    /// user reviews both fingerprints and replaces the `known_host` item.
    #[error("the host key for {} changed", .0.host)]
    HostKeyChanged(Box<HostKeyChanged>),
    /// The user declined to trust a new host.
    #[error("the host key was not trusted")]
    HostKeyRejected,
    /// No method worked. `attempted` is in the order tried, and is empty when the server
    /// offered nothing this identity could use. `offered` is the methods this client
    /// knows out of those the server listed. `key_unusable` means a saved key was
    /// skipped because it could not be read.
    #[error("authentication failed (tried: {})", names(.attempted))]
    AuthFailed {
        attempted: Vec<AuthKind>,
        offered: Vec<AuthKind>,
        key_unusable: bool,
    },
    /// The user cancelled a prompt, so the connection was closed.
    #[error("authentication was cancelled")]
    AuthCancelled,
    #[error("the prompt returned {got} answers for {expected} questions")]
    PromptMismatch { expected: usize, got: usize },
    #[error("the private key is invalid or the passphrase is wrong")]
    InvalidKey,
    #[error("invalid certificate: {0}")]
    InvalidCertificate(String),
    #[error("unsupported key algorithm {0}")]
    UnsupportedKey(String),
    #[error("the session is closed")]
    SessionClosed,
    #[error("the server refused the request")]
    Refused,
    /// A [`crate::CancelToken`] fired. This is what was asked for, not a failure.
    #[error("cancelled")]
    Cancelled,
    #[error("SFTP error: {0}")]
    Sftp(String),
    /// A path the server could be using against this client, escaped for display.
    #[error("refusing an unsafe remote name: {0}")]
    UnsafeName(String),
    #[error("local I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SSH protocol error: {0}")]
    Protocol(String),
    #[error("known hosts store error: {0}")]
    KnownHosts(String),
    /// Something failed on a jump host. `index` counts from 0 for the one dialled first.
    /// Host key problems and the user's own cancellations are not wrapped: they already
    /// name the host.
    #[error("jump host {} ({host}:{port}): {error}", .index + 1)]
    JumpHost {
        index: u32,
        host: String,
        port: u16,
        error: Box<SshError>,
    },
    /// The proxy could not be reached, refused the credentials, or could not connect on.
    #[error("proxy error: {0}")]
    Proxy(String),
    /// A FIDO2 security key could not sign or make a key: none plugged in, a wrong or
    /// missing PIN, no touch, or no support for security keys in this build.
    #[error("security key: {0}")]
    SecurityKey(String),
    /// `mosh-server` could not be started, or did not say where to connect.
    #[error("Mosh error: {0}")]
    Mosh(String),
    /// A serial port could not be listed or opened, or its settings cannot work.
    #[error("serial port error: {0}")]
    Serial(String),
    /// The jump hosts cannot form a route, such as too many of them.
    #[error("invalid jump hosts: {0}")]
    JumpChain(String),
}

impl From<russh::Error> for SshError {
    fn from(error: russh::Error) -> Self {
        match error {
            russh::Error::Disconnect | russh::Error::SendError => Self::SessionClosed,
            russh::Error::RequestDenied => Self::Refused,
            russh::Error::NotAuthenticated => Self::AuthFailed {
                attempted: Vec::new(),
                offered: Vec::new(),
                key_unusable: false,
            },
            other => Self::Protocol(other.to_string()),
        }
    }
}

impl From<russh_sftp::client::error::Error> for SshError {
    fn from(error: russh_sftp::client::error::Error) -> Self {
        Self::Sftp(error.to_string())
    }
}
