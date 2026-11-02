use thiserror::Error;

use crate::known_hosts::HostKeyChanged;

pub type Result<T> = core::result::Result<T, SshError>;

/// Errors never carry passwords or key material.
#[derive(Debug, Error)]
pub enum SshError {
    #[error("could not connect: {0}")]
    Connect(String),
    #[error("timed out connecting")]
    ConnectTimeout,
    /// The server's key differs from the trusted one. There is no way to continue: the
    /// user reviews both fingerprints and replaces the `known_host` item.
    #[error("the host key for {} changed", .0.host)]
    HostKeyChanged(Box<HostKeyChanged>),
    /// The user declined to trust a new host.
    #[error("the host key was not trusted")]
    HostKeyRejected,
    #[error("authentication failed")]
    AuthFailed,
    #[error("the private key is invalid or the passphrase is wrong")]
    InvalidKey,
    #[error("unsupported key algorithm {0}")]
    UnsupportedKey(String),
    #[error("the session is closed")]
    SessionClosed,
    #[error("the server refused the request")]
    Refused,
    #[error("the transfer was cancelled")]
    Cancelled,
    #[error("SFTP error: {0}")]
    Sftp(String),
    #[error("local I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SSH protocol error: {0}")]
    Protocol(String),
    #[error("known hosts store error: {0}")]
    KnownHosts(String),
}

impl From<russh::Error> for SshError {
    fn from(error: russh::Error) -> Self {
        match error {
            russh::Error::Disconnect | russh::Error::SendError => Self::SessionClosed,
            russh::Error::RequestDenied => Self::Refused,
            russh::Error::NotAuthenticated => Self::AuthFailed,
            other => Self::Protocol(other.to_string()),
        }
    }
}

impl From<russh_sftp::client::error::Error> for SshError {
    fn from(error: russh_sftp::client::error::Error) -> Self {
        Self::Sftp(error.to_string())
    }
}
