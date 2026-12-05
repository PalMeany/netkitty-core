use core::fmt;
use std::sync::Mutex;

use async_trait::async_trait;
use netkitty_model::KnownHost;
use russh::keys::{HashAlg, PublicKey};
use serde_json::Map;

use crate::{Result, SshError};

/// The form a host name is pinned under. A name's case means nothing to DNS, so `LOCALHOST`
/// is not a new machine to someone who pinned `localhost`.
pub(crate) fn normalize_host(host: &str) -> String {
    host.to_lowercase()
}

/// Whether two names are the same host, for entries stored before names were normalized.
pub fn same_host(left: &str, right: &str) -> bool {
    normalize_host(left) == normalize_host(right)
}

/// A host key as the server presented it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedKey {
    pub host: String,
    pub port: u16,
    /// The SSH algorithm name, for example `ssh-ed25519`.
    pub algorithm: String,
    /// The base64 key blob, as in a `known_hosts` line.
    pub public_key: String,
    /// `SHA256:…`
    pub fingerprint_sha256: String,
    /// `Some` when this is a jump host's key, counting from 0 for the one dialled first,
    /// and `None` for the destination. Only for showing: it is not stored.
    pub jump_index: Option<u32>,
}

impl PresentedKey {
    pub(crate) fn new(host: &str, port: u16, key: &PublicKey) -> Result<Self> {
        let openssh = key
            .to_openssh()
            .map_err(|_| SshError::Protocol("unencodable host key".to_owned()))?;
        let blob = openssh
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| SshError::Protocol("unencodable host key".to_owned()))?;
        Ok(Self {
            host: host.to_owned(),
            port,
            algorithm: key.algorithm().as_str().to_owned(),
            public_key: blob.to_owned(),
            fingerprint_sha256: key.fingerprint(HashAlg::Sha256).to_string(),
            jump_index: None,
        })
    }

    /// The `known_host` item to store when this key is accepted.
    pub fn to_known_host(&self, first_seen_at: String) -> KnownHost {
        KnownHost {
            host: self.host.clone(),
            port: self.port,
            algorithm: self.algorithm.clone(),
            public_key: self.public_key.clone(),
            fingerprint_sha256: self.fingerprint_sha256.clone(),
            first_seen_at,
            extra: Map::new(),
        }
    }

    pub(crate) fn matches(&self, known: &KnownHost) -> bool {
        known.algorithm == self.algorithm && known.public_key == self.public_key
    }
}

/// Everything the user needs to review a changed host key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyChanged {
    pub host: String,
    pub port: u16,
    /// Fingerprints of the keys trusted so far.
    pub trusted_fingerprints: Vec<String>,
    pub presented: PresentedKey,
}

/// Where trusted keys live. In the apps this is the vault's `known_host` items, so a key
/// accepted on one device is trusted on all of them.
#[async_trait]
pub trait KnownHosts: Send + Sync {
    /// All keys trusted for this host and port, under any case of the name.
    ///
    /// An error means the store cannot tell, and blocks the connection: only an honest
    /// empty answer leads to a first-use prompt.
    async fn lookup(&self, host: &str, port: u16) -> Result<Vec<KnownHost>>;
    /// Records a newly accepted key.
    async fn remember(&self, key: &PresentedKey) -> Result<()>;
}

/// Asks the user about a host seen for the first time.
///
/// It is never asked about a changed key: those are refused before it is reached.
#[async_trait]
pub trait HostKeyVerifier: Send + Sync {
    async fn confirm_new_host(&self, key: &PresentedKey) -> bool;
}

/// An in-memory [`KnownHosts`], for tests and for connecting with a locked vault.
#[derive(Default)]
pub struct MemoryKnownHosts {
    entries: Mutex<Vec<KnownHost>>,
}

impl fmt::Debug for MemoryKnownHosts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryKnownHosts").finish_non_exhaustive()
    }
}

impl MemoryKnownHosts {
    pub fn new(entries: Vec<KnownHost>) -> Self {
        Self {
            entries: Mutex::new(entries),
        }
    }

    pub fn entries(&self) -> Vec<KnownHost> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Replaces the entry for a host: the explicit step after reviewing a changed key.
    pub fn replace(&self, key: &PresentedKey, first_seen_at: String) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.retain(|entry| !same_host(&entry.host, &key.host) || entry.port != key.port);
        entries.push(key.to_known_host(first_seen_at));
    }
}

#[async_trait]
impl KnownHosts for MemoryKnownHosts {
    async fn lookup(&self, host: &str, port: u16) -> Result<Vec<KnownHost>> {
        Ok(self
            .entries()
            .into_iter()
            .filter(|entry| same_host(&entry.host, host) && entry.port == port)
            .collect())
    }

    async fn remember(&self, key: &PresentedKey) -> Result<()> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(key.to_known_host(String::new()));
        Ok(())
    }
}
