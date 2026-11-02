use core::fmt;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::{Disconnect, client};

use crate::auth::{self, AuthPrompter, Credentials, Target};
use crate::handler::{ClientHandler, HostKeyFailure, RemoteTargets};
use crate::known_hosts::{HostKeyVerifier, KnownHosts};
use crate::{Result, SshError};

/// Used when a host sets no `keepalive_secs`.
pub const DEFAULT_KEEPALIVE_SECS: u32 = 30;
/// Unanswered keepalives before the connection counts as dead.
const KEEPALIVE_MAX: usize = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug)]
pub struct ConnectOptions {
    pub host: String,
    pub port: u16,
    pub username: String,
    /// What the identity has saved. The server's methods decide what gets used.
    pub credentials: Credentials,
    /// `0` turns keepalive off. `None` uses [`DEFAULT_KEEPALIVE_SECS`].
    pub keepalive_secs: Option<u32>,
}

/// An authenticated connection. Shells, SFTP and forwards all run on its channels, so
/// closing it ends them all.
pub struct Session {
    pub(crate) handle: Arc<client::Handle<ClientHandler>>,
    pub(crate) remote_targets: RemoteTargets,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

fn client_config(keepalive_secs: Option<u32>) -> client::Config {
    let keepalive = keepalive_secs.unwrap_or(DEFAULT_KEEPALIVE_SECS);
    client::Config {
        client_id: russh::SshId::Standard(
            concat!("SSH-2.0-NetKitty_", env!("CARGO_PKG_VERSION")).into(),
        ),
        keepalive_interval: (keepalive > 0).then(|| Duration::from_secs(u64::from(keepalive))),
        keepalive_max: KEEPALIVE_MAX,
        nodelay: true,
        ..client::Config::default()
    }
}

/// Connects, verifies the host key and authenticates: publickey, then password, then
/// keyboard-interactive, limited to what the server offers and continuing through partial
/// success. `prompter` is asked for anything `options` has no saved answer for.
pub async fn connect(
    options: ConnectOptions,
    known_hosts: Arc<dyn KnownHosts>,
    verifier: Arc<dyn HostKeyVerifier>,
    prompter: Arc<dyn AuthPrompter>,
) -> Result<Session> {
    let failure: HostKeyFailure = Arc::new(Mutex::new(None));
    let remote_targets: RemoteTargets = Arc::new(Mutex::new(HashMap::new()));
    let handler = ClientHandler {
        host: options.host.clone(),
        port: options.port,
        known_hosts,
        verifier,
        failure: failure.clone(),
        remote_targets: remote_targets.clone(),
    };
    let config = Arc::new(client_config(options.keepalive_secs));
    let address = (options.host.as_str(), options.port);
    let connecting =
        tokio::time::timeout(CONNECT_TIMEOUT, client::connect(config, address, handler));
    let mut handle = match connecting.await {
        Err(_) => return Err(SshError::ConnectTimeout),
        Ok(Ok(handle)) => handle,
        Ok(Err(error)) => {
            let reason = failure
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            return Err(reason.unwrap_or(match error {
                SshError::Protocol(message) => SshError::Connect(message),
                other => other,
            }));
        }
    };

    let target = Target {
        host: options.host,
        port: options.port,
        username: options.username,
    };
    auth::authenticate(&mut handle, target, options.credentials, prompter.as_ref()).await?;
    Ok(Session {
        handle: Arc::new(handle),
        remote_targets,
    })
}

impl Session {
    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    /// Ends the connection and everything running on it.
    pub async fn close(&self) -> Result<()> {
        self.handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await?;
        Ok(())
    }
}
