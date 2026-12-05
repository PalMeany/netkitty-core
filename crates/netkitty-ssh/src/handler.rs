use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use russh::client::{self, Msg, Session};
use russh::keys::{PublicKey, PublicKeyOrCertificate};
use russh::{Channel, ChannelOpenFailure};
use tokio::net::TcpStream;

use crate::cancel::{CancelToken, HandshakeClock};
use crate::known_hosts::{HostKeyChanged, HostKeyVerifier, KnownHosts, PresentedKey};
use crate::log::ConnectionLog;
use crate::{Result, SshError};

/// Where a remote-forward connection on a given server port goes.
pub(crate) type RemoteTargets = Arc<Mutex<HashMap<u32, (String, u16)>>>;

/// russh only reports a rejected key as a generic error, so the reason is kept here.
pub(crate) type HostKeyFailure = Arc<Mutex<Option<SshError>>>;

pub(crate) struct ClientHandler {
    pub host: String,
    pub port: u16,
    pub jump_index: Option<u32>,
    pub known_hosts: Arc<dyn KnownHosts>,
    pub verifier: Arc<dyn HostKeyVerifier>,
    pub failure: HostKeyFailure,
    pub remote_targets: RemoteTargets,
    /// Fires if the connect is abandoned. This runs in russh's session task, which
    /// nothing else can reach while it waits here.
    pub attempt: CancelToken,
    pub clock: HandshakeClock,
    /// The local agent the server's agent channels go to. `None` refuses them, which is
    /// what a jump host or a host without agent forwarding gets.
    pub agent_socket: Option<PathBuf>,
    pub log: ConnectionLog,
}

impl ClientHandler {
    fn fail(&self, error: SshError) -> bool {
        *self
            .failure
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(error);
        false
    }

    async fn check(&self, key: &PublicKey) -> Result<bool> {
        let mut presented = PresentedKey::new(&self.host, self.port, key)?;
        presented.jump_index = self.jump_index;
        let known = self.known_hosts.lookup(&self.host, self.port).await?;

        if known.iter().any(|entry| presented.matches(entry)) {
            return Ok(true);
        }
        if !known.is_empty() {
            // Any trusted key for this host that does not match counts as changed, even
            // under another algorithm: otherwise an attacker could offer a different key
            // type and fall through to the first-use prompt.
            let trusted_fingerprints = known
                .iter()
                .map(|entry| entry.fingerprint_sha256.clone())
                .collect();
            return Ok(self.fail(SshError::HostKeyChanged(Box::new(HostKeyChanged {
                host: self.host.clone(),
                port: self.port,
                trusted_fingerprints,
                presented,
            }))));
        }
        let accepted = {
            let _waiting_for_a_human = self.clock.pause();
            tokio::select! {
                biased;
                () = self.attempt.cancelled() => return Err(SshError::Cancelled),
                accepted = self.verifier.confirm_new_host(&presented) => accepted,
            }
        };
        if !accepted {
            return Ok(self.fail(SshError::HostKeyRejected));
        }
        self.known_hosts.remember(&presented).await?;
        Ok(true)
    }
}

impl client::Handler for ClientHandler {
    type Error = SshError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool> {
        match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => self.check(key).await,
            // A host certificate is trusted through its key, like a plain key. CA-based
            // trust is not part of M1.
            PublicKeyOrCertificate::Certificate(certificate) => {
                let key = PublicKey::from(certificate.public_key().clone());
                self.check(&key).await
            }
        }
    }

    /// The server's side of agent forwarding: each channel is one connection to the
    /// local agent. Only a host with agent forwarding on has a socket to relay to.
    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<()> {
        let Some(socket) = self.agent_socket.clone() else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        relay_agent(socket, channel, reply, self.log.clone()).await;
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<()> {
        let target = self
            .remote_targets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&connected_port)
            .cloned();
        let Some((host, port)) = target else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            if let Ok(mut local) = TcpStream::connect((host.as_str(), port)).await {
                let mut remote = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
            }
        });
        Ok(())
    }
}

#[cfg(unix)]
async fn relay_agent(
    socket: PathBuf,
    channel: Channel<Msg>,
    reply: russh::client::ChannelOpenHandle,
    log: ConnectionLog,
) {
    match tokio::net::UnixStream::connect(&socket).await {
        Ok(mut agent) => {
            reply.accept().await;
            tokio::spawn(async move {
                let mut remote = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut agent, &mut remote).await;
            });
        }
        Err(error) => {
            log.warn(format!(
                "The server asked for the forwarded agent, and the local agent could not \
                 be reached: {error}"
            ));
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
        }
    }
}

#[cfg(not(unix))]
async fn relay_agent(
    _socket: PathBuf,
    _channel: Channel<Msg>,
    reply: russh::client::ChannelOpenHandle,
    log: ConnectionLog,
) {
    log.warn("Agent forwarding needs a Unix socket agent, which this platform does not have");
    reply.reject(ChannelOpenFailure::ConnectFailed).await;
}
