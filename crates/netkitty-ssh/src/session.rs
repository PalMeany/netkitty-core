use core::fmt;
use std::borrow::Cow;
use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::Algorithm;
use russh::{Disconnect, Preferred, client};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::auth::{self, AuthPrompter, Credentials, Target};
use crate::cancel::{AttemptStream, CancelToken, HandshakeClock};
use crate::handler::{ClientHandler, HostKeyFailure, RemoteTargets};
use crate::known_hosts::{HostKeyVerifier, KnownHosts, normalize_host};
use crate::log::{ConnectionLog, LogEntry};
use crate::proxy::{self, ProxyOptions};
use crate::sk::SecurityKeys;
use crate::{Result, SshError};

/// Used when a host sets no `keepalive_secs`.
pub const DEFAULT_KEEPALIVE_SECS: u32 = 30;
/// Unanswered keepalives before the connection counts as dead.
const KEEPALIVE_MAX: usize = 3;
/// Time on the network up to a finished key exchange. It stops while a human looks at a
/// host key. Signing in has no limit, because a 2FA push can take minutes.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// How long a server gets to answer a channel request. Keepalives prove nothing about
/// these, and may be off.
const DEFAULT_CHANNEL_TIMEOUT_SECS: u32 = 30;
/// Jump hosts in one route, like the depth limit on OpenSSH's `ProxyJump`.
pub const MAX_JUMP_HOSTS: usize = 8;

/// A server to sign in to on the way to the destination, reached through the one before
/// it with a `direct-tcpip` channel. Each has its own host key check and sign-in.
#[derive(Debug)]
pub struct JumpHost {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub credentials: Credentials,
    /// `0` turns keepalive off. `None` uses [`DEFAULT_KEEPALIVE_SECS`].
    pub keepalive_secs: Option<u32>,
}

impl JumpHost {
    pub fn new(
        host: impl Into<String>,
        port: u16,
        username: impl Into<String>,
        credentials: Credentials,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            username: username.into(),
            credentials,
            keepalive_secs: None,
        }
    }
}

pub struct ConnectOptions {
    pub host: String,
    pub port: u16,
    pub username: String,
    /// What the identity has saved. The server's methods decide what gets used.
    pub credentials: Credentials,
    /// `0` turns keepalive off. `None` uses [`DEFAULT_KEEPALIVE_SECS`].
    pub keepalive_secs: Option<u32>,
    /// How long a server gets to answer when opening a shell or SFTP, or setting up a
    /// remote forward. `None` uses 30 seconds.
    pub channel_timeout_secs: Option<u32>,
    /// Sent in order with `env` requests before each shell starts. A name that is not
    /// `[A-Za-z_][A-Za-z0-9_]*` is skipped, and a variable the server refuses is noted in
    /// [`Session::log`]: neither stops the shell.
    pub env: Vec<(String, String)>,
    /// Servers to go through first, in order: the first is dialled, and each next one is
    /// reached from the one before. At most [`MAX_JUMP_HOSTS`].
    pub jump_hosts: Vec<JumpHost>,
    /// Asks for agent forwarding on each shell, relaying the server's agent channels to
    /// `agent_socket`. Without a socket the connection goes on without it, and says so in
    /// [`Session::log`]. Jump hosts never get the agent.
    pub agent_forwarding: bool,
    /// The local agent: a Unix socket, usually `SSH_AUTH_SOCK`, or on Windows a named
    /// pipe, usually [`crate::WINDOWS_OPENSSH_AGENT_PIPE`]. See [`crate::local_agent`].
    pub agent_socket: Option<PathBuf>,
    /// The proxy that carries the connection to the first hop: the first jump host, or
    /// the destination when there is none.
    pub proxy: Option<ProxyOptions>,
    /// The FIDO2 token for `*_sk` keys, on any hop. Without it, such a key is skipped as
    /// unusable.
    pub security_keys: Option<SecurityKeys>,
}

/// Environment values may hold tokens, so only their names are shown.
impl fmt::Debug for ConnectOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let env: Vec<&str> = self.env.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("ConnectOptions")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("credentials", &self.credentials)
            .field("keepalive_secs", &self.keepalive_secs)
            .field("channel_timeout_secs", &self.channel_timeout_secs)
            .field("env", &env)
            .field("jump_hosts", &self.jump_hosts)
            .field("agent_forwarding", &self.agent_forwarding)
            .field("agent_socket", &self.agent_socket)
            .field("proxy", &self.proxy)
            .field("security_keys", &self.security_keys)
            .finish()
    }
}

impl ConnectOptions {
    /// Options with keepalive and the channel timeout at their defaults, and nothing else
    /// set.
    pub fn new(
        host: impl Into<String>,
        port: u16,
        username: impl Into<String>,
        credentials: Credentials,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            username: username.into(),
            credentials,
            keepalive_secs: None,
            channel_timeout_secs: None,
            env: Vec::new(),
            jump_hosts: Vec::new(),
            agent_forwarding: false,
            agent_socket: None,
            proxy: None,
            security_keys: None,
        }
    }
}

/// What each shell gets before it starts.
#[derive(Debug, Default)]
pub(crate) struct ShellSetup {
    pub env: Vec<(String, String)>,
    /// Whether to ask for agent forwarding. Only set when there is an agent to forward.
    pub agent_forwarding: bool,
}

/// An authenticated connection. Shells, SFTP and forwards all run on its channels, so
/// closing it ends them all.
pub struct Session {
    pub(crate) handle: Arc<client::Handle<ClientHandler>>,
    /// The jump hosts the connection runs through, kept open for as long as it is.
    pub(crate) jumps: Vec<Arc<client::Handle<ClientHandler>>>,
    pub(crate) remote_targets: RemoteTargets,
    pub(crate) channel_timeout: Duration,
    pub(crate) shell_setup: Arc<ShellSetup>,
    pub(crate) log: ConnectionLog,
    /// The destination as dialled.
    pub(crate) destination: (String, u16),
    /// The destination's address, when the socket goes straight to it: no proxy and no
    /// jump hosts.
    pub(crate) peer: Option<std::net::SocketAddr>,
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
        preferred: Preferred {
            key: Cow::Owned(host_key_algorithms()),
            ..Preferred::DEFAULT
        },
        ..client::Config::default()
    }
}

/// russh's list without `ssh-rsa`, which is a signature over SHA-1. An RSA host key stays
/// usable through `rsa-sha2-256` and `rsa-sha2-512`.
fn host_key_algorithms() -> Vec<Algorithm> {
    Preferred::DEFAULT
        .key
        .iter()
        .filter(|algorithm| **algorithm != Algorithm::Rsa { hash: None })
        .cloned()
        .collect()
}

/// Bounds a request that only a server can finish.
pub(crate) async fn within<T>(limit: Duration, work: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(limit, work)
        .await
        .map_err(|_| SshError::ChannelTimeout)?
}

/// Connects, verifies the host key and authenticates: publickey, then password, then
/// keyboard-interactive, limited to what the server offers and continuing through partial
/// success. `prompter` is asked for anything `options` has no saved answer for.
///
/// Signing in has no time limit, because a 2FA push can take minutes, so `cancel` is the
/// answer to a server that goes silent. Up to the moment this returns, cancelling ends
/// everything at any stage, including a `verifier` or `prompter` call in progress, and
/// fails with [`SshError::Cancelled`]. A token that is already cancelled opens no socket.
/// After this returns, `cancel` has no effect on the session.
pub async fn connect(
    options: ConnectOptions,
    known_hosts: Arc<dyn KnownHosts>,
    verifier: Arc<dyn HostKeyVerifier>,
    prompter: Arc<dyn AuthPrompter>,
    cancel: &CancelToken,
) -> Result<Session> {
    if cancel.is_cancelled() {
        return Err(SshError::Cancelled);
    }
    // Separate from `cancel`, because the session keeps it: nothing the caller does to
    // `cancel` later can reach a live connection.
    let attempt = CancelToken::new();
    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => Err(SshError::Cancelled),
        result = establish(options, known_hosts, verifier, prompter, &attempt) => result,
    };
    if result.is_err() {
        // Stops russh's session task, whatever the reason this failed. See `AttemptStream`.
        attempt.cancel();
    }
    result
}

/// Where one SSH server on the way is: a jump host, or the destination last.
#[derive(Clone)]
struct Place {
    host: String,
    port: u16,
    /// `Some` for a jump host, counting from 0 for the one dialled first.
    jump_index: Option<u32>,
}

impl Place {
    fn describe(&self, jumps: usize) -> String {
        match self.jump_index {
            Some(index) => format!(
                "jump host {} of {jumps} ({}:{})",
                index + 1,
                self.host,
                self.port
            ),
            None => format!("{}:{}", self.host, self.port),
        }
    }

    /// Errors on a jump host say which one. Those that already name a host, or are the
    /// user's own choice, stay as they are, so that a client handles them the same way
    /// on every hop.
    fn blame(&self, error: SshError) -> SshError {
        let Some(index) = self.jump_index else {
            return error;
        };
        match error {
            SshError::HostKeyChanged(_)
            | SshError::HostKeyRejected
            | SshError::AuthCancelled
            | SshError::Cancelled
            | SshError::PromptMismatch { .. }
            | SshError::JumpHost { .. } => error,
            other => SshError::JumpHost {
                index,
                host: self.host.clone(),
                port: self.port,
                error: Box::new(other),
            },
        }
    }
}

struct Hop {
    place: Place,
    username: String,
    credentials: Credentials,
    keepalive_secs: Option<u32>,
}

/// Everything a connect shares between its hops.
struct Route<'a> {
    known_hosts: Arc<dyn KnownHosts>,
    verifier: Arc<dyn HostKeyVerifier>,
    prompter: Arc<dyn AuthPrompter>,
    attempt: &'a CancelToken,
    log: ConnectionLog,
    /// The local agent, for the destination's agent channels.
    agent_socket: Option<PathBuf>,
    security_keys: Option<SecurityKeys>,
}

impl Route<'_> {
    /// Key exchange, host key check and sign-in over `stream`. `clock` is the hop's
    /// connect timeout, already running.
    async fn sign_in<S>(
        &self,
        hop: Hop,
        stream: S,
        clock: HandshakeClock,
        remote_targets: RemoteTargets,
    ) -> Result<client::Handle<ClientHandler>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let failure: HostKeyFailure = Arc::new(Mutex::new(None));
        let handler = ClientHandler {
            host: normalize_host(&hop.place.host),
            port: hop.place.port,
            jump_index: hop.place.jump_index,
            known_hosts: self.known_hosts.clone(),
            verifier: self.verifier.clone(),
            failure: failure.clone(),
            remote_targets,
            attempt: self.attempt.clone(),
            clock: clock.clone(),
            agent_socket: if hop.place.jump_index.is_none() {
                self.agent_socket.clone()
            } else {
                None
            },
            log: self.log.clone(),
        };
        let config = Arc::new(client_config(hop.keepalive_secs));
        let stream = AttemptStream::new(stream, self.attempt.clone());
        let connected = tokio::select! {
            () = clock.expired(CONNECT_TIMEOUT) => return Err(SshError::ConnectTimeout),
            connected = client::connect_stream(config, stream, handler) => connected,
        };
        let mut handle = match connected {
            Ok(handle) => handle,
            Err(error) => {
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
            host: hop.place.host,
            port: hop.place.port,
            username: hop.username,
            jump_index: hop.place.jump_index,
        };
        let username = target.username.clone();
        auth::authenticate(
            &mut handle,
            target,
            hop.credentials,
            self.prompter.as_ref(),
            self.security_keys.as_ref(),
        )
        .await?;
        self.log.info(format!("Signed in as {username}"));
        Ok(handle)
    }
}

/// The TCP connection to the first hop, through the proxy if there is one.
async fn open_socket(
    host: &str,
    port: u16,
    proxy: Option<&ProxyOptions>,
    log: &ConnectionLog,
) -> Result<TcpStream> {
    if let Some(proxy) = proxy {
        let socket = proxy::dial(proxy, host, port).await?;
        log.info(format!(
            "Reached {host}:{port} through the {} proxy {}:{}",
            proxy.kind, proxy.host, proxy.port
        ));
        return Ok(socket);
    }
    let socket = TcpStream::connect((host, port))
        .await
        .map_err(|error| SshError::Connect(error.to_string()))?;
    // Only a latency hint, so a socket that refuses it still works.
    let _ = socket.set_nodelay(true);
    Ok(socket)
}

async fn establish(
    options: ConnectOptions,
    known_hosts: Arc<dyn KnownHosts>,
    verifier: Arc<dyn HostKeyVerifier>,
    prompter: Arc<dyn AuthPrompter>,
    attempt: &CancelToken,
) -> Result<Session> {
    let jumps = options.jump_hosts.len();
    if jumps > MAX_JUMP_HOSTS {
        return Err(SshError::JumpChain(format!(
            "{jumps} jump hosts is more than the limit of {MAX_JUMP_HOSTS}"
        )));
    }
    let mut hops: Vec<Hop> = options
        .jump_hosts
        .into_iter()
        .zip(0u32..)
        .map(|(jump, index)| Hop {
            place: Place {
                host: jump.host,
                port: jump.port,
                jump_index: Some(index),
            },
            username: jump.username,
            credentials: jump.credentials,
            keepalive_secs: jump.keepalive_secs,
        })
        .collect();
    hops.push(Hop {
        place: Place {
            host: options.host,
            port: options.port,
            jump_index: None,
        },
        username: options.username,
        credentials: options.credentials,
        keepalive_secs: options.keepalive_secs,
    });
    let log = ConnectionLog::default();
    let agent_socket = if options.agent_forwarding {
        if options.agent_socket.is_none() {
            log.warn(if cfg!(windows) {
                "Agent forwarding is unavailable: there is no local agent, because \
                 SSH_AUTH_SOCK is not set and the OpenSSH Authentication Agent service \
                 is not running. Connecting without it"
            } else {
                "Agent forwarding is unavailable: there is no local agent, because \
                 SSH_AUTH_SOCK is not set. Connecting without it"
            });
        }
        options.agent_socket
    } else {
        None
    };
    let route = Route {
        known_hosts,
        verifier,
        prompter,
        attempt,
        log,
        agent_socket: agent_socket.clone(),
        security_keys: options.security_keys,
    };
    let destination = (
        hops.last()
            .map(|hop| hop.place.host.clone())
            .unwrap_or_default(),
        hops.last().map_or(0, |hop| hop.place.port),
    );
    let mut peer = None;
    // Jump hosts signed in so far, in order.
    let mut through: Vec<(Arc<client::Handle<ClientHandler>>, Place)> = Vec::new();
    for hop in hops {
        let place = hop.place.clone();
        let described = place.describe(jumps);
        let remote_targets: RemoteTargets = Arc::new(Mutex::new(HashMap::new()));
        let clock = HandshakeClock::default();
        let handle = match through.last() {
            None => {
                let socket = tokio::select! {
                    () = clock.expired(CONNECT_TIMEOUT) => Err(SshError::ConnectTimeout),
                    socket = open_socket(
                        &place.host,
                        place.port,
                        options.proxy.as_ref(),
                        &route.log,
                    ) => socket,
                };
                let socket = socket.map_err(|error| place.blame(error))?;
                if jumps == 0 && options.proxy.is_none() {
                    peer = socket.peer_addr().ok();
                }
                route.log.info(format!("Connected to {described}"));
                route
                    .sign_in(hop, socket, clock, remote_targets.clone())
                    .await
            }
            Some((previous, from)) => {
                let opening = previous.channel_open_direct_tcpip(
                    place.host.clone(),
                    u32::from(place.port),
                    "127.0.0.1",
                    0,
                );
                let channel = tokio::select! {
                    () = clock.expired(CONNECT_TIMEOUT) => Err(SshError::ConnectTimeout),
                    channel = opening => channel.map_err(SshError::from),
                };
                // The jump host could not reach the next one, so it is the one to name.
                let channel = channel.map_err(|error| {
                    from.blame(SshError::Connect(format!(
                        "could not open a connection to {}:{}: {error}",
                        place.host, place.port
                    )))
                })?;
                route.log.info(format!(
                    "Connected to {described} through {}:{}",
                    from.host, from.port
                ));
                route
                    .sign_in(hop, channel.into_stream(), clock, remote_targets.clone())
                    .await
            }
        };
        let handle = handle.map_err(|error| place.blame(error))?;
        if place.jump_index.is_some() {
            through.push((Arc::new(handle), place));
            continue;
        }
        let channel_timeout = options
            .channel_timeout_secs
            .unwrap_or(DEFAULT_CHANNEL_TIMEOUT_SECS);
        return Ok(Session {
            handle: Arc::new(handle),
            jumps: through.into_iter().map(|(handle, _)| handle).collect(),
            remote_targets,
            channel_timeout: Duration::from_secs(u64::from(channel_timeout)),
            shell_setup: Arc::new(ShellSetup {
                env: options.env,
                agent_forwarding: agent_socket.is_some(),
            }),
            log: route.log,
            destination,
            peer,
        });
    }
    Err(SshError::Protocol("a route with no destination".to_owned()))
}

impl Session {
    /// What happened so far on this connection, oldest first. Opening a shell can add
    /// entries, such as an environment variable the server refused.
    pub fn log(&self) -> Vec<LogEntry> {
        self.log.entries()
    }

    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    /// Ends the connection and everything running on it, then the jump hosts it ran
    /// through, last one first.
    pub async fn close(&self) -> Result<()> {
        let closed = self
            .handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
        for jump in self.jumps.iter().rev() {
            // The tunnel is gone either way, so a jump host that does not answer is fine.
            let _ = jump.disconnect(Disconnect::ByApplication, "", "en").await;
        }
        closed?;
        Ok(())
    }
}
