//! An in-process russh server, so that no test depends on sshd or any external host.
#![allow(dead_code)]

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use netkitty_ssh::{
    AuthPrompter, CancelToken, ConnectOptions, Credentials, HostKeyVerifier, KeyCredential,
    MemoryKnownHosts, PresentedKey, PromptRequest, Session, connect,
};
use russh::keys::{PrivateKey, PublicKey, decode_secret_key};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _};
use russh::{Channel, ChannelId, CryptoVec, MethodKind, MethodSet};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode, Version,
};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

pub const USER: &str = "alice";
pub const PASSWORD: &str = "fixture-password";
pub const KEY_PASSPHRASE: &str = "fixture passphrase";
/// The session key the fake `mosh-server` hands out.
pub const MOSH_KEY: &str = "4NeCCgvZFe2RnPgrcU1PQw";

pub fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../netkitty-ssh/tests/fixtures")
        .join(name);
    std::fs::read_to_string(path).unwrap()
}

/// What the server saw, for assertions.
#[derive(Debug, Default, Clone)]
pub struct Observed {
    pub pty: Option<(String, u32, u32)>,
    pub resizes: Vec<(u32, u32)>,
    pub forwards: Vec<(String, u32)>,
    pub cancelled_forwards: Vec<(String, u32)>,
    /// Passwords received through the `password` method, in order.
    pub passwords: Vec<String>,
    /// Every keyboard-interactive answer set received, in order.
    pub answers: Vec<Vec<String>>,
    /// Keyboard-interactive exchanges started.
    pub exchanges: usize,
    /// Session channel requests in the order they came: `pty`, `env NAME=value`, `shell`,
    /// `auth-agent`.
    pub requests: Vec<String>,
    /// What came back through each agent channel the server opened: the agent's whole
    /// answer to `REQUEST_IDENTITIES`, or why the channel did not open.
    pub agent_replies: Vec<Result<Vec<u8>, String>>,
    /// Key IDs of the certificates that signed in.
    pub certificates: Vec<String>,
}

/// Environment variables whose name starts with this are refused, as a server without them
/// in `AcceptEnv` would.
pub const REFUSED_ENV_PREFIX: &str = "REFUSED";

/// One round of keyboard-interactive: `(text, echo, expected answer)` per prompt.
#[derive(Debug, Clone, Default)]
pub struct Round {
    pub name: &'static str,
    pub instructions: &'static str,
    pub prompts: Vec<(&'static str, bool, &'static str)>,
}

impl Round {
    pub fn asking(text: &'static str, echo: bool, answer: &'static str) -> Self {
        Self {
            prompts: vec![(text, echo, answer)],
            ..Self::default()
        }
    }

    /// A round with no prompts, which any empty answer passes.
    pub fn showing(instructions: &'static str) -> Self {
        Self {
            instructions,
            ..Self::default()
        }
    }
}

/// How the fixture authenticates. The default takes one password or one authorized key.
#[derive(Debug, Clone)]
pub struct AuthPolicy {
    pub advertised: Vec<MethodKind>,
    /// Refuses every key, as a server without this one in `authorized_keys` would.
    pub reject_keys: bool,
    pub rounds: Vec<Round>,
    /// Methods to pass in this order, like `AuthenticationMethods a,b`. When empty, any
    /// one is enough.
    pub required: Vec<MethodKind>,
    /// Accepts `none`, so no credentials are needed at all.
    pub allow_none: bool,
    /// Keeps sending empty rounds for ever.
    pub endless_rounds: bool,
    /// Hangs up after this many rejections, like `MaxAuthTries`.
    pub max_attempts: Option<usize>,
    /// Goes silent right after key exchange.
    pub silent_after_key_exchange: bool,
    /// Goes silent once a keyboard-interactive round has been answered.
    pub silent_after_answer: bool,
    /// Refuses to rename over an existing file, as plain SFTP v3 specifies.
    pub sftp_rename_refuses_existing: bool,
    /// Adds these to every directory listing, as a hostile server would.
    pub sftp_extra_names: Vec<&'static str>,
    /// Never answers a PTY or subsystem request, though keepalives still get replies.
    pub ignore_channel_requests: bool,
    /// Turns away keyboard-interactive and then offers only `password`.
    pub offer_password_after_interactive: bool,
    /// Signs its host key with nothing but SHA-1.
    pub only_sha1_host_key: bool,
    /// Refuses `auth-agent-req`.
    pub refuse_agent: bool,
    /// Opens an agent channel when a shell starts, whether or not the client asked for
    /// agent forwarding, as a hostile server would.
    pub open_agent_unasked: bool,
    /// Accepts user certificates for [`USER`] signed by this fixture key, like
    /// `TrustedUserCAKeys`.
    pub trusted_ca: Option<&'static str>,
    /// More authorized keys, as `authorized_keys` lines.
    pub extra_authorized: Vec<String>,
}

impl Default for AuthPolicy {
    fn default() -> Self {
        Self {
            advertised: vec![MethodKind::Password, MethodKind::PublicKey],
            reject_keys: false,
            rounds: Vec::new(),
            required: Vec::new(),
            allow_none: false,
            endless_rounds: false,
            max_attempts: None,
            silent_after_key_exchange: false,
            silent_after_answer: false,
            sftp_rename_refuses_existing: false,
            sftp_extra_names: Vec::new(),
            ignore_channel_requests: false,
            offer_password_after_interactive: false,
            only_sha1_host_key: false,
            refuse_agent: false,
            open_agent_unasked: false,
            trusted_ca: None,
            extra_authorized: Vec::new(),
        }
    }
}

impl AuthPolicy {
    pub fn offering(advertised: &[MethodKind]) -> Self {
        Self {
            advertised: advertised.to_vec(),
            ..Self::default()
        }
    }

    pub fn interactive(rounds: Vec<Round>) -> Self {
        Self {
            rounds,
            ..Self::offering(&[MethodKind::KeyboardInteractive])
        }
    }
}

#[derive(Clone)]
pub struct TestServer {
    pub address: SocketAddr,
    pub observed: Arc<Mutex<Observed>>,
    pub root: PathBuf,
    /// Keeps the served directory alive for the server's lifetime.
    _root_guard: Arc<tempfile::TempDir>,
}

struct Factory {
    authorized: Arc<Vec<PublicKey>>,
    observed: Arc<Mutex<Observed>>,
    root: PathBuf,
    policy: Arc<AuthPolicy>,
}

impl server::Server for Factory {
    type Handler = Connection;

    fn new_client(&mut self, _: Option<SocketAddr>) -> Connection {
        Connection {
            authorized: self.authorized.clone(),
            observed: self.observed.clone(),
            root: self.root.clone(),
            policy: self.policy.clone(),
            passed: Vec::new(),
            round: 0,
            channels: HashMap::new(),
            shells: HashSet::new(),
            ignore_eof: HashSet::new(),
            forward_tasks: HashMap::new(),
        }
    }
}

struct Connection {
    authorized: Arc<Vec<PublicKey>>,
    observed: Arc<Mutex<Observed>>,
    root: PathBuf,
    policy: Arc<AuthPolicy>,
    /// Required methods passed so far.
    passed: Vec<MethodKind>,
    round: usize,
    channels: HashMap<ChannelId, Channel<Msg>>,
    shells: HashSet<ChannelId>,
    ignore_eof: HashSet<ChannelId>,
    forward_tasks: HashMap<u32, tokio::task::JoinHandle<()>>,
}

impl Connection {
    /// The answer to a method that checked out.
    fn pass(&mut self, method: MethodKind) -> Auth {
        let required = &self.policy.required;
        if required.is_empty() {
            return Auth::Accept;
        }
        if required.get(self.passed.len()) != Some(&method) {
            return Auth::reject();
        }
        self.passed.push(method);
        match required.get(self.passed.len()) {
            None => Auth::Accept,
            Some(next) => Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(std::slice::from_ref(next))),
                partial_success: true,
            },
        }
    }

    fn ask_round(&self) -> Auth {
        if self.policy.endless_rounds {
            return Auth::Partial {
                name: Cow::Borrowed(""),
                instructions: Cow::Borrowed(""),
                prompts: Cow::Owned(Vec::new()),
            };
        }
        let round = &self.policy.rounds[self.round];
        let prompts: Vec<_> = round
            .prompts
            .iter()
            .map(|(text, echo, _)| (Cow::Borrowed(*text), *echo))
            .collect();
        Auth::Partial {
            name: Cow::Borrowed(round.name),
            instructions: Cow::Borrowed(round.instructions),
            prompts: Cow::Owned(prompts),
        }
    }
}

impl server::Handler for Connection {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        if self.policy.silent_after_key_exchange {
            std::future::pending::<()>().await;
        }
        if self.policy.allow_none {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.observed
            .lock()
            .unwrap()
            .passwords
            .push(password.to_owned());
        if user == USER && password == PASSWORD {
            Ok(self.pass(MethodKind::Password))
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let Some(response) = response else {
            self.observed.lock().unwrap().exchanges += 1;
            self.round = 0;
            return Ok(self.ask_round());
        };
        if self.policy.endless_rounds {
            return Ok(self.ask_round());
        }
        if self.policy.silent_after_answer {
            std::future::pending::<()>().await;
        }
        let answers: Vec<String> = response
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .collect();
        self.observed.lock().unwrap().answers.push(answers.clone());
        let expected: Vec<&str> = self.policy.rounds[self.round]
            .prompts
            .iter()
            .map(|(_, _, answer)| *answer)
            .collect();
        if user != USER || answers != expected {
            if self.policy.offer_password_after_interactive {
                return Ok(Auth::Reject {
                    proceed_with_methods: Some(MethodSet::from(&[MethodKind::Password][..])),
                    partial_success: false,
                });
            }
            return Ok(Auth::reject());
        }
        self.round += 1;
        if self.round < self.policy.rounds.len() {
            Ok(self.ask_round())
        } else {
            Ok(self.pass(MethodKind::KeyboardInteractive))
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let known = self
            .authorized
            .iter()
            .any(|allowed| allowed.key_data() == key.public_key.key_data());
        if user == USER && known && !self.policy.reject_keys {
            Ok(self.pass(MethodKind::PublicKey))
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &russh::keys::Certificate,
    ) -> Result<Auth, Self::Error> {
        let Some(ca) = self.policy.trusted_ca else {
            return Ok(Auth::reject());
        };
        let ca = host_key(ca)
            .public_key()
            .fingerprint(russh::keys::HashAlg::Sha256);
        let valid = certificate.validate([&ca]).is_ok()
            && certificate.cert_type() == russh::keys::ssh_key::certificate::CertType::User
            && certificate
                .valid_principals()
                .iter()
                .any(|name| name == user);
        if user == USER && valid {
            self.observed
                .lock()
                .unwrap()
                .certificates
                .push(certificate.key_id().to_owned());
            Ok(self.pass(MethodKind::PublicKey))
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self.policy.ignore_channel_requests {
            return Ok(());
        }
        let mut observed = self.observed.lock().unwrap();
        observed.pty = Some((term.to_owned(), col_width, row_height));
        observed.requests.push("pty".to_owned());
        session.channel_success(channel)?;
        Ok(())
    }

    async fn agent_request(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        self.observed
            .lock()
            .unwrap()
            .requests
            .push("auth-agent".to_owned());
        if self.policy.refuse_agent {
            session.channel_failure(channel)?;
            return Ok(false);
        }
        session.channel_success(channel)?;
        probe_agent(session.handle(), self.observed.clone());
        Ok(true)
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.observed
            .lock()
            .unwrap()
            .requests
            .push(format!("env {variable_name}={variable_value}"));
        if variable_name.starts_with(REFUSED_ENV_PREFIX) {
            session.channel_failure(channel)?;
        } else {
            session.channel_success(channel)?;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.shells.insert(channel);
        self.observed
            .lock()
            .unwrap()
            .requests
            .push("shell".to_owned());
        if self.policy.open_agent_unasked {
            probe_agent(session.handle(), self.observed.clone());
        }
        session.channel_success(channel)?;
        session.data(channel, CryptoVec::from_slice(b"$ ").to_vec())?;
        Ok(())
    }

    /// Fakes `mosh-server new`: it prints its banner to stderr and the connect line to
    /// stdout, as the real one does. A command starting `missing` is not found, and one
    /// starting `quiet` prints nothing useful.
    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        self.observed
            .lock()
            .unwrap()
            .requests
            .push(format!("exec {command}"));
        session.channel_success(channel)?;
        if command.starts_with("missing") {
            session.extended_data(channel, 1, b"sh: missing: command not found\n".to_vec())?;
            session.exit_status_request(channel, 127)?;
        } else if command.starts_with("quiet") {
            session.data(channel, b"hello\n".to_vec())?;
            session.exit_status_request(channel, 0)?;
        } else {
            session.extended_data(
                channel,
                1,
                b"\nmosh-server (mosh 1.4.0) [build mosh 1.4.0]\n".to_vec(),
            )?;
            session.data(
                channel,
                format!("\r\nMOSH CONNECT 60007 {MOSH_KEY}\r\n").into_bytes(),
            )?;
            session.exit_status_request(channel, 0)?;
        }
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    /// The fake shell echoes input. `exit\n` ends it with status 7, and `hang\n` makes it
    /// ignore EOF from then on, like a stuck program.
    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if !self.shells.contains(&channel) {
            return Ok(());
        }
        if data == b"hang\n" {
            self.ignore_eof.insert(channel);
            session.data(channel, b"hung\n".to_vec())?;
        } else if data == b"exit\n" {
            session.exit_status_request(channel, 7)?;
            session.eof(channel)?;
            session.close(channel)?;
        } else {
            session.data(channel, data.to_vec())?;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self.shells.contains(&channel) && !self.ignore_eof.contains(&channel) {
            session.close(channel)?;
        }
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.observed
            .lock()
            .unwrap()
            .resizes
            .push((col_width, row_height));
        let line = format!("resized {col_width}x{row_height}\r\n");
        session.data(channel, line.into_bytes())?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self.policy.ignore_channel_requests {
            return Ok(());
        }
        let Some(open) = self.channels.remove(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        if name != "sftp" {
            session.channel_failure(channel)?;
            return Ok(());
        }
        session.channel_success(channel)?;
        let handler = SftpServer::new(self.root.clone(), self.policy.clone());
        tokio::spawn(russh_sftp::server::run(open.into_stream(), handler));
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let target = format!("{host_to_connect}:{port_to_connect}");
        match TcpStream::connect(target).await {
            Ok(mut stream) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut channel = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut channel).await;
                });
            }
            Err(_) => reply.reject(russh::ChannelOpenFailure::ConnectFailed).await,
        }
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        let Ok(listener) = TcpListener::bind((address, *port as u16)).await else {
            return Ok(false);
        };
        let bound = listener.local_addr().map_err(russh::Error::IO)?.port();
        *port = u32::from(bound);
        self.observed
            .lock()
            .unwrap()
            .forwards
            .push((address.to_owned(), u32::from(bound)));
        let handle = session.handle();
        let bind_address = address.to_owned();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, peer)) = listener.accept().await {
                let opened = handle
                    .channel_open_forwarded_tcpip(
                        bind_address.clone(),
                        u32::from(bound),
                        peer.ip().to_string(),
                        u32::from(peer.port()),
                    )
                    .await;
                if let Ok(channel) = opened {
                    tokio::spawn(async move {
                        let mut channel = channel.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut channel).await;
                    });
                }
            }
        });
        self.forward_tasks.insert(u32::from(bound), task);
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        self.observed
            .lock()
            .unwrap()
            .cancelled_forwards
            .push((address.to_owned(), port));
        if let Some(task) = self.forward_tasks.remove(&port) {
            task.abort();
        }
        Ok(true)
    }
}

/// Asks the client's forwarded agent for its keys, as `ssh-add -l` on the server would,
/// and records the answer.
fn probe_agent(handle: server::Handle, observed: Arc<Mutex<Observed>>) {
    use tokio::io::AsyncReadExt;
    tokio::spawn(async move {
        let reply = async {
            let channel = handle
                .channel_open_agent()
                .await
                .map_err(|error| error.to_string())?;
            let mut stream = channel.into_stream();
            // SSH_AGENTC_REQUEST_IDENTITIES
            stream
                .write_all(&[0, 0, 0, 1, 11])
                .await
                .map_err(|error| error.to_string())?;
            let length = stream.read_u32().await.map_err(|error| error.to_string())?;
            let mut body = vec![0u8; length as usize];
            stream
                .read_exact(&mut body)
                .await
                .map_err(|error| error.to_string())?;
            Ok(body)
        }
        .await;
        observed.lock().unwrap().agent_replies.push(reply);
    });
}

/// Serves `root` over SFTP. Enough of the protocol for the client, and no more.
struct SftpServer {
    root: PathBuf,
    policy: Arc<AuthPolicy>,
    next_handle: u64,
    files: HashMap<String, std::fs::File>,
    directories: HashMap<String, (PathBuf, bool)>,
}

impl SftpServer {
    fn new(root: PathBuf, policy: Arc<AuthPolicy>) -> Self {
        Self {
            root,
            policy,
            next_handle: 0,
            files: HashMap::new(),
            directories: HashMap::new(),
        }
    }

    fn resolve(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    fn handle(&mut self) -> String {
        self.next_handle += 1;
        format!("h{}", self.next_handle)
    }
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "ok".to_owned(),
        language_tag: "en".to_owned(),
    }
}

fn attrs_of(metadata: &std::fs::Metadata) -> FileAttributes {
    FileAttributes::from(metadata)
}

fn io_status(_: std::io::Error) -> StatusCode {
    StatusCode::Failure
}

impl russh_sftp::server::Handler for SftpServer {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let absolute = if path == "." { "/".to_owned() } else { path };
        // Follows symlinks, as a real server does.
        let absolute = match (
            std::fs::canonicalize(self.resolve(&absolute)),
            std::fs::canonicalize(&self.root),
        ) {
            (Ok(resolved), Ok(root)) => match resolved.strip_prefix(root) {
                Ok(inside) => format!("/{}", inside.display()),
                Err(_) => absolute,
            },
            _ => absolute,
        };
        Ok(Name {
            id,
            files: vec![File::dummy(absolute)],
        })
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let resolved = self.resolve(&path);
        if !resolved.is_dir() {
            return Err(StatusCode::NoSuchFile);
        }
        let handle = self.handle();
        self.directories.insert(handle.clone(), (resolved, false));
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
        let (path, done) = self
            .directories
            .get_mut(&handle)
            .ok_or(StatusCode::Failure)?;
        if *done {
            return Err(StatusCode::Eof);
        }
        *done = true;
        let mut files = Vec::new();
        for entry in std::fs::read_dir(path).map_err(io_status)? {
            let entry = entry.map_err(io_status)?;
            let metadata = entry.metadata().map_err(io_status)?;
            files.push(File::new(
                entry.file_name().to_string_lossy().into_owned(),
                attrs_of(&metadata),
            ));
        }
        for name in &self.policy.sftp_extra_names {
            files.push(File::new((*name).to_owned(), FileAttributes::default()));
        }
        Ok(Name { id, files })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let path = self.resolve(&filename);
        #[allow(unused_mut)]
        let mut options = std::fs::OpenOptions::from(pflags);
        // Windows files have no mode bits; the server there ignores them.
        #[cfg(unix)]
        if let Some(mode) = attrs.permissions {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = attrs;
        let file = options.open(path).map_err(|_| StatusCode::NoSuchFile)?;
        let handle = self.handle();
        self.files.insert(handle.clone(), file);
        Ok(Handle { id, handle })
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        self.files.remove(&handle);
        self.directories.remove(&handle);
        Ok(ok(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        use std::io::{Read, Seek, SeekFrom};
        let file = self.files.get_mut(&handle).ok_or(StatusCode::Failure)?;
        file.seek(SeekFrom::Start(offset)).map_err(io_status)?;
        let mut data = vec![0u8; len as usize];
        let read = file.read(&mut data).map_err(io_status)?;
        if read == 0 {
            return Err(StatusCode::Eof);
        }
        data.truncate(read);
        Ok(Data { id, data })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        use std::io::{Seek, SeekFrom, Write};
        let file = self.files.get_mut(&handle).ok_or(StatusCode::Failure)?;
        file.seek(SeekFrom::Start(offset)).map_err(io_status)?;
        file.write_all(&data).map_err(io_status)?;
        Ok(ok(id))
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let metadata =
            std::fs::metadata(self.resolve(&path)).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: attrs_of(&metadata),
        })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let metadata =
            std::fs::symlink_metadata(self.resolve(&path)).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: attrs_of(&metadata),
        })
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, Self::Error> {
        let file = self.files.get(&handle).ok_or(StatusCode::Failure)?;
        let metadata = file.metadata().map_err(io_status)?;
        Ok(Attrs {
            id,
            attrs: attrs_of(&metadata),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        #[cfg(unix)]
        if let Some(mode) = attrs.permissions {
            use std::os::unix::fs::PermissionsExt;
            let permissions = std::fs::Permissions::from_mode(mode & 0o7777);
            std::fs::set_permissions(self.resolve(&path), permissions).map_err(io_status)?;
        }
        #[cfg(not(unix))]
        let _ = (path, attrs);
        Ok(ok(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        std::fs::create_dir(self.resolve(&path)).map_err(io_status)?;
        Ok(ok(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        std::fs::remove_dir(self.resolve(&path)).map_err(io_status)?;
        Ok(ok(id))
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        std::fs::remove_file(self.resolve(&filename)).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(ok(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        let target = self.resolve(&newpath);
        if self.policy.sftp_rename_refuses_existing && target.exists() {
            return Err(StatusCode::Failure);
        }
        std::fs::rename(self.resolve(&oldpath), target).map_err(io_status)?;
        Ok(ok(id))
    }
}

fn host_key(name: &str) -> PrivateKey {
    decode_secret_key(&fixture(name), None).unwrap()
}

impl TestServer {
    /// Starts a server on a free loopback port with the named host key.
    pub async fn start(host_key_name: &str) -> Self {
        Self::start_with(host_key_name, AuthPolicy::default()).await
    }

    pub async fn start_with(host_key_name: &str, policy: AuthPolicy) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        Self::serving(listener, host_key_name, policy).await
    }

    pub async fn on_listener(listener: TcpListener, host_key_name: &str) -> Self {
        Self::serving(listener, host_key_name, AuthPolicy::default()).await
    }

    async fn serving(listener: TcpListener, host_key_name: &str, policy: AuthPolicy) -> Self {
        let address = listener.local_addr().unwrap();
        let config = Arc::new(server::Config {
            keys: vec![host_key(host_key_name)],
            methods: MethodSet::from(policy.advertised.as_slice()),
            preferred: if policy.only_sha1_host_key {
                russh::Preferred {
                    key: Cow::Borrowed(&[russh::keys::Algorithm::Rsa { hash: None }]),
                    ..russh::Preferred::DEFAULT
                }
            } else {
                russh::Preferred::DEFAULT
            },
            max_auth_attempts: policy.max_attempts.unwrap_or(10),
            auth_rejection_time: Duration::from_millis(1),
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..server::Config::default()
        });
        let authorized: Vec<PublicKey> = ["id_ed25519", "id_ecdsa", "id_rsa"]
            .iter()
            .map(|name| host_key(name).public_key().clone())
            .chain([
                decode_secret_key(&fixture("id_encrypted"), Some(KEY_PASSPHRASE))
                    .unwrap()
                    .public_key()
                    .clone(),
            ])
            .chain(
                policy
                    .extra_authorized
                    .iter()
                    .map(|line| PublicKey::from_openssh(line).unwrap()),
            )
            .collect();
        let root = Arc::new(tempfile::tempdir().unwrap());
        let observed = Arc::new(Mutex::new(Observed::default()));
        let mut factory = Factory {
            authorized: Arc::new(authorized),
            observed: observed.clone(),
            root: root.path().to_path_buf(),
            policy: Arc::new(policy),
        };
        tokio::spawn(async move {
            let _ = factory.run_on_socket(config, &listener).await;
        });
        Self {
            address,
            observed,
            root: root.path().to_path_buf(),
            _root_guard: root,
        }
    }

    pub fn observed(&self) -> Observed {
        self.observed.lock().unwrap().clone()
    }
}

/// A verifier that answers as told and counts how often it was asked.
pub struct Prompt {
    pub answer: AtomicBool,
    pub asked: Mutex<Vec<PresentedKey>>,
    pub delay: Mutex<Duration>,
}

impl Prompt {
    pub fn answering(answer: bool) -> Arc<Self> {
        Arc::new(Self {
            answer: AtomicBool::new(answer),
            asked: Mutex::new(Vec::new()),
            delay: Mutex::default(),
        })
    }

    /// Takes this long over every answer.
    pub fn delay(&self, delay: Duration) {
        *self.delay.lock().unwrap() = delay;
    }

    pub fn times_asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

#[async_trait]
impl HostKeyVerifier for Prompt {
    async fn confirm_new_host(&self, key: &PresentedKey) -> bool {
        self.asked.lock().unwrap().push(key.clone());
        let delay = *self.delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        self.answer.load(Ordering::SeqCst)
    }
}

/// A TCP endpoint that shows what a client does to its socket. It either keeps silent,
/// after an optional greeting, or relays to a real server.
#[derive(Clone)]
pub struct Tap {
    pub port: u16,
    accepted: Arc<AtomicUsize>,
    hung_up: Arc<AtomicUsize>,
}

impl Tap {
    pub async fn silent(greeting: &'static [u8]) -> Self {
        Self::start(greeting, None).await
    }

    pub async fn relay(target: SocketAddr) -> Self {
        Self::start(b"", Some(target)).await
    }

    async fn start(greeting: &'static [u8], target: Option<SocketAddr>) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let tap = Self {
            port: listener.local_addr().unwrap().port(),
            accepted: Arc::default(),
            hung_up: Arc::default(),
        };
        let counters = tap.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                counters.accepted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(counters.clone().serve(client, greeting, target));
            }
        });
        tap
    }

    /// Runs until the client's side of the socket ends.
    async fn serve(self, client: TcpStream, greeting: &[u8], target: Option<SocketAddr>) {
        let (mut client_read, mut client_write) = client.into_split();
        client_write.write_all(greeting).await.unwrap();
        match target {
            None => {
                let mut sink = tokio::io::sink();
                let _ = tokio::io::copy(&mut client_read, &mut sink).await;
            }
            Some(target) => {
                let server = TcpStream::connect(target).await.unwrap();
                let (mut server_read, mut server_write) = server.into_split();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut server_read, &mut client_write).await;
                });
                let _ = tokio::io::copy(&mut client_read, &mut server_write).await;
            }
        }
        self.hung_up.fetch_add(1, Ordering::SeqCst);
    }

    pub fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    pub fn hung_up(&self) -> usize {
        self.hung_up.load(Ordering::SeqCst)
    }

    /// Waits for the first connection to arrive.
    pub async fn wait_for_client(&self) {
        wait_until("a client to connect", || self.accepted() > 0).await;
    }

    /// Waits for the socket to close on this, the server's, side.
    pub async fn wait_for_hang_up(&self) {
        wait_until("the client to hang up", || self.hung_up() > 0).await;
    }
}

pub async fn wait_until(what: &str, done: impl Fn() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "gave up waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A foreign call that never answers, as a user who walked away would not. It records
/// being entered and being abandoned, which the core can only do by dropping it.
#[derive(Default)]
pub struct Parked {
    entered: AtomicBool,
    abandoned: AtomicBool,
}

struct Leaving<'a>(&'a AtomicBool);

impl Drop for Leaving<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Parked {
    pub async fn park(&self) -> ! {
        let _leaving = Leaving(&self.abandoned);
        self.entered.store(true, Ordering::SeqCst);
        std::future::pending::<()>().await;
        unreachable!("pending never completes")
    }

    pub async fn wait_until_parked(&self) {
        wait_until("the foreign call", || self.entered.load(Ordering::SeqCst)).await;
    }

    pub async fn wait_until_abandoned(&self) {
        wait_until("the foreign call to be dropped", || {
            self.abandoned.load(Ordering::SeqCst)
        })
        .await;
    }
}

#[async_trait]
impl HostKeyVerifier for Parked {
    async fn confirm_new_host(&self, _key: &PresentedKey) -> bool {
        self.park().await
    }
}

#[async_trait]
impl AuthPrompter for Parked {
    async fn prompt(&self, _request: PromptRequest) -> Option<Vec<Zeroizing<String>>> {
        self.park().await
    }
}

/// Plays the user at an auth prompt: each prompt takes the next scripted answer, `None`
/// is a cancellation, and running out of script is one too. Records what it was shown.
#[derive(Default)]
pub struct Typist {
    script: Mutex<VecDeque<Option<Vec<&'static str>>>>,
    asked: Mutex<Vec<PromptRequest>>,
    delay: Mutex<Duration>,
}

impl Typist {
    /// A user who should never be asked anything. Tests check with [`Self::asked`].
    pub fn silent() -> Arc<Self> {
        Arc::default()
    }

    pub fn typing(script: Vec<Option<Vec<&'static str>>>) -> Arc<Self> {
        Arc::new(Self {
            script: Mutex::new(script.into()),
            ..Self::default()
        })
    }

    /// Takes this long over every answer.
    pub fn delay(&self, delay: Duration) {
        *self.delay.lock().unwrap() = delay;
    }

    pub fn asked(&self) -> Vec<PromptRequest> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait]
impl AuthPrompter for Typist {
    async fn prompt(&self, request: PromptRequest) -> Option<Vec<Zeroizing<String>>> {
        self.asked.lock().unwrap().push(request);
        let delay = *self.delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        let answers = self.script.lock().unwrap().pop_front().flatten()?;
        Some(
            answers
                .into_iter()
                .map(|text| Zeroizing::new(text.to_owned()))
                .collect(),
        )
    }
}

pub fn options_with(server: &TestServer, credentials: Credentials) -> ConnectOptions {
    ConnectOptions::new("127.0.0.1", server.address.port(), USER, credentials)
}

pub fn saved_password(password: &str) -> Credentials {
    Credentials {
        key: None,
        password: Some(Zeroizing::new(password.to_owned())),
    }
}

pub fn saved_key(pem: &str, passphrase: Option<&str>) -> Credentials {
    Credentials {
        key: Some(KeyCredential {
            private_openssh: Zeroizing::new(pem.to_owned()),
            passphrase: passphrase.map(|text| Zeroizing::new(text.to_owned())),
            certificate: None,
        }),
        password: None,
    }
}

pub fn password_options(server: &TestServer, password: &str) -> ConnectOptions {
    options_with(server, saved_password(password))
}

pub fn key_options(server: &TestServer, pem: &str, passphrase: Option<&str>) -> ConnectOptions {
    options_with(server, saved_key(pem, passphrase))
}

/// Connects with password auth, accepting the host key.
pub async fn logged_in(server: &TestServer) -> Session {
    connect(
        password_options(server, PASSWORD),
        Arc::new(MemoryKnownHosts::default()),
        Prompt::answering(true),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .unwrap()
}

/// A local agent that holds no keys and says so, counting the connections it gets: a
/// Unix socket, or a named pipe on Windows.
pub struct FakeAgent {
    pub socket: PathBuf,
    pub connections: Arc<AtomicUsize>,
    #[cfg(unix)]
    _dir: tempfile::TempDir,
}

impl FakeAgent {
    /// SSH_AGENT_IDENTITIES_ANSWER with no keys.
    pub const ANSWER: [u8; 5] = [12, 0, 0, 0, 0];

    async fn answer<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(mut stream: S) {
        use tokio::io::AsyncReadExt;
        let mut request = [0u8; 5];
        if stream.read_exact(&mut request).await.is_ok() {
            let mut reply = vec![0, 0, 0, 5];
            reply.extend_from_slice(&Self::ANSWER);
            let _ = stream.write_all(&reply).await;
        }
    }

    #[cfg(unix)]
    pub fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = connections.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(Self::answer(stream));
            }
        });
        Self {
            socket,
            connections,
            _dir: dir,
        }
    }

    #[cfg(windows)]
    pub fn start() -> Self {
        use tokio::net::windows::named_pipe::ServerOptions;
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            r"\\.\pipe\netkitty-fake-agent-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        );
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)
            .unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = connections.clone();
        let pipe = name.clone();
        tokio::spawn(async move {
            loop {
                if server.connect().await.is_err() {
                    return;
                }
                let Ok(next) = ServerOptions::new().create(&pipe) else {
                    return;
                };
                let connected = std::mem::replace(&mut server, next);
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(Self::answer(connected));
            }
        });
        Self {
            socket: PathBuf::from(name),
            connections,
        }
    }
}

/// A SOCKS5 or HTTP `CONNECT` proxy on a loopback port, enough for the client. It records
/// where each connection asked to go.
#[derive(Clone)]
pub struct TestProxy {
    pub port: u16,
    pub targets: Arc<Mutex<Vec<String>>>,
}

impl TestProxy {
    pub async fn socks5(credentials: Option<(&'static str, &'static str)>) -> Self {
        Self::start(false, credentials).await
    }

    pub async fn http(credentials: Option<(&'static str, &'static str)>) -> Self {
        Self::start(true, credentials).await
    }

    async fn start(http: bool, credentials: Option<(&'static str, &'static str)>) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy = Self {
            port: listener.local_addr().unwrap().port(),
            targets: Arc::default(),
        };
        let targets = proxy.targets.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let targets = targets.clone();
                tokio::spawn(async move {
                    let target = if http {
                        http_proxy_handshake(client, credentials).await
                    } else {
                        socks_proxy_handshake(client, credentials).await
                    };
                    if let Some((mut client, target)) = target {
                        targets.lock().unwrap().push(target.clone());
                        if let Ok(mut server) = TcpStream::connect(target).await {
                            let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                        }
                    }
                });
            }
        });
        proxy
    }

    pub fn targets(&self) -> Vec<String> {
        self.targets.lock().unwrap().clone()
    }
}

/// The proxy's side of SOCKS5. `None` once it has refused the client.
async fn socks_proxy_handshake(
    mut client: TcpStream,
    credentials: Option<(&str, &str)>,
) -> Option<(TcpStream, String)> {
    use tokio::io::AsyncReadExt;
    let mut header = [0u8; 2];
    client.read_exact(&mut header).await.ok()?;
    let mut methods = vec![0u8; usize::from(header[1])];
    client.read_exact(&mut methods).await.ok()?;
    match credentials {
        None => client.write_all(&[5, 0]).await.ok()?,
        Some((username, password)) => {
            if !methods.contains(&2) {
                client.write_all(&[5, 0xff]).await.ok()?;
                return None;
            }
            client.write_all(&[5, 2]).await.ok()?;
            let mut version_length = [0u8; 2];
            client.read_exact(&mut version_length).await.ok()?;
            let mut user = vec![0u8; usize::from(version_length[1])];
            client.read_exact(&mut user).await.ok()?;
            let mut length = [0u8; 1];
            client.read_exact(&mut length).await.ok()?;
            let mut pass = vec![0u8; usize::from(length[0])];
            client.read_exact(&mut pass).await.ok()?;
            if user != username.as_bytes() || pass != password.as_bytes() {
                client.write_all(&[1, 1]).await.ok()?;
                return None;
            }
            client.write_all(&[1, 0]).await.ok()?;
        }
    }
    let mut request = [0u8; 4];
    client.read_exact(&mut request).await.ok()?;
    let host = match request[3] {
        1 => {
            let mut octets = [0u8; 4];
            client.read_exact(&mut octets).await.ok()?;
            Ipv4Addr::from(octets).to_string()
        }
        3 => {
            let mut length = [0u8; 1];
            client.read_exact(&mut length).await.ok()?;
            let mut name = vec![0u8; usize::from(length[0])];
            client.read_exact(&mut name).await.ok()?;
            String::from_utf8(name).ok()?
        }
        _ => return None,
    };
    let port = client.read_u16().await.ok()?;
    client
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
        .await
        .ok()?;
    Some((client, format!("{host}:{port}")))
}

/// The proxy's side of HTTP `CONNECT`.
async fn http_proxy_handshake(
    mut client: TcpStream,
    credentials: Option<(&str, &str)>,
) -> Option<(TcpStream, String)> {
    use tokio::io::AsyncReadExt;
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        client.read_exact(&mut byte).await.ok()?;
        header.push(byte[0]);
    }
    let text = String::from_utf8(header).ok()?;
    let target = text.lines().next()?.split_whitespace().nth(1)?.to_owned();
    if let Some((username, password)) = credentials {
        use base64::Engine;
        let expected = format!(
            "Proxy-Authorization: Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"))
        );
        if !text.lines().any(|line| line == expected) {
            client
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await
                .ok()?;
            return None;
        }
    }
    client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .ok()?;
    Some((client, target))
}

/// What [`TelnetServer`] saw from its client.
#[derive(Debug, Default, Clone)]
pub struct TelnetSeen {
    pub term: Option<String>,
    pub sizes: Vec<(u16, u16)>,
    /// Data bytes, with IAC IAC and CR NUL undone.
    pub data: Vec<u8>,
    /// `(verb, option)` for every negotiation the client sent.
    pub negotiation: Vec<(u8, u8)>,
    pub hung_up: bool,
}

/// An in-process Telnet server. It offers to echo (unless told not to) and to suppress
/// go-ahead, asks for the terminal type and window size, greets with `login: `, and
/// echoes what it gets when echoing. `quit\r` makes it hang up, and `ff\r` makes it send
/// the byte 0xFF.
#[derive(Clone)]
pub struct TelnetServer {
    pub port: u16,
    pub seen: Arc<Mutex<TelnetSeen>>,
}

impl TelnetServer {
    pub async fn start(echo: bool) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server = Self {
            port: listener.local_addr().unwrap().port(),
            seen: Arc::default(),
        };
        let seen = server.seen.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(telnet_serve(socket, echo, seen.clone()));
            }
        });
        server
    }

    pub fn seen(&self) -> TelnetSeen {
        self.seen.lock().unwrap().clone()
    }
}

async fn telnet_serve(mut socket: TcpStream, echo: bool, seen: Arc<Mutex<TelnetSeen>>) {
    use tokio::io::AsyncReadExt;
    const IAC: u8 = 255;
    let mut hello = Vec::new();
    if echo {
        hello.extend_from_slice(&[IAC, 251, 1]);
    }
    hello.extend_from_slice(&[IAC, 251, 3, IAC, 253, 24, IAC, 253, 31]);
    hello.extend_from_slice(b"login: ");
    if socket.write_all(&hello).await.is_err() {
        return;
    }
    let mut buffer = [0u8; 4096];
    let mut state = 0u8; // 0 data, 1 IAC, 2 verb, 3 sub, 4 sub IAC
    let mut verb = 0u8;
    let mut sub = Vec::new();
    let mut after_cr = false;
    let mut line = Vec::new();
    loop {
        let count = match socket.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(count) => count,
        };
        let mut reply = Vec::new();
        for &byte in &buffer[..count] {
            match state {
                0 if byte == IAC => state = 1,
                0 => {
                    if after_cr && byte == 0 {
                        after_cr = false;
                        continue;
                    }
                    after_cr = byte == b'\r';
                    seen.lock().unwrap().data.push(byte);
                    if echo {
                        reply.push(byte);
                        if byte == IAC {
                            reply.push(IAC);
                        }
                    }
                    line.push(byte);
                    if byte == b'\r' {
                        match line.as_slice() {
                            b"quit\r" => {
                                let _ = socket.write_all(&reply).await;
                                seen.lock().unwrap().hung_up = true;
                                return;
                            }
                            b"ff\r" => reply.extend_from_slice(&[IAC, IAC]),
                            _ => {}
                        }
                        line.clear();
                    }
                }
                1 => match byte {
                    IAC => {
                        seen.lock().unwrap().data.push(IAC);
                        if echo {
                            reply.extend_from_slice(&[IAC, IAC]);
                        }
                        line.push(IAC);
                        after_cr = false;
                        state = 0;
                    }
                    251..=254 => {
                        verb = byte;
                        state = 2;
                    }
                    250 => {
                        sub.clear();
                        state = 3;
                    }
                    _ => state = 0,
                },
                2 => {
                    seen.lock().unwrap().negotiation.push((verb, byte));
                    if verb == 251 && byte == 24 {
                        reply.extend_from_slice(&[IAC, 250, 24, 1, IAC, 240]);
                    }
                    state = 0;
                }
                3 if byte == IAC => state = 4,
                3 => sub.push(byte),
                _ => {
                    if byte == IAC {
                        sub.push(IAC);
                        state = 3;
                        continue;
                    }
                    let mut seen = seen.lock().unwrap();
                    match sub.as_slice() {
                        [24, 0, name @ ..] => {
                            seen.term = Some(String::from_utf8_lossy(name).into_owned());
                        }
                        [31, w1, w2, h1, h2] => seen.sizes.push((
                            u16::from_be_bytes([*w1, *w2]),
                            u16::from_be_bytes([*h1, *h2]),
                        )),
                        _ => {}
                    }
                    state = 0;
                }
            }
        }
        if !reply.is_empty() && socket.write_all(&reply).await.is_err() {
            break;
        }
    }
    seen.lock().unwrap().hung_up = true;
}

/// A FIDO2 token in software, for tests: it keeps its keys in memory and signs as a real
/// token does, over the authenticator data and the hash of the message. With a PIN set,
/// every call needs it.
#[derive(Default)]
pub struct SoftwareToken {
    keys: Mutex<HashMap<Vec<u8>, PrivateKey>>,
    counter: std::sync::atomic::AtomicU32,
    pub pin: Option<&'static str>,
    /// Every call, as `make`, `sign`, `sign without touch`, with ` pin` when one came.
    pub calls: Mutex<Vec<String>>,
}

impl SoftwareToken {
    pub fn with_pin(pin: &'static str) -> Arc<Self> {
        Arc::new(Self {
            pin: Some(pin),
            ..Self::default()
        })
    }

    fn check_pin(&self, given: Option<&Zeroizing<String>>) -> Result<bool, netkitty_ssh::SkError> {
        match (self.pin, given) {
            (None, _) => Ok(false),
            (Some(_), None) => Err(netkitty_ssh::SkError::PinRequired),
            (Some(pin), Some(given)) if given.as_str() == pin => Ok(true),
            (Some(_), Some(_)) => Err(netkitty_ssh::SkError::PinInvalid),
        }
    }

    fn note(&self, call: &str, pin: bool) {
        let suffix = if pin { " pin" } else { "" };
        self.calls.lock().unwrap().push(format!("{call}{suffix}"));
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

/// An ASN.1 DER `Ecdsa-Sig-Value` from SSH's `mpint r, mpint s`, as tokens return it.
fn ssh_ecdsa_to_der(ssh: &[u8]) -> Vec<u8> {
    let mut reader = ssh;
    let mut integers = Vec::new();
    for _ in 0..2 {
        let length = u32::from_be_bytes(reader[..4].try_into().unwrap()) as usize;
        let value = &reader[4..4 + length];
        reader = &reader[4 + length..];
        let mut integer = vec![0x02, value.len() as u8];
        integer.extend_from_slice(value);
        integers.extend(integer);
    }
    let mut der = vec![0x30, integers.len() as u8];
    der.extend(integers);
    der
}

impl netkitty_ssh::SecurityKey for SoftwareToken {
    fn get_assertion(
        &self,
        request: &netkitty_ssh::SkAssertionRequest,
    ) -> Result<netkitty_ssh::SkAssertion, netkitty_ssh::SkError> {
        use russh::keys::HashAlg;
        use russh::keys::signature::Signer;
        let verified = self.check_pin(request.pin.as_ref())?;
        let call = if request.user_presence {
            "sign"
        } else {
            "sign without touch"
        };
        self.note(call, verified);
        let keys = self.keys.lock().unwrap();
        let key = keys
            .get(&request.key_handle)
            .ok_or(netkitty_ssh::SkError::WrongDevice)?;
        let mut flags = 0u8;
        if request.user_presence {
            flags |= 0x01;
        }
        if verified {
            flags |= 0x04;
        }
        let counter = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
        let mut signed = HashAlg::Sha256.digest(request.application.as_bytes());
        signed.push(flags);
        signed.extend_from_slice(&counter.to_be_bytes());
        signed.extend(HashAlg::Sha256.digest(&request.message));
        let signature: russh::keys::ssh_key::Signature =
            Signer::try_sign(key.key_data(), &signed).unwrap();
        let signature = match request.algorithm {
            netkitty_ssh::SkAlgorithm::Ed25519 => signature.as_bytes().to_vec(),
            netkitty_ssh::SkAlgorithm::EcdsaP256 => ssh_ecdsa_to_der(signature.as_bytes()),
        };
        Ok(netkitty_ssh::SkAssertion {
            flags,
            counter,
            signature,
        })
    }

    fn make_credential(
        &self,
        request: &netkitty_ssh::SkCredentialRequest,
    ) -> Result<netkitty_ssh::SkNewCredential, netkitty_ssh::SkError> {
        let verified = self.check_pin(request.pin.as_ref())?;
        self.note("make", verified);
        let key_type = match request.algorithm {
            netkitty_ssh::SkAlgorithm::Ed25519 => netkitty_ssh::KeyType::Ed25519,
            netkitty_ssh::SkAlgorithm::EcdsaP256 => netkitty_ssh::KeyType::EcdsaP256,
        };
        let generated = netkitty_ssh::generate_key(key_type, "token").unwrap();
        let key = PrivateKey::from_openssh(generated.private_openssh.as_str()).unwrap();
        let public_key = match key.public_key().key_data() {
            russh::keys::ssh_key::public::KeyData::Ed25519(public) => public.0.to_vec(),
            russh::keys::ssh_key::public::KeyData::Ecdsa(public) => public.as_sec1_bytes().to_vec(),
            _ => unreachable!("only the two kinds are made"),
        };
        let mut keys = self.keys.lock().unwrap();
        let key_handle = format!("handle-{}", keys.len()).into_bytes();
        keys.insert(key_handle.clone(), key);
        Ok(netkitty_ssh::SkNewCredential {
            key_handle,
            public_key,
        })
    }
}

/// Plays the user at a security key: counts touches, answers PIN prompts from a script
/// (`None` cancels, as does running out), and records what it was asked.
#[derive(Default)]
pub struct TokenUser {
    pins: Mutex<VecDeque<Option<&'static str>>>,
    pub touches: AtomicUsize,
    pub finished: AtomicUsize,
    pub asked: Mutex<Vec<(netkitty_ssh::SkNotice, bool)>>,
}

impl TokenUser {
    pub fn typing(pins: Vec<Option<&'static str>>) -> Arc<Self> {
        Arc::new(Self {
            pins: Mutex::new(pins.into()),
            ..Self::default()
        })
    }
}

#[async_trait]
impl netkitty_ssh::SecurityKeyPrompter for TokenUser {
    fn touch_needed(&self, _notice: &netkitty_ssh::SkNotice) {
        self.touches.fetch_add(1, Ordering::SeqCst);
    }

    fn touch_finished(&self) {
        self.finished.fetch_add(1, Ordering::SeqCst);
    }

    async fn pin(&self, notice: &netkitty_ssh::SkNotice, retry: bool) -> Option<Zeroizing<String>> {
        self.asked.lock().unwrap().push((notice.clone(), retry));
        let pin = self.pins.lock().unwrap().pop_front().flatten()?;
        Some(Zeroizing::new(pin.to_owned()))
    }
}
