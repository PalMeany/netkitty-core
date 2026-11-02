//! An in-process russh server, so that no test depends on sshd or any external host.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use netkitty_ssh::{
    AuthMethod, ConnectOptions, HostKeyVerifier, MemoryKnownHosts, PresentedKey, Session, connect,
};
use russh::keys::{PrivateKey, PublicKey, decode_secret_key};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _};
use russh::{Channel, ChannelId, CryptoVec, MethodKind, MethodSet};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode, Version,
};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

pub const USER: &str = "alice";
pub const PASSWORD: &str = "fixture-password";
pub const KEY_PASSPHRASE: &str = "fixture passphrase";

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
}

impl server::Server for Factory {
    type Handler = Connection;

    fn new_client(&mut self, _: Option<SocketAddr>) -> Connection {
        Connection {
            authorized: self.authorized.clone(),
            observed: self.observed.clone(),
            root: self.root.clone(),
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
    channels: HashMap<ChannelId, Channel<Msg>>,
    shells: HashSet<ChannelId>,
    ignore_eof: HashSet<ChannelId>,
    forward_tasks: HashMap<u32, tokio::task::JoinHandle<()>>,
}

impl server::Handler for Connection {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == USER && password == PASSWORD {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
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
        if user == USER && known {
            Ok(Auth::Accept)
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
        self.observed.lock().unwrap().pty = Some((term.to_owned(), col_width, row_height));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.shells.insert(channel);
        session.channel_success(channel)?;
        session.data(channel, CryptoVec::from_slice(b"$ ").to_vec())?;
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
        let Some(open) = self.channels.remove(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        if name != "sftp" {
            session.channel_failure(channel)?;
            return Ok(());
        }
        session.channel_success(channel)?;
        let handler = SftpServer::new(self.root.clone());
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

/// Serves `root` over SFTP. Enough of the protocol for the client, and no more.
struct SftpServer {
    root: PathBuf,
    next_handle: u64,
    files: HashMap<String, std::fs::File>,
    directories: HashMap<String, (PathBuf, bool)>,
}

impl SftpServer {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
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
        Ok(Name { id, files })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let path = self.resolve(&filename);
        let file = std::fs::OpenOptions::from(pflags)
            .open(path)
            .map_err(|_| StatusCode::NoSuchFile)?;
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
        use std::os::unix::fs::PermissionsExt;
        if let Some(mode) = attrs.permissions {
            let permissions = std::fs::Permissions::from_mode(mode & 0o7777);
            std::fs::set_permissions(self.resolve(&path), permissions).map_err(io_status)?;
        }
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
        std::fs::rename(self.resolve(&oldpath), self.resolve(&newpath)).map_err(io_status)?;
        Ok(ok(id))
    }
}

fn host_key(name: &str) -> PrivateKey {
    decode_secret_key(&fixture(name), None).unwrap()
}

impl TestServer {
    /// Starts a server on a free loopback port with the named host key.
    pub async fn start(host_key_name: &str) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        Self::on_listener(listener, host_key_name).await
    }

    pub async fn on_listener(listener: TcpListener, host_key_name: &str) -> Self {
        let address = listener.local_addr().unwrap();
        let config = Arc::new(server::Config {
            keys: vec![host_key(host_key_name)],
            methods: MethodSet::from(&[MethodKind::Password, MethodKind::PublicKey][..]),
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
            .collect();
        let root = Arc::new(tempfile::tempdir().unwrap());
        let observed = Arc::new(Mutex::new(Observed::default()));
        let mut factory = Factory {
            authorized: Arc::new(authorized),
            observed: observed.clone(),
            root: root.path().to_path_buf(),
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
}

impl Prompt {
    pub fn answering(answer: bool) -> Arc<Self> {
        Arc::new(Self {
            answer: AtomicBool::new(answer),
            asked: Mutex::new(Vec::new()),
        })
    }

    pub fn times_asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

#[async_trait]
impl HostKeyVerifier for Prompt {
    async fn confirm_new_host(&self, key: &PresentedKey) -> bool {
        self.asked.lock().unwrap().push(key.clone());
        self.answer.load(Ordering::SeqCst)
    }
}

pub fn password_options(server: &TestServer, password: &str) -> ConnectOptions {
    ConnectOptions {
        host: "127.0.0.1".to_owned(),
        port: server.address.port(),
        username: USER.to_owned(),
        auth: AuthMethod::Password(Zeroizing::new(password.to_owned())),
        keepalive_secs: None,
    }
}

pub fn key_options(server: &TestServer, pem: &str, passphrase: Option<&str>) -> ConnectOptions {
    ConnectOptions {
        host: "127.0.0.1".to_owned(),
        port: server.address.port(),
        username: USER.to_owned(),
        auth: AuthMethod::PublicKey {
            private_openssh: Zeroizing::new(pem.to_owned()),
            passphrase: passphrase.map(|text| Zeroizing::new(text.to_owned())),
        },
        keepalive_secs: None,
    }
}

/// Connects with password auth, accepting the host key.
pub async fn logged_in(server: &TestServer) -> Session {
    connect(
        password_options(server, PASSWORD),
        Arc::new(MemoryKnownHosts::default()),
        Prompt::answering(true),
    )
    .await
    .unwrap()
}
