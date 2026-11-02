mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use netkitty_ssh::{
    CancelToken, ConnectOptions, DynamicForward, EntryKind, KnownHosts, LocalForward,
    MemoryKnownHosts, PtyOptions, RemoteForward, ShellEvent, ShellSession, SshError, connect,
    generate_ed25519, inspect_private_key,
};
use russh::MethodKind;
use support::{
    AuthPolicy, KEY_PASSPHRASE, PASSWORD, Prompt, TestServer, Typist, USER, fixture, key_options,
    logged_in, password_options, saved_password,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(10);

fn keys_only() -> AuthPolicy {
    AuthPolicy::offering(&[MethodKind::PublicKey])
}

async fn connect_with(
    options: ConnectOptions,
    known: Arc<MemoryKnownHosts>,
    prompt: Arc<Prompt>,
) -> netkitty_ssh::Result<netkitty_ssh::Session> {
    connect(
        options,
        known,
        prompt,
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
}

#[tokio::test]
async fn password_auth() {
    let server = TestServer::start("host_a").await;
    let session = connect_with(
        password_options(&server, PASSWORD),
        Arc::default(),
        Prompt::answering(true),
    )
    .await
    .unwrap();
    assert!(!session.is_closed());
    session.close().await.unwrap();
}

#[tokio::test]
async fn wrong_password_is_rejected() {
    let server = TestServer::start("host_a").await;
    let error = connect_with(
        password_options(&server, "wrong"),
        Arc::default(),
        Prompt::answering(true),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SshError::AuthFailed { .. }), "{error}");
}

#[tokio::test]
async fn public_key_auth_with_every_algorithm() {
    let server = TestServer::start("host_a").await;
    for name in ["id_ed25519", "id_ecdsa", "id_rsa"] {
        let session = connect_with(
            key_options(&server, &fixture(name), None),
            Arc::default(),
            Prompt::answering(true),
        )
        .await
        .unwrap_or_else(|error| panic!("{name}: {error}"));
        session.close().await.unwrap();
    }
}

#[tokio::test]
async fn encrypted_private_key_needs_its_passphrase() {
    let server = TestServer::start_with("host_a", keys_only()).await;
    let pem = fixture("id_encrypted");
    let session = connect_with(
        key_options(&server, &pem, Some(KEY_PASSPHRASE)),
        Arc::default(),
        Prompt::answering(true),
    )
    .await
    .unwrap();
    session.close().await.unwrap();

    for passphrase in [None, Some("wrong")] {
        let error = connect_with(
            key_options(&server, &pem, passphrase),
            Arc::default(),
            Prompt::answering(true),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, SshError::InvalidKey), "{error}");
    }
}

#[tokio::test]
async fn an_unknown_key_is_rejected() {
    let server = TestServer::start_with("host_a", keys_only()).await;
    let generated = generate_ed25519("unauthorized").unwrap();
    let error = connect_with(
        key_options(&server, &generated.private_openssh, None),
        Arc::default(),
        Prompt::answering(true),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SshError::AuthFailed { .. }), "{error}");
}

#[test]
fn inspects_and_generates_keys() {
    for (name, algorithm) in [
        ("id_ed25519", "ed25519"),
        ("id_ecdsa", "ecdsa"),
        ("id_rsa", "rsa"),
    ] {
        let info = inspect_private_key(&fixture(name), None).unwrap();
        assert_eq!(info.algorithm, algorithm);
        assert!(info.fingerprint_sha256.starts_with("SHA256:"));
        let public = fixture(&format!("{name}.pub"));
        let blob = public.split_whitespace().nth(1).unwrap();
        assert!(info.public_openssh.contains(blob), "{name}");
    }
    assert!(matches!(
        inspect_private_key("not a key", None),
        Err(SshError::InvalidKey)
    ));

    let generated = generate_ed25519("laptop").unwrap();
    assert_eq!(generated.info.algorithm, "ed25519");
    assert_eq!(
        inspect_private_key(&generated.private_openssh, None).unwrap(),
        generated.info
    );
}

#[test]
fn debug_output_never_contains_credentials() {
    let secret = "hunter2-do-not-log";
    let options = ConnectOptions {
        host: "h".to_owned(),
        port: 22,
        username: "u".to_owned(),
        credentials: saved_password(secret),
        keepalive_secs: None,
        channel_timeout_secs: None,
    };
    assert!(!format!("{options:?}").contains(secret));
    let generated = generate_ed25519("k").unwrap();
    assert!(!format!("{generated:?}").contains("PRIVATE KEY"));
}

#[tokio::test]
async fn first_use_accept_stores_the_key_and_stops_asking() {
    let server = TestServer::start("host_a").await;
    let known = Arc::new(MemoryKnownHosts::default());
    let prompt = Prompt::answering(true);

    let session = connect_with(
        password_options(&server, PASSWORD),
        known.clone(),
        prompt.clone(),
    )
    .await
    .unwrap();
    session.close().await.unwrap();

    assert_eq!(prompt.times_asked(), 1);
    let asked = prompt.asked.lock().unwrap()[0].clone();
    assert_eq!(asked.host, "127.0.0.1");
    assert_eq!(asked.port, server.address.port());
    assert_eq!(asked.algorithm, "ssh-ed25519");
    assert!(asked.fingerprint_sha256.starts_with("SHA256:"));
    let entries = known.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].public_key, asked.public_key);

    let expected_blob = fixture("host_a.pub");
    assert!(expected_blob.contains(&entries[0].public_key));

    let session = connect_with(
        password_options(&server, PASSWORD),
        known.clone(),
        prompt.clone(),
    )
    .await
    .unwrap();
    session.close().await.unwrap();
    assert_eq!(prompt.times_asked(), 1, "a trusted key is not asked about");
    assert_eq!(known.entries().len(), 1);
}

#[tokio::test]
async fn declining_a_new_host_stops_the_connection_and_stores_nothing() {
    let server = TestServer::start("host_a").await;
    let known = Arc::new(MemoryKnownHosts::default());
    let error = connect_with(
        password_options(&server, PASSWORD),
        known.clone(),
        Prompt::answering(false),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SshError::HostKeyRejected), "{error}");
    assert!(known.entries().is_empty());
}

/// The same address, serving a different host key: what a man in the middle looks like.
#[tokio::test]
async fn a_changed_key_blocks_with_no_way_through() {
    let first = TestServer::start("host_a").await;
    let known = Arc::new(MemoryKnownHosts::default());
    let session = connect_with(
        password_options(&first, PASSWORD),
        known.clone(),
        Prompt::answering(true),
    )
    .await
    .unwrap();
    session.close().await.unwrap();
    let trusted = known.entries()[0].fingerprint_sha256.clone();

    let second = TestServer::start("host_b").await;
    let mut entries = known.entries();
    entries[0].port = second.address.port();
    let known = Arc::new(MemoryKnownHosts::new(entries));

    // Even a verifier that would accept anything is never consulted.
    let prompt = Prompt::answering(true);
    let error = connect_with(
        password_options(&second, PASSWORD),
        known.clone(),
        prompt.clone(),
    )
    .await
    .unwrap_err();
    let SshError::HostKeyChanged(changed) = error else {
        panic!("expected a changed key, got {error}");
    };
    assert_eq!(prompt.times_asked(), 0);
    assert_eq!(changed.trusted_fingerprints, vec![trusted.clone()]);
    assert_ne!(changed.presented.fingerprint_sha256, trusted);
    assert_eq!(known.entries().len(), 1, "the trusted entry is untouched");

    // The only path forward is replacing the entry explicitly.
    known.replace(&changed.presented, "2026-11-02T12:00:00Z".to_owned());
    let session = connect_with(password_options(&second, PASSWORD), known, prompt.clone())
        .await
        .unwrap();
    session.close().await.unwrap();
    assert_eq!(prompt.times_asked(), 0);
}

/// OpenSSH lowercases before looking a host up, and a letter's case is not a new machine.
#[tokio::test]
async fn a_known_host_stays_known_under_another_case() {
    let server = TestServer::start("host_a").await;
    let known = Arc::new(MemoryKnownHosts::default());
    let first = Prompt::answering(true);
    let mut options = password_options(&server, PASSWORD);
    options.host = "Localhost".to_owned();
    let session = connect_with(options, known.clone(), first.clone())
        .await
        .unwrap();
    session.close().await.unwrap();
    assert_eq!(first.times_asked(), 1);
    assert_eq!(known.entries()[0].host, "localhost");

    let second = Prompt::answering(false);
    let mut options = password_options(&server, PASSWORD);
    options.host = "LOCALHOST".to_owned();
    let session = connect_with(options, known.clone(), second.clone())
        .await
        .unwrap();
    session.close().await.unwrap();
    assert_eq!(second.times_asked(), 0, "no first-use prompt");
    assert_eq!(known.entries().len(), 1);
}

/// An entry stored before hosts were lowercased still counts.
#[tokio::test]
async fn a_changed_key_is_caught_under_another_case() {
    let server = TestServer::start("host_a").await;
    let other = TestServer::start("host_b").await;
    let known = Arc::new(MemoryKnownHosts::default());
    let session = connect_with(
        password_options(&other, PASSWORD),
        known.clone(),
        Prompt::answering(true),
    )
    .await
    .unwrap();
    session.close().await.unwrap();
    let mut pinned = known.entries().remove(0);
    pinned.host = "LocalHost".to_owned();
    pinned.port = server.address.port();
    let known = Arc::new(MemoryKnownHosts::new(vec![pinned]));

    let prompt = Prompt::answering(true);
    let mut options = password_options(&server, PASSWORD);
    options.host = "localhost".to_owned();
    let error = connect_with(options, known, prompt.clone())
        .await
        .unwrap_err();
    assert!(matches!(error, SshError::HostKeyChanged(_)), "{error}");
    assert_eq!(prompt.times_asked(), 0);
}

/// `lookup` failing is how a store says it cannot tell, and that must not read as new.
#[tokio::test]
async fn a_known_hosts_store_that_cannot_tell_blocks_the_connection() {
    struct Unreadable;

    #[async_trait::async_trait]
    impl KnownHosts for Unreadable {
        async fn lookup(
            &self,
            _host: &str,
            _port: u16,
        ) -> netkitty_ssh::Result<Vec<netkitty_model::KnownHost>> {
            Err(SshError::KnownHosts("an entry does not parse".to_owned()))
        }

        async fn remember(&self, _key: &netkitty_ssh::PresentedKey) -> netkitty_ssh::Result<()> {
            panic!("nothing may be trusted");
        }
    }

    let server = TestServer::start("host_a").await;
    let prompt = Prompt::answering(true);
    let error = connect(
        password_options(&server, PASSWORD),
        Arc::new(Unreadable),
        prompt.clone(),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SshError::KnownHosts(_)), "{error}");
    assert_eq!(prompt.times_asked(), 0);
}

/// SHA-1 signatures are forgeable at a price, so a host key has to use `rsa-sha2-*`.
#[tokio::test]
async fn a_host_key_signed_with_sha1_is_refused() {
    let policy = AuthPolicy {
        only_sha1_host_key: true,
        ..AuthPolicy::default()
    };
    let server = TestServer::start_with("id_rsa", policy).await;
    let prompt = Prompt::answering(true);
    let error = connect_with(
        password_options(&server, PASSWORD),
        Arc::default(),
        prompt.clone(),
    )
    .await
    .expect_err("no algorithm in common");
    assert!(matches!(error, SshError::Connect(_)), "{error}");
    assert_eq!(prompt.times_asked(), 0);
}

#[tokio::test]
async fn an_rsa_host_key_with_sha2_still_works() {
    let server = TestServer::start("id_rsa").await;
    let session = connect_with(
        password_options(&server, PASSWORD),
        Arc::default(),
        Prompt::answering(true),
    )
    .await
    .unwrap();
    session.close().await.unwrap();
}

#[tokio::test]
async fn a_different_algorithm_for_a_known_host_also_counts_as_changed() {
    let server = TestServer::start("host_a").await;
    let known = Arc::new(MemoryKnownHosts::default());
    let presented = netkitty_ssh::PresentedKey {
        host: "127.0.0.1".to_owned(),
        port: server.address.port(),
        algorithm: "ssh-rsa".to_owned(),
        public_key: "AAAA".to_owned(),
        fingerprint_sha256: "SHA256:previous".to_owned(),
    };
    known.remember(&presented).await.unwrap();
    let prompt = Prompt::answering(true);
    let error = connect_with(password_options(&server, PASSWORD), known, prompt.clone())
        .await
        .unwrap_err();
    assert!(matches!(error, SshError::HostKeyChanged(_)), "{error}");
    assert_eq!(prompt.times_asked(), 0);
}

async fn read_until(shell: &mut ShellSession, needle: &[u8]) -> Vec<u8> {
    let mut seen = Vec::new();
    loop {
        match timeout(WAIT, shell.next_event()).await.unwrap() {
            Some(ShellEvent::Output(bytes)) => {
                seen.extend_from_slice(&bytes);
                if seen.windows(needle.len()).any(|window| window == needle) {
                    return seen;
                }
            }
            other => panic!("shell ended early: {other:?}, saw {seen:?}"),
        }
    }
}

#[tokio::test]
async fn shell_round_trip() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    assert_eq!(
        server.observed().pty,
        Some(("xterm-256color".to_owned(), 80, 24))
    );
    read_until(&mut shell, b"$ ").await;

    shell.write(b"hello \xff binary\n").await.unwrap();
    read_until(&mut shell, b"hello \xff binary\n").await;
}

#[tokio::test]
async fn shell_resize_reaches_the_server() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    shell.resize(132, 43).await.unwrap();
    read_until(&mut shell, b"resized 132x43").await;
    assert_eq!(server.observed().resizes, vec![(132, 43)]);
}

#[tokio::test]
async fn shell_exit_reports_status_and_ends_the_stream() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    shell.write(b"exit\n").await.unwrap();
    let closed = loop {
        match timeout(WAIT, shell.next_event()).await.unwrap() {
            Some(ShellEvent::Output(_)) => continue,
            Some(ShellEvent::Closed { exit_status }) => break exit_status,
            None => panic!("no closed event"),
        }
    };
    assert_eq!(closed, Some(7));
    assert_eq!(timeout(WAIT, shell.next_event()).await.unwrap(), None);
}

#[tokio::test]
async fn shell_close_ends_the_stream() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let (handle, mut events) = session
        .open_shell(&PtyOptions::new(80, 24))
        .await
        .unwrap()
        .into_parts();
    handle.close().await.unwrap();
    while let Some(ShellEvent::Output(_)) = timeout(WAIT, events.recv()).await.unwrap() {}
}

#[tokio::test]
async fn shell_close_is_bounded_when_the_server_ignores_it() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    shell.write(b"hang\n").await.unwrap();
    read_until(&mut shell, b"hung").await;
    let started = Instant::now();
    shell.close().await.unwrap();
    while let Some(ShellEvent::Output(_)) = timeout(WAIT, shell.next_event()).await.unwrap() {}
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn two_shells_share_one_session() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let mut one = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    let mut two = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    one.write(b"to one\n").await.unwrap();
    two.write(b"to two\n").await.unwrap();
    read_until(&mut one, b"to one").await;
    read_until(&mut two, b"to two").await;
}

/// A TCP proxy that can stop forwarding while staying connected, like a dead network.
async fn freezing_proxy(target: std::net::SocketAddr) -> (u16, Arc<tokio::sync::Notify>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let freeze = Arc::new(tokio::sync::Notify::new());
    let trigger = freeze.clone();
    tokio::spawn(async move {
        let (mut downstream, _) = listener.accept().await.unwrap();
        let mut upstream = TcpStream::connect(target).await.unwrap();
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream) => {}
            () = trigger.notified() => {
                // Keep both sockets open and silent.
                std::future::pending::<()>().await;
                drop((downstream, upstream));
            }
        }
    });
    (port, freeze)
}

async fn silent_channels() -> (TestServer, netkitty_ssh::Session) {
    let policy = AuthPolicy {
        ignore_channel_requests: true,
        ..AuthPolicy::default()
    };
    let server = TestServer::start_with("host_a", policy).await;
    let mut options = password_options(&server, PASSWORD);
    options.channel_timeout_secs = Some(1);
    options.keepalive_secs = Some(1);
    let session = connect_with(options, Arc::default(), Prompt::answering(true))
        .await
        .unwrap();
    (server, session)
}

/// Keepalives get answered, so nothing else would ever end these.
#[tokio::test]
async fn a_server_that_ignores_a_shell_request_times_out() {
    let (_server, session) = silent_channels().await;
    let result = timeout(WAIT, session.open_shell(&PtyOptions::new(80, 24)))
        .await
        .expect("must be bounded");
    assert!(
        matches!(result, Err(SshError::ChannelTimeout)),
        "{:?}",
        result.err().map(|error| error.to_string())
    );
    assert!(!session.is_closed(), "the connection itself is fine");
}

#[tokio::test]
async fn a_server_that_ignores_an_sftp_request_times_out() {
    let (_server, session) = silent_channels().await;
    let result = timeout(WAIT, session.open_sftp())
        .await
        .expect("must be bounded");
    assert!(
        matches!(result, Err(SshError::ChannelTimeout)),
        "{:?}",
        result.err().map(|error| error.to_string())
    );
}

/// With keepalive off, nothing but the timeouts notices a dead network.
#[tokio::test]
async fn with_keepalive_off_a_dead_network_cannot_hang_channel_requests() {
    let server = TestServer::start("host_a").await;
    let (port, freeze) = freezing_proxy(server.address).await;
    let mut options = password_options(&server, PASSWORD);
    options.port = port;
    options.keepalive_secs = Some(0);
    options.channel_timeout_secs = Some(1);
    let session = connect_with(options, Arc::default(), Prompt::answering(true))
        .await
        .unwrap();
    freeze.notify_one();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let shell = timeout(WAIT, session.open_shell(&PtyOptions::new(80, 24))).await;
    assert!(matches!(
        shell.expect("must be bounded"),
        Err(SshError::ChannelTimeout)
    ));
    let sftp = timeout(WAIT, session.open_sftp()).await;
    assert!(matches!(
        sftp.expect("must be bounded"),
        Err(SshError::ChannelTimeout)
    ));
    let forward = timeout(
        WAIT,
        session.forward_remote(RemoteForward {
            bind_address: "127.0.0.1".to_owned(),
            bind_port: 0,
            dest_address: "127.0.0.1".to_owned(),
            dest_port: 1,
        }),
    )
    .await;
    assert!(matches!(
        forward.expect("must be bounded"),
        Err(SshError::ChannelTimeout)
    ));
}

#[tokio::test]
async fn keepalive_detects_a_dead_connection() {
    let server = TestServer::start("host_a").await;
    let (port, freeze) = freezing_proxy(server.address).await;
    let mut options = password_options(&server, PASSWORD);
    options.port = port;
    options.keepalive_secs = Some(1);
    let session = connect(
        options,
        Arc::new(MemoryKnownHosts::default()),
        Prompt::answering(true),
        Typist::silent(),
        &CancelToken::new(),
    )
    .await
    .unwrap();
    assert!(!session.is_closed());

    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!session.is_closed(), "keepalives are answered while alive");

    freeze.notify_one();
    let started = Instant::now();
    while !session.is_closed() {
        assert!(started.elapsed() < Duration::from_secs(20), "never noticed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn content(size: usize) -> Vec<u8> {
    (0..size).map(|index| (index % 251) as u8).collect()
}

#[tokio::test]
async fn sftp_upload_and_download_with_progress() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let sftp = session.open_sftp().await.unwrap();

    let local = tempfile::tempdir().unwrap();
    let source = local.path().join("source.bin");
    let data = content(300_000);
    std::fs::write(&source, &data).unwrap();

    let updates: Mutex<Vec<(u64, Option<u64>)>> = Mutex::new(Vec::new());
    let progress = |done, total| updates.lock().unwrap().push((done, total));
    let sent = sftp
        .upload(&source, "/remote.bin", &progress, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(sent, data.len() as u64);
    assert_eq!(std::fs::read(server.root.join("remote.bin")).unwrap(), data);
    {
        let updates = updates.lock().unwrap();
        assert_eq!(updates.first(), Some(&(0, Some(data.len() as u64))));
        assert_eq!(updates.last().unwrap().0, data.len() as u64);
        assert!(updates.len() > 5);
        assert!(updates.windows(2).all(|pair| pair[0].0 <= pair[1].0));
    }

    let target = local.path().join("target.bin");
    updates.lock().unwrap().clear();
    let received = sftp
        .download("/remote.bin", &target, &progress, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(received, data.len() as u64);
    assert_eq!(std::fs::read(&target).unwrap(), data);
    assert_eq!(
        updates.lock().unwrap().last(),
        Some(&(data.len() as u64, Some(data.len() as u64)))
    );
}

#[tokio::test]
async fn sftp_cancellation_leaves_no_partial_files() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let sftp = session.open_sftp().await.unwrap();

    let local = tempfile::tempdir().unwrap();
    let source = local.path().join("big.bin");
    std::fs::write(&source, content(500_000)).unwrap();

    // Cancelling from the progress callback stops within a chunk or two.
    let cancel = CancelToken::new();
    let calls = AtomicUsize::new(0);
    let token = cancel.clone();
    let progress = move |done: u64, _: Option<u64>| {
        calls.fetch_add(1, Ordering::SeqCst);
        if done > 64_000 {
            token.cancel();
        }
    };
    let error = sftp
        .upload(&source, "/partial.bin", &progress, &cancel)
        .await
        .unwrap_err();
    assert!(matches!(error, SshError::Cancelled), "{error}");
    assert!(!server.root.join("partial.bin").exists());

    std::fs::write(server.root.join("whole.bin"), content(500_000)).unwrap();
    let cancel = CancelToken::new();
    let token = cancel.clone();
    let progress = move |done: u64, _: Option<u64>| {
        if done > 64_000 {
            token.cancel();
        }
    };
    let target = local.path().join("partial-download.bin");
    let error = sftp
        .download("/whole.bin", &target, &progress, &cancel)
        .await
        .unwrap_err();
    assert!(matches!(error, SshError::Cancelled), "{error}");
    assert!(!target.exists());
}

const ORIGINAL: &[u8] = b"production config";

fn no_progress() -> impl Fn(u64, Option<u64>) {
    |_, _| {}
}

fn names_in(directory: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn mode_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[tokio::test]
async fn an_upload_that_cannot_start_leaves_the_remote_file() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let sftp = session.open_sftp().await.unwrap();
    std::fs::write(server.root.join("important.conf"), ORIGINAL).unwrap();
    let local = tempfile::tempdir().unwrap();

    let result = sftp
        .upload(
            &local.path().join("does-not-exist"),
            "/important.conf",
            &no_progress(),
            &CancelToken::new(),
        )
        .await;

    assert!(result.is_err());
    assert_eq!(
        std::fs::read(server.root.join("important.conf")).unwrap(),
        ORIGINAL
    );
    assert_eq!(names_in(&server.root), vec!["important.conf"]);
}

#[tokio::test]
async fn a_download_that_cannot_start_leaves_the_local_file() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let sftp = session.open_sftp().await.unwrap();
    let local = tempfile::tempdir().unwrap();
    let target = local.path().join("thesis.docx");
    std::fs::write(&target, ORIGINAL).unwrap();

    let result = sftp
        .download(
            "/no-such-file",
            &target,
            &no_progress(),
            &CancelToken::new(),
        )
        .await;

    assert!(result.is_err());
    assert_eq!(std::fs::read(&target).unwrap(), ORIGINAL);
    assert_eq!(names_in(local.path()), vec!["thesis.docx"]);
}

#[tokio::test]
async fn cancelling_a_transfer_leaves_the_original_and_no_temporary_file() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let sftp = session.open_sftp().await.unwrap();
    let local = tempfile::tempdir().unwrap();
    let source = local.path().join("big.bin");
    std::fs::write(&source, content(500_000)).unwrap();
    std::fs::write(server.root.join("target.bin"), ORIGINAL).unwrap();

    let cancelling = |cancel: &CancelToken| {
        let token = cancel.clone();
        move |done: u64, _: Option<u64>| {
            if done > 64_000 {
                token.cancel();
            }
        }
    };
    let cancel = CancelToken::new();
    let error = sftp
        .upload(&source, "/target.bin", &cancelling(&cancel), &cancel)
        .await
        .unwrap_err();
    assert!(matches!(error, SshError::Cancelled), "{error}");
    assert_eq!(
        std::fs::read(server.root.join("target.bin")).unwrap(),
        ORIGINAL
    );
    assert_eq!(names_in(&server.root), vec!["target.bin"]);

    std::fs::write(server.root.join("whole.bin"), content(500_000)).unwrap();
    let target = local.path().join("target.bin");
    std::fs::write(&target, ORIGINAL).unwrap();
    let cancel = CancelToken::new();
    let error = sftp
        .download("/whole.bin", &target, &cancelling(&cancel), &cancel)
        .await
        .unwrap_err();
    assert!(matches!(error, SshError::Cancelled), "{error}");
    assert_eq!(std::fs::read(&target).unwrap(), ORIGINAL);
    assert_eq!(names_in(local.path()), vec!["big.bin", "target.bin"]);
}

#[tokio::test]
async fn overwriting_keeps_the_mode_of_the_target_on_both_sides() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let sftp = session.open_sftp().await.unwrap();
    let local = tempfile::tempdir().unwrap();
    let source = local.path().join("new.conf");
    std::fs::write(&source, b"new").unwrap();
    let remote = server.root.join("secret.conf");
    std::fs::write(&remote, ORIGINAL).unwrap();
    set_mode(&remote, 0o640);

    sftp.upload(&source, "/secret.conf", &no_progress(), &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(std::fs::read(&remote).unwrap(), b"new");
    assert_eq!(mode_of(&remote), 0o640);
    assert_eq!(names_in(&server.root), vec!["secret.conf"]);

    let target = local.path().join("key");
    std::fs::write(&target, ORIGINAL).unwrap();
    set_mode(&target, 0o600);
    sftp.download("/secret.conf", &target, &no_progress(), &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"new");
    assert_eq!(mode_of(&target), 0o600);
    assert_eq!(names_in(local.path()), vec!["key", "new.conf"]);
}

#[tokio::test]
async fn transfers_write_through_a_symlink_instead_of_replacing_it() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let sftp = session.open_sftp().await.unwrap();
    let local = tempfile::tempdir().unwrap();
    let source = local.path().join("new.conf");
    std::fs::write(&source, b"new").unwrap();

    std::fs::write(server.root.join("real.conf"), ORIGINAL).unwrap();
    std::os::unix::fs::symlink("real.conf", server.root.join("link.conf")).unwrap();
    sftp.upload(&source, "/link.conf", &no_progress(), &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(server.root.join("real.conf")).unwrap(),
        b"new"
    );
    assert!(
        std::fs::symlink_metadata(server.root.join("link.conf"))
            .unwrap()
            .is_symlink()
    );

    let real = local.path().join("real-target");
    std::fs::write(&real, ORIGINAL).unwrap();
    let link = local.path().join("link-target");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    sftp.download("/real.conf", &link, &no_progress(), &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(std::fs::read(&real).unwrap(), b"new");
    assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
}

#[tokio::test]
async fn a_directory_target_is_refused_and_left_alone() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let sftp = session.open_sftp().await.unwrap();
    let local = tempfile::tempdir().unwrap();
    let source = local.path().join("new.conf");
    std::fs::write(&source, b"new").unwrap();
    std::fs::create_dir(server.root.join("dir")).unwrap();
    std::fs::write(server.root.join("dir").join("kept"), ORIGINAL).unwrap();

    assert!(
        sftp.upload(&source, "/dir", &no_progress(), &CancelToken::new())
            .await
            .is_err()
    );
    assert_eq!(names_in(&server.root.join("dir")), vec!["kept"]);
}

/// Plain SFTP v3 refuses a rename over an existing file, and not every server has the
/// OpenSSH extension. The original is moved aside for as short a time as possible.
#[tokio::test]
async fn overwriting_works_on_a_server_with_plain_rename() {
    let policy = AuthPolicy {
        sftp_rename_refuses_existing: true,
        ..AuthPolicy::default()
    };
    let server = TestServer::start_with("host_a", policy).await;
    let session = logged_in(&server).await;
    let sftp = session.open_sftp().await.unwrap();
    let local = tempfile::tempdir().unwrap();
    let source = local.path().join("new.conf");
    std::fs::write(&source, b"new").unwrap();
    std::fs::write(server.root.join("target.conf"), ORIGINAL).unwrap();

    sftp.upload(&source, "/target.conf", &no_progress(), &CancelToken::new())
        .await
        .unwrap();

    assert_eq!(
        std::fs::read(server.root.join("target.conf")).unwrap(),
        b"new"
    );
    assert_eq!(names_in(&server.root), vec!["target.conf"]);
}

const HOSTILE_NAMES: [&str; 14] = [
    "../../../.ssh/authorized_keys",
    "sub/dir/x",
    "..\\..\\evil.exe",
    "name\u{1b}[2Jspoof",
    "new\nline",
    "nul\0name",
    "del\u{7f}name",
    "c1\u{9b}name",
    "a\u{202e}txt.exe",
    "zero\u{200b}width",
    "soft\u{ad}hyphen",
    "tag\u{e0041}name",
    "bom\u{feff}name",
    "line\u{2028}break",
];

/// A remote private key used to land as `0644`, and a local one the same way round.
#[tokio::test]
async fn new_files_keep_the_mode_of_their_source() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let sftp = session.open_sftp().await.unwrap();
    let local = tempfile::tempdir().unwrap();
    let cancel = CancelToken::new();

    let remote = server.root.join("id_ed25519");
    std::fs::write(&remote, b"PRIVATE KEY").unwrap();
    set_mode(&remote, 0o600);
    let target = local.path().join("id_ed25519");
    sftp.download("/id_ed25519", &target, &no_progress(), &cancel)
        .await
        .unwrap();
    assert_eq!(mode_of(&target), 0o600);

    let source = local.path().join("secret.env");
    std::fs::write(&source, b"TOKEN=x").unwrap();
    set_mode(&source, 0o600);
    sftp.upload(&source, "/secret.env", &no_progress(), &cancel)
        .await
        .unwrap();
    assert_eq!(mode_of(&server.root.join("secret.env")), 0o600);

    // More open than that is fine, as far as the umask lets it be, and the set-user-ID bit
    // does not travel. The owner can always get at the copy.
    set_mode(&remote, 0o4640);
    let target = local.path().join("shared");
    sftp.download("/id_ed25519", &target, &no_progress(), &cancel)
        .await
        .unwrap();
    assert_eq!(mode_of(&target), 0o640);
    set_mode(&remote, 0o400);
    let target = local.path().join("read only");
    sftp.download("/id_ed25519", &target, &no_progress(), &cancel)
        .await
        .unwrap();
    assert_eq!(mode_of(&target), 0o600);
}

/// A writable file in a read-only folder still fails rather than being written in place,
/// but it has to say why.
#[tokio::test]
async fn a_read_only_folder_fails_clearly_and_changes_nothing() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let sftp = session.open_sftp().await.unwrap();
    let local = tempfile::tempdir().unwrap();
    let cancel = CancelToken::new();
    let source = local.path().join("new");
    std::fs::write(&source, b"new content").unwrap();

    let remote = server.root.join("etc");
    std::fs::create_dir(&remote).unwrap();
    std::fs::write(remote.join("app.conf"), b"old").unwrap();
    set_mode(&remote, 0o555);
    // Root ignores folder permissions, which is how a CI container runs this.
    if std::fs::write(remote.join("probe"), b"").is_ok() {
        eprintln!("SKIPPED read-only folder test: this user ignores folder permissions.");
        return;
    }
    let error = sftp
        .upload(&source, "/etc/app.conf", &no_progress(), &cancel)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("/etc does not allow new files"),
        "{error}"
    );
    assert_eq!(
        std::fs::read_to_string(remote.join("app.conf")).unwrap(),
        "old"
    );
    set_mode(&remote, 0o755);

    let folder = local.path().join("read-only");
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(folder.join("file"), b"old").unwrap();
    set_mode(&folder, 0o555);
    let error = sftp
        .download(
            "/etc/app.conf",
            &folder.join("file"),
            &no_progress(),
            &cancel,
        )
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("does not allow new files"),
        "{error}"
    );
    assert_eq!(std::fs::read_to_string(folder.join("file")).unwrap(), "old");
    set_mode(&folder, 0o755);
}

/// What replacing means, as documented on `upload`: other names stay on the old content.
#[tokio::test]
async fn replacing_leaves_other_hard_links_on_the_old_content() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let sftp = session.open_sftp().await.unwrap();
    let local = tempfile::tempdir().unwrap();
    std::fs::write(server.root.join("linked"), b"old").unwrap();
    std::fs::hard_link(server.root.join("linked"), server.root.join("other")).unwrap();
    let source = local.path().join("new");
    std::fs::write(&source, b"new").unwrap();
    sftp.upload(&source, "/linked", &no_progress(), &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(server.root.join("linked")).unwrap(),
        "new"
    );
    assert_eq!(
        std::fs::read_to_string(server.root.join("other")).unwrap(),
        "old"
    );
}

#[tokio::test]
async fn hostile_names_are_flagged_and_cannot_be_downloaded() {
    let policy = AuthPolicy {
        sftp_extra_names: HOSTILE_NAMES.to_vec(),
        ..AuthPolicy::default()
    };
    let server = TestServer::start_with("host_a", policy).await;
    std::fs::write(server.root.join("plain.txt"), b"fine").unwrap();
    std::fs::write(server.root.join("caf\u{e9} (1).txt"), b"fine").unwrap();
    let session = logged_in(&server).await;
    let sftp = session.open_sftp().await.unwrap();

    let listing = sftp.list("/").await.unwrap();

    assert_eq!(listing.len(), HOSTILE_NAMES.len() + 2, "none are dropped");
    for entry in &listing {
        let expected = HOSTILE_NAMES.contains(&entry.name.as_str());
        assert_eq!(entry.unsafe_name, expected, "{:?}", entry.name);
    }
    let local = tempfile::tempdir().unwrap();
    let target = local.path().join("target");
    for entry in listing.iter().filter(|entry| entry.unsafe_name) {
        let error = sftp
            .download(&entry.path, &target, &no_progress(), &CancelToken::new())
            .await
            .unwrap_err();
        assert!(matches!(error, SshError::UnsafeName(_)), "{error}");
    }
    assert!(!target.exists());
    sftp.download("/plain.txt", &target, &no_progress(), &CancelToken::new())
        .await
        .unwrap();
}

/// Joiners shape Persian words and emoji, and cannot reorder a name.
#[tokio::test]
async fn names_with_joiners_are_ordinary_files() {
    let server = TestServer::start("host_a").await;
    let names = ["می\u{200c}خواهم.txt", "\u{1f9d1}\u{200d}\u{1f4bb}.txt"];
    for name in names {
        std::fs::write(server.root.join(name), b"fine").unwrap();
    }
    let session = logged_in(&server).await;
    let sftp = session.open_sftp().await.unwrap();

    let listing = sftp.list("/").await.unwrap();

    assert_eq!(listing.len(), names.len());
    let local = tempfile::tempdir().unwrap();
    for entry in &listing {
        assert!(!entry.unsafe_name, "{:?}", entry.name);
        let target = local.path().join(&entry.name);
        sftp.download(&entry.path, &target, &no_progress(), &CancelToken::new())
            .await
            .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"fine");
    }
}

#[tokio::test]
async fn a_path_with_a_dot_component_is_refused() {
    let server = TestServer::start("host_a").await;
    std::fs::write(server.root.join("plain.txt"), b"fine").unwrap();
    let session = logged_in(&server).await;
    let sftp = session.open_sftp().await.unwrap();
    let local = tempfile::tempdir().unwrap();
    let target = local.path().join("target");

    for path in ["", ".", "..", "/a/../plain.txt", "/./plain.txt"] {
        let error = sftp
            .download(path, &target, &no_progress(), &CancelToken::new())
            .await
            .unwrap_err();
        assert!(
            matches!(error, SshError::UnsafeName(_)),
            "{path:?}: {error}"
        );
    }
}

#[tokio::test]
async fn sftp_file_operations() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let sftp = session.open_sftp().await.unwrap();

    sftp.mkdir("/dir").await.unwrap();
    assert!(server.root.join("dir").is_dir());
    std::fs::write(server.root.join("dir/a.txt"), b"alpha").unwrap();
    std::fs::write(server.root.join("dir/b.txt"), b"bravo!").unwrap();

    assert_eq!(sftp.canonicalize(".").await.unwrap(), "/");

    let listing = sftp.list("/dir").await.unwrap();
    let names: Vec<&str> = listing.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(names, ["a.txt", "b.txt"]);
    assert_eq!(listing[1].kind, EntryKind::File);
    assert_eq!(listing[1].size, Some(6));
    assert_eq!(listing[1].path, "/dir/b.txt");
    assert!(
        sftp.list("/")
            .await
            .unwrap()
            .iter()
            .any(|e| { e.name == "dir" && e.kind == EntryKind::Directory })
    );

    let stat = sftp.stat("/dir/a.txt").await.unwrap();
    assert_eq!(stat.name, "a.txt");
    assert_eq!(stat.size, Some(5));
    assert!(stat.modified.is_some());
    assert!(matches!(
        sftp.stat("/missing").await,
        Err(SshError::Sftp(_))
    ));

    sftp.chmod("/dir/a.txt", 0o640).await.unwrap();
    assert_eq!(
        sftp.stat("/dir/a.txt").await.unwrap().permissions,
        Some(0o640)
    );

    sftp.rename("/dir/a.txt", "/dir/c.txt").await.unwrap();
    assert!(server.root.join("dir/c.txt").exists());
    assert!(!server.root.join("dir/a.txt").exists());

    sftp.delete("/dir/c.txt").await.unwrap();
    assert!(sftp.delete("/dir").await.is_err(), "not empty");
    sftp.delete("/dir/b.txt").await.unwrap();
    sftp.delete("/dir").await.unwrap();
    assert!(!server.root.join("dir").exists());
}

/// A TCP service that answers each connection by upper-casing what it reads.
async fn echo_service() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                while let Ok(read) = stream.read(&mut buffer).await {
                    if read == 0 {
                        return;
                    }
                    let upper = buffer[..read].to_ascii_uppercase();
                    if stream.write_all(&upper).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

async fn exchange(stream: &mut TcpStream, message: &[u8]) -> Vec<u8> {
    stream.write_all(message).await.unwrap();
    let mut reply = vec![0u8; message.len()];
    timeout(WAIT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    reply
}

#[tokio::test]
async fn local_forward() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let dest_port = echo_service().await;
    let forward = session
        .forward_local(LocalForward {
            bind_address: "127.0.0.1".to_owned(),
            bind_port: 0,
            dest_address: "127.0.0.1".to_owned(),
            dest_port,
        })
        .await
        .unwrap();
    assert_ne!(forward.port(), 0);

    // Two connections through one forward, at the same time.
    let mut one = TcpStream::connect(("127.0.0.1", forward.port()))
        .await
        .unwrap();
    let mut two = TcpStream::connect(("127.0.0.1", forward.port()))
        .await
        .unwrap();
    assert_eq!(exchange(&mut one, b"through ssh").await, b"THROUGH SSH");
    assert_eq!(exchange(&mut two, b"again").await, b"AGAIN");

    let port = forward.port();
    forward.stop().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    assert_eq!(exchange(&mut one, b"still open").await, b"STILL OPEN");
}

#[tokio::test]
async fn local_forward_to_a_closed_port_drops_the_connection() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest_port = unused.local_addr().unwrap().port();
    drop(unused);
    let forward = session
        .forward_local(LocalForward {
            bind_address: "127.0.0.1".to_owned(),
            bind_port: 0,
            dest_address: "127.0.0.1".to_owned(),
            dest_port,
        })
        .await
        .unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", forward.port()))
        .await
        .unwrap();
    let mut byte = [0u8; 1];
    let read = timeout(WAIT, stream.read(&mut byte)).await.unwrap();
    assert!(matches!(read, Ok(0) | Err(_)));
    assert!(!session.is_closed(), "one failed forward keeps the session");
}

#[tokio::test]
async fn remote_forward() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let dest_port = echo_service().await;
    let forward = session
        .forward_remote(RemoteForward {
            bind_address: "127.0.0.1".to_owned(),
            bind_port: 0,
            dest_address: "127.0.0.1".to_owned(),
            dest_port,
        })
        .await
        .unwrap();
    assert_ne!(forward.port(), 0);
    assert_eq!(
        server.observed().forwards,
        vec![("127.0.0.1".to_owned(), u32::from(forward.port()))]
    );

    let mut stream = TcpStream::connect(("127.0.0.1", forward.port()))
        .await
        .unwrap();
    assert_eq!(exchange(&mut stream, b"reverse").await, b"REVERSE");

    let port = forward.port();
    forward.stop().await.unwrap();
    assert_eq!(
        server.observed().cancelled_forwards,
        vec![("127.0.0.1".to_owned(), u32::from(port))]
    );
}

#[tokio::test]
async fn remote_forward_with_a_fixed_port() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let dest_port = echo_service().await;
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let forward = session
        .forward_remote(RemoteForward {
            bind_address: "127.0.0.1".to_owned(),
            bind_port: port,
            dest_address: "127.0.0.1".to_owned(),
            dest_port,
        })
        .await
        .unwrap();
    assert_eq!(forward.port(), port);
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert_eq!(exchange(&mut stream, b"fixed").await, b"FIXED");
}

async fn socks_connect(proxy: u16, request: &[u8]) -> (TcpStream, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    stream.write_all(request).await.unwrap();
    let mut reply = vec![0u8; 10];
    timeout(WAIT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    (stream, reply)
}

#[tokio::test]
async fn dynamic_forward() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let dest_port = echo_service().await;
    let forward = session
        .forward_dynamic(DynamicForward {
            bind_address: "127.0.0.1".to_owned(),
            bind_port: 0,
        })
        .await
        .unwrap();

    let mut by_ip = vec![5, 1, 0, 1, 127, 0, 0, 1];
    by_ip.extend_from_slice(&dest_port.to_be_bytes());
    let (mut stream, reply) = socks_connect(forward.port(), &by_ip).await;
    assert_eq!(reply[1], 0, "success");
    assert_eq!(exchange(&mut stream, b"socks ip").await, b"SOCKS IP");

    let mut by_name = vec![5, 1, 0, 3, 9];
    by_name.extend_from_slice(b"localhost");
    by_name.extend_from_slice(&dest_port.to_be_bytes());
    let (mut stream, reply) = socks_connect(forward.port(), &by_name).await;
    assert_eq!(reply[1], 0, "success");
    assert_eq!(exchange(&mut stream, b"socks name").await, b"SOCKS NAME");
}

#[tokio::test]
async fn dynamic_forward_reports_unreachable_targets() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = unused.local_addr().unwrap().port();
    drop(unused);
    let forward = session
        .forward_dynamic(DynamicForward {
            bind_address: "127.0.0.1".to_owned(),
            bind_port: 0,
        })
        .await
        .unwrap();
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&dead_port.to_be_bytes());
    let (_, reply) = socks_connect(forward.port(), &request).await;
    assert_ne!(reply[1], 0);
}

#[tokio::test]
async fn closing_the_session_ends_channels() {
    let server = TestServer::start("host_a").await;
    let session = logged_in(&server).await;
    let mut shell = session.open_shell(&PtyOptions::new(80, 24)).await.unwrap();
    session.close().await.unwrap();
    while let Some(ShellEvent::Output(_)) = timeout(WAIT, shell.next_event()).await.unwrap() {}
    let started = Instant::now();
    while !session.is_closed() {
        assert!(started.elapsed() < WAIT);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(session.open_shell(&PtyOptions::new(80, 24)).await.is_err());
    let _ = USER;
}
