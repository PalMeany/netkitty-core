//! Host settings from P1 through the surface Swift sees: environment, character set,
//! Backspace, jump hosts, proxies, agent forwarding, keys and imports.

// `CoreError::HostKeyChanged` carries both fingerprints by value for the host language.
#![allow(clippy::result_large_err)]

#[path = "../../netkitty-ssh/tests/support/mod.rs"]
mod ssh_support;

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use netkitty_ffi::*;
use netkitty_sync::testing::FakeServer;
use ssh_support::{PASSWORD as SSH_PASSWORD, TestServer, USER};

#[derive(Default)]
struct MemorySecrets(Mutex<HashMap<String, Vec<u8>>>);

impl SecretStore for MemorySecrets {
    fn get(&self, key: String) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(self.0.lock().unwrap().get(&key).cloned())
    }
    fn set(&self, key: String, value: Vec<u8>) -> Result<(), CoreError> {
        self.0.lock().unwrap().insert(key, value);
        Ok(())
    }
    fn delete(&self, key: String) -> Result<(), CoreError> {
        self.0.lock().unwrap().remove(&key);
        Ok(())
    }
}

struct App {
    core: Arc<NetKittyCore>,
    _dir: tempfile::TempDir,
}

async fn local_app() -> App {
    let fake = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let core = NetKittyCore::for_testing(
        dir.path().join("vault.db").to_str().unwrap(),
        Arc::new(MemorySecrets::default()),
        Arc::new(fake.clone()),
        Arc::new(fake.live()),
        "https://fake.test",
    )
    .unwrap();
    core.create_local_vault().await.unwrap();
    App { core, _dir: dir }
}

fn new_host(label: &str, address: &str, port: u16) -> HostRecord {
    HostRecord {
        id: None,
        label: label.to_owned(),
        address: address.to_owned(),
        port,
        group_id: None,
        identity_id: None,
        tags: vec![],
        notes: None,
        keepalive_secs: None,
        jump_host_ids: vec![],
        agent_forwarding: false,
        startup_snippet_id: None,
        env: vec![],
        charset: None,
        backspace: None,
        proxy: None,
        protocol: None,
        telnet_port: None,
        mosh_server: None,
        read_only: false,
        extra_json: String::new(),
    }
}

fn env(name: &str, value: &str) -> HostEnvVar {
    HostEnvVar {
        name: name.to_owned(),
        value: value.to_owned(),
        extra_json: String::new(),
    }
}

fn password_identity(app: &App, username: &str, password: &str) -> String {
    app.core
        .save_identity(IdentityRecord {
            id: None,
            label: username.to_owned(),
            username: username.to_owned(),
            password: Some(password.to_owned()),
            ssh_key_id: None,
            read_only: false,
            extra_json: String::new(),
        })
        .unwrap()
}

/// A saved host for `server`, signing in with the fixture password.
fn saved_host(app: &App, label: &str, server: &TestServer) -> String {
    let mut host = new_host(label, "127.0.0.1", server.address.port());
    host.identity_id = Some(password_identity(app, USER, SSH_PASSWORD));
    app.core.save_host(host).unwrap()
}

fn find_host(app: &App, id: &str) -> HostRecord {
    app.core
        .list_hosts()
        .unwrap()
        .into_iter()
        .find(|host| host.id.as_deref() == Some(id))
        .unwrap()
}

/// Accepts every new host key and records which ones it was shown.
#[derive(Default)]
struct Verifier(Mutex<Vec<PresentedHostKey>>);

#[async_trait]
impl HostKeyVerifier for Verifier {
    async fn confirm_new_host(&self, key: PresentedHostKey) -> bool {
        self.0.lock().unwrap().push(key);
        true
    }
}

/// Answers prompts from a script; running out of script cancels.
#[derive(Default)]
struct Asker {
    script: Mutex<VecDeque<Vec<String>>>,
    asked: Mutex<Vec<AuthPromptRequest>>,
}

#[async_trait]
impl AuthPrompter for Asker {
    async fn prompt(&self, request: AuthPromptRequest) -> AuthPromptResponse {
        self.asked.lock().unwrap().push(request);
        match self.script.lock().unwrap().pop_front() {
            Some(values) => AuthPromptResponse::Answers { values },
            None => AuthPromptResponse::Cancelled,
        }
    }
}

impl Verifier {
    fn shown(&self) -> Vec<(u16, Option<u32>)> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|key| (key.port, key.jump_index))
            .collect()
    }
}

#[derive(Default)]
struct Terminal(Mutex<Vec<u8>>);

impl TerminalDelegate for Terminal {
    fn on_output(&self, bytes: Vec<u8>) {
        self.0.lock().unwrap().extend(bytes);
    }
    fn on_closed(&self, _exit_status: Option<u32>) {}
}

async fn wait_until(done: impl Fn() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out");
}

async fn connect(app: &App, host_id: &str) -> Result<Arc<SshConnection>, CoreError> {
    app.core
        .connect_host(
            host_id.to_owned(),
            Arc::new(Verifier::default()),
            Arc::new(Asker::default()),
            CancelHandle::new(),
        )
        .await
}

#[tokio::test]
async fn env_charset_and_backspace_save_and_env_reaches_the_server() {
    let app = local_app().await;
    let server = TestServer::start("host_a").await;
    let id = saved_host(&app, "koi", &server);
    let mut host = find_host(&app, &id);
    assert!(host.env.is_empty() && host.charset.is_none() && host.backspace.is_none());
    host.env = vec![env("LANG", "ru_RU.KOI8-R"), env("REFUSED_X", "1")];
    host.charset = Some("KOI8-R".to_owned());
    host.backspace = Some("ctrl_h".to_owned());
    app.core.save_host(host.clone()).unwrap();
    let saved = find_host(&app, &id);
    assert_eq!(saved.env, host.env);
    assert_eq!(saved.charset.as_deref(), Some("KOI8-R"));
    assert_eq!(saved.backspace.as_deref(), Some("ctrl_h"));

    let mut bad = saved.clone();
    bad.env.push(env("NOT-VALID", "x"));
    match app.core.save_host(bad) {
        Err(CoreError::InvalidInput { reason }) => assert!(reason.contains("NOT-VALID")),
        other => panic!("{:?}", other.map(|_| ())),
    }

    let connection = connect(&app, &id).await.unwrap();
    let terminal = Arc::new(Terminal::default());
    connection
        .open_terminal(80, 24, None, terminal.clone(), CancelHandle::new())
        .await
        .unwrap();
    wait_until(|| terminal.0.lock().unwrap().starts_with(b"$ ")).await;
    let requests = server.observed().requests;
    assert_eq!(
        requests,
        ["pty", "env LANG=ru_RU.KOI8-R", "env REFUSED_X=1", "shell"]
    );
    let log = connection.connection_log();
    assert!(
        log.iter()
            .any(|entry| entry.level == ConnectionLogLevel::Warning
                && entry.message.contains("REFUSED_X")),
        "{log:?}"
    );
}

fn with_jumps(app: &App, id: &str, jumps: &[&String]) {
    let mut host = find_host(app, id);
    host.jump_host_ids = jumps.iter().map(|id| (*id).clone()).collect();
    app.core.save_host(host).unwrap();
}

fn chain_error(result: Result<Arc<SshConnection>, CoreError>) -> String {
    match result {
        Err(CoreError::JumpChainInvalid { reason }) => reason,
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("connected"),
    }
}

#[tokio::test]
async fn a_saved_host_is_reached_through_its_jump_hosts() {
    let app = local_app().await;
    let first = TestServer::start("host_a").await;
    let second = TestServer::start("host_b").await;
    let target = TestServer::start("host_a").await;
    let first_id = saved_host(&app, "first", &first);
    let second_id = saved_host(&app, "second", &second);
    let target_id = saved_host(&app, "target", &target);
    // The first jump host's own jump host goes in front of it.
    with_jumps(&app, &second_id, &[&first_id]);
    with_jumps(&app, &target_id, &[&second_id]);

    let verifier = Arc::new(Verifier::default());
    let connection = app
        .core
        .connect_host(
            target_id.clone(),
            verifier.clone(),
            Arc::new(Asker::default()),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        verifier.shown(),
        [
            (first.address.port(), Some(0)),
            (second.address.port(), Some(1)),
            (target.address.port(), None),
        ]
    );
    assert_eq!(app.core.list_known_hosts().unwrap().len(), 3);
    let terminal = Arc::new(Terminal::default());
    connection
        .open_terminal(80, 24, None, terminal.clone(), CancelHandle::new())
        .await
        .unwrap();
    wait_until(|| terminal.0.lock().unwrap().starts_with(b"$ ")).await;
    assert!(target.observed().pty.is_some());
    assert!(first.observed().pty.is_none() && second.observed().pty.is_none());
    let log = connection.connection_log();
    assert!(log[0].message.contains("jump host 1 of 2"), "{log:?}");
    connection.close().await.unwrap();

    // Quick connect takes the same chain by ID.
    let direct = app
        .core
        .connect_direct(
            DirectConnection {
                host: "127.0.0.1".to_owned(),
                port: target.address.port(),
                username: USER.to_owned(),
                password: Some(SSH_PASSWORD.to_owned()),
                private_openssh: None,
                passphrase: None,
                keepalive_secs: None,
                jump_host_ids: vec![second_id.clone()],
                agent_forwarding: false,
                proxy: None,
            },
            Arc::new(Verifier::default()),
            Arc::new(Asker::default()),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    assert!(direct.connection_log()[0].message.contains("of 2"));
    direct.close().await.unwrap();
}

#[tokio::test]
async fn routes_that_cannot_work_are_refused_before_dialling() {
    let app = local_app().await;
    let server = TestServer::start("host_a").await;
    let target_id = saved_host(&app, "target", &server);
    let jump_id = saved_host(&app, "bastion", &server);

    // Back to itself.
    with_jumps(&app, &target_id, &[&target_id]);
    assert!(chain_error(connect(&app, &target_id).await).contains("loops"));

    // Through each other.
    with_jumps(&app, &target_id, &[&jump_id]);
    with_jumps(&app, &jump_id, &[&target_id]);
    let reason = chain_error(connect(&app, &target_id).await);
    assert!(
        reason.contains("loops") && reason.contains("target"),
        "{reason}"
    );

    // The same one twice.
    with_jumps(&app, &jump_id, &[]);
    with_jumps(&app, &target_id, &[&jump_id, &jump_id]);
    assert!(chain_error(connect(&app, &target_id).await).contains("bastion"));

    // Deleted.
    let gone = saved_host(&app, "gone", &server);
    with_jumps(&app, &target_id, &[&jump_id, &gone]);
    app.core.delete_item(gone).unwrap();
    assert!(chain_error(connect(&app, &target_id).await).contains("jump host 2"));

    // No identity.
    let mut bare = new_host("bare", "127.0.0.1", server.address.port());
    bare.identity_id = None;
    let bare = app.core.save_host(bare).unwrap();
    with_jumps(&app, &target_id, &[&bare]);
    assert!(chain_error(connect(&app, &target_id).await).contains("no identity"));

    // Too deep: nine jump hosts, each in front of the next.
    let ids: Vec<String> = (0..9)
        .map(|index| saved_host(&app, &format!("hop{index}"), &server))
        .collect();
    for pair in ids.windows(2) {
        with_jumps(&app, &pair[1], &[&pair[0]]);
    }
    with_jumps(&app, &target_id, &[&ids[8]]);
    assert!(chain_error(connect(&app, &target_id).await).contains("more than 8"));
    assert!(
        server.observed().passwords.is_empty(),
        "nothing was dialled"
    );

    // Unknown IDs in quick connect.
    let result = app
        .core
        .connect_direct(
            DirectConnection {
                host: "127.0.0.1".to_owned(),
                port: server.address.port(),
                username: USER.to_owned(),
                password: None,
                private_openssh: None,
                passphrase: None,
                keepalive_secs: None,
                jump_host_ids: vec!["not a uuid".to_owned()],
                agent_forwarding: false,
                proxy: None,
            },
            Arc::new(Verifier::default()),
            Arc::new(Asker::default()),
            CancelHandle::new(),
        )
        .await;
    assert!(matches!(result, Err(CoreError::InvalidInput { .. })));
}

#[tokio::test]
async fn a_failing_jump_host_is_named() {
    let app = local_app().await;
    let jump = TestServer::start("host_a").await;
    let target = TestServer::start("host_b").await;
    let mut bastion = new_host("bastion", "127.0.0.1", jump.address.port());
    bastion.identity_id = Some(password_identity(&app, USER, "wrong"));
    let jump_id = app.core.save_host(bastion).unwrap();
    let target_id = saved_host(&app, "target", &target);
    with_jumps(&app, &target_id, &[&jump_id]);
    match connect(&app, &target_id).await {
        Err(CoreError::JumpHostFailed {
            hop_index,
            port,
            reason,
            ..
        }) => {
            assert_eq!((hop_index, port), (0, jump.address.port()));
            assert!(reason.contains("authentication failed"), "{reason}");
        }
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("connected"),
    }
}

#[tokio::test]
async fn agent_forwarding_follows_the_host_setting() {
    let app = local_app().await;
    let agent = ssh_support::FakeAgent::start();
    let server = TestServer::start("host_a").await;
    let id = saved_host(&app, "forwarding", &server);
    let mut host = find_host(&app, &id);
    host.agent_forwarding = true;
    app.core.save_host(host).unwrap();

    // No agent: connects anyway, and the log says why forwarding is off.
    let connection = connect(&app, &id).await.unwrap();
    let terminal = Arc::new(Terminal::default());
    connection
        .open_terminal(80, 24, None, terminal.clone(), CancelHandle::new())
        .await
        .unwrap();
    wait_until(|| terminal.0.lock().unwrap().starts_with(b"$ ")).await;
    let log = connection.connection_log();
    assert!(
        log.iter()
            .any(|entry| entry.level == ConnectionLogLevel::Warning
                && entry.message.contains("SSH_AUTH_SOCK")),
        "{log:?}"
    );
    assert!(
        !server
            .observed()
            .requests
            .contains(&"auth-agent".to_owned())
    );
    connection.close().await.unwrap();

    // With an agent, the server reaches it.
    app.core
        .set_agent_socket_for_testing(Some(agent.socket.to_str().unwrap().to_owned()));
    let connection = connect(&app, &id).await.unwrap();
    let terminal = Arc::new(Terminal::default());
    connection
        .open_terminal(80, 24, None, terminal.clone(), CancelHandle::new())
        .await
        .unwrap();
    wait_until(|| !server.observed().agent_replies.is_empty()).await;
    assert_eq!(
        server.observed().agent_replies,
        [Ok(ssh_support::FakeAgent::ANSWER.to_vec())]
    );
}

fn proxy(kind: &str, port: u16, credentials: Option<(&str, &str)>) -> HostProxyRecord {
    HostProxyRecord {
        kind: kind.to_owned(),
        host: "127.0.0.1".to_owned(),
        port,
        username: credentials.map(|(username, _)| username.to_owned()),
        password: credentials.map(|(_, password)| password.to_owned()),
        extra_json: String::new(),
    }
}

fn proxy_error(result: Result<Arc<SshConnection>, CoreError>) -> String {
    match result {
        Err(CoreError::ProxyFailed { reason }) => reason,
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("connected"),
    }
}

#[tokio::test]
async fn a_hosts_proxy_is_saved_with_its_password_and_used() {
    let app = local_app().await;
    let server = TestServer::start("host_a").await;
    let http = ssh_support::TestProxy::http(Some(("me", "proxy-secret"))).await;
    let id = saved_host(&app, "proxied", &server);
    let mut host = find_host(&app, &id);
    host.proxy = Some(proxy("http", http.port, Some(("me", "proxy-secret"))));
    app.core.save_host(host).unwrap();
    let saved = find_host(&app, &id).proxy.unwrap();
    assert_eq!(
        (saved.kind.as_str(), saved.password.as_deref()),
        ("http", Some("proxy-secret"))
    );

    let connection = connect(&app, &id).await.unwrap();
    assert_eq!(http.targets(), [server.address.to_string()]);
    assert!(
        connection.connection_log()[0]
            .message
            .contains("through the HTTP proxy")
    );
    connection.close().await.unwrap();

    let mut host = find_host(&app, &id);
    host.proxy = Some(proxy("http", http.port, Some(("me", "wrong"))));
    app.core.save_host(host).unwrap();
    let reason = proxy_error(connect(&app, &id).await);
    assert!(
        reason.contains("rejected") && !reason.contains("wrong"),
        "{reason}"
    );

    // A kind from a newer version is kept, and connecting says an update is needed.
    let mut host = find_host(&app, &id);
    host.proxy = Some(proxy("socks6", http.port, None));
    app.core.save_host(host).unwrap();
    assert_eq!(find_host(&app, &id).proxy.unwrap().kind, "socks6");
    assert!(proxy_error(connect(&app, &id).await).contains("newer version"));
}

#[tokio::test]
async fn with_jump_hosts_the_proxy_reaches_the_first_one() {
    let app = local_app().await;
    let jump = TestServer::start("host_a").await;
    let target = TestServer::start("host_b").await;
    let socks = ssh_support::TestProxy::socks5(None).await;
    let jump_id = saved_host(&app, "bastion", &jump);
    let target_id = saved_host(&app, "target", &target);
    with_jumps(&app, &target_id, &[&jump_id]);

    // The bastion's own proxy, since the target has none.
    let mut bastion = find_host(&app, &jump_id);
    bastion.proxy = Some(proxy("socks5", socks.port, None));
    app.core.save_host(bastion).unwrap();
    connect(&app, &target_id)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    assert_eq!(socks.targets(), [jump.address.to_string()]);

    // The target's own proxy wins, and still only carries the first hop.
    let other = ssh_support::TestProxy::socks5(None).await;
    let mut host = find_host(&app, &target_id);
    host.proxy = Some(proxy("socks5", other.port, None));
    app.core.save_host(host).unwrap();
    connect(&app, &target_id)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    assert_eq!(other.targets(), [jump.address.to_string()]);
    assert_eq!(socks.targets().len(), 1);
}

#[tokio::test]
async fn keys_of_every_type_generate_and_pem_keys_import_as_openssh() {
    let app = local_app().await;
    for (kind, algorithm) in [
        (SshKeyType::Ed25519, "ed25519"),
        (SshKeyType::Rsa2048, "rsa"),
        (SshKeyType::EcdsaP384, "ecdsa"),
        (SshKeyType::EcdsaP521, "ecdsa"),
    ] {
        let id = app
            .core
            .generate_ssh_key_of_type(format!("{kind:?}"), kind)
            .await
            .unwrap();
        let key = app
            .core
            .list_ssh_keys()
            .unwrap()
            .into_iter()
            .find(|key| key.id.as_deref() == Some(id.as_str()))
            .unwrap();
        assert_eq!(key.algorithm, algorithm);
        assert!(key.private_openssh.contains("BEGIN OPENSSH PRIVATE KEY"));
        assert!(key.passphrase.is_none() && key.certificate_openssh.is_none());
    }

    let id = app
        .core
        .import_ssh_key(
            "legacy".to_owned(),
            ssh_support::fixture("pem_rsa_pkcs1_encrypted"),
            Some(ssh_support::KEY_PASSPHRASE.to_owned()),
        )
        .unwrap();
    let key = app
        .core
        .list_ssh_keys()
        .unwrap()
        .into_iter()
        .find(|key| key.id.as_deref() == Some(id.as_str()))
        .unwrap();
    assert!(key.private_openssh.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert!(key.passphrase.is_none());
    assert_eq!(
        inspect_ssh_key(key.private_openssh, None)
            .unwrap()
            .fingerprint_sha256,
        key.fingerprint_sha256
    );
}

fn user_certificate(key: &str, principal: &str) -> String {
    use russh::keys::ssh_key::certificate::{Builder, CertType};
    let key = russh::keys::decode_secret_key(&ssh_support::fixture(key), None).unwrap();
    let ca = russh::keys::decode_secret_key(&ssh_support::fixture("host_b"), None).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut builder = Builder::new_with_random_nonce(
        &mut russh::keys::key::safe_rng(),
        key.public_key().key_data().clone(),
        now - 60,
        now + 3600,
    )
    .unwrap();
    builder.key_id("ffi-cert").unwrap();
    builder.cert_type(CertType::User).unwrap();
    builder.valid_principal(principal).unwrap();
    builder.sign(&ca).unwrap().to_openssh().unwrap()
}

#[tokio::test]
async fn a_certificate_attached_to_a_key_signs_in() {
    let app = local_app().await;
    let policy = ssh_support::AuthPolicy {
        reject_keys: true,
        trusted_ca: Some("host_b"),
        ..ssh_support::AuthPolicy::offering(&[russh::MethodKind::PublicKey])
    };
    let server = TestServer::start_with("host_a", policy).await;
    let key_id = app
        .core
        .import_ssh_key("rsa".to_owned(), ssh_support::fixture("id_rsa"), None)
        .unwrap();
    let identity = app
        .core
        .save_identity(IdentityRecord {
            id: None,
            label: "cert".to_owned(),
            username: USER.to_owned(),
            password: None,
            ssh_key_id: Some(key_id.clone()),
            read_only: false,
            extra_json: String::new(),
        })
        .unwrap();
    let mut host = new_host("certified", "127.0.0.1", server.address.port());
    host.identity_id = Some(identity);
    let host_id = app.core.save_host(host).unwrap();
    assert!(matches!(
        connect(&app, &host_id).await,
        Err(CoreError::AuthFailed { .. })
    ));

    let certificate = user_certificate("id_rsa", USER);
    let facts = inspect_ssh_certificate(certificate.clone()).unwrap();
    assert_eq!(facts.algorithm, "ssh-rsa-cert-v01@openssh.com");
    assert!(facts.is_user_certificate);
    assert_eq!(facts.principals, [USER]);

    // Not for this key.
    let wrong = user_certificate("id_ed25519", USER);
    assert!(matches!(
        app.core.set_ssh_certificate(key_id.clone(), Some(wrong)),
        Err(CoreError::InvalidCertificate { .. })
    ));
    let attached = app
        .core
        .set_ssh_certificate(key_id.clone(), Some(certificate.clone()))
        .unwrap();
    assert_eq!(attached.key_id, "ffi-cert");
    let saved = app
        .core
        .list_ssh_keys()
        .unwrap()
        .into_iter()
        .find(|key| key.id.as_deref() == Some(key_id.as_str()))
        .unwrap();
    assert_eq!(
        saved.certificate_openssh.as_deref(),
        Some(certificate.trim())
    );

    connect(&app, &host_id)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    assert_eq!(server.observed().certificates, ["ffi-cert"]);

    app.core.set_ssh_certificate(key_id, None).unwrap();
    assert!(connect(&app, &host_id).await.is_err());
}

#[test]
fn ssh_config_suggestions_cross_the_boundary() {
    let parsed = parse_ssh_config(ssh_support::fixture("ssh_config"));
    let web = &parsed.hosts[1];
    assert_eq!((web.alias.as_str(), web.port), ("web", 22));
    assert!(web.agent_forwarding);
    assert_eq!(web.jump_hosts[0].alias.as_deref(), Some("bastion"));
    assert_eq!(web.forwards[0].kind, "local");
    assert_eq!(web.forwards[0].bind_address, "127.0.0.1");
    assert_eq!(web.forwards[3].kind, "dynamic");
    assert_eq!(web.env[0].name, "LANG");
    assert_eq!(parsed.hosts[0].port, 2222);
    assert_eq!(parsed.skipped.len(), 4);
}

#[tokio::test]
async fn known_hosts_import_merges_without_replacing() {
    let app = local_app().await;
    let mut hashed = new_host("hashed", "hashed.example.com", 2200);
    hashed.identity_id = None;
    app.core.save_host(hashed).unwrap();

    let plain = app
        .core
        .parse_known_hosts_for_vault(ssh_support::fixture("known_hosts"))
        .unwrap();
    assert_eq!(plain.entries.len(), 3);
    assert_eq!(plain.skipped.len(), 3);
    let hashed = app
        .core
        .parse_known_hosts_for_vault(ssh_support::fixture("known_hosts_hashed"))
        .unwrap();
    assert_eq!(hashed.entries.len(), 1);
    assert_eq!(
        (
            hashed.entries[0].host.as_str(),
            hashed.entries[0].port,
            hashed.entries[0].hashed
        ),
        ("hashed.example.com", 2200, true)
    );
    // Without the saved host, the free function cannot read the hashed names.
    assert!(
        parse_known_hosts(ssh_support::fixture("known_hosts_hashed"), vec![])
            .entries
            .is_empty()
    );

    // bastion already trusts another ed25519 key, and an RSA one is about to arrive.
    let mut entries = plain.entries.clone();
    let other_key = ssh_support::fixture("host_b.pub");
    let other_blob = other_key.split_whitespace().nth(1).unwrap().to_owned();
    let pinned = app
        .core
        .import_known_hosts(vec![KnownHostsFileEntry {
            public_key: other_blob,
            ..entries[0].clone()
        }])
        .unwrap();
    assert_eq!(pinned.imported.len(), 1);
    let rsa = ssh_support::fixture("id_rsa.pub");
    entries.push(KnownHostsFileEntry {
        line: 99,
        algorithm: "ssh-rsa".to_owned(),
        public_key: rsa.split_whitespace().nth(1).unwrap().to_owned(),
        fingerprint_sha256: "SHA256:not-trusted-from-the-caller".to_owned(),
        ..entries[0].clone()
    });
    entries.push(KnownHostsFileEntry {
        line: 100,
        public_key: "AAAAnot-a-key".to_owned(),
        ..entries[1].clone()
    });
    entries.extend(hashed.entries);

    let report = app.core.import_known_hosts(entries.clone()).unwrap();
    let imported: Vec<(&str, &str)> = report
        .imported
        .iter()
        .map(|entry| (entry.host.as_str(), entry.algorithm.as_str()))
        .collect();
    assert_eq!(
        imported,
        [
            ("192.0.2.10", "ssh-ed25519"),
            ("web.internal.example.com", "ssh-ed25519"),
            ("bastion.example.com", "ssh-rsa"),
            ("hashed.example.com", "ssh-ed25519"),
        ]
    );
    assert!(report.imported[2].fingerprint_sha256.starts_with("SHA256:"));
    assert_ne!(
        report.imported[2].fingerprint_sha256,
        "SHA256:not-trusted-from-the-caller"
    );
    assert_eq!(report.conflicts.len(), 1);
    let conflict = &report.conflicts[0];
    assert_eq!(conflict.host, "bastion.example.com");
    assert_ne!(conflict.trusted_fingerprint, conflict.file_fingerprint);
    assert_eq!(report.invalid.len(), 1);
    assert_eq!(report.invalid[0].line, 100);

    // The vault's own key for bastion is still the one trusted.
    let bastion: Vec<KnownHostRecord> = app
        .core
        .list_known_hosts()
        .unwrap()
        .into_iter()
        .filter(|known| known.host == "bastion.example.com" && known.algorithm == "ssh-ed25519")
        .collect();
    assert_eq!(bastion.len(), 1);
    assert_eq!(bastion[0].fingerprint_sha256, conflict.trusted_fingerprint);

    // Again: nothing new.
    let again = app.core.import_known_hosts(entries).unwrap();
    assert!(again.imported.is_empty());
    assert_eq!(again.already_trusted, 4);
    assert_eq!(again.conflicts.len(), 1);
}

/// Records output and whether the terminal closed.
#[derive(Default)]
struct ClosingTerminal {
    output: Mutex<Vec<u8>>,
    closed: Mutex<Option<Option<u32>>>,
}

impl TerminalDelegate for ClosingTerminal {
    fn on_output(&self, bytes: Vec<u8>) {
        self.output.lock().unwrap().extend(bytes);
    }
    fn on_closed(&self, exit_status: Option<u32>) {
        *self.closed.lock().unwrap() = Some(exit_status);
    }
}

impl ClosingTerminal {
    fn contains(&self, wanted: &[u8]) -> bool {
        self.output
            .lock()
            .unwrap()
            .windows(wanted.len())
            .any(|window| window == wanted)
    }
}

#[tokio::test]
async fn a_telnet_host_saves_its_protocol_and_port_and_opens_a_terminal() {
    let app = local_app().await;
    let server = ssh_support::TelnetServer::start(true).await;
    let mut host = new_host("router", "127.0.0.1", 22);
    host.protocol = Some("telnet".to_owned());
    host.telnet_port = Some(server.port);
    let id = app.core.save_host(host).unwrap();
    let saved = find_host(&app, &id);
    assert_eq!(saved.protocol.as_deref(), Some("telnet"));
    assert_eq!(saved.telnet_port, Some(server.port));
    assert_eq!(saved.port, 22, "the SSH port stays");

    let terminal = Arc::new(ClosingTerminal::default());
    let session = app
        .core
        .open_telnet(
            id,
            90,
            30,
            Some("vt100".to_owned()),
            terminal.clone(),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    wait_until(|| terminal.contains(b"login: ")).await;
    wait_until(|| server.seen().term.is_some() && !server.seen().sizes.is_empty()).await;
    assert_eq!(server.seen().term.as_deref(), Some("vt100"));
    assert_eq!(server.seen().sizes, [(90, 30)]);
    session.write(b"root\r".to_vec()).await.unwrap();
    wait_until(|| terminal.contains(b"login: root\r")).await;
    session.resize(100, 40).await.unwrap();
    wait_until(|| server.seen().sizes.len() == 2).await;
    session.close().await.unwrap();
    wait_until(|| terminal.closed.lock().unwrap().is_some()).await;
    assert_eq!(*terminal.closed.lock().unwrap(), Some(None));
}

#[tokio::test]
async fn telnet_direct_works_and_jump_hosts_are_refused() {
    let app = local_app().await;
    let server = ssh_support::TelnetServer::start(true).await;
    let terminal = Arc::new(ClosingTerminal::default());
    let session = app
        .core
        .open_telnet_direct(
            TelnetConnection {
                host: "127.0.0.1".to_owned(),
                port: server.port,
                proxy: None,
            },
            80,
            24,
            None,
            terminal.clone(),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    wait_until(|| terminal.contains(b"login: ")).await;
    session.close().await.unwrap();

    let jump = app
        .core
        .save_host(new_host("jump", "127.0.0.1", 22))
        .unwrap();
    let mut host = new_host("behind", "10.0.0.1", 22);
    host.jump_host_ids = vec![jump];
    let id = app.core.save_host(host).unwrap();
    let refused = app
        .core
        .open_telnet(
            id,
            80,
            24,
            None,
            Arc::new(ClosingTerminal::default()),
            CancelHandle::new(),
        )
        .await;
    assert!(
        matches!(refused, Err(CoreError::JumpChainInvalid { .. })),
        "{:?}",
        refused.err()
    );
}

fn serial_record(path: &str) -> SerialHostRecord {
    SerialHostRecord {
        id: None,
        label: "console".to_owned(),
        path: path.to_owned(),
        baud_rate: 115_200,
        data_bits: 8,
        parity: "none".to_owned(),
        stop_bits: 1,
        flow_control: "hardware".to_owned(),
        local_echo: true,
        group_id: None,
        tags: vec!["lab".to_owned()],
        notes: None,
        charset: None,
        backspace: Some("ctrl_h".to_owned()),
        read_only: false,
        extra_json: String::new(),
    }
}

#[tokio::test]
async fn serial_hosts_save_list_and_refuse_impossible_settings() {
    let app = local_app().await;
    let id = app
        .core
        .save_serial_host(serial_record("/dev/netkitty-missing"))
        .unwrap();
    let listed = app.core.list_serial_hosts().unwrap();
    assert_eq!(listed.len(), 1);
    let saved = &listed[0];
    assert_eq!(saved.id.as_deref(), Some(id.as_str()));
    assert_eq!(
        (
            saved.baud_rate,
            saved.flow_control.as_str(),
            saved.local_echo
        ),
        (115_200, "hardware", true)
    );
    assert!(app.core.list_hosts().unwrap().is_empty(), "not a host");

    for broken in [
        SerialHostRecord {
            data_bits: 9,
            ..serial_record("/dev/x")
        },
        SerialHostRecord {
            stop_bits: 0,
            ..serial_record("/dev/x")
        },
        SerialHostRecord {
            parity: "sideways".to_owned(),
            ..serial_record("/dev/x")
        },
        serial_record(""),
    ] {
        assert!(matches!(
            app.core.save_serial_host(broken),
            Err(CoreError::InvalidInput { .. })
        ));
    }

    // Nothing is plugged in at that path, which is an error, not a hang.
    let missing = app
        .core
        .open_serial_host(id.clone(), Arc::new(ClosingTerminal::default()))
        .await;
    assert!(
        matches!(missing, Err(CoreError::SerialFailed { .. })),
        "{:?}",
        missing.err()
    );
    app.core.delete_item(id).unwrap();
    assert!(app.core.list_serial_hosts().unwrap().is_empty());
}

#[tokio::test]
async fn serial_ports_list_without_opening_and_bad_settings_fail() {
    // Listing only enumerates devices; it never opens one.
    list_serial_ports().unwrap();
    assert!(common_baud_rates().contains(&115_200));
    let refused = open_serial_port(
        SerialSettings {
            path: "/dev/netkitty-missing".to_owned(),
            baud_rate: 0,
            data_bits: 8,
            parity: "none".to_owned(),
            stop_bits: 1,
            flow_control: "none".to_owned(),
            local_echo: false,
        },
        Arc::new(ClosingTerminal::default()),
    )
    .await;
    assert!(matches!(refused, Err(CoreError::SerialFailed { .. })));
}

#[tokio::test]
async fn a_mosh_host_starts_the_server_over_ssh_and_describes_the_client() {
    let app = local_app().await;
    let server = TestServer::start("host_a").await;
    let id = saved_host(&app, "mosh", &server);
    let mut host = find_host(&app, &id);
    host.protocol = Some("mosh".to_owned());
    host.mosh_server = Some("/opt/mosh/bin/mosh-server".to_owned());
    app.core.save_host(host).unwrap();
    assert_eq!(
        find_host(&app, &id).mosh_server.as_deref(),
        Some("/opt/mosh/bin/mosh-server")
    );

    let connection = connect(&app, &id).await.unwrap();
    let bootstrap = connection
        .start_mosh(MoshStartOptions::default(), CancelHandle::new())
        .await
        .unwrap();
    assert_eq!(
        (bootstrap.ip.as_str(), bootstrap.port),
        ("127.0.0.1", 60007)
    );
    assert_eq!(bootstrap.key, ssh_support::MOSH_KEY);
    let requests = server.observed.lock().unwrap().requests.clone();
    assert_eq!(
        requests,
        ["exec /opt/mosh/bin/mosh-server new -s -c 256 -l 'LANG=en_US.UTF-8'"]
    );
    let log: Vec<String> = connection
        .connection_log()
        .into_iter()
        .map(|entry| entry.message)
        .collect();
    assert!(log.iter().all(|line| !line.contains(ssh_support::MOSH_KEY)));

    let launch = mosh_client_launch(
        bootstrap.clone(),
        Some("/usr/local/bin/mosh-client".to_owned()),
        None,
    )
    .unwrap();
    assert_eq!(launch.program, "/usr/local/bin/mosh-client");
    assert_eq!(launch.arguments, ["127.0.0.1", "60007"]);
    assert!(
        launch
            .arguments
            .iter()
            .all(|argument| !argument.contains(ssh_support::MOSH_KEY)),
        "the key never goes on the command line"
    );
    let environment: Vec<(String, String)> = launch
        .environment
        .into_iter()
        .map(|var| (var.name, var.value))
        .collect();
    assert_eq!(
        environment,
        [
            ("MOSH_KEY".to_owned(), ssh_support::MOSH_KEY.to_owned()),
            ("LANG".to_owned(), "en_US.UTF-8".to_owned()),
        ]
    );

    let failed = connection
        .start_mosh(
            MoshStartOptions {
                server_command: Some("missing-mosh".to_owned()),
                ..MoshStartOptions::default()
            },
            CancelHandle::new(),
        )
        .await;
    assert!(
        matches!(failed, Err(CoreError::MoshFailed { .. })),
        "{:?}",
        failed.err()
    );
    let cancel = CancelHandle::new();
    cancel.cancel();
    assert!(matches!(
        connection
            .start_mosh(MoshStartOptions::default(), cancel)
            .await,
        Err(CoreError::Cancelled)
    ));
}

/// The app's side of a security key: counts touches and answers PINs from a script.
#[derive(Default)]
struct KeyUser {
    pins: Mutex<VecDeque<Option<String>>>,
    touches: Mutex<Vec<SecurityKeyRequest>>,
    finished: Mutex<usize>,
    pin_requests: Mutex<Vec<(SecurityKeyRequest, bool)>>,
}

#[async_trait]
impl SecurityKeyPrompter for KeyUser {
    fn on_touch_needed(&self, request: SecurityKeyRequest) {
        self.touches.lock().unwrap().push(request);
    }
    fn on_touch_finished(&self) {
        *self.finished.lock().unwrap() += 1;
    }
    async fn request_pin(&self, request: SecurityKeyRequest, retry: bool) -> Option<String> {
        self.pin_requests.lock().unwrap().push((request, retry));
        self.pins.lock().unwrap().pop_front().flatten()
    }
}

fn sk_key(app: &App, id: &str) -> SshKeyRecord {
    app.core
        .list_ssh_keys()
        .unwrap()
        .into_iter()
        .find(|key| key.id.as_deref() == Some(id))
        .unwrap()
}

#[tokio::test]
async fn a_security_key_is_made_on_the_token_and_signs_in_with_a_touch() {
    let app = local_app().await;
    let token = ssh_support::SoftwareToken::with_pin("2468");
    app.core.set_security_key_for_testing(Some(token.clone()));
    let user = Arc::new(KeyUser {
        pins: Mutex::new(vec![Some("2468".to_owned()), Some("2468".to_owned())].into()),
        ..KeyUser::default()
    });
    app.core.set_security_key_prompter(Some(user.clone()));

    let key_id = app
        .core
        .generate_security_key("yubikey".to_owned(), SecurityKeyType::Ed25519, false)
        .await
        .unwrap();
    let key = sk_key(&app, &key_id);
    assert_eq!(key.algorithm, "sk-ed25519");
    assert!(
        key.public_openssh
            .starts_with("sk-ssh-ed25519@openssh.com ")
    );
    assert!(key.passphrase.is_none());

    let server = TestServer::start_with(
        "host_a",
        ssh_support::AuthPolicy {
            extra_authorized: vec![key.public_openssh.clone()],
            ..ssh_support::AuthPolicy::offering(&[russh::MethodKind::PublicKey])
        },
    )
    .await;
    let identity = app
        .core
        .save_identity(IdentityRecord {
            id: None,
            label: "alice".to_owned(),
            username: USER.to_owned(),
            password: None,
            ssh_key_id: Some(key_id),
            read_only: false,
            extra_json: String::new(),
        })
        .unwrap();
    let mut host = new_host("fido", "127.0.0.1", server.address.port());
    host.identity_id = Some(identity);
    let host_id = app.core.save_host(host).unwrap();
    let connection = connect(&app, &host_id).await.unwrap();
    assert!(!connection.is_closed());

    assert_eq!(token.calls(), ["make pin", "sign pin"]);
    let touches = user.touches.lock().unwrap().clone();
    // One failed try each before the token asked for its PIN, then one that worked.
    assert_eq!(touches.len(), 4);
    assert_eq!(*user.finished.lock().unwrap(), 4);
    assert_eq!(touches[0].purpose, SecurityKeyPurpose::Generate);
    let signing = touches.last().unwrap();
    assert_eq!(signing.purpose, SecurityKeyPurpose::SignIn);
    assert_eq!(signing.username.as_deref(), Some(USER));
    assert_eq!(signing.port, Some(server.address.port()));
    assert_eq!(
        signing.key_fingerprint,
        Some(key.fingerprint_sha256.clone())
    );
    assert_eq!(user.pin_requests.lock().unwrap().len(), 2);

    // Without a prompter, a token that needs a PIN cannot be used, and that is the error.
    app.core.set_security_key_prompter(None);
    let failed = connect(&app, &host_id).await;
    assert!(
        matches!(&failed, Err(CoreError::SecurityKeyFailed { reason }) if reason.contains("PIN")),
        "{:?}",
        failed.err()
    );
}

#[tokio::test]
async fn security_key_files_import_and_a_build_without_a_token_says_so() {
    let app = local_app().await;
    let token = Arc::new(ssh_support::SoftwareToken::default());
    app.core.set_security_key_for_testing(Some(token.clone()));
    app.core
        .set_security_key_prompter(Some(Arc::new(KeyUser::default())));
    let made = app
        .core
        .generate_security_key("k".to_owned(), SecurityKeyType::EcdsaP256, false)
        .await
        .unwrap();
    let file = sk_key(&app, &made).private_openssh;
    let imported = app
        .core
        .import_ssh_key("imported".to_owned(), file, None)
        .unwrap();
    let imported = sk_key(&app, &imported);
    assert_eq!(imported.algorithm, "sk-ecdsa");
    assert_eq!(
        imported.fingerprint_sha256,
        sk_key(&app, &made).fingerprint_sha256
    );

    app.core.set_security_key_for_testing(None);
    let refused = app
        .core
        .generate_security_key("k".to_owned(), SecurityKeyType::Ed25519, false)
        .await;
    assert!(matches!(refused, Err(CoreError::SecurityKeyFailed { .. })));
}
