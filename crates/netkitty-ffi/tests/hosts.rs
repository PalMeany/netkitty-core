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
