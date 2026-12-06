//! The whole surface through the same types Swift sees, on fake transports.

// `CoreError::HostKeyChanged` carries both fingerprints by value for the host language.
#![allow(clippy::result_large_err)]

#[path = "../../netkitty-ssh/tests/support/mod.rs"]
mod ssh_support;

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use netkitty_ffi::*;
use netkitty_sync::testing::FakeServer;
use russh::MethodKind;
use serde_json::json;
use ssh_support::{
    AuthPolicy, PASSWORD as SSH_PASSWORD, Parked, Round, Tap, TestServer, USER, fixture,
};
use tokio::net::{TcpListener, TcpStream};

const PASSWORD: &str = "correct horse battery staple";
const URL: &str = "https://fake.test";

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
    secrets: Arc<MemorySecrets>,
    live: netkitty_sync::testing::FakeLive,
    _dir: tempfile::TempDir,
}

fn app(fake: &FakeServer) -> App {
    let dir = tempfile::tempdir().unwrap();
    let secrets = Arc::new(MemorySecrets::default());
    let live = fake.live();
    let core = NetKittyCore::for_testing(
        dir.path().join("vault.db").to_str().unwrap(),
        secrets.clone(),
        Arc::new(fake.clone()),
        Arc::new(live.clone()),
        URL,
    )
    .unwrap();
    App {
        core,
        secrets,
        live,
        _dir: dir,
    }
}

/// What registering used to return in one go.
struct Registered {
    recovery_code: String,
    secret_key: Option<String>,
}

async fn register(
    core: &NetKittyCore,
    email: String,
    password: String,
    security: AccountSecurity,
    invite_code: Option<String>,
) -> Result<Registered, CoreError> {
    let pending = core
        .prepare_registration(email, password, security, invite_code)
        .await?;
    let shown = pending.credentials().unwrap();
    let committed = core.complete_registration(pending).await?;
    assert_eq!(committed.secret_store_failure, None);
    Ok(Registered {
        recovery_code: shown.recovery_code,
        secret_key: shown.secret_key,
    })
}

fn email() -> String {
    format!("{}@example.com", netkitty_crypto::random_uuid().unwrap())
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

fn identity(label: &str, username: &str, password: Option<&str>) -> IdentityRecord {
    IdentityRecord {
        id: None,
        label: label.to_owned(),
        username: username.to_owned(),
        password: password.map(str::to_owned),
        ssh_key_id: None,
        read_only: false,
        extra_json: String::new(),
    }
}

#[tokio::test]
async fn local_vault_then_register_then_second_device() {
    let fake = FakeServer::new();
    let first = app(&fake);
    assert!(!first.core.status().unwrap().has_vault);
    first.core.create_local_vault().await.unwrap();
    let status = first.core.status().unwrap();
    assert!(status.has_vault && status.unlocked && !status.signed_in);

    let id = first
        .core
        .save_host(new_host("web", "192.0.2.1", 22))
        .unwrap();
    assert_eq!(first.core.status().unwrap().pending_items, 1);

    let address = email();
    let issued = register(
        &first.core,
        address.clone(),
        PASSWORD.to_owned(),
        AccountSecurity::Password,
        None,
    )
    .await
    .unwrap();
    assert!(is_valid_recovery_code(issued.recovery_code));
    assert!(issued.secret_key.is_none());
    let summary = first.core.sync_now().await.unwrap();
    assert_eq!(summary.pushed, 1);
    assert!(first.core.status().unwrap().signed_in);

    let second = app(&fake);
    second
        .core
        .login(address, PASSWORD.to_owned(), None)
        .await
        .unwrap();
    second.core.sync_now().await.unwrap();
    let hosts = second.core.list_hosts().unwrap();
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].id.as_deref(), Some(id.as_str()));
    assert_eq!(hosts[0].label, "web");
}

#[tokio::test]
async fn lock_unlock_restores_vault_and_session() {
    let fake = FakeServer::new();
    let first = app(&fake);
    register(
        &first.core,
        email(),
        PASSWORD.to_owned(),
        AccountSecurity::Password,
        None,
    )
    .await
    .unwrap();
    first.core.sync_now().await.unwrap();
    first.core.save_host(new_host("web", "h", 22)).unwrap();

    first.core.lock();
    assert!(!first.core.status().unwrap().unlocked);
    assert!(matches!(first.core.list_hosts(), Err(CoreError::Locked)));
    assert!(matches!(
        first.core.sync_now().await,
        Err(CoreError::Locked)
    ));

    first.core.unlock().await.unwrap();
    assert_eq!(first.core.list_hosts().unwrap().len(), 1);
    assert_eq!(first.core.sync_now().await.unwrap().pushed, 1);
}

#[tokio::test]
async fn no_account_key_in_the_database_only_in_the_secret_store() {
    let fake = FakeServer::new();
    let first = app(&fake);
    first.core.create_local_vault().await.unwrap();
    let key = first
        .secrets
        .get("account_key".to_owned())
        .unwrap()
        .expect("kept in the SecretStore");
    assert_eq!(key.len(), 32);
    let path = first._dir.path().join("vault.db");
    first.core.lock();
    let bytes = std::fs::read(path).unwrap();
    assert!(!bytes.windows(32).any(|window| window == key.as_slice()));
}

#[tokio::test]
async fn secret_key_mode_prompts_then_remembers() {
    let fake = FakeServer::new();
    let first = app(&fake);
    let address = email();
    let issued = register(
        &first.core,
        address.clone(),
        PASSWORD.to_owned(),
        AccountSecurity::PasswordAndSecretKey,
        None,
    )
    .await
    .unwrap();
    let secret_key = issued.secret_key.unwrap();
    assert!(secret_key.starts_with("NK1-"));
    assert!(is_valid_secret_key(secret_key.clone()));
    first.core.sync_now().await.unwrap();

    let second = app(&fake);
    assert!(matches!(
        second
            .core
            .login(address.clone(), PASSWORD.to_owned(), None)
            .await,
        Err(CoreError::SecretKeyRequired)
    ));
    assert!(matches!(
        second
            .core
            .login(
                address.clone(),
                PASSWORD.to_owned(),
                Some("garbage".to_owned())
            )
            .await,
        Err(CoreError::InvalidInput { .. })
    ));
    second
        .core
        .login(address.clone(), PASSWORD.to_owned(), Some(secret_key))
        .await
        .unwrap();

    // The key is now held, so signing in again needs no typing.
    second.core.logout().await.unwrap();
    second
        .core
        .login(address, PASSWORD.to_owned(), None)
        .await
        .unwrap();
}

#[tokio::test]
async fn kdf_downgrade_surfaces_as_its_own_error() {
    let fake = FakeServer::new();
    let first = app(&fake);
    fake.override_prelogin(Some(json!({
        "alg": "argon2id", "m_kib": 8, "t": 1, "p": 1,
        "salt": "AAAAAAAAAAAAAAAAAAAAAA", "secret_key": false,
    })));
    assert!(matches!(
        first.core.login(email(), PASSWORD.to_owned(), None).await,
        Err(CoreError::KdfRejected { .. })
    ));
}

#[tokio::test]
async fn weak_password_and_bad_input_are_reported() {
    let fake = FakeServer::new();
    let first = app(&fake);
    assert!(matches!(
        register(
            &first.core,
            email(),
            "weak".to_owned(),
            AccountSecurity::Password,
            None
        )
        .await,
        Err(CoreError::WeakPassword { .. })
    ));
    assert!(matches!(
        check_new_password("short".to_owned()),
        Err(CoreError::WeakPassword { .. })
    ));
    check_new_password(PASSWORD.to_owned()).unwrap();
    assert!(!is_valid_secret_key("NK1-nope".to_owned()));
}

#[tokio::test]
async fn recovery_replaces_credentials_and_signs_in() {
    let fake = FakeServer::new();
    let first = app(&fake);
    let address = email();
    let issued = register(
        &first.core,
        address.clone(),
        PASSWORD.to_owned(),
        AccountSecurity::PasswordAndSecretKey,
        None,
    )
    .await
    .unwrap();
    first
        .core
        .save_host(new_host("recovered", "h", 22))
        .unwrap();
    first.core.sync_now().await.unwrap();

    let second = app(&fake);
    let pending = second
        .core
        .begin_recovery(address.clone(), issued.recovery_code.clone())
        .await
        .unwrap();
    assert!(matches!(
        second.core.complete_recovery(pending.clone()).await,
        Err(CoreError::InvalidInput { .. })
    ));
    let renewed = second
        .core
        .prepare_recovery(
            pending.clone(),
            "a brand new passphrase".to_owned(),
            AccountSecurity::PasswordAndSecretKey,
        )
        .await
        .unwrap();
    assert_ne!(renewed.recovery_code, issued.recovery_code);
    assert_ne!(renewed.secret_key, issued.secret_key);
    assert!(renewed.secret_key.is_some());
    second
        .core
        .complete_recovery(pending.clone())
        .await
        .unwrap();
    assert!(matches!(
        second.core.complete_recovery(pending.clone()).await,
        Err(CoreError::InvalidInput { .. })
    ));
    assert!(matches!(
        second
            .core
            .prepare_recovery(pending, "again".to_owned(), AccountSecurity::Password)
            .await,
        Err(CoreError::InvalidInput { .. })
    ));
    second.core.sync_now().await.unwrap();
    assert_eq!(second.core.list_hosts().unwrap()[0].label, "recovered");
}

#[tokio::test]
async fn change_password_and_mode_through_the_surface() {
    let fake = FakeServer::new();
    let first = app(&fake);
    let address = email();
    register(
        &first.core,
        address.clone(),
        PASSWORD.to_owned(),
        AccountSecurity::Password,
        None,
    )
    .await
    .unwrap();
    let pending = first
        .core
        .prepare_password_change(
            PASSWORD.to_owned(),
            "a new long passphrase".to_owned(),
            AccountSecurity::PasswordAndSecretKey,
        )
        .await
        .unwrap();
    assert!(pending.new_secret_key().unwrap().starts_with("NK1-"));
    first
        .core
        .complete_password_change(pending.clone())
        .await
        .unwrap();
    assert!(matches!(
        first.core.complete_password_change(pending).await,
        Err(CoreError::InvalidInput { .. })
    ));
    assert_eq!(first.core.account().await.unwrap().email, address);
    assert_eq!(first.core.devices().await.unwrap().len(), 1);
}

#[tokio::test]
async fn unknown_fields_survive_an_edit_through_the_records() {
    let fake = FakeServer::new();
    let first = app(&fake);
    first.core.create_local_vault().await.unwrap();
    let mut record = new_host("web", "h", 22);
    record.extra_json = r#"{"from_the_future":{"a":1}}"#.to_owned();
    let id = first.core.save_host(record).unwrap();

    let mut listed = first.core.list_hosts().unwrap().remove(0);
    assert!(listed.extra_json.contains("from_the_future"));
    listed.label = "renamed".to_owned();
    first.core.save_host(listed).unwrap();

    let listed = first.core.list_hosts().unwrap().remove(0);
    assert_eq!(listed.label, "renamed");
    assert_eq!(listed.id.as_deref(), Some(id.as_str()));
    assert!(listed.extra_json.contains("from_the_future"));
}

#[tokio::test]
async fn every_item_kind_saves_lists_and_deletes() {
    let fake = FakeServer::new();
    let first = app(&fake);
    first.core.create_local_vault().await.unwrap();
    let group = first
        .core
        .save_group(GroupRecord {
            id: None,
            name: "Prod".to_owned(),
            parent_id: None,
            default_identity_id: None,
            read_only: false,
            extra_json: String::new(),
        })
        .unwrap();
    let key = first.core.generate_ssh_key("laptop".to_owned()).unwrap();
    let keys = first.core.list_ssh_keys().unwrap();
    assert_eq!(keys[0].algorithm, "ed25519");
    assert!(keys[0].private_openssh.contains("OPENSSH PRIVATE KEY"));
    let facts = inspect_ssh_key(keys[0].private_openssh.clone(), None).unwrap();
    assert_eq!(facts.fingerprint_sha256, keys[0].fingerprint_sha256);
    let imported = first
        .core
        .import_ssh_key("imported".to_owned(), keys[0].private_openssh.clone(), None)
        .unwrap();
    assert!(matches!(
        first
            .core
            .import_ssh_key("bad".to_owned(), "nope".to_owned(), None),
        Err(CoreError::InvalidKey)
    ));

    let mut me = identity("me", "root", None);
    me.ssh_key_id = Some(key.clone());
    let identity_id = first.core.save_identity(me).unwrap();
    let host = first.core.save_host(new_host("web", "h", 22)).unwrap();
    let other_host = first.core.save_host(new_host("db", "d", 22)).unwrap();
    first
        .core
        .save_snippet(SnippetRecord {
            id: None,
            label: "s".to_owned(),
            script: "uptime".to_owned(),
            tags: vec![],
            target_host_ids: vec![other_host.clone(), host.clone()],
            read_only: false,
            extra_json: String::new(),
        })
        .unwrap();
    assert_eq!(
        first.core.list_snippets().unwrap()[0].target_host_ids,
        [other_host, host.clone()]
    );
    let mut bad_target = first.core.list_snippets().unwrap().remove(0);
    bad_target.target_host_ids = vec!["not a uuid".to_owned()];
    assert!(matches!(
        first.core.save_snippet(bad_target),
        Err(CoreError::InvalidInput { .. })
    ));
    first
        .core
        .save_port_forward(PortForwardRecord {
            id: None,
            label: "db".to_owned(),
            host_id: host.clone(),
            kind: "local".to_owned(),
            bind_address: "127.0.0.1".to_owned(),
            bind_port: 5433,
            dest_address: Some("db".to_owned()),
            dest_port: Some(5432),
            read_only: false,
            extra_json: String::new(),
        })
        .unwrap();

    assert_eq!(
        first.core.list_groups().unwrap()[0].id.as_deref(),
        Some(group.as_str())
    );
    assert_eq!(first.core.list_ssh_keys().unwrap().len(), 2);
    assert_eq!(first.core.list_identities().unwrap().len(), 1);
    assert_eq!(first.core.list_snippets().unwrap().len(), 1);
    assert_eq!(first.core.list_port_forwards().unwrap().len(), 1);

    first.core.delete_item(imported).unwrap();
    first.core.delete_item(identity_id).unwrap();
    assert_eq!(first.core.list_ssh_keys().unwrap().len(), 1);
    assert!(first.core.list_identities().unwrap().is_empty());
    assert!(matches!(
        first.core.delete_item("not a uuid".to_owned()),
        Err(CoreError::InvalidInput { .. })
    ));
}

#[tokio::test]
async fn conflicts_are_listed_restored_and_dismissed() {
    let fake = FakeServer::new();
    let first = app(&fake);
    let address = email();
    register(
        &first.core,
        address.clone(),
        PASSWORD.to_owned(),
        AccountSecurity::Password,
        None,
    )
    .await
    .unwrap();
    let id = first.core.save_host(new_host("base", "h", 22)).unwrap();
    first.core.sync_now().await.unwrap();
    let second = app(&fake);
    second
        .core
        .login(address, PASSWORD.to_owned(), None)
        .await
        .unwrap();
    second.core.sync_now().await.unwrap();

    let mut mine = first.core.list_hosts().unwrap().remove(0);
    mine.label = "older".to_owned();
    first.core.save_host(mine).unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    let mut theirs = second.core.list_hosts().unwrap().remove(0);
    theirs.label = "newer".to_owned();
    second.core.save_host(theirs).unwrap();
    second.core.sync_now().await.unwrap();

    let summary = first.core.sync_now().await.unwrap();
    assert_eq!(summary.conflicts_remote_won, 1);
    let conflicts = first.core.list_conflicts().unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].item_id, id);
    assert_eq!(conflicts[0].kind, "host");
    assert_eq!(first.core.status().unwrap().conflicts, 1);

    first
        .core
        .restore_conflict(conflicts[0].conflict_id)
        .unwrap();
    assert_eq!(first.core.list_hosts().unwrap()[0].label, "older");
    first.core.sync_now().await.unwrap();
    second.core.sync_now().await.unwrap();
    assert_eq!(second.core.list_hosts().unwrap()[0].label, "older");
    assert!(first.core.list_conflicts().unwrap().is_empty());
}

#[derive(Default)]
struct Delegate {
    synced: Mutex<Vec<SyncSummary>>,
    failed: Mutex<Vec<String>>,
    states: Mutex<Vec<LiveState>>,
}

impl SyncDelegate for Delegate {
    fn on_synced(&self, summary: SyncSummary) {
        self.synced.lock().unwrap().push(summary);
    }
    fn on_sync_failed(&self, code: String, _message: String) {
        self.failed.lock().unwrap().push(code);
    }
    fn on_live_state(&self, state: LiveState) {
        self.states.lock().unwrap().push(state);
    }
}

async fn wait_until(mut condition: impl FnMut() -> bool) {
    for _ in 0..600 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("condition not reached");
}

#[tokio::test]
async fn live_sync_runs_in_the_background() {
    let fake = FakeServer::new();
    let first = app(&fake);
    let address = email();
    register(
        &first.core,
        address.clone(),
        PASSWORD.to_owned(),
        AccountSecurity::Password,
        None,
    )
    .await
    .unwrap();
    first.core.sync_now().await.unwrap();
    let second = app(&fake);
    second
        .core
        .login(address, PASSWORD.to_owned(), None)
        .await
        .unwrap();
    second.core.sync_now().await.unwrap();

    let delegate = Arc::new(Delegate::default());
    second.core.start_live(delegate.clone());
    wait_until(|| {
        delegate
            .states
            .lock()
            .unwrap()
            .contains(&LiveState::Connected)
    })
    .await;

    first.core.save_host(new_host("live", "h", 22)).unwrap();
    first.core.sync_now().await.unwrap();
    wait_until(|| second.core.list_hosts().unwrap().len() == 1).await;
    second.core.stop_live();
}

/// A locked or stopped client keeps no loop and no timer, whichever way it got there.
#[tokio::test]
async fn nothing_stays_scheduled_after_a_lock_or_stop_live() {
    let fake = FakeServer::new();
    let (app, _, _) = registered(&fake, AccountSecurity::Password).await;
    app.core.sync_now().await.unwrap();

    let start = |delegate: &Arc<Delegate>| app.core.start_live(delegate.clone());
    let delegate = Arc::new(Delegate::default());
    start(&delegate);
    wait_until(|| app.live.waiting() > 0).await;
    app.core.stop_live();
    wait_until(|| app.live.waiting() == 0).await;

    let delegate = Arc::new(Delegate::default());
    start(&delegate);
    wait_until(|| app.live.waiting() > 0).await;
    let writes_before = fake.requests().len();
    app.core.lock();
    wait_until(|| app.live.waiting() == 0).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(app.live.waiting(), 0);
    assert_eq!(fake.requests().len(), writes_before, "and no more requests");
}

/// The audit's case: the second device signs in before the first has uploaded, so the account
/// ends up with two vaults, and which one sorts first is down to chance.
#[tokio::test]
async fn items_stay_visible_when_an_account_has_two_vaults() {
    for _ in 0..8 {
        let fake = FakeServer::new();
        let first = app(&fake);
        let address = email();
        register(
            &first.core,
            address.clone(),
            PASSWORD.to_owned(),
            AccountSecurity::Password,
            None,
        )
        .await
        .unwrap();
        let from_first = first.core.save_host(new_host("first", "h", 22)).unwrap();

        let second = app(&fake);
        login(&second, &address, PASSWORD).await.unwrap();
        second.core.sync_now().await.unwrap();
        first.core.sync_now().await.unwrap();
        second.core.sync_now().await.unwrap();

        let new_on_first = first.core.save_host(new_host("a", "h", 22)).unwrap();
        let new_on_second = second.core.save_host(new_host("b", "h", 22)).unwrap();
        first.core.sync_now().await.unwrap();
        second.core.sync_now().await.unwrap();
        first.core.sync_now().await.unwrap();

        for device in [&first, &second] {
            let ids: Vec<String> = device
                .core
                .list_hosts()
                .unwrap()
                .into_iter()
                .filter_map(|host| host.id)
                .collect();
            assert_eq!(ids.len(), 3);
            for id in [&from_first, &new_on_first, &new_on_second] {
                assert!(ids.contains(id));
            }
        }
        assert_eq!(
            fake.vault_holding(&new_on_first),
            fake.vault_holding(&new_on_second)
        );

        // An item outside the primary vault stays editable and deletable where it is.
        let mut host = first
            .core
            .list_hosts()
            .unwrap()
            .into_iter()
            .find(|host| host.id.as_ref() == Some(&from_first))
            .unwrap();
        host.label = "edited".to_owned();
        first.core.save_host(host).unwrap();
        first.core.sync_now().await.unwrap();
        second.core.sync_now().await.unwrap();
        assert!(
            second
                .core
                .list_hosts()
                .unwrap()
                .iter()
                .any(|host| host.label == "edited")
        );
        second.core.delete_item(from_first.clone()).unwrap();
        assert_eq!(second.core.list_hosts().unwrap().len(), 2);
        assert_eq!(second.core.status().unwrap().pending_items, 1);
    }
}

#[tokio::test]
async fn saving_during_live_sync_needs_no_sync_call() {
    let fake = FakeServer::new();
    let (first, address, _) = registered(&fake, AccountSecurity::Password).await;
    let second = app(&fake);
    login(&second, &address, PASSWORD).await.unwrap();
    second.core.sync_now().await.unwrap();

    let delegate = Arc::new(Delegate::default());
    first.core.start_live(delegate.clone());
    wait_until(|| {
        delegate
            .states
            .lock()
            .unwrap()
            .contains(&LiveState::Connected)
    })
    .await;

    first
        .core
        .save_host(new_host("no sync call", "h", 22))
        .unwrap();
    wait_until(|| !first.live.sleeps().is_empty()).await;
    first.live.release_sleep();
    wait_until(|| first.core.status().unwrap().pending_items == 0).await;
    first.core.stop_live();

    second.core.sync_now().await.unwrap();
    assert!(
        second
            .core
            .list_hosts()
            .unwrap()
            .iter()
            .any(|host| host.label == "no sync call")
    );
}

async fn register_with(app: &App, address: &str, security: AccountSecurity) -> Registered {
    register(
        &app.core,
        address.to_owned(),
        PASSWORD.to_owned(),
        security,
        None,
    )
    .await
    .unwrap()
}

fn labels(app: &App) -> Vec<String> {
    let hosts = app.core.list_hosts().unwrap();
    hosts.into_iter().map(|host| host.label).collect()
}

/// The audit's case: the address was mistyped, so nobody can ever verify it.
#[tokio::test]
async fn a_vault_stranded_by_a_mistyped_address_can_register_again() {
    let fake = FakeServer::new();
    fake.configure(|instance| instance["email_verification"] = json!(true));
    let device = app(&fake);
    device.core.create_local_vault().await.unwrap();
    device
        .core
        .save_host(new_host("only copy", "h", 22))
        .unwrap();
    register_with(&device, &email(), AccountSecurity::Password).await;
    let error = device
        .core
        .prepare_registration(
            email(),
            PASSWORD.to_owned(),
            AccountSecurity::Password,
            None,
        )
        .await
        .err()
        .unwrap();
    assert!(matches!(error, CoreError::LocalVaultExists));

    let stranded_id = device.core.status().unwrap().account_id;
    device.core.detach_from_server().await.unwrap();
    let status = device.core.status().unwrap();
    assert_ne!(status.account_id, stranded_id);
    assert_eq!(status.email, None);
    assert_eq!(status.pending_items, 1);
    assert_eq!(labels(&device), ["only copy"]);

    fake.configure(|instance| instance["email_verification"] = json!(false));
    let corrected = email();
    register_with(&device, &corrected, AccountSecurity::Password).await;
    device.core.sync_now().await.unwrap();

    let other = app(&fake);
    login(&other, &corrected, PASSWORD).await.unwrap();
    other.core.sync_now().await.unwrap();
    assert_eq!(labels(&other), ["only copy"]);
}

/// The audit's other case. The vault had reached the server, and unsynced edits must survive.
#[tokio::test]
async fn a_vault_whose_account_went_away_can_register_again() {
    let fake = FakeServer::new();
    let (first, address, _) = registered(&fake, AccountSecurity::Password).await;
    first
        .core
        .save_host(new_host("never synced", "h", 22))
        .unwrap();
    let doomed = first.core.save_host(new_host("deleted", "h", 22)).unwrap();
    first.core.sync_now().await.unwrap();
    first.core.delete_item(doomed).unwrap();
    first
        .core
        .save_host(new_host("edited offline", "h", 22))
        .unwrap();

    let other = app(&fake);
    login(&other, &address, PASSWORD).await.unwrap();
    other
        .core
        .delete_account(PASSWORD.to_owned())
        .await
        .unwrap();

    first.core.detach_from_server().await.unwrap();
    assert_eq!(labels(&first).len(), 3);
    first.core.lock();
    first.core.unlock().await.unwrap();
    assert_eq!(labels(&first).len(), 3, "the re-wrapped keys open");

    register_with(&first, &email(), AccountSecurity::Password).await;
    let summary = first.core.sync_now().await.unwrap();
    assert_eq!(summary.pushed, 3);
    assert_eq!(summary.tampered_refused, 0);
}

/// The old account is alive here, and its vault ID with it, so the new upload needs its own.
#[tokio::test]
async fn detaching_from_a_live_account_gets_a_vault_of_its_own() {
    let fake = FakeServer::new();
    let (first, address, _) = registered(&fake, AccountSecurity::Password).await;
    let old_vault = fake.only_vault();
    first.core.detach_from_server().await.unwrap();
    let new_address = email();
    register_with(&first, &new_address, AccountSecurity::Password).await;
    first.core.sync_now().await.unwrap();
    let host = first.core.save_host(new_host("after", "h", 22)).unwrap();
    first.core.sync_now().await.unwrap();
    assert_ne!(fake.vault_holding(&host), Some(old_vault.to_string()));

    let other = app(&fake);
    login(&other, &address, PASSWORD).await.unwrap();
    other.core.sync_now().await.unwrap();
    assert_eq!(labels(&other), ["kept"]);
}

#[tokio::test]
async fn detaching_keeps_the_kept_conflicts_readable() {
    let fake = FakeServer::new();
    let (first, address, _) = registered(&fake, AccountSecurity::Password).await;
    let id = first.core.save_host(new_host("base", "h", 22)).unwrap();
    first.core.sync_now().await.unwrap();
    let second = app(&fake);
    login(&second, &address, PASSWORD).await.unwrap();
    second.core.sync_now().await.unwrap();
    let edit = |app: &App, label: &str| {
        let mut host = app
            .core
            .list_hosts()
            .unwrap()
            .into_iter()
            .find(|host| host.id.as_ref() == Some(&id))
            .unwrap();
        host.label = label.to_owned();
        app.core.save_host(host).unwrap();
    };
    edit(&first, "mine");
    tokio::time::sleep(Duration::from_millis(5)).await;
    edit(&second, "theirs");
    second.core.sync_now().await.unwrap();
    first.core.sync_now().await.unwrap();
    assert_eq!(first.core.list_conflicts().unwrap().len(), 1);

    first.core.detach_from_server().await.unwrap();
    assert_eq!(first.core.list_conflicts().unwrap().len(), 1);
}

#[tokio::test]
async fn a_verification_mail_can_be_asked_for_again() {
    let fake = FakeServer::new();
    let device = app(&fake);
    device
        .core
        .resend_verification(" someone@example.com ".to_owned())
        .await
        .unwrap();
    let requests = fake.requests();
    let request = requests.last().unwrap();
    assert_eq!(request.path, "/v1/auth/resend-verification");
    assert_eq!(request.body, r#"{"email":"someone@example.com"}"#);
}

#[tokio::test]
async fn a_stale_secret_key_goes_only_when_the_user_says_so() {
    let fake = FakeServer::new();
    let (first, address, issued) = registered(&fake, AccountSecurity::PasswordAndSecretKey).await;
    assert_eq!(
        first.core.status().unwrap().security,
        Some(AccountSecurity::PasswordAndSecretKey)
    );
    first.core.logout().await.unwrap();

    // Leaves secret key mode on another device, which this one cannot see.
    let second = app(&fake);
    second
        .core
        .login(address.clone(), PASSWORD.to_owned(), issued.secret_key)
        .await
        .unwrap();
    change_password(&second, PASSWORD, NEW_PASSWORD)
        .await
        .unwrap();

    first.core.accept_kdf_change().unwrap();
    let error = login(&first, &address, NEW_PASSWORD).await.unwrap_err();
    assert!(matches!(error, CoreError::WrongCredentials), "{error}");

    first.core.clear_secret_key().unwrap();
    login(&first, &address, NEW_PASSWORD).await.unwrap();
    assert_eq!(
        first.core.status().unwrap().security,
        Some(AccountSecurity::Password)
    );
}

#[tokio::test]
async fn the_security_mode_is_unknown_until_the_device_has_seen_the_account() {
    let fake = FakeServer::new();
    let device = app(&fake);
    device.core.create_local_vault().await.unwrap();
    assert_eq!(device.core.status().unwrap().security, None);
    let address = email();
    register_with(&device, &address, AccountSecurity::Password).await;
    assert_eq!(
        device.core.status().unwrap().security,
        Some(AccountSecurity::Password)
    );
}

#[tokio::test]
async fn preparing_a_registration_leaves_nothing_behind() {
    let fake = FakeServer::new();
    let device = app(&fake);
    let pending = device
        .core
        .prepare_registration(
            email(),
            PASSWORD.to_owned(),
            AccountSecurity::Password,
            None,
        )
        .await
        .unwrap();
    let status = device.core.status().unwrap();
    assert!(!status.has_vault);
    assert_eq!(status.account_id, None);
    assert!(fake.requests().is_empty());
    assert_eq!(device.secrets.get("account_key".to_owned()).unwrap(), None);
    drop(pending);

    let address = email();
    register_with(&device, &address, AccountSecurity::Password).await;
    assert!(device.core.status().unwrap().has_vault);
    device.core.save_host(new_host("works", "h", 22)).unwrap();
    device.core.lock();
    device.core.unlock().await.unwrap();
    assert_eq!(labels(&device), ["works"]);
}

#[tokio::test]
async fn a_vault_made_after_preparing_asks_for_a_new_prepare() {
    let fake = FakeServer::new();
    let device = app(&fake);
    let pending = device
        .core
        .prepare_registration(
            email(),
            PASSWORD.to_owned(),
            AccountSecurity::Password,
            None,
        )
        .await
        .unwrap();
    device.core.create_local_vault().await.unwrap();
    let error = device
        .core
        .complete_registration(pending)
        .await
        .err()
        .unwrap();
    assert!(matches!(error, CoreError::InvalidInput { .. }), "{error}");
}

/// A server that takes the connection and then ignores channel requests.
async fn connection_to_a_silent_server(fake: &FakeServer) -> (App, Arc<SshConnection>, TestServer) {
    let policy = AuthPolicy {
        ignore_channel_requests: true,
        ..AuthPolicy::default()
    };
    let server = TestServer::start_with("host_a", policy).await;
    let (app, host_id) = app_with_host(fake, &server).await;
    let connection = connected(&app, &host_id).await;
    (app, connection, server)
}

#[tokio::test]
async fn opening_sftp_can_be_cancelled() {
    let fake = FakeServer::new();
    let (_app, connection, _server) = connection_to_a_silent_server(&fake).await;
    let cancel = CancelHandle::new();
    let opening = {
        let connection = connection.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move { connection.open_sftp(cancel).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    cancel.cancel();
    let result = tokio::time::timeout(PROMPTLY, opening)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(CoreError::Cancelled)));

    let already = CancelHandle::new();
    already.cancel();
    let result = connection.open_sftp(already).await;
    assert!(matches!(result, Err(CoreError::Cancelled)));
}

#[tokio::test]
async fn opening_a_terminal_can_be_cancelled() {
    let fake = FakeServer::new();
    let (_app, connection, _server) = connection_to_a_silent_server(&fake).await;
    let cancel = CancelHandle::new();
    let opening = {
        let connection = connection.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            connection
                .open_terminal(80, 24, None, Arc::new(Terminal::default()), cancel)
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    cancel.cancel();
    let result = tokio::time::timeout(PROMPTLY, opening)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(CoreError::Cancelled)));
}

/// A flow holds what opens the account, so it does not outlive a lock.
#[tokio::test]
async fn locking_empties_every_flow_in_progress() {
    let fake = FakeServer::new();
    let (first, address, issued) = registered(&fake, AccountSecurity::Password).await;
    let change = first
        .core
        .prepare_password_change(
            PASSWORD.to_owned(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::Password,
        )
        .await
        .unwrap();
    let recovery = first
        .core
        .begin_recovery(address.clone(), issued.recovery_code.clone())
        .await
        .unwrap();
    let fresh = app(&fake);
    let registration = fresh
        .core
        .prepare_registration(
            email(),
            PASSWORD.to_owned(),
            AccountSecurity::Password,
            None,
        )
        .await
        .unwrap();

    first.core.lock();
    fresh.core.lock();

    assert!(registration.credentials().is_none());
    let invalid = |result: Result<(), CoreError>| {
        assert!(matches!(result, Err(CoreError::InvalidInput { .. })));
    };
    invalid(
        fresh
            .core
            .complete_registration(registration)
            .await
            .map(|_| ()),
    );
    invalid(
        first
            .core
            .complete_password_change(change)
            .await
            .map(|_| ()),
    );
    invalid(first.core.complete_recovery(recovery).await.map(|_| ()));
}

#[tokio::test]
async fn detaching_ends_the_session_on_the_server_when_it_can() {
    let fake = FakeServer::new();
    let (app, _, _) = registered(&fake, AccountSecurity::Password).await;
    assert_eq!(fake.session_count(), 1);
    app.core.detach_from_server().await.unwrap();
    assert_eq!(fake.session_count(), 0);

    let fake = FakeServer::new();
    let (app, _, _) = registered(&fake, AccountSecurity::Password).await;
    fake.lose_request_to("/v1/auth/logout");
    app.core.detach_from_server().await.unwrap();
    assert!(!app.core.status().unwrap().signed_in, "it still detaches");
}

/// `status` runs on the caller's thread, where a `SecretStore` read could block on a prompt.
#[tokio::test]
async fn status_takes_the_mode_from_the_pin_and_leaves_the_secret_store_alone() {
    let fake = FakeServer::new();
    let (app, _, _) = registered(&fake, AccountSecurity::PasswordAndSecretKey).await;
    assert_eq!(
        app.core.status().unwrap().security,
        Some(AccountSecurity::PasswordAndSecretKey)
    );
    app.core.accept_kdf_change().unwrap();
    assert!(
        app.secrets
            .0
            .lock()
            .unwrap()
            .keys()
            .any(|key| key.starts_with("secret_key."))
    );
    assert_eq!(app.core.status().unwrap().security, None);
}

/// Registering someone else's address gets the same answer, and used to leave the device
/// with a vault, a pin and a key for an account it had no part in.
#[tokio::test]
async fn a_pending_verification_stores_nothing_until_it_is_settled() {
    let fake = FakeServer::new();
    fake.configure(|instance| instance["email_verification"] = json!(true));
    let device = app(&fake);
    let address = email();
    let pending = device
        .core
        .prepare_registration(
            address.clone(),
            PASSWORD.to_owned(),
            AccountSecurity::PasswordAndSecretKey,
            None,
        )
        .await
        .unwrap();
    let secret_key = pending.credentials().unwrap().secret_key.unwrap();
    let committed = device.core.complete_registration(pending).await.unwrap();
    assert!(committed.verification_pending);

    let status = device.core.status().unwrap();
    assert!(!status.has_vault && !status.signed_in);
    assert_eq!(status.email, None);
    assert!(device.secrets.0.lock().unwrap().is_empty());

    let token = fake.verification_token(&address).unwrap();
    device.core.verify_email(token).await.unwrap();
    let error = login(&device, &address, PASSWORD).await.unwrap_err();
    assert!(matches!(error, CoreError::SecretKeyRequired), "{error}");
    device
        .core
        .login(address, PASSWORD.to_owned(), Some(secret_key))
        .await
        .unwrap();
    device.core.sync_now().await.unwrap();
    assert!(device.core.status().unwrap().signed_in);
}

/// New secrets over a commit that may have gone through would leave the user holding the
/// wrong ones. The web client has always refused this.
#[tokio::test]
async fn a_new_flow_waits_for_an_undecided_one_of_its_kind() {
    let fake = FakeServer::new();
    let (app, _, _) = registered(&fake, AccountSecurity::Password).await;
    let pending = app
        .core
        .prepare_password_change(
            PASSWORD.to_owned(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::Password,
        )
        .await
        .unwrap();
    fake.lose_response_to(CHANGE_PASSWORD);
    let error = app
        .core
        .complete_password_change(pending.clone())
        .await
        .err()
        .unwrap();
    assert!(matches!(error, CoreError::CredentialChangeUnknown { .. }));

    let again = app
        .core
        .prepare_password_change(
            PASSWORD.to_owned(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::Password,
        )
        .await;
    assert!(matches!(
        again.err().unwrap(),
        CoreError::CredentialChangeUnknown { may_retry: true }
    ));

    drop(pending);
    let dropped = app
        .core
        .prepare_password_change(
            PASSWORD.to_owned(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::Password,
        )
        .await
        .err();
    assert!(
        !matches!(dropped, Some(CoreError::CredentialChangeUnknown { .. })),
        "dropping it is the way out"
    );
}

/// Both ways a conflict can go on one device, so a client can say which version it kept.
#[tokio::test]
async fn a_conflict_says_which_side_lost() {
    let fake = FakeServer::new();
    let (first, address, _) = registered(&fake, AccountSecurity::Password).await;
    let host = first
        .core
        .save_host(new_host("web", "web.test", 22))
        .unwrap();
    first.core.sync_now().await.unwrap();
    let second = app(&fake);
    login(&second, &address, PASSWORD).await.unwrap();
    second.core.sync_now().await.unwrap();
    let edit = |label: &str| HostRecord {
        id: Some(host.clone()),
        ..new_host(label, "web.test", 22)
    };

    // Edited here last, so the edit from elsewhere loses.
    second.core.save_host(edit("there")).unwrap();
    second.core.sync_now().await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    first.core.save_host(edit("here")).unwrap();
    first.core.sync_now().await.unwrap();
    let rows = first.core.list_conflicts().unwrap();
    assert_eq!(rows[0].direction, ConflictDirection::RemoteLost);
    first.core.dismiss_conflict(rows[0].conflict_id).unwrap();

    // Edited here first, so this device's write loses.
    second.core.sync_now().await.unwrap();
    first.core.save_host(edit("here again")).unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    second.core.save_host(edit("there again")).unwrap();
    second.core.sync_now().await.unwrap();
    first.core.sync_now().await.unwrap();
    let rows = first.core.list_conflicts().unwrap();
    assert_eq!(rows[0].direction, ConflictDirection::LocalLost);
}

type Hook = Box<dyn Fn() + Send + Sync>;

/// Runs a hook the moment the answer to one request is back, while the flow that sent it
/// still waits for it. `lost` drops that answer as well.
struct LockOnReply {
    inner: FakeServer,
    path: &'static str,
    armed: AtomicBool,
    lost: bool,
    hook: Mutex<Option<Hook>>,
}

#[async_trait]
impl netkitty_sync::HttpTransport for LockOnReply {
    async fn send(
        &self,
        request: netkitty_sync::HttpRequest,
    ) -> Result<netkitty_sync::HttpResponse, netkitty_sync::TransportError> {
        let hit = request.url.ends_with(self.path);
        let reply = netkitty_sync::HttpTransport::send(&self.inner, request).await;
        if !hit || !self.armed.swap(false, Ordering::SeqCst) {
            return reply;
        }
        if let Some(hook) = &*self.hook.lock().unwrap() {
            hook();
        }
        if self.lost {
            return Err(netkitty_sync::TransportError("connection lost".to_owned()));
        }
        reply
    }
}

fn lock_during(fake: &FakeServer, path: &'static str, lost: bool) -> App {
    let dir = tempfile::tempdir().unwrap();
    let secrets = Arc::new(MemorySecrets::default());
    let live = fake.live();
    let tap = Arc::new(LockOnReply {
        inner: fake.clone(),
        path,
        armed: AtomicBool::new(true),
        lost,
        hook: Mutex::new(None),
    });
    let core = NetKittyCore::for_testing(
        dir.path().join("vault.db").to_str().unwrap(),
        secrets.clone(),
        tap.clone(),
        Arc::new(live.clone()),
        URL,
    )
    .unwrap();
    let locking = core.clone();
    *tap.hook.lock().unwrap() = Some(Box::new(move || locking.lock()));
    App {
        core,
        secrets,
        live,
        _dir: dir,
    }
}

#[tokio::test]
async fn a_lock_during_recovery_stays_locked() {
    let fake = FakeServer::new();
    let (first, address, issued) = registered(&fake, AccountSecurity::Password).await;
    first
        .core
        .save_host(new_host("web", "web.test", 22))
        .unwrap();
    first.core.sync_now().await.unwrap();

    let device = lock_during(&fake, RECOVER_COMPLETE, false);
    let recovery = device
        .core
        .begin_recovery(address.clone(), issued.recovery_code.clone())
        .await
        .unwrap();
    device
        .core
        .prepare_recovery(
            recovery.clone(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::Password,
        )
        .await
        .unwrap();

    let error = device.core.complete_recovery(recovery).await.err().unwrap();
    assert!(matches!(
        error,
        CoreError::CredentialChangeUnknown { may_retry: false }
    ));
    let status = device.core.status().unwrap();
    assert!(!status.unlocked && !status.signed_in);
    assert!(matches!(
        device.core.sync_now().await,
        Err(CoreError::Locked)
    ));
    assert!(device.core.list_hosts().is_err());

    login(&device, &address, NEW_PASSWORD).await.unwrap();
    device.core.sync_now().await.unwrap();
    let hosts = device.core.list_hosts().unwrap();
    assert!(hosts.iter().any(|host| host.label == "web"));
}

#[tokio::test]
async fn a_lock_during_a_failed_commit_keeps_nothing() {
    let fake = FakeServer::new();
    let device = lock_during(&fake, CHANGE_PASSWORD, true);
    let address = email();
    register(
        &device.core,
        address.clone(),
        PASSWORD.to_owned(),
        AccountSecurity::Password,
        None,
    )
    .await
    .unwrap();
    let change = device
        .core
        .prepare_password_change(
            PASSWORD.to_owned(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::PasswordAndSecretKey,
        )
        .await
        .unwrap();
    let error = device
        .core
        .complete_password_change(change.clone())
        .await
        .err()
        .unwrap();
    assert!(matches!(
        error,
        CoreError::CredentialChangeUnknown { may_retry: false }
    ));
    assert!(change.new_secret_key().is_none(), "the lock took it");
    assert!(!device.core.status().unwrap().unlocked);
}

#[tokio::test]
async fn a_lock_during_a_first_registration_leaves_sign_in_to_settle_it() {
    let fake = FakeServer::new();
    let device = lock_during(&fake, "/v1/auth/register", false);
    let address = email();
    let pending = device
        .core
        .prepare_registration(
            address.clone(),
            PASSWORD.to_owned(),
            AccountSecurity::Password,
            None,
        )
        .await
        .unwrap();
    let error = device
        .core
        .complete_registration(pending)
        .await
        .err()
        .unwrap();
    assert!(matches!(
        error,
        CoreError::CredentialChangeUnknown { may_retry: false }
    ));
    let status = device.core.status().unwrap();
    assert!(!status.has_vault && !status.unlocked && !status.signed_in);
    assert_eq!(status.account_id, None);

    login(&device, &address, PASSWORD).await.unwrap();
    device.core.sync_now().await.unwrap();
    let status = device.core.status().unwrap();
    assert!(status.has_vault && status.unlocked && status.signed_in);
}

#[tokio::test]
async fn a_lock_during_sign_in_stays_locked() {
    let fake = FakeServer::new();
    let (first, address, _) = registered(&fake, AccountSecurity::Password).await;
    let _ = first.core.logout().await;
    let device = lock_during(&fake, "/v1/auth/login", false);
    let error = login(&device, &address, PASSWORD).await.unwrap_err();
    assert!(matches!(error, CoreError::Locked), "{error}");
    let status = device.core.status().unwrap();
    assert!(!status.unlocked && !status.signed_in);
    login(&device, &address, PASSWORD).await.unwrap();
}

/// A secret key account leaving that mode, where the answer got lost. Rule 5 of Issuing
/// credentials says that signing in settles it, so it has to work either way.
#[tokio::test]
async fn signing_in_settles_a_lost_answer_when_leaving_secret_key_mode() {
    let fake = FakeServer::new();
    let (app, address, _) = registered(&fake, AccountSecurity::PasswordAndSecretKey).await;
    let pending = app
        .core
        .prepare_password_change(
            PASSWORD.to_owned(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::Password,
        )
        .await
        .unwrap();
    fake.lose_response_to(CHANGE_PASSWORD);
    let error = app
        .core
        .complete_password_change(pending)
        .await
        .err()
        .unwrap();
    assert!(matches!(error, CoreError::CredentialChangeUnknown { .. }));
    let _ = app.core.logout().await;

    login(&app, &address, NEW_PASSWORD).await.unwrap();
    assert!(
        !app.secrets
            .0
            .lock()
            .unwrap()
            .keys()
            .any(|key| key.starts_with("secret_key."))
    );
    assert_eq!(
        app.core.status().unwrap().security,
        Some(AccountSecurity::Password)
    );
}

#[tokio::test]
async fn a_change_that_never_arrived_leaves_the_old_credentials_working() {
    let fake = FakeServer::new();
    let (app, address, _) = registered(&fake, AccountSecurity::PasswordAndSecretKey).await;
    let pending = app
        .core
        .prepare_password_change(
            PASSWORD.to_owned(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::Password,
        )
        .await
        .unwrap();
    fake.lose_request_to(CHANGE_PASSWORD);
    let error = app
        .core
        .complete_password_change(pending)
        .await
        .err()
        .unwrap();
    assert!(matches!(error, CoreError::CredentialChangeUnknown { .. }));
    let _ = app.core.logout().await;

    login(&app, &address, PASSWORD).await.unwrap();
    assert!(
        app.secrets
            .0
            .lock()
            .unwrap()
            .keys()
            .any(|key| key.starts_with("secret_key."))
    );
}

#[tokio::test]
async fn signing_in_settles_a_lost_answer_when_recovering_into_password_mode() {
    let fake = FakeServer::new();
    let (app, address, issued) = registered(&fake, AccountSecurity::PasswordAndSecretKey).await;
    let recovery = app
        .core
        .begin_recovery(address.clone(), issued.recovery_code.clone())
        .await
        .unwrap();
    app.core
        .prepare_recovery(
            recovery.clone(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::Password,
        )
        .await
        .unwrap();
    fake.lose_response_to(RECOVER_COMPLETE);
    let error = app.core.complete_recovery(recovery).await.err().unwrap();
    assert!(matches!(error, CoreError::CredentialChangeUnknown { .. }));
    let _ = app.core.logout().await;

    login(&app, &address, NEW_PASSWORD).await.unwrap();
    assert!(
        !app.secrets
            .0
            .lock()
            .unwrap()
            .keys()
            .any(|key| key.starts_with("secret_key."))
    );
}

/// The exception must not become a way to talk a device out of its key.
#[tokio::test]
async fn a_server_clearing_the_flag_does_not_get_a_keyless_login() {
    let fake = FakeServer::new();
    let (app, address, _) = registered(&fake, AccountSecurity::PasswordAndSecretKey).await;
    let _ = app.core.logout().await;
    let real = fake.requests();
    let body = real
        .iter()
        .find(|request| request.path.ends_with("/v1/auth/register"))
        .unwrap();
    let mut kdf: serde_json::Value = serde_json::from_str(&body.body).unwrap();
    kdf["kdf"]["secret_key"] = json!(false);
    fake.override_prelogin(Some(kdf["kdf"].clone()));
    let error = login(&app, &address, PASSWORD).await.unwrap_err();
    assert!(matches!(error, CoreError::KdfChanged), "{error}");
}

#[tokio::test]
async fn a_failed_live_sync_says_which_failure_it_was() {
    let fake = FakeServer::new();
    let (app, _, _) = registered(&fake, AccountSecurity::Password).await;
    fake.fail_next(403, "forbidden", None);
    let delegate = Arc::new(Delegate::default());
    app.core.start_live(delegate.clone());
    wait_until(|| !delegate.failed.lock().unwrap().is_empty()).await;
    app.core.stop_live();
    assert_eq!(delegate.failed.lock().unwrap()[0], "forbidden");
}

#[tokio::test]
async fn an_item_that_is_not_base64_is_refused_and_the_rest_load() {
    let fake = FakeServer::new();
    let (first, email, _) = registered(&fake, AccountSecurity::Password).await;
    let id = first.core.save_host(new_host("broken", "h", 22)).unwrap();
    first.core.save_host(new_host("good", "h", 22)).unwrap();
    first.core.sync_now().await.unwrap();
    let vault = fake.only_vault();
    fake.tamper_item(&vault, &id.parse().unwrap(), false, "AB");

    let second = app(&fake);
    login(&second, &email, PASSWORD).await.unwrap();
    let summary = second.core.sync_now().await.unwrap();
    assert_eq!(summary.tampered_refused, 1);
    let labels: Vec<String> = second
        .core
        .list_hosts()
        .unwrap()
        .into_iter()
        .map(|host| host.label)
        .collect();
    assert!(labels.contains(&"good".to_owned()));
    assert!(!labels.contains(&"broken".to_owned()));
}

struct Prompt {
    allow: AtomicBool,
    asked: Mutex<Vec<PresentedHostKey>>,
}

impl Prompt {
    fn allowing() -> Arc<Self> {
        Arc::new(Self {
            allow: AtomicBool::new(true),
            asked: Mutex::new(Vec::new()),
        })
    }
}

#[async_trait]
impl HostKeyVerifier for Prompt {
    async fn confirm_new_host(&self, key: PresentedHostKey) -> bool {
        self.asked.lock().unwrap().push(key);
        self.allow.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
struct Terminal {
    output: Mutex<Vec<u8>>,
    closed: Mutex<Option<Option<u32>>>,
}

impl TerminalDelegate for Terminal {
    fn on_output(&self, bytes: Vec<u8>) {
        self.output.lock().unwrap().extend(bytes);
    }
    fn on_closed(&self, exit_status: Option<u32>) {
        *self.closed.lock().unwrap() = Some(exit_status);
    }
}

#[derive(Default)]
struct Transfer(Mutex<Vec<(u64, Option<u64>)>>);

impl TransferDelegate for Transfer {
    fn on_progress(&self, done_bytes: u64, total_bytes: Option<u64>) {
        self.0.lock().unwrap().push((done_bytes, total_bytes));
    }
}

/// Plays the user at auth prompts, through the same trait a host app implements. Running
/// out of script is a cancellation.
#[derive(Default)]
struct Asker {
    script: Mutex<VecDeque<Vec<&'static str>>>,
    asked: Mutex<Vec<AuthPromptRequest>>,
}

impl Asker {
    fn silent() -> Arc<Self> {
        Arc::default()
    }

    fn typing(script: Vec<Vec<&'static str>>) -> Arc<Self> {
        Arc::new(Self {
            script: Mutex::new(script.into()),
            asked: Mutex::default(),
        })
    }

    fn asked(&self) -> Vec<AuthPromptRequest> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait]
impl AuthPrompter for Asker {
    async fn prompt(&self, request: AuthPromptRequest) -> AuthPromptResponse {
        self.asked.lock().unwrap().push(request);
        match self.script.lock().unwrap().pop_front() {
            Some(values) => AuthPromptResponse::Answers {
                values: values.into_iter().map(str::to_owned).collect(),
            },
            None => AuthPromptResponse::Cancelled,
        }
    }
}

#[async_trait]
impl HostKeyVerifier for Parked {
    async fn confirm_new_host(&self, _key: PresentedHostKey) -> bool {
        self.park().await
    }
}

#[async_trait]
impl AuthPrompter for Parked {
    async fn prompt(&self, _request: AuthPromptRequest) -> AuthPromptResponse {
        self.park().await
    }
}

/// A vault with a host at `server` whose identity holds exactly these.
async fn app_with_identity(
    fake: &FakeServer,
    server: &TestServer,
    key: Option<&str>,
    password: Option<&str>,
) -> (App, String) {
    let app = app(fake);
    app.core.create_local_vault().await.unwrap();
    let mut saved = identity("fixture", USER, password);
    if let Some(name) = key {
        let private_openssh = fixture(name);
        let facts = inspect_ssh_key(private_openssh.clone(), None).unwrap();
        let id = app
            .core
            .save_ssh_key(SshKeyRecord {
                id: None,
                label: name.to_owned(),
                algorithm: facts.algorithm,
                public_openssh: facts.public_openssh,
                private_openssh,
                passphrase: None,
                fingerprint_sha256: facts.fingerprint_sha256,
                certificate_openssh: None,
                read_only: false,
                extra_json: String::new(),
            })
            .unwrap();
        saved.ssh_key_id = Some(id);
    }
    let identity_id = app.core.save_identity(saved).unwrap();
    let mut host = new_host("fixture", "127.0.0.1", server.address.port());
    host.identity_id = Some(identity_id);
    let host_id = app.core.save_host(host).unwrap();
    (app, host_id)
}

async fn app_with_host(fake: &FakeServer, server: &TestServer) -> (App, String) {
    let app = app(fake);
    app.core.create_local_vault().await.unwrap();
    let identity_id = app
        .core
        .save_identity(identity("fixture", USER, Some(SSH_PASSWORD)))
        .unwrap();
    let mut host = new_host("fixture", "127.0.0.1", server.address.port());
    host.identity_id = Some(identity_id);
    let host_id = app.core.save_host(host).unwrap();
    (app, host_id)
}

#[tokio::test]
async fn ssh_through_the_vault_with_tofu_terminal_sftp_and_forwarding() {
    let fake = FakeServer::new();
    let server = TestServer::start("host_a").await;
    let (app, host_id) = app_with_host(&fake, &server).await;

    let prompt = Prompt::allowing();
    let connection = app
        .core
        .connect_host(
            host_id.clone(),
            prompt.clone(),
            Asker::silent(),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    assert_eq!(prompt.asked.lock().unwrap().len(), 1);
    let known = app.core.list_known_hosts().unwrap();
    assert_eq!(
        known.len(),
        1,
        "the accepted key is a vault item, so it syncs"
    );
    assert!(!known[0].first_seen_at.is_empty());

    // Terminal.
    let terminal = Arc::new(Terminal::default());
    let session = connection
        .open_terminal(80, 24, None, terminal.clone(), CancelHandle::new())
        .await
        .unwrap();
    session.write(b"ping from swift\n".to_vec()).await.unwrap();
    wait_until(|| {
        let output = terminal.output.lock().unwrap();
        output.windows(9).any(|window| window == b"ping from")
    })
    .await;
    session.resize(100, 30).await.unwrap();
    wait_until(|| server.observed().resizes == vec![(100, 30)]).await;
    session.write(b"exit\n".to_vec()).await.unwrap();
    wait_until(|| terminal.closed.lock().unwrap().is_some()).await;
    assert_eq!(*terminal.closed.lock().unwrap(), Some(Some(7)));

    // SFTP.
    let sftp = connection.open_sftp(CancelHandle::new()).await.unwrap();
    let local = tempfile::tempdir().unwrap();
    let source = local.path().join("up.txt");
    std::fs::write(&source, vec![7u8; 100_000]).unwrap();
    let transfer = Arc::new(Transfer::default());
    let sent = sftp
        .upload(
            source.to_str().unwrap().to_owned(),
            "/up.txt".to_owned(),
            Some(transfer.clone()),
            None,
        )
        .await
        .unwrap();
    assert_eq!(sent, 100_000);
    assert_eq!(
        transfer.0.lock().unwrap().last(),
        Some(&(100_000, Some(100_000)))
    );
    let names: Vec<String> = sftp
        .list("/".to_owned())
        .await
        .unwrap()
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert_eq!(names, ["up.txt"]);

    let cancel = CancelHandle::new();
    cancel.cancel();
    let target = local.path().join("down.txt");
    let cancelled = sftp
        .download(
            "/up.txt".to_owned(),
            target.to_str().unwrap().to_owned(),
            None,
            Some(cancel),
        )
        .await;
    assert!(matches!(cancelled, Err(CoreError::Cancelled)));

    // Forwarding, including a saved item.
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    let forward = connection
        .forward_local("127.0.0.1".to_owned(), 0, "127.0.0.1".to_owned(), dest_port)
        .await
        .unwrap();
    assert_ne!(forward.port(), 0);
    let mut stream = TcpStream::connect(("127.0.0.1", forward.port()))
        .await
        .unwrap();
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        stream.write_all(b"hi").await.unwrap();
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"hi");
    }
    forward.stop().await.unwrap();
    let dynamic = connection
        .forward_dynamic("127.0.0.1".to_owned(), 0)
        .await
        .unwrap();
    assert_ne!(dynamic.port(), 0);
    let remote = connection
        .forward_remote("127.0.0.1".to_owned(), 0, "127.0.0.1".to_owned(), dest_port)
        .await
        .unwrap();
    assert_ne!(remote.port(), 0);

    connection.close().await.unwrap();
}

#[tokio::test]
async fn saved_forward_items_start_from_a_connection() {
    let fake = FakeServer::new();
    let server = TestServer::start("host_a").await;
    let (app, host_id) = app_with_host(&fake, &server).await;
    let forward_id = app
        .core
        .save_port_forward(PortForwardRecord {
            id: None,
            label: "socks".to_owned(),
            host_id: host_id.clone(),
            kind: "dynamic".to_owned(),
            bind_address: "127.0.0.1".to_owned(),
            bind_port: 0,
            dest_address: None,
            dest_port: None,
            read_only: false,
            extra_json: String::new(),
        })
        .unwrap();
    let connection = app
        .core
        .connect_host(
            host_id,
            Prompt::allowing(),
            Asker::silent(),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    let forward = connection.start_saved_forward(forward_id).await.unwrap();
    assert_ne!(forward.port(), 0);
    forward.stop().await.unwrap();
    connection.close().await.unwrap();
}

#[tokio::test]
async fn identity_falls_back_to_the_group_default_up_the_tree() {
    let fake = FakeServer::new();
    let server = TestServer::start("host_a").await;
    let app = app(&fake);
    app.core.create_local_vault().await.unwrap();
    let identity_id = app
        .core
        .save_identity(identity("shared", USER, Some(SSH_PASSWORD)))
        .unwrap();
    let parent = app
        .core
        .save_group(GroupRecord {
            id: None,
            name: "parent".to_owned(),
            parent_id: None,
            default_identity_id: Some(identity_id),
            read_only: false,
            extra_json: String::new(),
        })
        .unwrap();
    let child = app
        .core
        .save_group(GroupRecord {
            id: None,
            name: "child".to_owned(),
            parent_id: Some(parent),
            default_identity_id: None,
            read_only: false,
            extra_json: String::new(),
        })
        .unwrap();
    let mut host = new_host("grouped", "127.0.0.1", server.address.port());
    host.group_id = Some(child);
    let host_id = app.core.save_host(host).unwrap();
    let connection = app
        .core
        .connect_host(
            host_id,
            Prompt::allowing(),
            Asker::silent(),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    connection.close().await.unwrap();

    // A dangling reference counts as unset.
    let mut orphan = new_host("orphan", "127.0.0.1", server.address.port());
    orphan.identity_id = Some(netkitty_crypto::random_uuid().unwrap().to_string());
    let orphan_id = app.core.save_host(orphan).unwrap();
    assert!(matches!(
        app.core
            .connect_host(
                orphan_id,
                Prompt::allowing(),
                Asker::silent(),
                CancelHandle::new()
            )
            .await,
        Err(CoreError::NoIdentity)
    ));
}

#[tokio::test]
async fn a_rate_limited_sync_is_a_result_and_not_an_error() {
    let fake = FakeServer::new();
    let (app, _, _) = registered(&fake, AccountSecurity::Password).await;
    fake.fail_next(429, "rate_limited", Some(9));
    let summary = app.core.sync_now().await.unwrap();
    assert!(summary.rate_limited);
    assert_eq!(summary.retry_after_secs, Some(9));
    assert!(!app.core.sync_now().await.unwrap().rate_limited);
}

async fn login(app: &App, email: &str, password: &str) -> Result<(), CoreError> {
    app.core
        .login(email.to_owned(), password.to_owned(), None)
        .await
}

async fn change_password(app: &App, current: &str, new: &str) -> Result<(), CoreError> {
    let pending = app
        .core
        .prepare_password_change(
            current.to_owned(),
            new.to_owned(),
            AccountSecurity::Password,
        )
        .await?;
    app.core.complete_password_change(pending).await.map(|_| ())
}

/// The parameters are what a server would change to get a cheaper `auth_key`, so the check
/// has to come before one is made, and signing out must not forget them.
#[tokio::test]
async fn a_changed_kdf_is_refused_before_any_auth_key_goes_out() {
    let fake = FakeServer::new();
    let (app, email, _) = registered(&fake, AccountSecurity::Password).await;
    app.core.logout().await.unwrap();
    fake.clear_requests();

    fake.override_prelogin(Some(json!({
        "alg": "argon2id", "m_kib": 65536, "t": 3, "p": 1,
        "salt": "AAAAAAAAAAAAAAAAAAAAAA", "secret_key": false,
    })));
    let error = login(&app, &email, PASSWORD).await.unwrap_err();
    assert!(matches!(error, CoreError::KdfChanged), "{error}");
    assert!(
        !fake
            .requests()
            .iter()
            .any(|request| request.path.ends_with("/v1/auth/login"))
    );

    fake.override_prelogin(None);
    login(&app, &email, PASSWORD).await.unwrap();
}

#[tokio::test]
async fn a_password_changed_elsewhere_takes_the_users_word() {
    let fake = FakeServer::new();
    let (first, email, _) = registered(&fake, AccountSecurity::Password).await;
    first.core.logout().await.unwrap();

    let second = app(&fake);
    login(&second, &email, PASSWORD).await.unwrap();
    change_password(&second, PASSWORD, NEW_PASSWORD)
        .await
        .unwrap();

    let error = login(&first, &email, NEW_PASSWORD).await.unwrap_err();
    assert!(matches!(error, CoreError::KdfChanged), "{error}");
    first.core.accept_kdf_change().unwrap();
    login(&first, &email, NEW_PASSWORD).await.unwrap();

    first.core.logout().await.unwrap();
    login(&first, &email, NEW_PASSWORD).await.unwrap();
}

#[tokio::test]
async fn accepting_a_kdf_change_does_not_lift_the_bounds() {
    let fake = FakeServer::new();
    let (app, email, _) = registered(&fake, AccountSecurity::Password).await;
    app.core.logout().await.unwrap();
    fake.override_prelogin(Some(json!({
        "alg": "argon2id", "m_kib": 32768, "t": 2, "p": 1,
        "salt": "AAAAAAAAAAAAAAAAAAAAAA", "secret_key": false,
    })));
    app.core.accept_kdf_change().unwrap();
    let error = login(&app, &email, PASSWORD).await.unwrap_err();
    assert!(matches!(error, CoreError::KdfRejected { .. }), "{error}");
}

#[tokio::test]
async fn this_devices_own_password_change_needs_no_confirmation() {
    let fake = FakeServer::new();
    let (app, email, _) = registered(&fake, AccountSecurity::Password).await;
    change_password(&app, PASSWORD, NEW_PASSWORD).await.unwrap();
    let _ = app.core.logout().await;
    login(&app, &email, NEW_PASSWORD).await.unwrap();
}

/// A lost answer leaves the device not knowing, so what it sent has to count already.
#[tokio::test]
async fn a_password_change_with_a_lost_answer_needs_no_confirmation() {
    let fake = FakeServer::new();
    let (app, email, _) = registered(&fake, AccountSecurity::Password).await;
    fake.lose_response_to(CHANGE_PASSWORD);
    let error = change_password(&app, PASSWORD, NEW_PASSWORD)
        .await
        .unwrap_err();
    assert!(
        matches!(error, CoreError::CredentialChangeUnknown { .. }),
        "{error}"
    );
    let _ = app.core.logout().await;
    login(&app, &email, NEW_PASSWORD).await.unwrap();
}

#[tokio::test]
async fn this_devices_own_recovery_needs_no_confirmation() {
    let fake = FakeServer::new();
    let (app, email, registered) = registered(&fake, AccountSecurity::Password).await;
    let _ = app.core.logout().await;
    let recovery = app
        .core
        .begin_recovery(email.clone(), registered.recovery_code.clone())
        .await
        .unwrap();
    app.core
        .prepare_recovery(
            recovery.clone(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::Password,
        )
        .await
        .unwrap();
    app.core.complete_recovery(recovery).await.unwrap();
    let _ = app.core.logout().await;
    login(&app, &email, NEW_PASSWORD).await.unwrap();
}

#[tokio::test]
async fn a_host_pinned_in_the_vault_stays_pinned_under_another_case() {
    let fake = FakeServer::new();
    let server = TestServer::start("host_a").await;
    let (app, _, _) = registered(&fake, AccountSecurity::Password).await;
    let port = server.address.port();
    let details = |host: &str| DirectConnection {
        host: host.to_owned(),
        password: Some(SSH_PASSWORD.to_owned()),
        ..direct_to(port)
    };

    let first = Prompt::allowing();
    let connection = app
        .core
        .connect_direct(
            details("LocalHost"),
            first.clone(),
            Asker::silent(),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    connection.close().await.unwrap();
    assert_eq!(first.asked.lock().unwrap().len(), 1);
    assert_eq!(app.core.list_known_hosts().unwrap()[0].host, "localhost");

    let second = Prompt::allowing();
    let connection = app
        .core
        .connect_direct(
            details("LOCALHOST"),
            second.clone(),
            Asker::silent(),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    connection.close().await.unwrap();
    assert!(
        second.asked.lock().unwrap().is_empty(),
        "no first-use prompt"
    );
    assert_eq!(app.core.list_known_hosts().unwrap().len(), 1);
}

#[tokio::test]
async fn a_changed_host_key_is_blocked_until_replaced_explicitly() {
    let fake = FakeServer::new();
    let first_server = TestServer::start("host_a").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    // Serve host_a on one port, trust it, then serve host_b on that same port.
    let (app, _) = app_with_host(&fake, &first_server).await;
    let identity_id = app.core.list_identities().unwrap()[0].id.clone();
    let mut host = new_host("target", "127.0.0.1", port);
    host.identity_id = identity_id;
    let host_id = app.core.save_host(host).unwrap();

    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let _server_a = TestServer::on_listener(listener, "host_a").await;
    let prompt = Prompt::allowing();
    let connection = app
        .core
        .connect_host(
            host_id.clone(),
            prompt.clone(),
            Asker::silent(),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    connection.close().await.unwrap();
    assert_eq!(prompt.asked.lock().unwrap().len(), 1);

    let swapped = {
        let replacement = TestServer::start("host_b").await;
        let mut known = app.core.list_known_hosts().unwrap().remove(0);
        known.port = replacement.address.port();
        (replacement, known)
    };
    let (replacement, known) = swapped;
    let mut moved = app.core.list_hosts().unwrap();
    let mut host = moved.remove(moved.iter().position(|h| h.label == "target").unwrap());
    host.port = replacement.address.port();
    app.core.save_host(host).unwrap();
    app.core
        .replace_known_host(PresentedHostKey {
            host: known.host.clone(),
            port: known.port,
            algorithm: known.algorithm.clone(),
            public_key: known.public_key.clone(),
            fingerprint_sha256: known.fingerprint_sha256.clone(),
            jump_index: None,
        })
        .unwrap();

    let prompt = Prompt::allowing();
    let error = app
        .core
        .connect_host(
            host_id.clone(),
            prompt.clone(),
            Asker::silent(),
            CancelHandle::new(),
        )
        .await
        .err()
        .unwrap();
    let CoreError::HostKeyChanged {
        trusted_fingerprints,
        presented,
        ..
    } = error
    else {
        panic!("expected a changed key, got {error}");
    };
    assert_eq!(trusted_fingerprints, vec![known.fingerprint_sha256.clone()]);
    assert_ne!(presented.fingerprint_sha256, known.fingerprint_sha256);
    assert!(prompt.asked.lock().unwrap().is_empty());

    app.core.replace_known_host(presented).unwrap();
    let connection = app
        .core
        .connect_host(
            host_id,
            prompt.clone(),
            Asker::silent(),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    connection.close().await.unwrap();
    assert!(prompt.asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn deleting_the_account_keeps_the_vault_and_it_can_register_again() {
    let fake = FakeServer::new();
    let first = app(&fake);
    let address = email();
    register(
        &first.core,
        address.clone(),
        PASSWORD.to_owned(),
        AccountSecurity::Password,
        None,
    )
    .await
    .unwrap();
    first.core.save_host(new_host("kept", "h", 22)).unwrap();
    first.core.sync_now().await.unwrap();

    first
        .core
        .delete_account(PASSWORD.to_owned())
        .await
        .unwrap();
    let status = first.core.status().unwrap();
    assert!(!status.signed_in);
    assert_eq!(status.pending_items, 1, "everything uploads again");
    assert_eq!(first.core.list_hosts().unwrap().len(), 1);

    register(
        &first.core,
        email(),
        PASSWORD.to_owned(),
        AccountSecurity::Password,
        None,
    )
    .await
    .unwrap();
    assert_eq!(first.core.sync_now().await.unwrap().pushed, 1);
}

#[tokio::test]
async fn removing_the_vault_clears_keys_and_database() {
    let fake = FakeServer::new();
    let first = app(&fake);
    first.core.create_local_vault().await.unwrap();
    first.core.remove_vault_from_device().await.unwrap();
    assert!(!first.core.status().unwrap().has_vault);
    assert!(
        first
            .secrets
            .get("account_key".to_owned())
            .unwrap()
            .is_none()
    );
    first.core.create_local_vault().await.unwrap();
}

#[tokio::test]
async fn server_url_can_change_only_while_signed_out() {
    let fake = FakeServer::new();
    let first = app(&fake);
    assert_eq!(default_server_url(), "https://api.netkitty.dev");
    let info = first
        .core
        .set_server_url("https://other.test".to_owned(), false)
        .await
        .unwrap();
    assert_eq!(info.url, "https://other.test");
    assert_eq!(
        first.core.status().unwrap().server_url,
        "https://other.test"
    );
    assert!(matches!(
        first
            .core
            .set_server_url("http://plain.test".to_owned(), false)
            .await,
        Err(CoreError::InvalidServerUrl { .. })
    ));

    register(
        &first.core,
        email(),
        PASSWORD.to_owned(),
        AccountSecurity::Password,
        None,
    )
    .await
    .unwrap();
    assert!(matches!(
        first
            .core
            .set_server_url("https://third.test".to_owned(), false)
            .await,
        Err(CoreError::InvalidInput { .. })
    ));
}

#[tokio::test]
async fn registering_after_sign_out_stops_before_the_network_until_the_vault_is_removed() {
    let fake = FakeServer::new();
    let first = app(&fake);
    let register = |address: String| {
        let core = first.core.clone();
        async move {
            register(
                &core,
                address,
                PASSWORD.to_owned(),
                AccountSecurity::Password,
                None,
            )
            .await
        }
    };
    register(email()).await.unwrap();
    first.core.save_host(new_host("old", "h", 22)).unwrap();
    first.core.sync_now().await.unwrap();

    // Signed in, and then signed out: both are the same one path for the UI.
    fake.clear_requests();
    assert!(matches!(
        register(email()).await,
        Err(CoreError::LocalVaultExists)
    ));
    first.core.logout().await.unwrap();
    fake.clear_requests();
    assert!(matches!(
        register(email()).await,
        Err(CoreError::LocalVaultExists)
    ));
    assert!(fake.requests().is_empty(), "nothing reached the server");
    assert_eq!(first.core.list_hosts().unwrap().len(), 1, "nothing changed");

    first.core.remove_vault_from_device().await.unwrap();
    register(email()).await.unwrap();
    let status = first.core.status().unwrap();
    assert!(status.signed_in);
    assert!(first.core.list_hosts().unwrap().is_empty(), "no merging");
}

#[tokio::test]
async fn a_local_vault_that_never_had_an_account_can_still_register() {
    let fake = FakeServer::new();
    let first = app(&fake);
    first.core.create_local_vault().await.unwrap();
    first.core.save_host(new_host("mine", "h", 22)).unwrap();
    register(
        &first.core,
        email(),
        PASSWORD.to_owned(),
        AccountSecurity::Password,
        None,
    )
    .await
    .unwrap();
    assert_eq!(first.core.sync_now().await.unwrap().pushed, 1);
}

#[tokio::test]
async fn keyboard_interactive_rounds_reach_the_prompter() {
    let fake = FakeServer::new();
    let policy = AuthPolicy::interactive(vec![
        Round {
            name: "PAM",
            instructions: "Sign in",
            prompts: vec![("Password: ", false, SSH_PASSWORD)],
        },
        Round::asking("Code: ", true, "123"),
    ]);
    let server = TestServer::start_with("host_a", policy).await;
    let (app, host_id) = app_with_identity(&fake, &server, None, None).await;
    let asker = Asker::typing(vec![vec![SSH_PASSWORD], vec!["123"]]);

    let connection = app
        .core
        .connect_host(
            host_id,
            Prompt::allowing(),
            asker.clone(),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    connection.close().await.unwrap();

    let asked = asker.asked();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0].kind, AuthPromptKind::KeyboardInteractive);
    assert_eq!(asked[0].name, "PAM");
    assert_eq!(asked[0].instructions, "Sign in");
    assert_eq!(asked[0].username, USER);
    assert_eq!(
        asked[1].fields,
        vec![AuthPromptField {
            text: "Code: ".to_owned(),
            echo: true
        }]
    );
}

#[tokio::test]
async fn an_identity_with_no_saved_secret_gets_a_password_prompt() {
    let fake = FakeServer::new();
    let server = TestServer::start("host_a").await;
    let (app, host_id) = app_with_identity(&fake, &server, None, None).await;
    let asker = Asker::typing(vec![vec![SSH_PASSWORD]]);

    let connection = app
        .core
        .connect_host(
            host_id,
            Prompt::allowing(),
            asker.clone(),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    connection.close().await.unwrap();
    assert_eq!(asker.asked()[0].kind, AuthPromptKind::Password);
}

#[tokio::test]
async fn cancelling_a_prompt_is_its_own_error() {
    let fake = FakeServer::new();
    let server = TestServer::start("host_a").await;
    let (app, host_id) = app_with_identity(&fake, &server, None, None).await;

    assert!(matches!(
        app.core
            .connect_host(
                host_id,
                Prompt::allowing(),
                Asker::silent(),
                CancelHandle::new()
            )
            .await,
        Err(CoreError::AuthCancelled)
    ));
}

#[tokio::test]
async fn a_rejected_key_falls_back_to_the_saved_password() {
    let fake = FakeServer::new();
    let policy = AuthPolicy {
        reject_keys: true,
        ..AuthPolicy::default()
    };
    let server = TestServer::start_with("host_a", policy).await;
    let (app, host_id) =
        app_with_identity(&fake, &server, Some("id_ed25519"), Some(SSH_PASSWORD)).await;
    let asker = Asker::silent();

    let connection = app
        .core
        .connect_host(
            host_id,
            Prompt::allowing(),
            asker.clone(),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    connection.close().await.unwrap();
    assert!(asker.asked().is_empty());
}

#[tokio::test]
async fn partial_success_runs_both_steps_from_a_saved_identity() {
    let fake = FakeServer::new();
    let policy = AuthPolicy {
        rounds: vec![Round::asking("Code: ", false, "123")],
        required: vec![MethodKind::PublicKey, MethodKind::KeyboardInteractive],
        ..AuthPolicy::offering(&[MethodKind::PublicKey])
    };
    let server = TestServer::start_with("host_a", policy).await;
    let (app, host_id) = app_with_identity(&fake, &server, Some("id_ed25519"), None).await;

    let connection = app
        .core
        .connect_host(
            host_id,
            Prompt::allowing(),
            Asker::typing(vec![vec!["123"]]),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    connection.close().await.unwrap();
}

#[tokio::test]
async fn when_every_method_fails_the_error_lists_them() {
    let fake = FakeServer::new();
    let policy = AuthPolicy {
        reject_keys: true,
        rounds: vec![Round::asking("Password: ", false, SSH_PASSWORD)],
        ..AuthPolicy::offering(&[
            MethodKind::PublicKey,
            MethodKind::Password,
            MethodKind::KeyboardInteractive,
        ])
    };
    let server = TestServer::start_with("host_a", policy).await;
    let (app, host_id) =
        app_with_identity(&fake, &server, Some("id_ed25519"), Some("saved-secret")).await;
    let asker = Asker::typing(vec![vec!["typed-secret"]]);

    let error = app
        .core
        .connect_host(host_id, Prompt::allowing(), asker, CancelHandle::new())
        .await
        .err()
        .unwrap();
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains("saved-secret") && !shown.contains("typed-secret"));
    match error {
        CoreError::AuthFailed {
            attempted,
            offered,
            key_unusable,
        } => {
            let all = vec![
                SshAuthKind::PublicKey,
                SshAuthKind::Password,
                SshAuthKind::KeyboardInteractive,
            ];
            assert_eq!(attempted, all);
            assert_eq!(offered.len(), 3);
            assert!(!key_unusable);
        }
        other => panic!("{other}"),
    }
}

#[tokio::test]
async fn quick_connect_needs_no_saved_secret() {
    let fake = FakeServer::new();
    let server = TestServer::start_with(
        "host_a",
        AuthPolicy::interactive(vec![Round::asking("Password: ", false, SSH_PASSWORD)]),
    )
    .await;
    let app = app(&fake);
    app.core.create_local_vault().await.unwrap();
    let details = DirectConnection {
        host: "127.0.0.1".to_owned(),
        port: server.address.port(),
        username: USER.to_owned(),
        password: None,
        private_openssh: None,
        passphrase: None,
        keepalive_secs: None,
        jump_host_ids: vec![],
        agent_forwarding: false,
        proxy: None,
    };

    let connection = app
        .core
        .connect_direct(
            details,
            Prompt::allowing(),
            Asker::typing(vec![vec![SSH_PASSWORD]]),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    connection.close().await.unwrap();
}

fn direct_to(port: u16) -> DirectConnection {
    DirectConnection {
        host: "127.0.0.1".to_owned(),
        port,
        username: USER.to_owned(),
        password: None,
        private_openssh: None,
        passphrase: None,
        keepalive_secs: None,
        jump_host_ids: vec![],
        agent_forwarding: false,
        proxy: None,
    }
}

const PROMPTLY: Duration = Duration::from_secs(2);

/// Cancels, and checks that the call ends right away as `Cancelled`.
async fn cancel_and_expect_return<F>(cancel: &CancelHandle, call: F)
where
    F: Future<Output = Result<Arc<SshConnection>, CoreError>>,
{
    cancel.cancel();
    let result = tokio::time::timeout(PROMPTLY, call)
        .await
        .expect("the call must return soon after cancelling");
    assert!(matches!(result, Err(CoreError::Cancelled)));
}

#[tokio::test]
async fn a_cancelled_handle_opens_no_socket_and_outranks_every_other_error() {
    let fake = FakeServer::new();
    let tap = Tap::silent(b"").await;
    let app = app(&fake);
    app.core.create_local_vault().await.unwrap();
    let cancel = CancelHandle::new();
    cancel.cancel();

    assert!(matches!(
        app.core
            .connect_direct(
                direct_to(tap.port),
                Prompt::allowing(),
                Asker::silent(),
                cancel.clone()
            )
            .await,
        Err(CoreError::Cancelled)
    ));
    assert!(matches!(
        app.core
            .connect_host(
                "not an id".to_owned(),
                Prompt::allowing(),
                Asker::silent(),
                cancel.clone()
            )
            .await,
        Err(CoreError::Cancelled)
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(tap.accepted(), 0);
}

#[tokio::test]
async fn cancelling_a_connect_to_a_silent_server_releases_the_foreign_objects() {
    let fake = FakeServer::new();
    let tap = Tap::silent(b"SSH-2.0-OpenSSH_9.9\r\n").await;
    let app = app(&fake);
    app.core.create_local_vault().await.unwrap();
    let cancel = CancelHandle::new();
    let verifier = Prompt::allowing();
    let asker = Asker::silent();
    let core = app.core.clone();
    let details = direct_to(tap.port);
    let (held_verifier, held_asker, held_cancel) =
        (verifier.clone(), asker.clone(), cancel.clone());
    let call = tokio::spawn(async move {
        core.connect_direct(details, held_verifier, held_asker, held_cancel)
            .await
    });
    tap.wait_for_client().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    cancel_and_expect_return(&cancel, async { call.await.unwrap() }).await;
    tap.wait_for_hang_up().await;
    wait_until(|| Arc::strong_count(&verifier) == 1).await;
    wait_until(|| Arc::strong_count(&asker) == 1).await;
}

#[tokio::test]
async fn cancelling_interrupts_the_verifier_call_through_a_saved_host() {
    let fake = FakeServer::new();
    let server = TestServer::start("host_a").await;
    let (app, host_id) = app_with_identity(&fake, &server, None, Some(SSH_PASSWORD)).await;
    let cancel = CancelHandle::new();
    let parked = Arc::new(Parked::default());
    let core = app.core.clone();
    let (held_parked, held_cancel) = (parked.clone(), cancel.clone());
    let call = tokio::spawn(async move {
        core.connect_host(host_id, held_parked, Asker::silent(), held_cancel)
            .await
    });
    parked.wait_until_parked().await;

    cancel_and_expect_return(&cancel, async { call.await.unwrap() }).await;
    parked.wait_until_abandoned().await;
    wait_until(|| Arc::strong_count(&parked) == 1).await;
    assert!(
        app.core.list_known_hosts().unwrap().is_empty(),
        "an unanswered host key is not trusted"
    );
}

#[tokio::test]
async fn cancelling_interrupts_the_prompter_call() {
    let fake = FakeServer::new();
    let policy = AuthPolicy::interactive(vec![Round::asking("Code: ", false, "123")]);
    let server = TestServer::start_with("host_a", policy).await;
    let tap = Tap::relay(server.address).await;
    let app = app(&fake);
    app.core.create_local_vault().await.unwrap();
    let cancel = CancelHandle::new();
    let parked = Arc::new(Parked::default());
    let core = app.core.clone();
    let details = direct_to(tap.port);
    let (held_parked, held_cancel) = (parked.clone(), cancel.clone());
    let call = tokio::spawn(async move {
        core.connect_direct(details, Prompt::allowing(), held_parked, held_cancel)
            .await
    });
    parked.wait_until_parked().await;

    cancel_and_expect_return(&cancel, async { call.await.unwrap() }).await;
    parked.wait_until_abandoned().await;
    tap.wait_for_hang_up().await;
    wait_until(|| Arc::strong_count(&parked) == 1).await;
}

#[tokio::test]
async fn cancelling_after_the_connect_returned_changes_nothing() {
    let fake = FakeServer::new();
    let server = TestServer::start("host_a").await;
    let (app, host_id) = app_with_host(&fake, &server).await;
    let cancel = CancelHandle::new();
    let connection = app
        .core
        .connect_host(host_id, Prompt::allowing(), Asker::silent(), cancel.clone())
        .await
        .unwrap();

    cancel.cancel();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!connection.is_closed());
    connection.open_sftp(CancelHandle::new()).await.unwrap();
    connection.close().await.unwrap();
}

const NEW_PASSWORD: &str = "a brand new passphrase";

async fn registered(fake: &FakeServer, security: AccountSecurity) -> (App, String, Registered) {
    let first = app(fake);
    let address = email();
    let issued = register(
        &first.core,
        address.clone(),
        PASSWORD.to_owned(),
        security,
        None,
    )
    .await
    .unwrap();
    first.core.save_host(new_host("kept", "h", 22)).unwrap();
    first.core.sync_now().await.unwrap();
    (first, address, issued)
}

/// A new Mac: a local vault from the first run, and then "forgot password".
#[tokio::test]
async fn recovering_on_a_device_with_a_local_vault_stops_before_anything_changes() {
    let fake = FakeServer::new();
    let (_first, address, issued) = registered(&fake, AccountSecurity::PasswordAndSecretKey).await;
    let new_mac = app(&fake);
    new_mac.core.create_local_vault().await.unwrap();
    new_mac.core.save_host(new_host("local", "h", 22)).unwrap();

    assert!(matches!(
        new_mac
            .core
            .begin_recovery(address.clone(), issued.recovery_code.clone())
            .await,
        Err(CoreError::LocalVaultExists)
    ));
    assert_eq!(
        new_mac.core.list_hosts().unwrap().len(),
        1,
        "nothing changed"
    );

    new_mac.core.remove_vault_from_device().await.unwrap();
    let pending = new_mac
        .core
        .begin_recovery(address.clone(), issued.recovery_code.clone())
        .await
        .expect("the old code still works");
    let renewed = new_mac
        .core
        .prepare_recovery(
            pending.clone(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::PasswordAndSecretKey,
        )
        .await
        .unwrap();
    new_mac.core.complete_recovery(pending).await.unwrap();
    new_mac.core.sync_now().await.unwrap();
    assert_eq!(new_mac.core.list_hosts().unwrap()[0].label, "kept");

    // A third device gets in with what was shown, end to end.
    let third = app(&fake);
    third
        .core
        .login(address, NEW_PASSWORD.to_owned(), renewed.secret_key)
        .await
        .unwrap();
    third.core.sync_now().await.unwrap();
    assert_eq!(third.core.list_hosts().unwrap()[0].label, "kept");
}

#[tokio::test]
async fn a_local_vault_appearing_after_the_first_step_still_stops_the_commit() {
    let fake = FakeServer::new();
    let (_first, address, issued) = registered(&fake, AccountSecurity::Password).await;
    let new_mac = app(&fake);
    let pending = new_mac
        .core
        .begin_recovery(address.clone(), issued.recovery_code.clone())
        .await
        .unwrap();
    new_mac
        .core
        .prepare_recovery(
            pending.clone(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::Password,
        )
        .await
        .unwrap();
    new_mac.core.create_local_vault().await.unwrap();
    fake.clear_requests();

    assert!(matches!(
        new_mac.core.complete_recovery(pending.clone()).await,
        Err(CoreError::LocalVaultExists)
    ));
    assert!(fake.requests().is_empty(), "nothing reached the server");

    // The recovery survives, for the user to clear the way and go on.
    new_mac.core.remove_vault_from_device().await.unwrap();
    new_mac.core.complete_recovery(pending).await.unwrap();
    assert!(new_mac.core.status().unwrap().signed_in);
}

const BOTH_MODES: [AccountSecurity; 2] = [
    AccountSecurity::Password,
    AccountSecurity::PasswordAndSecretKey,
];

fn commit_bodies(fake: &FakeServer, path: &str) -> Vec<String> {
    fake.requests()
        .into_iter()
        .filter(|request| request.path.ends_with(path))
        .map(|request| request.body)
        .collect()
}

const RECOVER_COMPLETE: &str = "/v1/auth/recover/complete";
const CHANGE_PASSWORD: &str = "/v1/auth/change-password";

/// The server applied it and the answer was lost.
#[tokio::test]
async fn a_lost_recovery_answer_then_a_refused_retry_leaves_what_was_shown_in_force() {
    for security in BOTH_MODES {
        let fake = FakeServer::new();
        let (_first, address, issued) = registered(&fake, security).await;
        let new_mac = app(&fake);
        let pending = new_mac
            .core
            .begin_recovery(address.clone(), issued.recovery_code.clone())
            .await
            .unwrap();
        let renewed = new_mac
            .core
            .prepare_recovery(pending.clone(), NEW_PASSWORD.to_owned(), security)
            .await
            .unwrap();
        fake.clear_requests();
        fake.lose_response_to(RECOVER_COMPLETE);

        assert!(matches!(
            new_mac.core.complete_recovery(pending.clone()).await,
            Err(CoreError::CredentialChangeUnknown { may_retry: true })
        ));
        assert!(!new_mac.core.status().unwrap().signed_in);

        // New secrets now could replace the ones in force, so this has to refuse.
        assert!(matches!(
            new_mac
                .core
                .prepare_recovery(pending.clone(), "other".to_owned(), security)
                .await,
            Err(CoreError::CredentialChangeUnknown { may_retry: true })
        ));

        assert!(matches!(
            new_mac.core.complete_recovery(pending.clone()).await,
            Err(CoreError::CredentialChangeUnknown { may_retry: false })
        ));
        let bodies = commit_bodies(&fake, RECOVER_COMPLETE);
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0], bodies[1], "the same material, byte for byte");
        assert!(matches!(
            new_mac.core.complete_recovery(pending).await,
            Err(CoreError::InvalidInput { .. })
        ));

        // Exactly what the error tells the UI to do.
        new_mac
            .core
            .login(address.clone(), NEW_PASSWORD.to_owned(), renewed.secret_key)
            .await
            .unwrap();
        new_mac.core.sync_now().await.unwrap();
        assert_eq!(new_mac.core.list_hosts().unwrap()[0].label, "kept");

        // And the code that was shown is the live one, so nothing rotated twice.
        let later = app(&fake);
        later
            .core
            .begin_recovery(address, renewed.recovery_code)
            .await
            .unwrap();
    }
}

/// The server never saw it, so the single use token is still good.
#[tokio::test]
async fn a_recovery_that_never_arrived_goes_through_on_the_retry_with_the_same_secrets() {
    for security in BOTH_MODES {
        let fake = FakeServer::new();
        let (_first, address, issued) = registered(&fake, security).await;
        let new_mac = app(&fake);
        let pending = new_mac
            .core
            .begin_recovery(address.clone(), issued.recovery_code.clone())
            .await
            .unwrap();
        let renewed = new_mac
            .core
            .prepare_recovery(pending.clone(), NEW_PASSWORD.to_owned(), security)
            .await
            .unwrap();
        fake.lose_request_to(RECOVER_COMPLETE);

        assert!(matches!(
            new_mac.core.complete_recovery(pending.clone()).await,
            Err(CoreError::CredentialChangeUnknown { may_retry: true })
        ));
        new_mac.core.complete_recovery(pending).await.unwrap();
        assert!(new_mac.core.status().unwrap().signed_in);
        new_mac.core.sync_now().await.unwrap();
        assert_eq!(new_mac.core.list_hosts().unwrap()[0].label, "kept");

        let third = app(&fake);
        third
            .core
            .login(address.clone(), NEW_PASSWORD.to_owned(), renewed.secret_key)
            .await
            .unwrap();
        let later = app(&fake);
        later
            .core
            .begin_recovery(address, renewed.recovery_code)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_commit_the_server_refused_changes_nothing_and_the_user_can_start_over() {
    let fake = FakeServer::new();
    let (_first, address, issued) = registered(&fake, AccountSecurity::Password).await;
    let device = app(&fake);
    let stale = device
        .core
        .begin_recovery(address.clone(), issued.recovery_code.clone())
        .await
        .unwrap();
    device
        .core
        .prepare_recovery(
            stale.clone(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::Password,
        )
        .await
        .unwrap();
    // A second recovery replaces the first token.
    let current = device
        .core
        .begin_recovery(address.clone(), issued.recovery_code.clone())
        .await
        .unwrap();

    assert!(matches!(
        device.core.complete_recovery(stale).await,
        Err(CoreError::WrongCredentials)
    ));
    device
        .core
        .prepare_recovery(
            current.clone(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::Password,
        )
        .await
        .unwrap();
    device.core.complete_recovery(current).await.unwrap();
}

#[tokio::test]
async fn only_the_latest_prepared_credentials_count() {
    let fake = FakeServer::new();
    let (_first, address, issued) = registered(&fake, AccountSecurity::Password).await;
    let device = app(&fake);
    let pending = device
        .core
        .begin_recovery(address.clone(), issued.recovery_code)
        .await
        .unwrap();
    let replaced = device
        .core
        .prepare_recovery(
            pending.clone(),
            "a passphrase changed in time".to_owned(),
            AccountSecurity::Password,
        )
        .await
        .unwrap();
    let latest = device
        .core
        .prepare_recovery(
            pending.clone(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::Password,
        )
        .await
        .unwrap();
    assert_ne!(replaced.recovery_code, latest.recovery_code);
    device.core.complete_recovery(pending).await.unwrap();

    let later = app(&fake);
    assert!(
        later
            .core
            .begin_recovery(address.clone(), replaced.recovery_code)
            .await
            .is_err()
    );
    later
        .core
        .begin_recovery(address, latest.recovery_code)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_lost_answer_to_a_password_change_then_a_refused_retry_keeps_the_new_key() {
    let fake = FakeServer::new();
    let (first, address, _) = registered(&fake, AccountSecurity::Password).await;
    let pending = first
        .core
        .prepare_password_change(
            PASSWORD.to_owned(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::PasswordAndSecretKey,
        )
        .await
        .unwrap();
    let shown = pending.new_secret_key().expect("shown before any commit");
    fake.clear_requests();
    fake.lose_response_to(CHANGE_PASSWORD);

    assert!(matches!(
        first.core.complete_password_change(pending.clone()).await,
        Err(CoreError::CredentialChangeUnknown { may_retry: true })
    ));
    assert_eq!(pending.new_secret_key().as_ref(), Some(&shown));
    assert!(matches!(
        first.core.complete_password_change(pending).await,
        Err(CoreError::CredentialChangeUnknown { may_retry: false })
    ));
    let bodies = commit_bodies(&fake, CHANGE_PASSWORD);
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0], bodies[1], "the same material, byte for byte");

    let second = app(&fake);
    second
        .core
        .login(address, NEW_PASSWORD.to_owned(), Some(shown))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_password_change_that_never_arrived_goes_through_on_the_retry_with_the_same_key() {
    let fake = FakeServer::new();
    let (first, address, _) = registered(&fake, AccountSecurity::Password).await;
    let pending = first
        .core
        .prepare_password_change(
            PASSWORD.to_owned(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::PasswordAndSecretKey,
        )
        .await
        .unwrap();
    let shown = pending.new_secret_key().expect("shown before any commit");
    fake.lose_request_to(CHANGE_PASSWORD);

    assert!(matches!(
        first.core.complete_password_change(pending.clone()).await,
        Err(CoreError::CredentialChangeUnknown { may_retry: true })
    ));
    first.core.complete_password_change(pending).await.unwrap();

    // This device now holds the key, and so does anyone who saved what was shown.
    first.core.logout().await.unwrap();
    first
        .core
        .login(address.clone(), NEW_PASSWORD.to_owned(), None)
        .await
        .unwrap();
    let second = app(&fake);
    second
        .core
        .login(address, NEW_PASSWORD.to_owned(), Some(shown))
        .await
        .unwrap();
}

#[tokio::test]
async fn preparing_a_password_change_changes_nothing_until_it_completes() {
    let fake = FakeServer::new();
    let (first, address, _) = registered(&fake, AccountSecurity::Password).await;
    let pending = first
        .core
        .prepare_password_change(
            PASSWORD.to_owned(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::Password,
        )
        .await
        .unwrap();
    assert_eq!(pending.new_secret_key(), None);

    let second = app(&fake);
    second
        .core
        .login(address.clone(), PASSWORD.to_owned(), None)
        .await
        .expect("the old password still works");
    second.core.logout().await.unwrap();

    first.core.complete_password_change(pending).await.unwrap();
    second.core.accept_kdf_change().unwrap();
    assert!(matches!(
        second.core.login(address, PASSWORD.to_owned(), None).await,
        Err(CoreError::WrongCredentials)
    ));
}

#[tokio::test]
async fn a_wrong_current_password_is_a_plain_failure_and_changes_nothing() {
    let fake = FakeServer::new();
    let (first, address, _) = registered(&fake, AccountSecurity::Password).await;
    let pending = first
        .core
        .prepare_password_change(
            "not the password".to_owned(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::PasswordAndSecretKey,
        )
        .await
        .unwrap();

    assert!(matches!(
        first.core.complete_password_change(pending).await,
        Err(CoreError::WrongCredentials)
    ));
    let second = app(&fake);
    second
        .core
        .login(address, PASSWORD.to_owned(), None)
        .await
        .unwrap();
}

/// Sign-in always mixes in a held key, so one left behind would lock this device out.
#[tokio::test]
async fn leaving_secret_key_mode_by_password_change_drops_the_held_key() {
    let fake = FakeServer::new();
    let (first, address, _) = registered(&fake, AccountSecurity::PasswordAndSecretKey).await;
    let pending = first
        .core
        .prepare_password_change(
            PASSWORD.to_owned(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::Password,
        )
        .await
        .unwrap();
    first.core.complete_password_change(pending).await.unwrap();
    first.core.logout().await.unwrap();

    first
        .core
        .login(address, NEW_PASSWORD.to_owned(), None)
        .await
        .unwrap();
}

#[tokio::test]
async fn leaving_secret_key_mode_by_recovery_drops_the_held_key() {
    let fake = FakeServer::new();
    let (first, address, issued) = registered(&fake, AccountSecurity::PasswordAndSecretKey).await;
    let pending = first
        .core
        .begin_recovery(address.clone(), issued.recovery_code)
        .await
        .unwrap();
    first
        .core
        .prepare_recovery(
            pending.clone(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::Password,
        )
        .await
        .unwrap();
    first.core.complete_recovery(pending).await.unwrap();
    first.core.logout().await.unwrap();

    first
        .core
        .login(address, NEW_PASSWORD.to_owned(), None)
        .await
        .unwrap();
}

const REGISTER: &str = "/v1/auth/register";

/// The server made the account and the answer was lost. This used to orphan the address.
#[tokio::test]
async fn a_lost_answer_to_register_then_a_refused_retry_leaves_what_was_shown_in_force() {
    for security in BOTH_MODES {
        let fake = FakeServer::new();
        let device = app(&fake);
        device.core.create_local_vault().await.unwrap();
        device.core.save_host(new_host("mine", "h", 22)).unwrap();
        let address = email();
        let pending = device
            .core
            .prepare_registration(address.clone(), PASSWORD.to_owned(), security, None)
            .await
            .unwrap();
        assert!(fake.requests().is_empty(), "preparing sends nothing");
        let shown = pending.credentials().unwrap();
        fake.lose_response_to(REGISTER);

        assert!(matches!(
            device.core.complete_registration(pending.clone()).await,
            Err(CoreError::CredentialChangeUnknown { may_retry: true })
        ));
        let again = pending.credentials().unwrap();
        assert_eq!(again.recovery_code, shown.recovery_code, "nothing new");
        assert_eq!(again.secret_key, shown.secret_key, "nothing new");
        assert!(matches!(
            device.core.complete_registration(pending.clone()).await,
            Err(CoreError::CredentialChangeUnknown { may_retry: false })
        ));
        let bodies = commit_bodies(&fake, REGISTER);
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0], bodies[1], "the same material, byte for byte");

        // The way out keeps the vault, and uploads it.
        device
            .core
            .login(address.clone(), PASSWORD.to_owned(), shown.secret_key)
            .await
            .unwrap();
        assert_eq!(device.core.sync_now().await.unwrap().pushed, 1);
        let later = app(&fake);
        later
            .core
            .begin_recovery(address, shown.recovery_code)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_registration_that_never_arrived_goes_through_on_the_retry_with_the_same_secrets() {
    for security in BOTH_MODES {
        let fake = FakeServer::new();
        let device = app(&fake);
        let address = email();
        let pending = device
            .core
            .prepare_registration(address.clone(), PASSWORD.to_owned(), security, None)
            .await
            .unwrap();
        let shown = pending.credentials().unwrap();
        fake.lose_request_to(REGISTER);

        assert!(matches!(
            device.core.complete_registration(pending.clone()).await,
            Err(CoreError::CredentialChangeUnknown { may_retry: true })
        ));
        device
            .core
            .complete_registration(pending.clone())
            .await
            .unwrap();
        assert!(device.core.status().unwrap().signed_in);
        assert!(matches!(
            device.core.complete_registration(pending).await,
            Err(CoreError::InvalidInput { .. })
        ));

        let second = app(&fake);
        second
            .core
            .login(address, PASSWORD.to_owned(), shown.secret_key)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_registration_prepared_for_a_vault_that_is_gone_does_not_commit() {
    let fake = FakeServer::new();
    let device = app(&fake);
    let pending = device
        .core
        .prepare_registration(
            email(),
            PASSWORD.to_owned(),
            AccountSecurity::Password,
            None,
        )
        .await
        .unwrap();
    device.core.remove_vault_from_device().await.unwrap();
    device.core.create_local_vault().await.unwrap();

    assert!(matches!(
        device.core.complete_registration(pending).await,
        Err(CoreError::InvalidInput { .. })
    ));
    assert!(fake.requests().is_empty(), "nothing reached the server");
}

/// A `SecretStore` that refuses some writes, like a cancelled biometric prompt.
#[derive(Default)]
struct RefusingSecrets {
    inner: MemorySecrets,
    refused_prefix: Mutex<Option<&'static str>>,
}

impl SecretStore for RefusingSecrets {
    fn get(&self, key: String) -> Result<Option<Vec<u8>>, CoreError> {
        self.inner.get(key)
    }
    fn set(&self, key: String, value: Vec<u8>) -> Result<(), CoreError> {
        let refused = *self.refused_prefix.lock().unwrap();
        if refused.is_some_and(|prefix| key.starts_with(prefix)) {
            return Err(CoreError::SecretStore {
                reason: "the user cancelled the biometric prompt".to_owned(),
            });
        }
        self.inner.set(key, value)
    }
    fn delete(&self, key: String) -> Result<(), CoreError> {
        self.inner.delete(key)
    }
}

struct RefusingApp {
    core: Arc<NetKittyCore>,
    secrets: Arc<RefusingSecrets>,
    _dir: tempfile::TempDir,
}

fn refusing_app(fake: &FakeServer) -> RefusingApp {
    let dir = tempfile::tempdir().unwrap();
    let secrets = Arc::new(RefusingSecrets::default());
    let core = NetKittyCore::for_testing(
        dir.path().join("vault.db").to_str().unwrap(),
        secrets.clone(),
        Arc::new(fake.clone()),
        Arc::new(fake.live()),
        URL,
    )
    .unwrap();
    RefusingApp {
        core,
        secrets,
        _dir: dir,
    }
}

impl RefusingApp {
    fn refuse(&self, prefix: Option<&'static str>) {
        *self.secrets.refused_prefix.lock().unwrap() = prefix;
    }
}

fn assert_refusal_reported(committed: &CredentialsCommitted) {
    let failure = committed.secret_store_failure.as_deref().unwrap();
    assert!(failure.contains("biometric"), "{failure}");
}

#[tokio::test]
async fn a_refused_key_write_at_sign_in_leaves_the_device_as_it_was() {
    let fake = FakeServer::new();
    let address = email();
    let first = app(&fake);
    register(
        &first.core,
        address.clone(),
        PASSWORD.to_owned(),
        AccountSecurity::Password,
        None,
    )
    .await
    .unwrap();

    let device = refusing_app(&fake);
    device.refuse(Some("account_key"));
    let refused = device
        .core
        .login(address.clone(), PASSWORD.to_owned(), None)
        .await;
    assert!(
        matches!(refused, Err(CoreError::SecretStore { .. })),
        "{refused:?}"
    );
    let status = device.core.status().unwrap();
    assert_eq!(status.account_id, None, "no account it cannot unlock");
    assert!(!status.signed_in && !status.unlocked);

    device.refuse(None);
    device
        .core
        .login(address, PASSWORD.to_owned(), None)
        .await
        .unwrap();
    assert!(device.core.status().unwrap().signed_in);
}

#[tokio::test]
async fn a_device_left_with_only_an_account_id_can_make_a_local_vault() {
    // What a sign-in that failed on the key write used to leave behind.
    let fake = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    netkitty_store::Store::open(&path)
        .unwrap()
        .adopt_account(
            netkitty_crypto::random_uuid().unwrap(),
            &netkitty_crypto::AccountKey::generate().unwrap(),
        )
        .unwrap();
    let core = NetKittyCore::for_testing(
        path.to_str().unwrap(),
        Arc::new(MemorySecrets::default()),
        Arc::new(fake.clone()),
        Arc::new(fake.live()),
        URL,
    )
    .unwrap();
    let status = core.status().unwrap();
    assert!(!status.unlocked && !status.has_vault && !status.signed_in);

    core.create_local_vault().await.unwrap();
    let status = core.status().unwrap();
    assert!(status.unlocked && status.has_vault);
}

#[tokio::test]
async fn a_refused_secret_store_write_after_register_is_reported_and_loses_nothing() {
    let fake = FakeServer::new();
    let device = refusing_app(&fake);
    let address = email();
    let pending = device
        .core
        .prepare_registration(
            address.clone(),
            PASSWORD.to_owned(),
            AccountSecurity::PasswordAndSecretKey,
            None,
        )
        .await
        .unwrap();
    let shown = pending.credentials().unwrap();
    device.refuse(Some("secret_key."));

    let committed = device.core.complete_registration(pending).await.unwrap();
    assert_refusal_reported(&committed);
    assert!(device.core.status().unwrap().signed_in);

    // Sign-in here asks for the key the user saved, which then gets stored.
    device.refuse(None);
    device.core.logout().await.unwrap();
    assert!(matches!(
        device
            .core
            .login(address.clone(), PASSWORD.to_owned(), None)
            .await,
        Err(CoreError::SecretKeyRequired)
    ));
    device
        .core
        .login(address.clone(), PASSWORD.to_owned(), shown.secret_key)
        .await
        .unwrap();
    device.core.logout().await.unwrap();
    device
        .core
        .login(address, PASSWORD.to_owned(), None)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_refused_secret_store_write_after_a_password_change_is_reported_and_loses_nothing() {
    let fake = FakeServer::new();
    let device = refusing_app(&fake);
    let address = email();
    let pending = device
        .core
        .prepare_registration(
            address.clone(),
            PASSWORD.to_owned(),
            AccountSecurity::Password,
            None,
        )
        .await
        .unwrap();
    device.core.complete_registration(pending).await.unwrap();

    let pending = device
        .core
        .prepare_password_change(
            PASSWORD.to_owned(),
            NEW_PASSWORD.to_owned(),
            AccountSecurity::PasswordAndSecretKey,
        )
        .await
        .unwrap();
    let shown = pending.new_secret_key();
    device.refuse(Some("secret_key."));

    let committed = device.core.complete_password_change(pending).await.unwrap();
    assert_refusal_reported(&committed);

    let second = app(&fake);
    second
        .core
        .login(address, NEW_PASSWORD.to_owned(), shown)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_refused_secret_store_write_after_a_recovery_is_reported_and_loses_nothing() {
    for refused in ["secret_key.", "account_key"] {
        let fake = FakeServer::new();
        let (_first, address, issued) =
            registered(&fake, AccountSecurity::PasswordAndSecretKey).await;
        let device = refusing_app(&fake);
        let pending = device
            .core
            .begin_recovery(address.clone(), issued.recovery_code.clone())
            .await
            .unwrap();
        let shown = device
            .core
            .prepare_recovery(
                pending.clone(),
                NEW_PASSWORD.to_owned(),
                AccountSecurity::PasswordAndSecretKey,
            )
            .await
            .unwrap();
        device.refuse(Some(refused));

        let committed = device.core.complete_recovery(pending).await.unwrap();
        assert_refusal_reported(&committed);
        assert!(device.core.status().unwrap().signed_in);
        device.core.sync_now().await.unwrap();
        assert_eq!(device.core.list_hosts().unwrap()[0].label, "kept");

        let second = app(&fake);
        second
            .core
            .login(address, NEW_PASSWORD.to_owned(), shown.secret_key)
            .await
            .unwrap();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn dynamic_forward(host_id: &str, bind_port: u16) -> PortForwardRecord {
    PortForwardRecord {
        id: None,
        label: "socks".to_owned(),
        host_id: host_id.to_owned(),
        kind: "dynamic".to_owned(),
        bind_address: "127.0.0.1".to_owned(),
        bind_port,
        dest_address: None,
        dest_port: None,
        read_only: false,
        extra_json: String::new(),
    }
}

async fn connected(app: &App, host_id: &str) -> Arc<SshConnection> {
    app.core
        .connect_host(
            host_id.to_owned(),
            Prompt::allowing(),
            Asker::silent(),
            CancelHandle::new(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn a_forward_saved_after_connecting_starts() {
    let fake = FakeServer::new();
    let server = TestServer::start("host_a").await;
    let (app, host_id) = app_with_host(&fake, &server).await;
    let connection = connected(&app, &host_id).await;

    let id = app
        .core
        .save_port_forward(dynamic_forward(&host_id, 0))
        .unwrap();
    let forward = connection.start_saved_forward(id.clone()).await.unwrap();
    assert_ne!(forward.port(), 0);
    forward.stop().await.unwrap();

    app.core.delete_item(id.clone()).unwrap();
    assert!(matches!(
        connection.start_saved_forward(id).await,
        Err(CoreError::NotFound)
    ));
    connection.close().await.unwrap();
}

#[tokio::test]
async fn an_edited_forward_starts_as_it_is_now() {
    let fake = FakeServer::new();
    let server = TestServer::start("host_a").await;
    let (app, host_id) = app_with_host(&fake, &server).await;
    let id = app
        .core
        .save_port_forward(dynamic_forward(&host_id, free_port()))
        .unwrap();
    let connection = connected(&app, &host_id).await;

    let new_port = free_port();
    let mut edited = app.core.list_port_forwards().unwrap().remove(0);
    edited.bind_port = new_port;
    app.core.save_port_forward(edited).unwrap();

    let forward = connection.start_saved_forward(id).await.unwrap();
    assert_eq!(forward.port(), new_port);
    forward.stop().await.unwrap();
    connection.close().await.unwrap();
}

#[tokio::test]
async fn a_saved_forward_needs_the_vault_unlocked() {
    let fake = FakeServer::new();
    let server = TestServer::start("host_a").await;
    let (app, host_id) = app_with_host(&fake, &server).await;
    let id = app
        .core
        .save_port_forward(dynamic_forward(&host_id, 0))
        .unwrap();
    let connection = connected(&app, &host_id).await;

    app.core.lock();
    assert!(matches!(
        connection.start_saved_forward(id).await,
        Err(CoreError::Locked)
    ));
    assert!(!connection.is_closed(), "locking leaves the session alone");
    connection.close().await.unwrap();
}

#[tokio::test]
async fn only_this_hosts_saved_forwards_start() {
    let fake = FakeServer::new();
    let server = TestServer::start("host_a").await;
    let (app, host_id) = app_with_host(&fake, &server).await;
    let other_host = app.core.save_host(new_host("other", "h", 22)).unwrap();
    let elsewhere = app
        .core
        .save_port_forward(dynamic_forward(&other_host, 0))
        .unwrap();
    let connection = connected(&app, &host_id).await;

    assert!(matches!(
        connection.start_saved_forward(elsewhere.clone()).await,
        Err(CoreError::NotFound)
    ));
    connection.close().await.unwrap();

    let direct = app
        .core
        .connect_direct(
            DirectConnection {
                password: Some(SSH_PASSWORD.to_owned()),
                ..direct_to(server.address.port())
            },
            Prompt::allowing(),
            Asker::silent(),
            CancelHandle::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        direct.start_saved_forward(elsewhere).await,
        Err(CoreError::NotFound)
    ));
    direct.close().await.unwrap();
}
