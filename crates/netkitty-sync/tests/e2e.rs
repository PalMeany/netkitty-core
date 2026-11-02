//! End-to-end scenarios, written from `sync-protocol.md`.
//!
//! Every scenario runs in-process against the fake server and over loopback HTTP, which
//! keeps the suite itself honest. Set `NETKITTY_TEST_SERVER_URL` to run the same scenarios
//! against a real `netkitty-server`. It needs open registration, email verification off,
//! and rate limits off, because the suite registers many accounts from one address; the
//! README has the exact settings. Without it, `real_server` prints a visible skip message.
//!
//! ```sh
//! NETKITTY_TEST_SERVER_URL=http://127.0.0.1:8080 \
//!   cargo test -p netkitty-sync --all-features --test e2e real_server -- --nocapture
//! ```
//!
//! Use `NETKITTY_TEST_ALLOW_INSECURE=1` for plain http to a host other than loopback.

mod support;

#[path = "support/bridge.rs"]
mod bridge;

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::channel::oneshot;
use netkitty_model::{Hlc, Host, Item, ItemData};
use netkitty_sync::native::{ReqwestTransport, TungsteniteTransport};
use netkitty_sync::testing::FakeServer;
use netkitty_sync::{
    ApiCode, BatchItem, BatchStatus, HttpTransport, LiveMode, LiveSync, LiveTransport, NewAccount,
    SecurityMode, ServerUrl, SyncEngine, SyncError, SyncListener, SyncReport, begin_recovery,
    commit_password_change, commit_recovery, commit_registration, delete_account, prepare_recovery,
    prepare_registration,
};
use support::{
    Change, Device, NEW_PASSWORD, PASSWORD, change_password, complete_recovery, prepare_change,
    unique_email,
};

/// Connects scenarios to a server.
#[derive(Clone)]
struct Target {
    url: ServerUrl,
    http: Arc<dyn HttpTransport>,
    live: Arc<dyn LiveTransport>,
}

impl Target {
    fn device(&self, name: &str) -> Device {
        Device::new(name, &self.url, self.http.clone())
    }
}

/// Register and login in both modes, and a second device pulling items.
async fn scenario_two_devices(target: &Target, mode: SecurityMode) {
    let email = unique_email();
    let first = target.device("first");
    let secrets = first.register(&email, PASSWORD, mode).await;
    assert_eq!(
        secrets.secret_key.is_some(),
        mode == SecurityMode::PasswordAndSecretKey
    );
    let host = first.add_host("registered host");
    let report = first.sync().await;
    assert_eq!(report.pushed, 1, "the first device uploads its host");

    let account = first.api.account().await.unwrap();
    assert_eq!(account.email, email);
    assert_eq!(Some(account.id), first.store().account_id().unwrap());

    let second = target.device("second");
    if mode == SecurityMode::PasswordAndSecretKey {
        let refused = second.login(&email, PASSWORD, None).await;
        assert!(refused.is_err(), "a new device needs the secret key");
    }
    second
        .login(&email, PASSWORD, secrets.secret_key.as_ref())
        .await
        .unwrap();
    second.sync().await;
    assert_eq!(second.label(&host).unwrap(), "registered host");
    assert_eq!(second.vault(), first.vault());

    let devices = second.api.devices().await.unwrap();
    assert_eq!(devices.len(), 2);
    assert!(
        devices
            .iter()
            .any(|d| d.id == second.device.id && d.current)
    );

    // Edits and deletions travel both ways.
    second.set_label(&host, "edited on second");
    let later = second.add_host("added on second");
    second.sync().await;
    first.sync().await;
    assert_eq!(first.label(&host).unwrap(), "edited on second");
    assert_eq!(first.label(&later).unwrap(), "added on second");
    first.delete(&host);
    first.sync().await;
    second.sync().await;
    assert!(second.is_deleted(&host));

    delete_account(
        &first.api,
        &email,
        PASSWORD,
        secrets.secret_key.as_ref(),
        None,
    )
    .await
    .unwrap();
}

/// A conflict between two devices: the newer HLC wins, the loser is kept locally.
async fn scenario_conflict(target: &Target) {
    let email = unique_email();
    let first = target.device("first");
    first
        .register(&email, PASSWORD, SecurityMode::Password)
        .await;
    let host = first.add_host("base");
    first.sync().await;
    let second = target.device("second");
    second.login(&email, PASSWORD, None).await.unwrap();
    second.sync().await;

    first.set_label(&host, "older edit");
    tokio::time::sleep(Duration::from_millis(5)).await;
    second.set_label(&host, "newer edit");
    second.sync().await;
    let report = first.sync().await;
    assert_eq!(report.conflicts_remote_won, 1);
    assert_eq!(first.label(&host).unwrap(), "newer edit");
    assert_eq!(first.conflict_count(), 1);

    first.set_label(&host, "newest edit");
    tokio::time::sleep(Duration::from_millis(5)).await;
    first.sync().await;
    second.sync().await;
    assert_eq!(second.label(&host).unwrap(), "newest edit");

    // A server-reported conflict: both devices race on one revision.
    let a = first.add_host("race");
    first.sync().await;
    second.sync().await;
    second.set_label(&a, "from second");
    tokio::time::sleep(Duration::from_millis(5)).await;
    first.set_label(&a, "from first, later");
    second.sync().await;
    let report = first.sync().await;
    assert_eq!(report.conflicts_local_won, 1);
    second.sync().await;
    assert_eq!(second.label(&a).unwrap(), "from first, later");
}

/// Change password re-wraps the account key, ends other sessions and leaves items alone.
async fn scenario_change_password(target: &Target) {
    let email = unique_email();
    let first = target.device("first");
    first
        .register(&email, PASSWORD, SecurityMode::Password)
        .await;
    let host = first.add_host("survives the change");
    first.sync().await;
    let second = target.device("second");
    second.login(&email, PASSWORD, None).await.unwrap();
    second.sync().await;

    change_password(
        &first,
        Change {
            email: &email,
            current_password: PASSWORD,
            held_secret_key: None,
            new_password: NEW_PASSWORD,
            new_mode: SecurityMode::Password,
        },
    )
    .await
    .unwrap();

    assert!(
        second.engine.sync_all().await.is_err(),
        "other sessions are revoked"
    );
    assert!(
        target
            .device("old")
            .login(&email, PASSWORD, None)
            .await
            .is_err()
    );

    let third = target.device("third");
    third.login(&email, NEW_PASSWORD, None).await.unwrap();
    third.sync().await;
    assert_eq!(third.label(&host).unwrap(), "survives the change");

    // Switching mode goes through the same endpoint.
    let new_secret = change_password(
        &third,
        Change {
            email: &email,
            current_password: NEW_PASSWORD,
            held_secret_key: None,
            new_password: PASSWORD,
            new_mode: SecurityMode::PasswordAndSecretKey,
        },
    )
    .await
    .unwrap()
    .expect("a generated secret key");
    assert!(third.api.prelogin(&email).await.unwrap().secret_key);
    let fourth = target.device("fourth");
    fourth
        .login(&email, PASSWORD, Some(&new_secret))
        .await
        .unwrap();
}

/// What makes repeating a commit safe needs no client trick, only that the real server
/// refuses a second copy. This is the retry of an applied commit whose answer was lost.
async fn scenario_repeating_a_commit_is_refused(target: &Target, mode: SecurityMode) {
    let email = unique_email();
    let first = target.device("first");
    first.start_local();
    let account_id = first.store().account_id().unwrap().unwrap();
    let account_key = first.store().account_key().unwrap();
    let new_account = NewAccount {
        email: &email,
        password: PASSWORD,
        mode,
        invite_code: None,
        device: &first.device,
    };
    let mut prepared = prepare_registration(account_id, &account_key, new_account).unwrap();
    commit_registration(&first.api, &mut prepared)
        .await
        .unwrap();
    let repeat = commit_registration(&first.api, &mut prepared)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&repeat, SyncError::Api(api) if api.code == ApiCode::Conflict),
        "{repeat}"
    );
    let secrets = support::copy_of(prepared.issued());

    let replacement = target.device("replacement");
    let ticket = begin_recovery(&replacement.api, &email, &secrets.recovery_code)
        .await
        .unwrap();
    let mut prepared = prepare_recovery(&ticket, NEW_PASSWORD, mode).unwrap();
    let device = replacement.device.clone();
    let outcome = commit_recovery(&replacement.api, &ticket, &mut prepared, &device)
        .await
        .unwrap();
    replacement
        .store()
        .adopt_account(outcome.account_id, &outcome.account_key)
        .unwrap();
    let repeat = commit_recovery(&replacement.api, &ticket, &mut prepared, &device)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&repeat, SyncError::Api(api) if api.code == ApiCode::InvalidCredentials),
        "{repeat}"
    );
    let fresh = target.device("fresh");
    let saved = prepared.issued();
    fresh
        .login(&email, NEW_PASSWORD, saved.secret_key.as_ref())
        .await
        .unwrap();

    let mut change = prepare_change(
        &replacement,
        Change {
            email: &email,
            current_password: NEW_PASSWORD,
            held_secret_key: saved.secret_key.as_ref(),
            new_password: PASSWORD,
            new_mode: mode,
        },
    )
    .await
    .unwrap();
    commit_password_change(&replacement.api, &mut change)
        .await
        .unwrap();
    let repeat = commit_password_change(&replacement.api, &mut change)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&repeat, SyncError::Api(api) if api.code == ApiCode::InvalidCredentials),
        "{repeat}"
    );
    target
        .device("after")
        .login(&email, PASSWORD, change.secret_key())
        .await
        .unwrap();
}

/// Recovery in both modes: new password, new code, new secret key, all sessions gone.
async fn scenario_recovery(target: &Target, mode: SecurityMode) {
    let email = unique_email();
    let first = target.device("first");
    let secrets = first.register(&email, PASSWORD, mode).await;
    let host = first.add_host("recovered host");
    first.sync().await;

    let replacement = target.device("replacement");
    let ticket = begin_recovery(&replacement.api, &email, &secrets.recovery_code)
        .await
        .unwrap();
    let (outcome, issued) = complete_recovery(&replacement, ticket, NEW_PASSWORD, mode)
        .await
        .unwrap();
    assert_eq!(
        issued.secret_key.is_some(),
        mode == SecurityMode::PasswordAndSecretKey
    );
    replacement
        .store()
        .adopt_account(outcome.account_id, &outcome.account_key)
        .unwrap();
    replacement.sync().await;
    assert_eq!(replacement.label(&host).unwrap(), "recovered host");

    assert!(
        first.engine.sync_all().await.is_err(),
        "sessions are revoked"
    );
    let reused = begin_recovery(&replacement.api, &email, &secrets.recovery_code).await;
    assert!(reused.is_err(), "the old code is replaced");

    let fresh = target.device("fresh");
    fresh
        .login(&email, NEW_PASSWORD, issued.secret_key.as_ref())
        .await
        .unwrap();
    fresh.sync().await;
    assert_eq!(fresh.label(&host).unwrap(), "recovered host");
    assert!(
        begin_recovery(&fresh.api, &email, &issued.recovery_code)
            .await
            .is_ok(),
        "the new code works"
    );
}

#[derive(Default)]
struct Listener {
    modes: Mutex<Vec<LiveMode>>,
}

impl SyncListener for Listener {
    fn synced(&self, _report: &SyncReport) {}
    fn sync_failed(&self, _error: &SyncError) {}
    fn mode_changed(&self, mode: LiveMode) {
        self.modes.lock().unwrap().push(mode);
    }
}

async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Live events: a write on one device reaches another through `/v1/events`.
async fn scenario_live_events(target: &Target) {
    let email = unique_email();
    let first = target.device("first");
    first
        .register(&email, PASSWORD, SecurityMode::Password)
        .await;
    first.sync().await;
    let second = target.device("second");
    second.login(&email, PASSWORD, None).await.unwrap();
    second.sync().await;

    let engine = Arc::new(SyncEngine::new(second.api.clone(), second.store.clone()));
    let listener = Arc::new(Listener::default());
    let live = LiveSync::new(engine, target.live.clone(), listener.clone());
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(live.run(stopped));
    wait_until("the socket to be ready", || {
        listener
            .modes
            .lock()
            .unwrap()
            .contains(&LiveMode::Connected)
    })
    .await;

    let host = first.add_host("arrived live");
    first.sync().await;
    wait_until("the event-driven pull", || second.label(&host).is_some()).await;

    stop.send(()).unwrap();
    task.await.unwrap();
}

/// The exact server behaviour the engine depends on, checked directly.
async fn scenario_resend_verification(target: &Target) {
    let api = netkitty_sync::ApiClient::new(target.url.clone(), target.http.clone());
    api.resend_verification(&unique_email()).await.unwrap();
    let error = api.resend_verification("not an address").await.unwrap_err();
    assert!(
        matches!(&error, netkitty_sync::SyncError::Api(api) if api.status == 400),
        "{error}"
    );
}

async fn scenario_server_contract(target: &Target) {
    let email = unique_email();
    let first = target.device("first");
    let secrets = first
        .register(&email, PASSWORD, SecurityMode::Password)
        .await;
    first.sync().await;
    let vault = first.vault();
    let api = &first.api;
    let limits = api.instance().await.unwrap().limits;

    // `base_rev > 0` on an item the server does not hold.
    let absent = Device::new_item_id();
    let envelope = first.seal(&absent, &sample_item());
    let batch = |id, base_rev, payload: Vec<u8>| BatchItem {
        id,
        base_rev,
        deleted: false,
        payload,
    };
    let response = api
        .push_batch(&vault, &[batch(absent, 5, envelope.clone())])
        .await
        .unwrap();
    assert_eq!(response.results[0].status, BatchStatus::Conflict);
    assert!(response.results[0].current.is_none());

    // Over the batch limit: rejected as a whole.
    let many: Vec<BatchItem> = (0..=limits.max_batch_items)
        .map(|_| batch(Device::new_item_id(), 0, vec![1; 64]))
        .collect();
    let error = api.push_batch(&vault, &many).await.unwrap_err();
    assert!(matches!(&error, SyncError::Api(api) if api.code == ApiCode::InvalidRequest));

    // An oversized item rejects its whole batch, before any write. Size is in decoded bytes.
    let bad = batch(
        Device::new_item_id(),
        0,
        vec![1; limits.max_item_bytes as usize + 1],
    );
    let good_id = Device::new_item_id();
    let good = batch(good_id, 0, first.seal(&good_id, &sample_item()));
    let error = api
        .push_batch(&vault, &[good.clone(), bad])
        .await
        .unwrap_err();
    assert!(matches!(&error, SyncError::Api(api) if api.code == ApiCode::QuotaExceeded));
    let at_limit_id = Device::new_item_id();
    let at_limit = batch(at_limit_id, 0, vec![1; limits.max_item_bytes as usize]);
    let response = api.push_batch(&vault, &[good, at_limit]).await.unwrap();
    assert!(
        response
            .results
            .iter()
            .all(|result| result.status == BatchStatus::Ok)
    );

    // Past the end: an empty page echoing `since`, which is how a restore looks.
    let page = api.changes(&vault, 1_000_000, None).await.unwrap();
    assert!(page.items.is_empty());
    assert_eq!(page.next_since, 1_000_000);
    assert!(page.latest_seq < 1_000_000);

    // A superseded recovery token, with no attempt to refresh.
    let superseded = begin_recovery(&first.api, &email, &secrets.recovery_code)
        .await
        .unwrap();
    let current = begin_recovery(&first.api, &email, &secrets.recovery_code)
        .await
        .unwrap();
    let error = complete_recovery(&first, superseded, NEW_PASSWORD, SecurityMode::Password)
        .await
        .err()
        .unwrap();
    assert!(matches!(&error, SyncError::Api(api) if api.code == ApiCode::InvalidCredentials));
    complete_recovery(&first, current, NEW_PASSWORD, SecurityMode::Password)
        .await
        .unwrap();

    // Refresh tokens rotate, and the session survives the rotation.
    api.refresh().await.unwrap();
    api.refresh().await.unwrap();
    assert_eq!(api.devices().await.unwrap().len(), 1);
}

fn sample_item() -> Item {
    Item::new(
        &ItemData::Host(Host::new("contract", "192.0.2.1")),
        Hlc::new(1, 0, "contract-test"),
    )
    .unwrap()
}

async fn run_all(target: &Target) {
    scenario_resend_verification(target).await;
    scenario_two_devices(target, SecurityMode::Password).await;
    scenario_two_devices(target, SecurityMode::PasswordAndSecretKey).await;
    scenario_conflict(target).await;
    scenario_change_password(target).await;
    scenario_repeating_a_commit_is_refused(target, SecurityMode::Password).await;
    scenario_repeating_a_commit_is_refused(target, SecurityMode::PasswordAndSecretKey).await;
    scenario_recovery(target, SecurityMode::Password).await;
    scenario_recovery(target, SecurityMode::PasswordAndSecretKey).await;
    scenario_live_events(target).await;
    scenario_server_contract(target).await;
}

#[tokio::test]
async fn fake_server_in_process() {
    let fake = FakeServer::new();
    run_all(&Target {
        url: ServerUrl::parse("https://fake.test").unwrap(),
        http: Arc::new(fake.clone()),
        live: Arc::new(fake.live()),
    })
    .await;
}

/// The real-server path, minus the real server: reqwest and tungstenite over TCP.
#[tokio::test]
async fn fake_server_over_loopback() {
    let url = bridge::serve(FakeServer::new()).await;
    run_all(&Target {
        url,
        http: Arc::new(ReqwestTransport::new().unwrap()),
        live: Arc::new(TungsteniteTransport),
    })
    .await;
}

#[tokio::test]
async fn real_server() {
    let Ok(url) = std::env::var("NETKITTY_TEST_SERVER_URL") else {
        // Written straight to stderr so that the test harness does not capture it.
        let mut stderr = std::io::stderr();
        let _ = writeln!(
            stderr,
            "\nSKIPPED real_server: NETKITTY_TEST_SERVER_URL is not set, so no real server was tested.\n"
        );
        return;
    };
    let url = if std::env::var_os("NETKITTY_TEST_ALLOW_INSECURE").is_some() {
        ServerUrl::parse_allow_insecure(&url)
    } else {
        ServerUrl::parse(&url)
    }
    .expect("NETKITTY_TEST_SERVER_URL must be a valid server URL");

    let http: Arc<dyn HttpTransport> = Arc::new(ReqwestTransport::new().unwrap());
    let api = netkitty_sync::ApiClient::new(url.clone(), http.clone());
    let info = api.instance().await.expect("GET /v1/instance");
    assert_eq!(
        info.registration, "open",
        "the suite needs open registration"
    );
    assert!(
        !info.email_verification,
        "the suite needs email verification off"
    );
    api.healthz().await.expect("GET /healthz");

    run_all(&Target {
        url,
        http,
        live: Arc::new(TungsteniteTransport),
    })
    .await;
}
