//! End-to-end scenarios, written from `sync-protocol.md`.
//!
//! Every scenario runs in-process against the fake server and over loopback HTTP, which
//! keeps the suite itself honest. Set `NETKITTY_TEST_SERVER_URL` to run the same scenarios
//! against a real `netkitty-server`, which must have open registration and email
//! verification off. Without it, `real_server` prints a visible skip message.
//!
//! ```sh
//! NETKITTY_TEST_SERVER_URL=http://127.0.0.1:8080 \
//!   cargo test -p netkitty-sync --all-features --test e2e -- --nocapture --test-threads=1
//! ```
//!
//! Use `NETKITTY_TEST_ALLOW_INSECURE=1` for plain http to a host other than loopback.

mod support;

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::channel::oneshot;
use netkitty_sync::native::{ReqwestTransport, TungsteniteTransport};
use netkitty_sync::testing::FakeServer;
use netkitty_sync::{
    HttpTransport, LiveMode, LiveSync, LiveTransport, PasswordChange, SecurityMode, ServerUrl,
    SyncEngine, SyncError, SyncListener, SyncReport, begin_recovery, change_password,
    complete_recovery, delete_account,
};
use support::{Device, NEW_PASSWORD, PASSWORD, unique_email};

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

    delete_account(&first.api, &email, PASSWORD, secrets.secret_key.as_ref())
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

    let account_id = first.store().account_id().unwrap().unwrap();
    let account_key = first.store().account_key().unwrap();
    change_password(
        &first.api,
        PasswordChange {
            email: &email,
            current_password: PASSWORD,
            held_secret_key: None,
            account_id: &account_id,
            account_key: &account_key,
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
        &third.api,
        PasswordChange {
            email: &email,
            current_password: NEW_PASSWORD,
            held_secret_key: None,
            account_id: &account_id,
            account_key: &account_key,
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
    let (outcome, issued) = complete_recovery(
        &replacement.api,
        ticket,
        NEW_PASSWORD,
        mode,
        &replacement.device,
    )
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

async fn run_all(target: &Target) {
    scenario_two_devices(target, SecurityMode::Password).await;
    scenario_two_devices(target, SecurityMode::PasswordAndSecretKey).await;
    scenario_conflict(target).await;
    scenario_change_password(target).await;
    scenario_recovery(target, SecurityMode::Password).await;
    scenario_recovery(target, SecurityMode::PasswordAndSecretKey).await;
    scenario_live_events(target).await;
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

mod bridge {
    //! Loopback HTTP in front of the fake server, shared in shape with `tests/api.rs`.
    use axum::Router;
    use axum::body::{Body, Bytes};
    use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
    use axum::extract::{Request, State};
    use axum::http::{HeaderMap, StatusCode, header};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{any, get};
    use futures::StreamExt;
    use netkitty_sync::testing::FakeServer;
    use netkitty_sync::{Method, ServerUrl};

    async fn http(State(fake): State<FakeServer>, request: Request) -> Response {
        let method = match request.method().as_str() {
            "GET" => Method::Get,
            "POST" => Method::Post,
            "DELETE" => Method::Delete,
            _ => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
        };
        let path = request
            .uri()
            .path_and_query()
            .map_or("/", |path| path.as_str())
            .to_owned();
        let bearer = request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .map(str::to_owned);
        let body: Bytes = axum::body::to_bytes(request.into_body(), usize::MAX)
            .await
            .unwrap();
        let url = format!("http://loopback{path}");
        let (status, bytes, retry_after) = fake.handle(method, &url, bearer.as_deref(), &body);
        let mut headers = HeaderMap::new();
        if let Some(seconds) = retry_after {
            headers.insert(header::RETRY_AFTER, seconds.into());
        }
        (
            StatusCode::from_u16(status).unwrap(),
            headers,
            Body::from(bytes),
        )
            .into_response()
    }

    async fn events(State(fake): State<FakeServer>, upgrade: WebSocketUpgrade) -> Response {
        upgrade.on_upgrade(move |socket| serve_events(socket, fake))
    }

    async fn serve_events(mut socket: WebSocket, fake: FakeServer) {
        let Some(Ok(Message::Text(auth))) = socket.next().await else {
            return;
        };
        let message: serde_json::Value = serde_json::from_str(auth.as_str()).unwrap();
        let Some(mut events) = fake.subscribe(message["access_token"].as_str().unwrap_or_default())
        else {
            let close = CloseFrame {
                code: 4401,
                reason: "unauthorized".into(),
            };
            let _ = socket.send(Message::Close(Some(close))).await;
            return;
        };
        let _ = socket
            .send(Message::text(r#"{"type":"ready"}"#.to_owned()))
            .await;
        while let Some(event) = events.next().await {
            if socket.send(Message::text(event)).await.is_err() {
                return;
            }
        }
    }

    pub async fn serve(fake: FakeServer) -> ServerUrl {
        let app = Router::new()
            .route("/v1/events", get(events))
            .fallback(any(http))
            .with_state(fake);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        ServerUrl::parse(&format!("http://{address}")).unwrap()
    }
}
