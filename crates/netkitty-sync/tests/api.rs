//! The native transports over real sockets: reqwest and tungstenite against the fake
//! server, bridged to loopback HTTP with axum.

mod support;

#[path = "support/bridge.rs"]
mod bridge;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::routing::any;
use bridge::serve;
use futures::channel::oneshot;
use netkitty_sync::native::{ReqwestTransport, TungsteniteTransport};
use netkitty_sync::testing::FakeServer;
use netkitty_sync::{
    ApiClient, ApiCode, HttpRequest, HttpTransport, LiveMode, LiveSync, LiveTransport, Method,
    SecurityMode, ServerUrl, SyncEngine, SyncError, SyncListener, SyncReport,
};
use support::{Device, PASSWORD, unique_email};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

fn http() -> Arc<dyn HttpTransport> {
    Arc::new(ReqwestTransport::new().unwrap())
}

#[tokio::test]
async fn reqwest_speaks_the_protocol_end_to_end() {
    let fake = FakeServer::new();
    let url = serve(fake.clone()).await;
    let api = ApiClient::new(url.clone(), http());
    api.healthz().await.unwrap();
    assert_eq!(api.instance().await.unwrap().name, "Fake");

    let email = unique_email();
    let first = Device::new("first", &url, http());
    first
        .register(&email, PASSWORD, SecurityMode::Password)
        .await;
    let id = first.add_host("over real http");
    let report = first.sync().await;
    assert_eq!(report.pushed, 1);

    let second = Device::new("second", &url, http());
    second.login(&email, PASSWORD, None).await.unwrap();
    second.sync().await;
    assert_eq!(second.label(&id).unwrap(), "over real http");
}

#[tokio::test]
async fn reqwest_reports_error_envelopes_and_retry_after() {
    let fake = FakeServer::new();
    let url = serve(fake.clone()).await;
    let api = ApiClient::new(url, http());
    fake.fail_next(429, "rate_limited", Some(7));
    let error = api.prelogin("a@example.com").await.unwrap_err();
    let SyncError::Api(error) = error else {
        panic!("expected an API error");
    };
    assert_eq!(error.status, 429);
    assert_eq!(error.code, ApiCode::RateLimited);
    assert_eq!(error.retry_after, Some(7));
}

#[tokio::test]
async fn a_server_that_is_not_netkitty_is_rejected() {
    let app = Router::new().fallback(any(|| async { "<html>hello</html>" }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let url = ServerUrl::parse(&format!("http://{address}")).unwrap();
    let api = ApiClient::new(url, http());
    assert!(matches!(
        api.instance().await,
        Err(SyncError::NotNetKitty(_))
    ));
}

#[tokio::test]
async fn nothing_listening_is_a_transport_error() {
    let url = ServerUrl::parse("http://127.0.0.1:9").unwrap();
    let api = ApiClient::new(url, http());
    assert!(matches!(api.healthz().await, Err(SyncError::Transport(_))));
}

#[derive(Default)]
struct Listener {
    modes: Mutex<Vec<LiveMode>>,
    synced: Mutex<usize>,
}

impl SyncListener for Listener {
    fn synced(&self, _report: &SyncReport) {
        *self.synced.lock().unwrap() += 1;
    }
    fn sync_failed(&self, _error: &SyncError) {}
    fn mode_changed(&self, mode: LiveMode) {
        self.modes.lock().unwrap().push(mode);
    }
}

async fn wait_until(mut condition: impl FnMut() -> bool) {
    for _ in 0..500 {
        if condition() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("condition not reached");
}

#[tokio::test]
async fn tungstenite_receives_events_over_a_real_socket() {
    let fake = FakeServer::new();
    let url = serve(fake.clone()).await;
    let email = unique_email();
    let first = Device::new("first", &url, http());
    first
        .register(&email, PASSWORD, SecurityMode::Password)
        .await;
    first.sync().await;
    let second = Device::new("second", &url, http());
    second.login(&email, PASSWORD, None).await.unwrap();
    second.sync().await;

    let engine = Arc::new(SyncEngine::new(second.api.clone(), second.store.clone()));
    let listener = Arc::new(Listener::default());
    let live = LiveSync::new(engine, Arc::new(TungsteniteTransport), listener.clone());
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(live.run(stopped));
    wait_until(|| {
        listener
            .modes
            .lock()
            .unwrap()
            .contains(&LiveMode::Connected)
    })
    .await;

    let id = first.add_host("live over tungstenite");
    first.sync().await;
    wait_until(|| second.label(&id).is_some()).await;

    stop.send(()).unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn tungstenite_sees_close_code_4401() {
    let fake = FakeServer::new();
    let url = serve(fake).await;
    let transport = TungsteniteTransport;
    let mut connection = transport.connect(&url.events_url()).await.unwrap();
    connection
        .send_text(zeroize::Zeroizing::new(
            r#"{"type":"auth","access_token":"wrong"}"#.to_owned(),
        ))
        .await
        .unwrap();
    assert_eq!(
        connection.next_frame().await,
        netkitty_sync::EventFrame::Closed(Some(4401))
    );
    assert_eq!(
        connection.next_frame().await,
        netkitty_sync::EventFrame::Closed(Some(4401)),
        "a closed socket keeps saying so"
    );
}

/// Answers every connection with `reply`, and returns the port and what it was sent.
async fn one_reply_server(reply: Vec<u8>) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = connections.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            counted.fetch_add(1, Ordering::SeqCst);
            let reply = reply.clone();
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                let _ = stream.read(&mut buffer).await;
                let _ = stream.write_all(&reply).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, connections)
}

fn post(port: u16) -> HttpRequest {
    HttpRequest {
        method: Method::Post,
        url: format!("http://127.0.0.1:{port}/v1/auth/login"),
        bearer: None,
        body: Some(Zeroizing::new(br#"{"auth_key":"secret"}"#.to_vec())),
    }
}

/// A 307 re-sends the body, so following one hands the login to whoever `Location` names,
/// past the check that the server URL is https.
#[tokio::test]
async fn a_redirect_is_an_error_and_is_not_followed() {
    let (other, reached) =
        one_reply_server(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n".to_vec()).await;
    let reply = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nlocation: http://127.0.0.1:{other}/collect\r\n\
         content-length: 0\r\n\r\n"
    );
    let (origin, _) = one_reply_server(reply.into_bytes()).await;

    let transport = ReqwestTransport::new().unwrap();
    assert!(transport.send(post(origin)).await.is_err());
    assert_eq!(reached.load(Ordering::SeqCst), 0, "not followed");
}

#[tokio::test]
async fn a_declared_body_over_the_limit_is_refused() {
    let (port, _) =
        one_reply_server(b"HTTP/1.1 200 OK\r\ncontent-length: 2048\r\n\r\n".to_vec()).await;
    let transport = ReqwestTransport::with_body_limit(1024).unwrap();
    let error = transport.send(post(port)).await.unwrap_err();
    assert!(error.to_string().contains("too large"), "{error}");
}

/// With chunked encoding a server declares nothing up front.
#[tokio::test]
async fn an_undeclared_body_over_the_limit_is_refused() {
    let mut reply = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
    for _ in 0..4 {
        reply.extend_from_slice(b"400\r\n");
        reply.extend_from_slice(&[b'x'; 1024]);
        reply.extend_from_slice(b"\r\n");
    }
    reply.extend_from_slice(b"0\r\n\r\n");
    let (port, _) = one_reply_server(reply).await;
    let transport = ReqwestTransport::with_body_limit(1024).unwrap();
    let error = transport.send(post(port)).await.unwrap_err();
    assert!(error.to_string().contains("too large"), "{error}");
}

#[tokio::test]
async fn a_body_at_the_limit_arrives_whole() {
    let mut reply = b"HTTP/1.1 200 OK\r\ncontent-length: 1024\r\n\r\n".to_vec();
    reply.extend_from_slice(&[b'x'; 1024]);
    let (port, _) = one_reply_server(reply).await;
    let transport = ReqwestTransport::with_body_limit(1024).unwrap();
    let response = transport.send(post(port)).await.unwrap();
    assert_eq!(response.body.len(), 1024);
}
