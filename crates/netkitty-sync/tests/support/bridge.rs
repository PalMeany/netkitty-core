//! Loopback HTTP and WebSocket in front of the fake server, so that real transports can
//! be tested over real sockets. Shared by `tests/` and `examples/fake_server.rs`.

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method as HttpMethod, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use futures::StreamExt;
use netkitty_sync::testing::FakeServer;
use netkitty_sync::{Method, ServerUrl};

fn with_cors(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("authorization, content-type"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, DELETE, OPTIONS"),
    );
    response
}

async fn http(State(fake): State<FakeServer>, request: Request) -> Response {
    let method = match *request.method() {
        HttpMethod::GET => Method::Get,
        HttpMethod::POST => Method::Post,
        HttpMethod::DELETE => Method::Delete,
        HttpMethod::OPTIONS => return with_cors(StatusCode::NO_CONTENT.into_response()),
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
    with_cors(
        (
            StatusCode::from_u16(status).unwrap(),
            headers,
            Body::from(bytes),
        )
            .into_response(),
    )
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

/// Binds a free loopback port and serves the fake server on it.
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
