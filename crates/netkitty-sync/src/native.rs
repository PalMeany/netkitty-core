//! reqwest and tokio-tungstenite transports. rustls uses the platform verifier, so a
//! self-hosted instance behind a private CA works once the CA is trusted by the OS.

use core::fmt;
use std::time::Duration;

use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use zeroize::Zeroizing;

use crate::transport::{
    EventConnection, EventFrame, HttpRequest, HttpResponse, HttpTransport, LiveTransport, Method,
    TransportError,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Above the largest legal answer, which is a changes page of 1000 items at
/// `max_item_bytes`: about 88 MB as base64 in JSON.
const MAX_RESPONSE_BYTES: usize = 96 * 1024 * 1024;

fn describe(error: &reqwest::Error) -> TransportError {
    if error.is_timeout() {
        return TransportError::timed_out();
    }
    // `without_url` keeps query strings out of messages. They hold no secrets today, but
    // nothing here should depend on that.
    let phase = if error.is_connect() {
        "could not connect"
    } else {
        "request failed"
    };
    TransportError(phase.to_owned())
}

/// HTTP over reqwest.
#[derive(Clone)]
pub struct ReqwestTransport {
    client: reqwest::Client,
    body_limit: usize,
}

impl fmt::Debug for ReqwestTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReqwestTransport").finish_non_exhaustive()
    }
}

impl ReqwestTransport {
    pub fn new() -> Result<Self, TransportError> {
        Self::with_body_limit(MAX_RESPONSE_BYTES)
    }

    /// With a smaller cap on what a response body may hold.
    pub fn with_body_limit(body_limit: usize) -> Result<Self, TransportError> {
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            // A 307 or 308 repeats the body, so following one sends a login to whatever
            // `Location` names, past the check that the server URL is https.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("netkitty-core/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| describe(&error))?;
        Ok(Self { client, body_limit })
    }
}

#[async_trait]
impl HttpTransport for ReqwestTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let method = match request.method {
            Method::Get => reqwest::Method::GET,
            Method::Post => reqwest::Method::POST,
            Method::Delete => reqwest::Method::DELETE,
        };
        let mut builder = self.client.request(method, &request.url);
        if let Some(token) = &request.bearer {
            builder = builder.bearer_auth(token.as_str());
        }
        if let Some(body) = &request.body {
            builder = builder
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_vec());
        }
        let mut response = builder.send().await.map_err(|error| describe(&error))?;
        if response.status().is_redirection() {
            return Err(TransportError(
                "the server answered with a redirect".to_owned(),
            ));
        }
        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse().ok());
        let too_large = || TransportError("the server's response is too large".to_owned());
        let declared = response.content_length().unwrap_or(0);
        let declared = usize::try_from(declared).map_err(|_| too_large())?;
        if declared > self.body_limit {
            return Err(too_large());
        }
        // Sized up front, since growing would leave copies that nothing zeroes.
        let mut body = Zeroizing::new(Vec::with_capacity(declared));
        while let Some(chunk) = response.chunk().await.map_err(|error| describe(&error))? {
            if chunk.len() > self.body_limit - body.len() {
                return Err(too_large());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(HttpResponse {
            status,
            retry_after,
            body,
        })
    }
}

/// `/v1/events` over tokio-tungstenite.
#[derive(Debug, Clone, Default)]
pub struct TungsteniteTransport;

struct TungsteniteConnection {
    socket: Option<WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>>,
    close_code: Option<u16>,
}

#[async_trait]
impl LiveTransport for TungsteniteTransport {
    async fn connect(&self, url: &str) -> Result<Box<dyn EventConnection>, TransportError> {
        let (socket, _) = tokio_tungstenite::connect_async(url)
            .await
            .map_err(|_| TransportError("could not open the events socket".to_owned()))?;
        Ok(Box::new(TungsteniteConnection {
            socket: Some(socket),
            close_code: None,
        }))
    }

    async fn sleep_ms(&self, milliseconds: u64) {
        tokio::time::sleep(Duration::from_millis(milliseconds)).await;
    }
}

#[async_trait]
impl EventConnection for TungsteniteConnection {
    async fn send_text(&mut self, text: Zeroizing<String>) -> Result<(), TransportError> {
        let socket = self
            .socket
            .as_mut()
            .ok_or_else(|| TransportError("the events socket is closed".to_owned()))?;
        socket
            .send(Message::text(text.as_str()))
            .await
            .map_err(|_| TransportError("could not write to the events socket".to_owned()))
    }

    async fn next_frame(&mut self) -> EventFrame {
        while let Some(socket) = self.socket.as_mut() {
            match socket.next().await {
                Some(Ok(Message::Text(text))) => return EventFrame::Text(text.to_string()),
                Some(Ok(Message::Close(frame))) => {
                    self.close_code = frame.map(|frame| u16::from(frame.code));
                    self.socket = None;
                }
                // Pings are answered by tungstenite while reading.
                Some(Ok(_)) => {}
                Some(Err(_)) | None => self.socket = None,
            }
        }
        EventFrame::Closed(self.close_code)
    }
}
