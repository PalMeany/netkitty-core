//! The platform seams. Native clients use [`crate::native`], the web client uses `fetch`
//! and `WebSocket`, and tests use [`crate::testing`].

use core::fmt;

use async_trait::async_trait;
use zeroize::Zeroizing;

/// `Send` on native targets, nothing on wasm32, whose JS futures are single-threaded.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send> MaybeSend for T {}
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T> MaybeSend for T {}

/// `Send + Sync` on native targets, nothing on wasm32.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSendSync: Send + Sync {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + Sync> MaybeSendSync for T {}
#[cfg(target_arch = "wasm32")]
pub trait MaybeSendSync {}
#[cfg(target_arch = "wasm32")]
impl<T> MaybeSendSync for T {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Delete,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Delete => "DELETE",
        }
    }
}

/// One HTTP exchange. Bodies and the bearer token are wiped on drop, and `Debug` omits
/// them, because they carry `auth_key` values and tokens.
pub struct HttpRequest {
    pub method: Method,
    pub url: String,
    pub bearer: Option<Zeroizing<String>>,
    /// JSON, when present.
    pub body: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

pub struct HttpResponse {
    pub status: u16,
    /// Seconds from `Retry-After`, when it is present in that form.
    pub retry_after: Option<u64>,
    pub body: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// A connection-level failure. The text must not contain tokens or bodies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct TransportError(pub String);

const TIMED_OUT: &str = "the request timed out";

impl TransportError {
    /// The server took too long. It may have acted on the request all the same.
    pub fn timed_out() -> Self {
        Self(TIMED_OUT.to_owned())
    }

    pub fn is_timeout(&self) -> bool {
        self.0 == TIMED_OUT
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait HttpTransport: MaybeSendSync {
    /// Any HTTP status is a success here. Only a failure to exchange is an error.
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError>;
}

/// A frame received on the events socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventFrame {
    Text(String),
    /// The socket closed, with its close code when there was one.
    Closed(Option<u16>),
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait EventConnection: MaybeSend {
    async fn send_text(&mut self, text: Zeroizing<String>) -> Result<(), TransportError>;
    /// The next frame. A closed socket yields `Closed`, then keeps yielding it.
    async fn next_frame(&mut self) -> EventFrame;
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait LiveTransport: MaybeSendSync {
    async fn connect(&self, url: &str) -> Result<Box<dyn EventConnection>, TransportError>;
    /// Waits, for the polling fallback.
    async fn sleep_ms(&self, milliseconds: u64);
    /// Waits with the socket up, which may run alongside the other waits and be dropped.
    async fn sleep_idle_ms(&self, milliseconds: u64) {
        self.sleep_ms(milliseconds).await;
    }
}
