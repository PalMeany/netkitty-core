//! `fetch` and `WebSocket`, as globals so that this works in pages, workers and Node.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use async_trait::async_trait;
use futures::StreamExt;
use futures::channel::{mpsc, oneshot};
use js_sys::{Function, Promise, Uint8Array};
use netkitty_sync::{
    EventConnection, EventFrame, HttpRequest, HttpResponse, HttpTransport, LiveTransport,
    TransportError,
};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    AbortController, CloseEvent, MessageEvent, Request, RequestInit, RequestRedirect, Response,
    WebSocket,
};
use zeroize::Zeroizing;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = fetch)]
    fn global_fetch(request: &Request) -> Promise;

    #[wasm_bindgen(js_name = setTimeout)]
    fn set_timeout(callback: &Function, milliseconds: i32) -> JsValue;

    #[wasm_bindgen(js_name = clearTimeout)]
    fn clear_timeout(timer: &JsValue);
}

/// As for native HTTP. Without one, a server that accepts a request and never answers would
/// hang the caller for ever.
const REQUEST_TIMEOUT_MS: i32 = 60_000;

fn failed(what: &str) -> TransportError {
    TransportError(what.to_owned())
}

/// HTTP over the global `fetch`.
#[derive(Debug)]
pub(crate) struct FetchTransport {
    timeout_ms: i32,
}

impl Default for FetchTransport {
    fn default() -> Self {
        Self::with_timeout(REQUEST_TIMEOUT_MS)
    }
}

impl FetchTransport {
    pub(crate) fn with_timeout(timeout_ms: i32) -> Self {
        Self { timeout_ms }
    }
}

/// Aborts a request once its time is up, unless dropped first.
struct AbortTimer {
    timer: JsValue,
    expired: Rc<Cell<bool>>,
    _callback: Closure<dyn FnMut()>,
}

impl AbortTimer {
    fn start(controller: AbortController, milliseconds: i32) -> Self {
        let expired = Rc::new(Cell::new(false));
        let fired = expired.clone();
        let callback = Closure::new(move || {
            fired.set(true);
            controller.abort();
        });
        let timer = set_timeout(callback.as_ref().unchecked_ref(), milliseconds);
        Self {
            timer,
            expired,
            _callback: callback,
        }
    }

    /// The error for a failed step, which is a timeout if this is what stopped it.
    fn failure(&self, otherwise: &str) -> TransportError {
        if self.expired.get() {
            TransportError::timed_out()
        } else {
            failed(otherwise)
        }
    }
}

impl Drop for AbortTimer {
    fn drop(&mut self) {
        clear_timeout(&self.timer);
    }
}

#[async_trait(?Send)]
impl HttpTransport for FetchTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let init = RequestInit::new();
        init.set_method(request.method.as_str());
        // A 307 or 308 repeats the body, so a login must not follow one.
        init.set_redirect(RequestRedirect::Error);
        let controller =
            AbortController::new().map_err(|_| failed("could not start the request"))?;
        init.set_signal(Some(&controller.signal()));
        let timer = AbortTimer::start(controller, self.timeout_ms);
        if let Some(body) = &request.body {
            let bytes = Uint8Array::from(body.as_slice());
            init.set_body(&bytes);
        }
        let js_request = Request::new_with_str_and_init(&request.url, &init)
            .map_err(|_| failed("could not build the request"))?;
        let headers = js_request.headers();
        if request.body.is_some() {
            headers
                .set("Content-Type", "application/json")
                .map_err(|_| failed("could not set headers"))?;
        }
        if let Some(token) = &request.bearer {
            headers
                .set("Authorization", &format!("Bearer {}", token.as_str()))
                .map_err(|_| failed("could not set headers"))?;
        }
        let response: Response = JsFuture::from(global_fetch(&js_request))
            .await
            .map_err(|_| timer.failure("could not reach the server"))?
            .unchecked_into();
        let status = response.status();
        let retry_after = response
            .headers()
            .get("Retry-After")
            .ok()
            .flatten()
            .and_then(|value| value.trim().parse().ok());
        let buffer = response
            .array_buffer()
            .map_err(|_| failed("could not read the response"))?;
        let buffer = JsFuture::from(buffer)
            .await
            .map_err(|_| timer.failure("could not read the response"))?;
        Ok(HttpResponse {
            status,
            retry_after,
            body: Zeroizing::new(Uint8Array::new(&buffer).to_vec()),
        })
    }
}

/// A `setTimeout` a wait is on. The live loop drops waits all the time, and dropping one does
/// nothing to the JS side, so without this every one of them would stay scheduled, up to an hour
/// past a lock, and keep a Node process alive.
struct PendingTimer(JsValue);

impl Drop for PendingTimer {
    fn drop(&mut self) {
        clear_timeout(&self.0);
    }
}

/// `/v1/events` over the global `WebSocket`, with timers from `setTimeout`.
#[derive(Debug, Default)]
#[doc(hidden)]
pub struct BrowserLive;

struct BrowserConnection {
    socket: WebSocket,
    frames: mpsc::UnboundedReceiver<EventFrame>,
    last_close: Option<Option<u16>>,
    // Kept alive for as long as the socket can call them.
    _on_message: Closure<dyn FnMut(MessageEvent)>,
    _on_close: Closure<dyn FnMut(CloseEvent)>,
    _on_open: Closure<dyn FnMut(JsValue)>,
    _on_error: Closure<dyn FnMut(JsValue)>,
}

impl Drop for BrowserConnection {
    fn drop(&mut self) {
        // The closures go with this struct, so the socket must stop calling them first.
        self.socket.set_onmessage(None);
        self.socket.set_onclose(None);
        self.socket.set_onopen(None);
        self.socket.set_onerror(None);
        let _ = self.socket.close();
    }
}

#[async_trait(?Send)]
impl LiveTransport for BrowserLive {
    async fn connect(&self, url: &str) -> Result<Box<dyn EventConnection>, TransportError> {
        let socket = WebSocket::new(url).map_err(|_| failed("could not open the events socket"))?;
        let (frames_tx, frames) = mpsc::unbounded();
        let (opened_tx, opened) = oneshot::channel::<bool>();
        let opened_tx = Rc::new(RefCell::new(Some(opened_tx)));

        let on_message = {
            let frames_tx = frames_tx.clone();
            Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
                if let Some(text) = event.data().as_string() {
                    let _ = frames_tx.unbounded_send(EventFrame::Text(text));
                }
            })
        };
        let on_close = {
            let opened_tx = opened_tx.clone();
            Closure::<dyn FnMut(CloseEvent)>::new(move |event: CloseEvent| {
                if let Some(sender) = opened_tx.borrow_mut().take() {
                    let _ = sender.send(false);
                }
                let code = event.code();
                let _ = frames_tx.unbounded_send(EventFrame::Closed((code != 0).then_some(code)));
            })
        };
        let on_open = {
            let opened_tx = opened_tx.clone();
            Closure::<dyn FnMut(JsValue)>::new(move |_| {
                if let Some(sender) = opened_tx.borrow_mut().take() {
                    let _ = sender.send(true);
                }
            })
        };
        let on_error = Closure::<dyn FnMut(JsValue)>::new(move |_| {
            if let Some(sender) = opened_tx.borrow_mut().take() {
                let _ = sender.send(false);
            }
        });
        socket.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
        socket.set_onclose(Some(on_close.as_ref().unchecked_ref()));
        socket.set_onopen(Some(on_open.as_ref().unchecked_ref()));
        socket.set_onerror(Some(on_error.as_ref().unchecked_ref()));

        let connection = BrowserConnection {
            socket,
            frames,
            last_close: None,
            _on_message: on_message,
            _on_close: on_close,
            _on_open: on_open,
            _on_error: on_error,
        };
        match opened.await {
            Ok(true) => Ok(Box::new(connection)),
            _ => Err(failed("could not open the events socket")),
        }
    }

    async fn sleep_ms(&self, milliseconds: u64) {
        let mut timer = JsValue::UNDEFINED;
        let promise = Promise::new(&mut |resolve, _| {
            timer = set_timeout(&resolve, milliseconds.min(i32::MAX as u64) as i32);
        });
        let _timer = PendingTimer(timer);
        let _ = JsFuture::from(promise).await;
    }
}

#[async_trait(?Send)]
impl EventConnection for BrowserConnection {
    async fn send_text(&mut self, text: Zeroizing<String>) -> Result<(), TransportError> {
        self.socket
            .send_with_str(&text)
            .map_err(|_| failed("could not write to the events socket"))
    }

    async fn next_frame(&mut self) -> EventFrame {
        if let Some(code) = self.last_close {
            return EventFrame::Closed(code);
        }
        match self.frames.next().await {
            Some(EventFrame::Closed(code)) => {
                self.last_close = Some(code);
                EventFrame::Closed(code)
            }
            Some(frame) => frame,
            None => EventFrame::Closed(None),
        }
    }
}
