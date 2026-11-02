//! `fetch` and `WebSocket`, as globals so that this works in pages, workers and Node.

use std::cell::RefCell;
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
    CloseEvent, MessageEvent, Request, RequestInit, RequestRedirect, Response, WebSocket,
};
use zeroize::Zeroizing;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = fetch)]
    fn global_fetch(request: &Request) -> Promise;

    #[wasm_bindgen(js_name = setTimeout)]
    fn set_timeout(callback: &Function, milliseconds: i32) -> JsValue;
}

fn failed(what: &str) -> TransportError {
    TransportError(what.to_owned())
}

/// HTTP over the global `fetch`.
#[derive(Debug, Default)]
pub(crate) struct FetchTransport;

#[async_trait(?Send)]
impl HttpTransport for FetchTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let init = RequestInit::new();
        init.set_method(request.method.as_str());
        // A 307 or 308 repeats the body, so a login must not follow one.
        init.set_redirect(RequestRedirect::Error);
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
            .map_err(|_| failed("could not reach the server"))?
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
            .map_err(|_| failed("could not read the response"))?;
        Ok(HttpResponse {
            status,
            retry_after,
            body: Zeroizing::new(Uint8Array::new(&buffer).to_vec()),
        })
    }
}

/// `/v1/events` over the global `WebSocket`, with timers from `setTimeout`.
#[derive(Debug, Default)]
pub(crate) struct BrowserLive;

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
        let promise = Promise::new(&mut |resolve, _| {
            set_timeout(&resolve, milliseconds.min(i32::MAX as u64) as i32);
        });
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
